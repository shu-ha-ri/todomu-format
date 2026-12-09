//! Properties of the reminder planner over random tasks, zones and times.
//!
//! The one that matters most: re-planning later never moves, adds or drops
//! a future firing. Apps re-plan constantly (on launch, after sync, in the
//! background), so if that failed a reminder could fire twice or not at all.

use chrono::{DateTime, Duration, NaiveDate, NaiveTime, TimeZone, Utc, Weekday};
use proptest::prelude::*;
use std::collections::HashSet;
use todomu_model::recurrence::*;
use todomu_model::*;
use todomu_reminders::*;

const ZONES: [Tz; 6] = [
    Tz::Europe__Berlin,
    Tz::America__New_York,
    Tz::Asia__Tokyo,
    Tz::Asia__Kolkata,
    Tz::Australia__Lord_Howe, // 30-minute daylight saving
    Tz::UTC,
];

/// Around Berlin's spring-forward night, so daylight saving is exercised.
fn epoch() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2027, 3, 20, 0, 0, 0).unwrap()
}

fn hlc() -> Hlc {
    Hlc {
        wall_ms: 0,
        counter: 0,
        device: DeviceId::from_random_bytes([9; 16]),
    }
}

fn when() -> impl Strategy<Value = When> {
    let day = 0u64..20;
    let minute =
        (0u32..24 * 4).prop_map(|q| NaiveTime::from_hms_opt(q / 4, (q % 4) * 15, 0).unwrap());
    let base = |d: u64| epoch().date_naive() + chrono::Days::new(d);
    prop_oneof![
        day.clone().prop_map(move |d| When::Date(base(d))),
        (day.clone(), minute.clone()).prop_map(move |(d, t)| When::Floating(base(d).and_time(t))),
        (day, minute, 0..ZONES.len()).prop_map(move |(d, t, z)| When::Zoned {
            at: base(d).and_time(t),
            tz: ZONES[z],
        }),
    ]
}

fn recurrence() -> impl Strategy<Value = Recurrence> {
    let rule = prop_oneof![
        (1u32..4).prop_map(|interval| RecurrenceRule::Daily { interval }),
        (1u32..3, proptest::collection::vec(0usize..7, 0..3)).prop_map(|(interval, days)| {
            RecurrenceRule::Weekly {
                interval,
                weekdays: days
                    .into_iter()
                    .map(|d| Weekday::try_from(d as u8).unwrap())
                    .collect(),
            }
        }),
    ];
    (rule, any::<bool>(), proptest::option::of(5u64..30)).prop_map(|(rule, fixed, until)| {
        Recurrence {
            rule,
            start: epoch().date_naive(),
            anchor: if fixed {
                RecurrenceAnchor::FromSchedule
            } else {
                RecurrenceAnchor::FromCompletion
            },
            on_missed: OnMissed::SkipToNext,
            ends: until.map(|d| RecurrenceEnd::Until(epoch().date_naive() + chrono::Days::new(d))),
        }
    })
}

fn rule() -> impl Strategy<Value = ReminderRule> {
    (
        any::<bool>(),
        prop_oneof![
            Just(0u32),
            Just(15),
            Just(60),
            Just(24 * 60),
            Just(26 * 60 + 30),
            Just(3 * 24 * 60)
        ],
    )
        .prop_map(|(planned, minutes)| ReminderRule {
            base: if planned {
                ReminderBase::PlannedFor
            } else {
                ReminderBase::Deadline
            },
            offset: ReminderOffset::from_minutes(minutes),
        })
}

fn task() -> impl Strategy<Value = Task> {
    (
        when(),
        proptest::option::of(when()),
        proptest::option::of(recurrence()),
        proptest::collection::vec(rule(), 1..4),
        any::<[u8; 16]>(),
        0u8..3,
    )
        .prop_map(|(planned, deadline, rec, reminders, id, list)| {
            // A recurring task sits on a series date, as `set_recurrence`
            // leaves it.
            let planned_for = match &rec {
                Some(r) => r
                    .first_on_or_after(planned.date())
                    .map(|d| planned.with_date(d)),
                None => Some(planned),
            };
            Task {
                id: TaskId::from_random_bytes(id),
                list_id: ListId::from_random_bytes([list; 16]),
                parent: None,
                via: None,
                title: String::new(),
                notes: None,
                sort_key: FractionalIndex::parse("V").unwrap(),
                state: TaskState::Open,
                planned_for,
                deadline,
                occurrence: None,
                recurrence: rec,
                reminders,
                assignee: None,
                attachments: vec![],
                created_at: hlc(),
                last_touched: hlc(),
                tags: vec![],
                flagged: false,
                comments: vec![],
            }
        })
}

fn snapshot() -> impl Strategy<Value = Snapshot> {
    proptest::collection::vec(task(), 0..6).prop_map(|tasks| Snapshot {
        lists: (0..3)
            .map(|n| List {
                id: ListId::from_random_bytes([n; 16]),
                name: String::new(),
                sort_key: FractionalIndex::parse(&format!("{}", (b'A' + n) as char)).unwrap(),
                members: vec![],
                share_links: vec![],
                key_epoch: 0,
                archived: false,
                created_at: hlc(),
                appearance: ListAppearance::default(),
                kind: ListKind::Tasks,
            })
            .collect(),
        tasks,
        documents: Vec::new(),
    })
}

/// A whole minute in the first 20 days.
fn instant() -> impl Strategy<Value = DateTime<Utc>> {
    (0i64..20 * 24 * 60).prop_map(|m| epoch() + Duration::minutes(m))
}

fn plan(
    s: &Snapshot,
    now: DateTime<Utc>,
    tz: Tz,
    until: DateTime<Utc>,
    max: usize,
) -> ReminderPlan {
    reminder_plan(s, None, now, tz, until, max, &ReminderSettings::default())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn every_plan_is_well_formed(
        s in snapshot(),
        now in instant(),
        days in 0i64..30,
        max in 0usize..70,
        z in 0..ZONES.len(),
    ) {
        let until = now + Duration::days(days);
        let p = plan(&s, now, ZONES[z], until, max);
        prop_assert_eq!(&p, &plan(&s, now, ZONES[z], until, max), "deterministic");
        prop_assert!(p.notifications.len() <= max);
        prop_assert!(p.complete_until <= until);
        let mut ids = HashSet::new();
        let mut last_minute = None;
        for n in &p.notifications {
            prop_assert!(ids.insert(n.id.clone()), "unique ids");
            let minute = n.at.timestamp().div_euclid(60);
            prop_assert!(last_minute < Some(minute), "one notification per minute, in order");
            last_minute = Some(minute);
            prop_assert!(!is_past(n.at, now) && n.at <= until && n.at <= p.complete_until);
            let mut tasks = HashSet::new();
            for f in &n.firings {
                prop_assert!(tasks.insert(f.task), "a task once per notification");
                prop_assert_eq!(f.at.timestamp().div_euclid(60), minute);
                prop_assert!(f.at >= n.at);
            }
        }
    }

    /// Re-planning later (same data, same zone) gives exactly the earlier
    /// plan's notifications that are still ahead.
    #[test]
    fn replanning_later_never_moves_adds_or_drops_a_firing(
        s in snapshot(),
        now in instant(),
        later in 0i64..6 * 24 * 60,
        z in 0..ZONES.len(),
    ) {
        let tz = ZONES[z];
        let until = epoch() + Duration::days(24);
        prop_assume!(now < until);
        let now2 = (now + Duration::minutes(later)).min(until);
        let first = plan(&s, now, tz, until, 100_000);
        let second = plan(&s, now2, tz, until, 100_000);
        prop_assert_eq!(first.complete_until, until);
        let ahead: Vec<_> = first.notifications.into_iter().filter(|n| !is_past(n.at, now2)).collect();
        prop_assert_eq!(ahead, second.notifications);
    }

    /// A plan cut at `max` is the start of the full plan, and
    /// `complete_until` is where the first left-out notification fires.
    #[test]
    fn a_cut_plan_is_a_prefix(
        s in snapshot(),
        now in instant(),
        max in 0usize..20,
        z in 0..ZONES.len(),
    ) {
        let until = now + Duration::days(30);
        let full = plan(&s, now, ZONES[z], until, 100_000);
        let cut = plan(&s, now, ZONES[z], until, max);
        let n = max.min(full.notifications.len());
        prop_assert_eq!(&cut.notifications[..], &full.notifications[..n]);
        let next = full.notifications.get(max).map_or(until, |n| n.at);
        prop_assert_eq!(cut.complete_until, next);
    }
}

#[test]
fn all_day_reminders_follow_the_setting() {
    let d = NaiveDate::from_ymd_opt(2027, 3, 25).unwrap();
    let s = ReminderSettings {
        all_day_at: NaiveTime::from_hms_opt(6, 30, 0).unwrap(),
    };
    let at = fire_at(When::Date(d), 0, Tz::UTC, &s).unwrap();
    assert_eq!(at, Utc.with_ymd_and_hms(2027, 3, 25, 6, 30, 0).unwrap());
}
