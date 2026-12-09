//! Golden cases for the reminder planner (brief §6.3, ADR 0011).

use chrono::{DateTime, Duration, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc, Weekday};
use todomu_model::recurrence::*;
use todomu_model::*;
use todomu_reminders::*;

const TZ: Tz = Tz::Europe__Berlin;

fn dev() -> DeviceId {
    DeviceId::from_random_bytes([9; 16])
}

fn hlc() -> Hlc {
    Hlc {
        wall_ms: 1_700_000_000_000,
        counter: 0,
        device: dev(),
    }
}

fn date(s: &str) -> NaiveDate {
    NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
}

fn local(s: &str) -> NaiveDateTime {
    NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M").unwrap()
}

fn berlin(s: &str) -> DateTime<Utc> {
    TZ.from_local_datetime(&local(s))
        .earliest()
        .unwrap()
        .with_timezone(&Utc)
}

fn utc(s: &str) -> DateTime<Utc> {
    local(s).and_utc()
}

/// "Now" unless a test says otherwise: Wednesday 4 Nov 2026, 10:00 Berlin.
fn now() -> DateTime<Utc> {
    berlin("2026-11-04 10:00")
}

fn list(n: u8) -> List {
    List {
        id: ListId::from_random_bytes([n; 16]),
        name: format!("list {n}"),
        sort_key: FractionalIndex::parse(&format!("{}", (b'A' + n) as char)).unwrap(),
        members: vec![],
        share_links: vec![],
        key_epoch: 0,
        archived: false,
        created_at: hlc(),
        appearance: ListAppearance::default(),
        kind: ListKind::Tasks,
    }
}

fn task(n: u8, list: &List) -> Task {
    Task {
        id: TaskId::from_random_bytes([n; 16]),
        list_id: list.id,
        parent: None,
        via: None,
        title: format!("task {n}"),
        notes: None,
        sort_key: FractionalIndex::parse(&format!("{}", (b'a' + n) as char)).unwrap(),
        state: TaskState::Open,
        planned_for: None,
        deadline: None,
        recurrence: None,
        occurrence: None,
        reminders: vec![],
        assignee: None,
        attachments: vec![],
        created_at: hlc(),
        last_touched: hlc(),
        tags: vec![],
        flagged: false,
        comments: vec![],
    }
}

fn planned(minutes: u32) -> ReminderRule {
    ReminderRule {
        base: ReminderBase::PlannedFor,
        offset: ReminderOffset::from_minutes(minutes),
    }
}

fn due(minutes: u32) -> ReminderRule {
    ReminderRule {
        base: ReminderBase::Deadline,
        offset: ReminderOffset::from_minutes(minutes),
    }
}

fn daily(start: &str) -> Recurrence {
    Recurrence {
        rule: RecurrenceRule::Daily { interval: 1 },
        start: date(start),
        anchor: RecurrenceAnchor::FromSchedule,
        on_missed: OnMissed::SkipToNext,
        ends: None,
    }
}

fn snap(lists: Vec<List>, tasks: Vec<Task>) -> Snapshot {
    Snapshot {
        lists,
        tasks,
        documents: Vec::new(),
    }
}

fn plan_at(s: &Snapshot, now: DateTime<Utc>, days: i64, max: usize) -> ReminderPlan {
    reminder_plan(
        s,
        None,
        now,
        TZ,
        now + Duration::days(days),
        max,
        &ReminderSettings::default(),
    )
}

fn plan(s: &Snapshot) -> ReminderPlan {
    plan_at(s, now(), 14, 64)
}

/// Every firing as (task title, key, when).
fn firings(p: &ReminderPlan) -> Vec<(DateTime<Utc>, String)> {
    p.notifications
        .iter()
        .flat_map(|n| n.firings.iter().map(|f| (f.at, f.key())))
        .collect()
}

fn times(p: &ReminderPlan) -> Vec<DateTime<Utc>> {
    p.notifications.iter().map(|n| n.at).collect()
}

#[test]
fn a_timed_task_reminds_at_its_time_and_before() {
    let l = list(1);
    let mut t = task(1, &l);
    t.planned_for = Some(When::Floating(local("2026-11-04 15:00")));
    t.reminders = vec![planned(0), planned(30)];
    let p = plan(&snap(vec![l], vec![t.clone()]));
    assert_eq!(
        times(&p),
        vec![berlin("2026-11-04 14:30"), berlin("2026-11-04 15:00")]
    );
    let f = &p.notifications[0].firings[0];
    assert_eq!(f.task, t.id);
    assert_eq!(f.occurrence, date("2026-11-04"));
    assert_eq!(f.key(), format!("{}/2026-11-04/p30", t.id));
    assert_eq!(
        p.notifications[1].firings[0].key(),
        format!("{}/2026-11-04/p0", t.id)
    );
    assert_eq!(p.complete_until, now() + Duration::days(14));
}

#[test]
fn all_day_tasks_remind_at_the_set_time() {
    let l = list(1);
    let mut t = task(1, &l);
    t.planned_for = Some(When::Date(date("2026-11-05")));
    t.reminders = vec![planned(0), planned(24 * 60), planned(2 * 24 * 60 + 30)];
    let s = snap(vec![l], vec![t]);
    // 2 days 30 min before = 3 Nov 08:30 and 1 day before = 4 Nov 09:00 are
    // both past at 10:00.
    assert_eq!(times(&plan(&s)), vec![berlin("2026-11-05 09:00")]);

    let early = ReminderSettings {
        all_day_at: NaiveTime::from_hms_opt(7, 15, 0).unwrap(),
    };
    let p = reminder_plan(&s, None, now(), TZ, now() + Duration::days(3), 64, &early);
    assert_eq!(times(&p), vec![berlin("2026-11-05 07:15")]);
}

#[test]
fn nothing_fires_late() {
    let l = list(1);
    let mut t = task(1, &l);
    // 08:00 today passed two hours ago: dropped, never delivered late.
    t.planned_for = Some(When::Floating(local("2026-11-04 08:00")));
    t.reminders = vec![planned(0)];
    // 09:59 is the minute before: past too.
    let mut a_minute_ago = task(2, &l);
    a_minute_ago.planned_for = Some(When::Floating(local("2026-11-04 09:59")));
    a_minute_ago.reminders = vec![planned(0)];
    let p = plan(&snap(vec![l], vec![t, a_minute_ago]));
    assert!(p.notifications.is_empty());
    assert_eq!(p.complete_until, now() + Duration::days(14));
}

#[test]
fn the_current_minute_still_fires() {
    let l = list(1);
    let mut t = task(1, &l);
    t.planned_for = Some(When::Floating(local("2026-11-04 10:00")));
    t.reminders = vec![planned(0)];
    let s = snap(vec![l], vec![t]);
    // Set at 10:00:30 for 10:00: in the plan, for the app to show at once.
    let late = now() + Duration::seconds(30);
    assert_eq!(times(&plan_at(&s, late, 1, 64)), vec![now()]);
    // From 10:01 on it's past.
    let next = now() + Duration::minutes(1);
    assert!(plan_at(&s, next, 1, 64).notifications.is_empty());
}

#[test]
fn whole_days_before_keep_the_wall_clock_across_daylight_saving() {
    // Berlin springs forward on 28 March 2027 (02:00 → 03:00).
    let now = berlin("2027-03-20 12:00");
    let l = list(1);
    let mut t = task(1, &l);
    t.planned_for = Some(When::Floating(local("2027-03-29 09:00")));
    // 1 day before is 09:00 the day before (CEST), not 08:00.
    t.reminders = vec![planned(24 * 60)];
    let mut u = task(2, &l);
    // An hour before 03:30 CEST is 01:30 CET: a real hour.
    u.planned_for = Some(When::Floating(local("2027-03-28 03:30")));
    u.reminders = vec![planned(60)];
    let p = plan_at(&snap(vec![l], vec![t, u]), now, 14, 64);
    assert_eq!(
        times(&p),
        vec![utc("2027-03-28 00:30"), utc("2027-03-28 07:00")]
    );
}

#[test]
fn daylight_saving_gaps_move_forward_and_repeats_fire_once() {
    let now = berlin("2027-03-20 12:00");
    let l = list(1);
    let mut gap = task(1, &l);
    // 02:30 doesn't exist on 28 March: fires at 03:30 CEST.
    gap.planned_for = Some(When::Floating(local("2027-03-28 02:30")));
    gap.reminders = vec![planned(0)];
    let p = plan_at(&snap(vec![l.clone()], vec![gap]), now, 14, 64);
    assert_eq!(times(&p), vec![utc("2027-03-28 01:30")]);

    // 02:30 happens twice on 31 October 2027: the first one.
    let now = berlin("2027-10-25 12:00");
    let mut twice = task(2, &l);
    twice.planned_for = Some(When::Floating(local("2027-10-31 02:30")));
    twice.reminders = vec![planned(0)];
    let p = plan_at(&snap(vec![l], vec![twice]), now, 14, 64);
    assert_eq!(times(&p), vec![utc("2027-10-31 00:30")]);
}

#[test]
fn pinned_times_keep_their_zone_and_floating_ones_follow_the_device() {
    let l = list(1);
    let mut call = task(1, &l);
    call.planned_for = Some(When::Zoned {
        at: local("2026-11-05 15:00"),
        tz: Tz::America__New_York,
    });
    call.reminders = vec![planned(0)];
    let mut meds = task(2, &l);
    meds.planned_for = Some(When::Floating(local("2026-11-05 08:00")));
    meds.reminders = vec![planned(0)];
    let s = snap(vec![l], vec![call, meds]);
    let settings = ReminderSettings::default();
    let until = now() + Duration::days(3);

    let p = reminder_plan(&s, None, now(), TZ, until, 64, &settings);
    assert_eq!(
        times(&p),
        vec![utc("2026-11-05 07:00"), utc("2026-11-05 20:00")]
    );
    let p = reminder_plan(&s, None, now(), Tz::Asia__Tokyo, until, 64, &settings);
    assert_eq!(
        times(&p),
        vec![utc("2026-11-04 23:00"), utc("2026-11-05 20:00")]
    );
}

#[test]
fn a_recurring_task_reminds_for_every_occurrence_ahead() {
    let l = list(1);
    let mut t = task(1, &l);
    t.planned_for = Some(When::Floating(local("2026-11-04 08:00")));
    t.recurrence = Some(daily("2026-11-04"));
    t.reminders = vec![planned(0)];
    let p = plan_at(&snap(vec![l], vec![t.clone()]), now(), 3, 64);
    // Today's 08:00 has passed; the next three days are planned even though
    // the app may not open again.
    assert_eq!(
        times(&p),
        vec![
            berlin("2026-11-05 08:00"),
            berlin("2026-11-06 08:00"),
            berlin("2026-11-07 08:00"),
        ]
    );
    let keys: Vec<_> = firings(&p).into_iter().map(|(_, k)| k).collect();
    assert_eq!(
        keys,
        vec![
            format!("{}/2026-11-05/p0", t.id),
            format!("{}/2026-11-06/p0", t.id),
            format!("{}/2026-11-07/p0", t.id),
        ]
    );
}

#[test]
fn missed_occurrences_are_skipped_not_reminded() {
    let l = list(1);
    // Weekly on Monday, last planned for Monday 2 Nov and not done.
    let mut t = task(1, &l);
    t.planned_for = Some(When::Floating(local("2026-11-02 18:00")));
    t.recurrence = Some(Recurrence {
        rule: RecurrenceRule::Weekly {
            interval: 1,
            weekdays: vec![Weekday::Mon],
        },
        start: date("2026-11-02"),
        anchor: RecurrenceAnchor::FromSchedule,
        on_missed: OnMissed::SkipToNext,
        ends: None,
    });
    t.reminders = vec![planned(0)];
    let p = plan(&snap(vec![l], vec![t]));
    assert_eq!(
        times(&p),
        vec![berlin("2026-11-09 18:00"), berlin("2026-11-16 18:00")]
    );
    assert_eq!(p.notifications[0].firings[0].occurrence, date("2026-11-09"));
}

#[test]
fn a_moved_occurrence_reminds_at_its_new_time_and_the_series_continues() {
    let l = list(1);
    let mut t = task(1, &l);
    // Thursday's 08:00 occurrence moved to 17:00.
    t.planned_for = Some(When::Floating(local("2026-11-05 17:00")));
    t.occurrence = Some(date("2026-11-05"));
    t.recurrence = Some(daily("2026-11-04"));
    t.reminders = vec![planned(0)];
    let p = plan_at(&snap(vec![l], vec![t.clone()]), now(), 3, 64);
    // Later occurrences keep the moved time: that's what completing the
    // moved occurrence would schedule too (`plan_completion`).
    assert_eq!(
        times(&p),
        vec![berlin("2026-11-05 17:00"), berlin("2026-11-06 17:00")]
    );
    assert_eq!(p.notifications[0].firings[0].occurrence, date("2026-11-05"));
}

#[test]
fn after_completion_only_the_open_occurrence_reminds() {
    let l = list(1);
    let mut t = task(1, &l);
    t.planned_for = Some(When::Floating(local("2026-11-05 08:00")));
    t.recurrence = Some(Recurrence {
        anchor: RecurrenceAnchor::FromCompletion,
        ..daily("2026-11-05")
    });
    t.reminders = vec![planned(0)];
    let p = plan(&snap(vec![l], vec![t]));
    assert_eq!(times(&p), vec![berlin("2026-11-05 08:00")]);
}

#[test]
fn a_series_that_ends_stops_reminding() {
    let l = list(1);
    let mut t = task(1, &l);
    t.planned_for = Some(When::Floating(local("2026-11-05 08:00")));
    t.recurrence = Some(Recurrence {
        ends: Some(RecurrenceEnd::Until(date("2026-11-06"))),
        ..daily("2026-11-05")
    });
    t.reminders = vec![planned(0)];
    let p = plan(&snap(vec![l], vec![t]));
    assert_eq!(
        times(&p),
        vec![berlin("2026-11-05 08:00"), berlin("2026-11-06 08:00")]
    );
}

#[test]
fn deadline_reminders_fire_once() {
    let l = list(1);
    let mut t = task(1, &l);
    t.planned_for = Some(When::Floating(local("2026-11-05 08:00")));
    t.recurrence = Some(daily("2026-11-05"));
    t.deadline = Some(When::Date(date("2026-11-07")));
    t.reminders = vec![due(24 * 60)];
    let p = plan(&snap(vec![l], vec![t.clone()]));
    assert_eq!(times(&p), vec![berlin("2026-11-06 09:00")]);
    let f = &p.notifications[0].firings[0];
    assert_eq!(f.base, When::Date(date("2026-11-07")));
    assert_eq!(f.key(), format!("{}/2026-11-07/d1440", t.id));
}

#[test]
fn one_notification_per_minute_with_each_task_once() {
    let (a, b) = (list(1), list(2));
    let at = When::Floating(local("2026-11-04 15:00"));
    let mut t1 = task(1, &b);
    t1.planned_for = Some(at);
    t1.reminders = vec![planned(0)];
    let mut t2 = task(2, &a);
    t2.planned_for = Some(When::Floating(
        NaiveDateTime::parse_from_str("2026-11-04 15:00:40", "%Y-%m-%d %H:%M:%S").unwrap(),
    ));
    t2.reminders = vec![planned(0)];
    let mut t3 = task(3, &a);
    // Planned and due at the same time, with a reminder for each.
    t3.planned_for = Some(at);
    t3.deadline = Some(at);
    t3.reminders = vec![planned(0), due(0)];
    let p = plan(&snap(vec![b, a], vec![t1.clone(), t2.clone(), t3.clone()]));
    assert_eq!(p.notifications.len(), 1);
    let n = &p.notifications[0];
    assert_eq!(n.at, berlin("2026-11-04 15:00"));
    assert_eq!(n.id, format!("todomu-{}", n.at.timestamp() / 60));
    // List order, then position within the list.
    let tasks: Vec<_> = n.firings.iter().map(|f| f.task).collect();
    assert_eq!(tasks, vec![t2.id, t3.id, t1.id]);
}

#[test]
fn only_open_tasks_for_me_in_active_lists_remind() {
    let me = UserId([1; 32]);
    let other = UserId([2; 32]);
    let l = list(1);
    let mut archived = list(2);
    archived.archived = true;
    let at = Some(When::Floating(local("2026-11-05 08:00")));
    let mk = |n: u8, l: &List| {
        let mut t = task(n, l);
        t.planned_for = at;
        t.reminders = vec![planned(0)];
        t
    };
    let unassigned = mk(1, &l);
    let mut mine = mk(2, &l);
    mine.assignee = Some(Assignee::Member(me));
    let mut theirs = mk(3, &l);
    theirs.assignee = Some(Assignee::Member(other));
    let mut guests = mk(4, &l);
    guests.assignee = Some(Assignee::Guest(ShareLinkId::from_random_bytes([7; 16])));
    let mut done = mk(5, &l);
    done.state = TaskState::Done { at: hlc() };
    let mut let_go = mk(6, &l);
    let_go.state = TaskState::LetGo { at: hlc() };
    let in_archive = mk(7, &archived);
    let mut sub_of_open = mk(8, &l);
    sub_of_open.parent = Some(unassigned.id);

    let s = snap(
        vec![l, archived],
        vec![
            unassigned.clone(),
            mine.clone(),
            theirs,
            guests,
            done,
            let_go,
            in_archive,
            sub_of_open.clone(),
        ],
    );
    let p = reminder_plan(
        &s,
        Some(me),
        now(),
        TZ,
        now() + Duration::days(2),
        64,
        &ReminderSettings::default(),
    );
    let mut tasks: Vec<_> = p.notifications[0].firings.iter().map(|f| f.task).collect();
    tasks.sort();
    let mut want = vec![unassigned.id, mine.id, sub_of_open.id];
    want.sort();
    assert_eq!(tasks, want);
}

/// docs/adr/0023, decision 6. A rule always hangs on the task's own date or
/// deadline, so a closed parent silences nothing.
#[test]
fn a_dated_subtask_of_a_closed_parent_keeps_its_reminder() {
    let l = list(1);
    let mut done = task(1, &l);
    done.state = TaskState::Done { at: hlc() };
    let mut let_go = task(2, &l);
    let_go.state = TaskState::LetGo { at: hlc() };
    let mut planned_sub = task(3, &l);
    planned_sub.parent = Some(done.id);
    planned_sub.planned_for = Some(When::Floating(local("2026-11-05 08:00")));
    planned_sub.reminders = vec![planned(0)];
    let mut due_sub = task(4, &l);
    due_sub.parent = Some(let_go.id);
    due_sub.deadline = Some(When::Floating(local("2026-11-05 09:00")));
    due_sub.reminders = vec![due(0)];
    let mut ticked_sub = task(5, &l);
    ticked_sub.parent = Some(done.id);
    ticked_sub.planned_for = Some(When::Floating(local("2026-11-05 08:00")));
    ticked_sub.reminders = vec![planned(0)];
    ticked_sub.state = TaskState::Done { at: hlc() };

    let s = snap(
        vec![l],
        vec![
            done,
            let_go,
            planned_sub.clone(),
            due_sub.clone(),
            ticked_sub,
        ],
    );
    let tasks: Vec<_> = plan(&s)
        .notifications
        .iter()
        .flat_map(|n| n.firings.iter().map(|f| f.task))
        .collect();
    assert_eq!(tasks, vec![planned_sub.id, due_sub.id]);
}

#[test]
fn the_plan_is_cut_at_max_count_and_says_how_far_it_reaches() {
    let l = list(1);
    let mut t = task(1, &l);
    t.planned_for = Some(When::Floating(local("2026-11-05 08:00")));
    t.recurrence = Some(daily("2026-11-05"));
    t.reminders = vec![planned(0), planned(15)];
    let p = plan_at(&snap(vec![l], vec![t]), now(), 365, 5);
    assert_eq!(
        times(&p),
        vec![
            berlin("2026-11-05 07:45"),
            berlin("2026-11-05 08:00"),
            berlin("2026-11-06 07:45"),
            berlin("2026-11-06 08:00"),
            berlin("2026-11-07 07:45"),
        ]
    );
    assert_eq!(p.complete_until, berlin("2026-11-07 08:00"));
}

#[test]
fn hostile_values_never_panic() {
    let l = list(1);
    let mut far = task(1, &l);
    far.planned_for = Some(When::Floating(NaiveDate::MAX.and_time(NaiveTime::MIN)));
    far.deadline = Some(When::Date(NaiveDate::MIN));
    far.recurrence = Some(daily("2026-11-04"));
    far.reminders = vec![planned(u32::MAX), due(u32::MAX), planned(0)];
    let mut broken = task(2, &l);
    broken.planned_for = Some(When::Floating(local("2026-11-05 08:00")));
    broken.recurrence = Some(Recurrence {
        rule: RecurrenceRule::Daily { interval: 0 },
        ..daily("2026-11-05")
    });
    broken.reminders = vec![planned(0)];
    let s = snap(vec![l], vec![far, broken]);
    let p = plan_at(&s, now(), 400, 64);
    // The invalid series behaves like an ended one; its current occurrence
    // still reminds.
    assert_eq!(times(&p), vec![berlin("2026-11-05 08:00")]);
    let max = DateTime::<Utc>::MAX_UTC;
    reminder_plan(
        &s,
        None,
        max - Duration::days(1),
        TZ,
        max,
        64,
        &ReminderSettings::default(),
    );
}

#[test]
fn reminder_rules_are_checked_and_normalized() {
    let rules = vec![
        planned(0),
        due(60),
        ReminderRule {
            base: ReminderBase::PlannedFor,
            offset: ReminderOffset::Before { minutes: 0 },
        },
        planned(30),
    ];
    assert_eq!(
        normalize_reminders(rules),
        Ok(vec![planned(30), planned(0), due(60)])
    );
    assert_eq!(
        normalize_reminders(vec![planned(MAX_MINUTES_BEFORE + 1)]),
        Err(ReminderError::TooEarly)
    );
    let many = (0..=MAX_REMINDERS as u32).map(planned).collect();
    assert_eq!(normalize_reminders(many), Err(ReminderError::TooMany));
}

// ---- when one reminder goes off, for the editor (issue #86) ----

fn next(t: &Task, rule: ReminderRule, now: DateTime<Utc>, tz: Tz) -> Option<NextFiring> {
    next_firing(t, rule, now, tz, &ReminderSettings::default())
}

fn ahead(at: DateTime<Utc>) -> Option<NextFiring> {
    Some(NextFiring { at, past: false })
}

fn passed(at: DateTime<Utc>) -> Option<NextFiring> {
    Some(NextFiring { at, past: true })
}

#[test]
fn a_reminder_is_past_once_its_minute_is_over() {
    let l = list(1);
    let mut t = task(1, &l);
    t.deadline = Some(When::Floating(local("2026-11-04 10:15")));
    // 15 minutes before 10:15 is 10:00: on time all through 10:00…
    assert_eq!(next(&t, due(15), now(), TZ), ahead(now()));
    let end = now() + Duration::seconds(59) + Duration::milliseconds(999);
    assert_eq!(next(&t, due(15), end, TZ), ahead(now()));
    // …and past from 10:01.
    let next_minute = now() + Duration::minutes(1);
    assert_eq!(next(&t, due(15), next_minute, TZ), passed(now()));
    // A rule for a date the task hasn't: nothing to say.
    assert_eq!(next(&t, planned(0), now(), TZ), None);
}

#[test]
fn the_past_is_judged_in_the_right_zone() {
    let l = list(1);
    let mut t = task(1, &l);
    // Pinned to New York (UTC-5): 04:00 there is 10:00 in Berlin, now.
    let ny = Tz::America__New_York;
    t.planned_for = Some(When::Zoned {
        at: local("2026-11-04 04:00"),
        tz: ny,
    });
    assert_eq!(next(&t, planned(0), now(), TZ), ahead(now()));
    assert_eq!(
        next(&t, planned(1), now(), TZ),
        passed(now() - Duration::minutes(1))
    );
    // A floating time is the device's: 18:30 in Tokyo is 10:30 in Berlin,
    // 17:59 there was a minute ago.
    let tokyo = Tz::Asia__Tokyo;
    t.planned_for = Some(When::Floating(local("2026-11-04 18:30")));
    assert_eq!(
        next(&t, planned(0), now(), tokyo),
        ahead(berlin("2026-11-04 10:30"))
    );
    t.planned_for = Some(When::Floating(local("2026-11-04 17:59")));
    assert_eq!(
        next(&t, planned(0), now(), tokyo),
        passed(berlin("2026-11-04 09:59"))
    );
    // The same floating 17:59 in Berlin is still ahead.
    assert_eq!(
        next(&t, planned(0), now(), TZ),
        ahead(berlin("2026-11-04 17:59"))
    );
}

#[test]
fn an_all_day_date_reminds_at_the_all_day_time() {
    let l = list(1);
    let mut t = task(1, &l);
    // The bug of #86: planned today without a time, "at the planned time"
    // at 10:00. That's 09:00, an hour ago.
    t.planned_for = Some(When::Date(date("2026-11-04")));
    assert_eq!(
        next(&t, planned(0), now(), TZ),
        passed(berlin("2026-11-04 09:00"))
    );
    // With the setting at 10:00 it's this minute: allowed.
    let ten = ReminderSettings {
        all_day_at: NaiveTime::from_hms_opt(10, 0, 0).unwrap(),
    };
    assert_eq!(next_firing(&t, planned(0), now(), TZ, &ten), ahead(now()));
    // Tomorrow without a time: 09:00 tomorrow, and a day before is past.
    t.planned_for = Some(When::Date(date("2026-11-05")));
    assert_eq!(
        next(&t, planned(0), now(), TZ),
        ahead(berlin("2026-11-05 09:00"))
    );
    assert_eq!(
        next(&t, planned(24 * 60), now(), TZ),
        passed(berlin("2026-11-04 09:00"))
    );
}

#[test]
fn a_series_reminds_at_its_next_occurrence() {
    let l = list(1);
    let mut t = task(1, &l);
    // Daily, today's occurrence open, no time: today's 09:00 has passed, so
    // the reminder goes off tomorrow at 09:00.
    t.planned_for = Some(When::Date(date("2026-11-04")));
    t.recurrence = Some(daily("2026-11-01"));
    assert_eq!(
        next(&t, planned(0), now(), TZ),
        ahead(berlin("2026-11-05 09:00"))
    );
    // An hour before 11:00 today is this minute: today's occurrence.
    t.planned_for = Some(When::Floating(local("2026-11-04 11:00")));
    assert_eq!(next(&t, planned(60), now(), TZ), ahead(now()));
    // Two hours before is past today: tomorrow's 09:00.
    assert_eq!(
        next(&t, planned(120), now(), TZ),
        ahead(berlin("2026-11-05 09:00"))
    );
    // A series whose last date is today has no next occurrence.
    t.recurrence = Some(Recurrence {
        ends: Some(RecurrenceEnd::Until(date("2026-11-04"))),
        ..daily("2026-11-01")
    });
    assert_eq!(
        next(&t, planned(120), now(), TZ),
        passed(berlin("2026-11-04 09:00"))
    );
    // After completion: the next date comes only once this one is done.
    t.recurrence = Some(Recurrence {
        anchor: RecurrenceAnchor::FromCompletion,
        ..daily("2026-11-01")
    });
    assert_eq!(
        next(&t, planned(120), now(), TZ),
        passed(berlin("2026-11-04 09:00"))
    );
}
