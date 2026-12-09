//! Property tests for the recurrence engine, checked against an independent,
//! deliberately naive model: `matches` decides membership of a single date
//! from the rule's definition, and `brute_series` walks the calendar one day
//! at a time from `start`.

use chrono::{Datelike, Days, NaiveDate, Weekday};
use proptest::prelude::*;
use todomu_recurrence::*;

// ------------------------------------------------------- independent model

fn days_in_month(year: i32, month: u32) -> u32 {
    (28..=31)
        .rev()
        .find(|d| NaiveDate::from_ymd_opt(year, month, *d).is_some())
        .unwrap()
}

fn monday_of(date: NaiveDate) -> NaiveDate {
    date - Days::new(u64::from(date.weekday().num_days_from_monday()))
}

/// Does `date` satisfy `day` within its own month?
fn month_day_matches(day: MonthDay, date: NaiveDate) -> bool {
    let (y, m) = (date.year(), date.month());
    let dim = days_in_month(y, m);
    match day {
        MonthDay::Day(n) => date.day() == u32::from(n).min(dim),
        MonthDay::Last => date.day() == dim,
        MonthDay::Nth { n, weekday } => {
            let same_weekday: Vec<u32> = (1..=dim)
                .filter(|d| NaiveDate::from_ymd_opt(y, m, *d).unwrap().weekday() == weekday)
                .collect();
            let wanted = if n == -1 {
                *same_weekday.last().unwrap()
            } else {
                same_weekday[(n - 1) as usize]
            };
            date.day() == wanted
        }
    }
}

/// Is `date` in the calendar series (ignoring `ends`)?
fn matches(r: &Recurrence, date: NaiveDate) -> bool {
    if date < r.start {
        return false;
    }
    match &r.rule {
        RecurrenceRule::Daily { interval } => {
            (date - r.start).num_days() % i64::from(*interval) == 0
        }
        RecurrenceRule::Weekly { interval, weekdays } => {
            let on_day = if weekdays.is_empty() {
                date.weekday() == r.start.weekday()
            } else {
                weekdays.contains(&date.weekday())
            };
            let weeks = (monday_of(date) - monday_of(r.start)).num_days() / 7;
            on_day && weeks % i64::from(*interval) == 0
        }
        RecurrenceRule::Monthly { interval, day } => {
            let months =
                (date.year() - r.start.year()) * 12 + date.month() as i32 - r.start.month() as i32;
            months % *interval as i32 == 0 && month_day_matches(*day, date)
        }
        RecurrenceRule::Yearly {
            interval,
            month,
            day,
        } => {
            (date.year() - r.start.year()) % *interval as i32 == 0
                && date.month() == *month
                && month_day_matches(*day, date)
        }
    }
}

/// The series up to `horizon` inclusive, honouring `ends`, by walking every day.
fn brute_series(r: &Recurrence, horizon: NaiveDate) -> Vec<NaiveDate> {
    let mut out = Vec::new();
    let mut date = r.start;
    while date <= horizon {
        if matches(r, date) {
            match r.ends {
                Some(RecurrenceEnd::Until(u)) if date > u => break,
                Some(RecurrenceEnd::Count(n)) if out.len() >= n as usize => break,
                _ => out.push(date),
            }
        }
        date = date.succ_opt().unwrap();
    }
    out
}

/// Longest possible gap between consecutive series dates for the generated
/// rules (yearly, interval ≤ 3, plus a year of slack).
const MAX_GAP_DAYS: u64 = 4 * 366;

// -------------------------------------------------------------- strategies

fn base() -> NaiveDate {
    NaiveDate::from_ymd_opt(2020, 1, 1).unwrap()
}

fn date_near(base: NaiveDate, lo: i64, hi: i64) -> impl Strategy<Value = NaiveDate> {
    (lo..hi).prop_map(move |o| base + chrono::TimeDelta::days(o))
}

fn weekday() -> impl Strategy<Value = Weekday> {
    (0u8..7).prop_map(|n| Weekday::try_from(n).unwrap())
}

fn month_day() -> impl Strategy<Value = MonthDay> {
    prop_oneof![
        (1u8..=31).prop_map(MonthDay::Day),
        Just(MonthDay::Last),
        (
            prop_oneof![Just(1i8), Just(2), Just(3), Just(4), Just(-1)],
            weekday()
        )
            .prop_map(|(n, weekday)| MonthDay::Nth { n, weekday }),
    ]
}

fn rule() -> impl Strategy<Value = RecurrenceRule> {
    prop_oneof![
        (1u32..=10).prop_map(|interval| RecurrenceRule::Daily { interval }),
        (1u32..=4, proptest::collection::vec(weekday(), 0..=4))
            .prop_map(|(interval, weekdays)| RecurrenceRule::Weekly { interval, weekdays }),
        (1u32..=6, month_day())
            .prop_map(|(interval, day)| RecurrenceRule::Monthly { interval, day }),
        (1u32..=3, 1u32..=12, month_day()).prop_map(|(interval, month, day)| {
            RecurrenceRule::Yearly {
                interval,
                month,
                day,
            }
        }),
    ]
}

fn anchor() -> impl Strategy<Value = RecurrenceAnchor> {
    prop_oneof![
        Just(RecurrenceAnchor::FromSchedule),
        Just(RecurrenceAnchor::FromCompletion)
    ]
}

/// A valid recurrence starting in 2020–2029.
fn recurrence() -> impl Strategy<Value = Recurrence> {
    (
        rule(),
        date_near(base(), 0, 3650),
        anchor(),
        0u8..3,
        -30i64..2000,
        1u32..=30,
    )
        .prop_map(|(rule, start, anchor, end_kind, until_offset, count)| {
            let ends = match end_kind {
                1 => Some(RecurrenceEnd::Until(
                    start + chrono::TimeDelta::days(until_offset),
                )),
                2 if anchor == RecurrenceAnchor::FromSchedule => Some(RecurrenceEnd::Count(count)),
                _ => None,
            };
            Recurrence {
                rule,
                start,
                anchor,
                on_missed: OnMissed::SkipToNext,
                ends,
            }
        })
}

fn shift(d: NaiveDate, days: i64) -> NaiveDate {
    d + chrono::TimeDelta::days(days)
}

// -------------------------------------------------------------- properties

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn generated_recurrences_are_valid(r in recurrence()) {
        prop_assert_eq!(r.validate(), Ok(()));
    }

    #[test]
    fn dates_after_is_increasing_after_start_after_after_and_matches(
        r in recurrence(), after_offset in -400i64..4000, count in 0usize..25,
    ) {
        let after = shift(r.start, after_offset);
        let got = r.dates_after(after, count);
        prop_assert!(got.len() <= count);
        prop_assert!(got.windows(2).all(|w| w[0] < w[1]), "not strictly increasing: {:?}", got);
        for d in &got {
            prop_assert!(*d >= r.start, "{} before start", d);
            prop_assert!(*d > after, "{} not after {}", d, after);
            prop_assert!(matches(&r, *d), "{} doesn't match {:?}", d, r);
            if let Some(RecurrenceEnd::Until(u)) = r.ends {
                prop_assert!(*d <= u, "{} after until {}", d, u);
            }
        }
    }

    #[test]
    fn dates_after_equals_brute_force(
        r in recurrence(), after_offset in -400i64..4000, count in 0usize..25,
    ) {
        let after = shift(r.start, after_offset);
        // From the series' start when `after` is before it: the first date
        // can be a whole gap after the start, more than one after `after`.
        let horizon = after.max(r.start) + Days::new((count as u64 + 1) * MAX_GAP_DAYS);
        let expected: Vec<NaiveDate> =
            brute_series(&r, horizon).into_iter().filter(|d| *d > after).take(count).collect();
        prop_assert_eq!(r.dates_after(after, count), expected);
    }

    #[test]
    fn first_on_or_after_agrees_with_dates_after_and_brute_force(r in recurrence(), offset in -400i64..4000) {
        let date = shift(r.start, offset);
        let first = r.first_on_or_after(date);
        prop_assert_eq!(first, r.dates_after(date.pred_opt().unwrap(), 1).first().copied());
        let brute = brute_series(&r, date.max(r.start) + Days::new(MAX_GAP_DAYS)).into_iter().find(|d| *d >= date);
        prop_assert_eq!(first, brute);
    }

    #[test]
    fn next_after_completion_from_schedule_is_after_both_and_in_series(
        mut r in recurrence(), current_offset in -30i64..3000, completed_delta in -60i64..60,
    ) {
        r.anchor = RecurrenceAnchor::FromSchedule;
        let current = shift(r.start, current_offset);
        let completed_on = shift(current, completed_delta);
        let latest = current.max(completed_on);
        let next = r.next_after_completion(current, completed_on);
        if let Some(n) = next {
            prop_assert!(n > latest, "{} not after {}", n, latest);
            prop_assert!(matches(&r, n));
        }
        prop_assert_eq!(next, r.first_on_or_after(latest.succ_opt().unwrap()));
    }

    #[test]
    fn next_after_completion_from_completion_is_one_interval_after_completion(
        r in recurrence(), completed_offset in -30i64..3000,
    ) {
        prop_assume!(r.anchor == RecurrenceAnchor::FromCompletion);
        let completed_on = shift(r.start, completed_offset);
        if let Some(n) = r.next_after_completion(completed_on, completed_on) {
            prop_assert!(n > completed_on);
            let days = (n - completed_on).num_days();
            match r.rule {
                RecurrenceRule::Daily { interval } => prop_assert_eq!(days, i64::from(interval)),
                RecurrenceRule::Weekly { interval, .. } => prop_assert_eq!(days, 7 * i64::from(interval)),
                RecurrenceRule::Monthly { interval, .. } => {
                    let months = (n.year() - completed_on.year()) * 12 + n.month() as i32 - completed_on.month() as i32;
                    prop_assert_eq!(months, interval as i32);
                    prop_assert!(n.day() <= completed_on.day());
                }
                RecurrenceRule::Yearly { interval, .. } => {
                    prop_assert_eq!(n.year() - completed_on.year(), interval as i32);
                    prop_assert_eq!(n.month(), completed_on.month());
                }
            }
        }
    }

    #[test]
    fn effective_occurrence_never_shows_a_backlog(
        r in recurrence(), current_offset in -30i64..3000, today_delta in -60i64..400,
    ) {
        let current = shift(r.start, current_offset);
        let today = shift(current, today_delta);
        let shown = r.effective_occurrence(current, today);
        if current >= today || r.anchor == RecurrenceAnchor::FromCompletion {
            prop_assert_eq!(shown, current);
        } else if shown == current {
            // Only when the series has ended.
            prop_assert_eq!(r.first_on_or_after(today), None);
        } else {
            prop_assert!(shown >= today);
            prop_assert_eq!(Some(shown), r.first_on_or_after(today));
        }
    }

    /// Queries a century or two after `start` (no `Count`, so no brute force
    /// from `start`): results match and nothing in between was skipped.
    #[test]
    fn far_future_dates_after_has_no_gaps(
        rule in rule(),
        start in date_near(NaiveDate::from_ymd_opt(1900, 1, 1).unwrap(), 0, 36500),
        after in date_near(NaiveDate::from_ymd_opt(2000, 1, 1).unwrap(), 0, 73000),
        count in 1usize..10,
    ) {
        let r = Recurrence {
            rule, start, anchor: RecurrenceAnchor::FromSchedule, on_missed: OnMissed::SkipToNext, ends: None,
        };
        let got = r.dates_after(after, count);
        prop_assert_eq!(got.len(), count);
        let mut prev = after;
        for d in got {
            prop_assert!(matches(&r, d), "{} doesn't match {:?}", d, r);
            let mut gap = prev.succ_opt().unwrap();
            while gap < d {
                prop_assert!(!matches(&r, gap), "skipped {} between {} and {}", gap, prev, d);
                gap = gap.succ_opt().unwrap();
            }
            prev = d;
        }
    }
}
