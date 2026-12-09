//! A source's repeat (RRULE-shaped) as Todomu's recurrence, when Todomu
//! can say the same (docs/adr/0005).

use super::{ImportFrequency, ImportRepeat};
use crate::records as r;
use crate::text::parse_date;
use chrono::Datelike;
use chrono::NaiveDate;
use todomu_model::recurrence::Recurrence;

/// `x` as Todomu's recurrence starting at `x.start`, or else at `start`.
/// `None` when Todomu can't express it: several days of the month, an
/// nth weekday in a weekly rule, more than one month, an interval over
/// 99, a count on a repeat from completion.
pub(super) fn recurrence(x: &ImportRepeat, start: NaiveDate) -> Option<Recurrence> {
    let start = match &x.start {
        Some(s) => parse_date(s).ok()?,
        None => start,
    };
    // What the repeat editor can show.
    let interval = x.interval.max(1);
    if interval > todomu_model::REPEAT_MAX_INTERVAL
        || x.count.is_some_and(|c| c > todomu_model::REPEAT_MAX_COUNT)
    {
        return None;
    }
    let rule = match x.frequency {
        ImportFrequency::Daily => {
            let plain = x.weekdays.is_empty() && x.month_days.is_empty() && x.months.is_empty();
            plain.then_some(r::RecurrenceRule::Daily { interval })?
        }
        ImportFrequency::Weekly => {
            if !x.month_days.is_empty()
                || !x.months.is_empty()
                || x.weekdays.iter().any(|w| w.n != 0)
            {
                return None;
            }
            let mut weekdays: Vec<r::Weekday> = x.weekdays.iter().map(|w| w.weekday).collect();
            weekdays.sort_by_key(|w| *w as u8);
            weekdays.dedup();
            r::RecurrenceRule::Weekly { interval, weekdays }
        }
        ImportFrequency::Monthly => {
            if !x.months.is_empty() {
                return None;
            }
            r::RecurrenceRule::Monthly {
                interval,
                day: month_day(x, start)?,
            }
        }
        ImportFrequency::Yearly => {
            let month = match x.months.as_slice() {
                [] => start.month(),
                [m] => u32::from(*m),
                _ => return None,
            };
            r::RecurrenceRule::Yearly {
                interval,
                month,
                day: month_day(x, start)?,
            }
        }
    };
    let rec = r::Recurrence {
        rule,
        start: crate::text::date_text(start),
        from_completion: x.from_completion,
        ends: match (&x.until, x.count) {
            (Some(d), _) => Some(r::RecurrenceEnd::Until { date: d.clone() }),
            (None, Some(count)) => Some(r::RecurrenceEnd::Count { count }),
            (None, None) => None,
        },
    };
    crate::convert::model_recurrence(&rec).ok()
}

/// The one day of the month a monthly or yearly repeat falls on.
fn month_day(x: &ImportRepeat, start: NaiveDate) -> Option<r::MonthDay> {
    match (x.month_days.as_slice(), x.weekdays.as_slice()) {
        ([], []) => Some(r::MonthDay::Day {
            day: u8::try_from(start.day()).ok()?,
        }),
        ([-1], []) => Some(r::MonthDay::Last),
        ([d @ 1..=31], []) => Some(r::MonthDay::Day {
            day: u8::try_from(*d).ok()?,
        }),
        ([], [w]) => {
            let n = match (w.n, x.set_position) {
                (0, Some(p)) => p,
                (n, None) => n,
                _ => return None,
            };
            matches!(n, 1..=4 | -1).then_some(r::MonthDay::Nth {
                n,
                weekday: w.weekday,
            })
        }
        _ => None,
    }
}

/// How the summary names a repeat: the source's own words, or a plain
/// description.
pub(super) fn text(x: &ImportRepeat) -> String {
    if !x.text.trim().is_empty() {
        return x.text.trim().to_string();
    }
    let unit = match x.frequency {
        ImportFrequency::Daily => "day",
        ImportFrequency::Weekly => "week",
        ImportFrequency::Monthly => "month",
        ImportFrequency::Yearly => "year",
    };
    let mut s = match x.interval {
        0 | 1 => format!("every {unit}"),
        n => format!("every {n} {unit}s"),
    };
    let ordinal = |n: i8| match n {
        -1 => "last ".to_string(),
        0 => String::new(),
        1 => "1st ".to_string(),
        2 => "2nd ".to_string(),
        3 => "3rd ".to_string(),
        n => format!("{n}th "),
    };
    let mut on: Vec<String> = x
        .weekdays
        .iter()
        .map(|w| format!("{}{:?}", ordinal(w.n), w.weekday))
        .collect();
    on.extend(x.month_days.iter().map(|d| match d {
        -1 => "the last day".to_string(),
        d => format!("day {d}"),
    }));
    if !on.is_empty() {
        s.push_str(" on ");
        if let Some(p) = x.set_position {
            s.push_str(&ordinal(p));
        }
        s.push_str(&on.join(", "));
    }
    if !x.months.is_empty() {
        let months: Vec<String> = x.months.iter().map(u8::to_string).collect();
        s.push_str(&format!(" in month {}", months.join(", ")));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::ImportWeekday;
    use r::Weekday as W;
    use todomu_model::recurrence::{MonthDay, RecurrenceRule};

    fn repeat(frequency: ImportFrequency) -> ImportRepeat {
        ImportRepeat {
            frequency,
            interval: 1,
            weekdays: Vec::new(),
            month_days: Vec::new(),
            months: Vec::new(),
            set_position: None,
            from_completion: false,
            start: None,
            until: None,
            count: None,
            text: String::new(),
        }
    }

    fn day(s: &str) -> NaiveDate {
        parse_date(s).unwrap()
    }

    #[test]
    fn rrule_shapes_todomu_can_say() {
        let mut x = repeat(ImportFrequency::Monthly);
        x.weekdays = vec![ImportWeekday {
            weekday: W::Tue,
            n: 0,
        }];
        x.set_position = Some(2);
        let rec = recurrence(&x, day("2026-11-20")).unwrap();
        assert_eq!(
            rec.rule,
            RecurrenceRule::Monthly {
                interval: 1,
                day: MonthDay::Nth {
                    n: 2,
                    weekday: chrono::Weekday::Tue
                }
            }
        );
        assert_eq!(text(&x), "every month on 2nd Tue");

        let mut y = repeat(ImportFrequency::Yearly);
        y.interval = 2;
        y.until = Some("2030-01-01".into());
        let rec = recurrence(&y, day("2026-03-31")).unwrap();
        assert_eq!(
            rec.rule,
            RecurrenceRule::Yearly {
                interval: 2,
                month: 3,
                day: MonthDay::Day(31)
            }
        );
    }

    #[test]
    fn rrule_shapes_todomu_cant_say() {
        let mut two_days = repeat(ImportFrequency::Monthly);
        two_days.month_days = vec![1, 15];
        let mut nth_weekly = repeat(ImportFrequency::Weekly);
        nth_weekly.weekdays = vec![ImportWeekday {
            weekday: W::Mon,
            n: 2,
        }];
        let mut too_often = repeat(ImportFrequency::Daily);
        too_often.interval = 365;
        let mut counted = repeat(ImportFrequency::Daily);
        counted.from_completion = true;
        counted.count = Some(3);
        for x in [two_days, nth_weekly, too_often, counted] {
            assert_eq!(recurrence(&x, day("2026-11-20")), None, "{}", text(&x));
        }
    }
}
