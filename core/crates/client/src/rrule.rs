//! RFC 5545 RRULE text for Todomu's recurrence (docs/adr/0005): written
//! by the export (docs/adr/0050), read by the import of Todomu's file and
//! of .ics files (#115).

use crate::import::{ImportFrequency, ImportRepeat, ImportWeekday};
use chrono::{NaiveDate, Weekday};
use todomu_model::recurrence::{MonthDay, Recurrence, RecurrenceEnd, RecurrenceRule};

fn day_code(w: Weekday) -> &'static str {
    match w {
        Weekday::Mon => "MO",
        Weekday::Tue => "TU",
        Weekday::Wed => "WE",
        Weekday::Thu => "TH",
        Weekday::Fri => "FR",
        Weekday::Sat => "SA",
        Weekday::Sun => "SU",
    }
}

fn parse_day_code(s: &str) -> Option<Weekday> {
    Some(match s {
        "MO" => Weekday::Mon,
        "TU" => Weekday::Tue,
        "WE" => Weekday::Wed,
        "TH" => Weekday::Thu,
        "FR" => Weekday::Fri,
        "SA" => Weekday::Sat,
        "SU" => Weekday::Sun,
        _ => return None,
    })
}

/// How UNTIL is written: RFC 5545 wants it in the same form as DTSTART.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UntilForm {
    /// `20261231`, for an all-day DTSTART.
    Date,
    /// `20261231T235959`, for a floating DTSTART.
    Floating,
    /// `20261231T235959Z`, for a DTSTART in UTC.
    Utc,
}

/// `r` as an RRULE value (without "RRULE:"). A repeat from completion is
/// written as the same schedule: RRULE has no such rule.
pub(crate) fn write(r: &Recurrence, until: UntilForm) -> String {
    let mut parts: Vec<String> = Vec::new();
    let interval = |parts: &mut Vec<String>, n: u32| {
        if n > 1 {
            parts.push(format!("INTERVAL={n}"));
        }
    };
    let day = |parts: &mut Vec<String>, d: &MonthDay| match *d {
        MonthDay::Day(n) => parts.push(format!("BYMONTHDAY={n}")),
        MonthDay::Last => parts.push("BYMONTHDAY=-1".into()),
        MonthDay::Nth { n, weekday } => parts.push(format!("BYDAY={n}{}", day_code(weekday))),
    };
    match &r.rule {
        RecurrenceRule::Daily { interval: n } => {
            parts.push("FREQ=DAILY".into());
            interval(&mut parts, *n);
        }
        RecurrenceRule::Weekly {
            interval: n,
            weekdays,
        } => {
            parts.push("FREQ=WEEKLY".into());
            interval(&mut parts, *n);
            let days: Vec<Weekday> = if weekdays.is_empty() {
                vec![chrono::Datelike::weekday(&r.start)]
            } else {
                weekdays.clone()
            };
            let codes: Vec<&str> = days.into_iter().map(day_code).collect();
            parts.push(format!("BYDAY={}", codes.join(",")));
        }
        RecurrenceRule::Monthly {
            interval: n,
            day: d,
        } => {
            parts.push("FREQ=MONTHLY".into());
            interval(&mut parts, *n);
            day(&mut parts, d);
        }
        RecurrenceRule::Yearly {
            interval: n,
            month,
            day: d,
        } => {
            parts.push("FREQ=YEARLY".into());
            interval(&mut parts, *n);
            parts.push(format!("BYMONTH={month}"));
            day(&mut parts, d);
        }
    }
    match r.ends {
        Some(RecurrenceEnd::Until(d)) => {
            let d = d.format("%Y%m%d");
            parts.push(match until {
                UntilForm::Date => format!("UNTIL={d}"),
                UntilForm::Floating => format!("UNTIL={d}T235959"),
                UntilForm::Utc => format!("UNTIL={d}T235959Z"),
            });
        }
        Some(RecurrenceEnd::Count(n)) => parts.push(format!("COUNT={n}")),
        None => {}
    }
    parts.join(";")
}

/// An RRULE value (with or without "RRULE:") in the import's shape, or
/// `None` for one that can't be read or uses what the import has no room
/// for (hourly and finer, BYHOUR, …): the caller names it in the summary.
pub(crate) fn read(
    s: &str,
    start: Option<NaiveDate>,
    from_completion: bool,
) -> Option<ImportRepeat> {
    let s = s.trim();
    let s = s.strip_prefix("RRULE:").unwrap_or(s);
    let mut x = ImportRepeat {
        frequency: ImportFrequency::Daily,
        interval: 1,
        weekdays: Vec::new(),
        month_days: Vec::new(),
        months: Vec::new(),
        set_position: None,
        from_completion,
        start: start.map(crate::text::date_text),
        until: None,
        count: None,
        text: s.to_string(),
    };
    let mut freq = false;
    for part in s.split(';').filter(|p| !p.is_empty()) {
        let (key, value) = part.split_once('=')?;
        let value = value.trim();
        match key.trim().to_ascii_uppercase().as_str() {
            "FREQ" => {
                x.frequency = match value.to_ascii_uppercase().as_str() {
                    "DAILY" => ImportFrequency::Daily,
                    "WEEKLY" => ImportFrequency::Weekly,
                    "MONTHLY" => ImportFrequency::Monthly,
                    "YEARLY" => ImportFrequency::Yearly,
                    _ => return None,
                };
                freq = true;
            }
            "INTERVAL" => x.interval = value.parse().ok()?,
            "COUNT" => x.count = Some(value.parse().ok()?),
            "UNTIL" => {
                let d = value.get(..8)?;
                x.until = Some(crate::text::date_text(
                    NaiveDate::parse_from_str(d, "%Y%m%d").ok()?,
                ));
            }
            "BYDAY" => {
                for d in value.split(',') {
                    let d = d.trim().to_ascii_uppercase();
                    let at = d.len().checked_sub(2)?;
                    let weekday = parse_day_code(&d[at..])?;
                    let n = match &d[..at] {
                        "" => 0,
                        n => n.trim_start_matches('+').parse().ok()?,
                    };
                    x.weekdays.push(ImportWeekday {
                        weekday: crate::convert::weekday(weekday),
                        n,
                    });
                }
            }
            "BYMONTHDAY" => {
                for d in value.split(',') {
                    x.month_days.push(d.trim().parse().ok()?);
                }
            }
            "BYMONTH" => {
                for m in value.split(',') {
                    x.months.push(m.trim().parse().ok()?);
                }
            }
            "BYSETPOS" => x.set_position = Some(value.parse().ok()?),
            // Weeks start on Monday in Todomu too.
            "WKST" if value.eq_ignore_ascii_case("MO") => {}
            _ => return None,
        }
    }
    freq.then_some(x)
}

#[cfg(test)]
mod tests {
    use super::*;
    use todomu_model::recurrence::{OnMissed, RecurrenceAnchor};

    fn rec(rule: RecurrenceRule, ends: Option<RecurrenceEnd>) -> Recurrence {
        Recurrence {
            rule,
            start: NaiveDate::from_ymd_opt(2026, 12, 1).unwrap(),
            anchor: RecurrenceAnchor::FromSchedule,
            on_missed: OnMissed::SkipToNext,
            ends,
        }
    }

    #[test]
    fn each_rule_is_written() {
        let d = |n| NaiveDate::from_ymd_opt(2027, 6, n).unwrap();
        for (r, f, want) in [
            (
                rec(RecurrenceRule::Daily { interval: 1 }, None),
                UntilForm::Date,
                "FREQ=DAILY",
            ),
            (
                rec(
                    RecurrenceRule::Weekly {
                        interval: 2,
                        weekdays: vec![Weekday::Tue, Weekday::Thu],
                    },
                    Some(RecurrenceEnd::Count(10)),
                ),
                UntilForm::Date,
                "FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,TH;COUNT=10",
            ),
            (
                // No weekdays: the start's (1 Dec 2026 is a Tuesday).
                rec(
                    RecurrenceRule::Weekly {
                        interval: 1,
                        weekdays: vec![],
                    },
                    None,
                ),
                UntilForm::Date,
                "FREQ=WEEKLY;BYDAY=TU",
            ),
            (
                rec(
                    RecurrenceRule::Monthly {
                        interval: 1,
                        day: MonthDay::Last,
                    },
                    Some(RecurrenceEnd::Until(d(30))),
                ),
                UntilForm::Floating,
                "FREQ=MONTHLY;BYMONTHDAY=-1;UNTIL=20270630T235959",
            ),
            (
                rec(
                    RecurrenceRule::Monthly {
                        interval: 3,
                        day: MonthDay::Nth {
                            n: -1,
                            weekday: Weekday::Fri,
                        },
                    },
                    Some(RecurrenceEnd::Until(d(1))),
                ),
                UntilForm::Utc,
                "FREQ=MONTHLY;INTERVAL=3;BYDAY=-1FR;UNTIL=20270601T235959Z",
            ),
            (
                rec(
                    RecurrenceRule::Yearly {
                        interval: 1,
                        month: 2,
                        day: MonthDay::Day(29),
                    },
                    None,
                ),
                UntilForm::Date,
                "FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=29",
            ),
        ] {
            assert_eq!(write(&r, f), want);
        }
    }

    #[test]
    fn rules_are_read_back() {
        let x = read(
            "RRULE:FREQ=MONTHLY;INTERVAL=3;BYDAY=-1FR;UNTIL=20270601T235959Z",
            None,
            false,
        )
        .unwrap();
        assert_eq!(x.frequency, ImportFrequency::Monthly);
        assert_eq!(x.interval, 3);
        assert_eq!(
            x.weekdays,
            vec![ImportWeekday {
                weekday: crate::Weekday::Fri,
                n: -1
            }]
        );
        assert_eq!(x.until.as_deref(), Some("2027-06-01"));
        let y = read("FREQ=WEEKLY;BYDAY=MO,+2TU;COUNT=4;WKST=MO", None, true).unwrap();
        assert_eq!(y.weekdays[1].n, 2);
        assert_eq!(y.count, Some(4));
        assert!(y.from_completion);
        // What the import has no room for.
        for bad in [
            "FREQ=HOURLY",
            "FREQ=DAILY;BYHOUR=9",
            "INTERVAL=2",
            "FREQ=WEEKLY;BYDAY=XX",
            "nonsense",
        ] {
            assert_eq!(read(bad, None, false), None, "{bad}");
        }
    }
}
