//! The recurrence engine. Pure and deterministic.
//!
//! # How it works
//!
//! Every rule splits the calendar into numbered **periods** counted from the
//! period containing `start`: blocks of `interval` days (daily), the active
//! week of each block of `interval` weeks (weekly), every `interval`-th month
//! (monthly) or year (yearly). Each period yields a small, sorted, fixed-size
//! set of candidate dates (one, or one per weekday). Only period 0 can hold
//! candidates before `start`; those are dropped.
//!
//! That gives two O(1) operations that everything else is built from:
//!
//! * the period a date falls in (integer division), so finding the next date
//!   after any point never walks from `start`, however far away it is;
//! * the date at a given index in the series (closed form, because every
//!   period after the first has the same number of dates), which turns
//!   `Count(n)` into "no dates after the n-th one".
//!
//! All arithmetic is checked. Dates beyond what `NaiveDate` can represent
//! simply don't exist, so a series that runs off the end of the calendar
//! ends there instead of panicking.
//!
//! An invalid [`Recurrence`] (see [`Recurrence::validate`]) never panics: it
//! behaves like a series that has already ended.

use crate::rule::*;
use chrono::{Datelike, Days, Months, NaiveDate, Weekday};

impl Recurrence {
    /// Checks the rule's parameters.
    ///
    /// The other methods never panic on an invalid recurrence; they treat it
    /// as a series that has ended (no dates).
    pub fn validate(&self) -> Result<(), RecurrenceError> {
        let interval = match &self.rule {
            RecurrenceRule::Daily { interval } | RecurrenceRule::Weekly { interval, .. } => {
                *interval
            }
            RecurrenceRule::Monthly { interval, day } => {
                validate_month_day(*day)?;
                *interval
            }
            RecurrenceRule::Yearly {
                interval,
                month,
                day,
            } => {
                if !(1..=12).contains(month) {
                    return Err(RecurrenceError::BadMonth(*month));
                }
                validate_month_day(*day)?;
                *interval
            }
        };
        if interval == 0 {
            return Err(RecurrenceError::ZeroInterval);
        }
        if let Some(RecurrenceEnd::Count(n)) = self.ends {
            if self.anchor == RecurrenceAnchor::FromCompletion {
                return Err(RecurrenceError::CountWithFromCompletion);
            }
            if n == 0 {
                return Err(RecurrenceError::ZeroCount);
            }
        }
        Ok(())
    }

    /// Up to `count` series dates strictly after `after`, in order, honouring
    /// `ends`. Ignores `anchor` (the calendar series).
    pub fn dates_after(&self, after: NaiveDate, count: usize) -> Vec<NaiveDate> {
        let mut out = Vec::new();
        if count == 0 {
            return out;
        }
        let Some(series) = Series::new(self) else {
            return out;
        };
        let last = series.last_date();
        let mut from = after.succ_opt();
        while let Some(date) = from {
            if out.len() >= count {
                break;
            }
            match series.first_on_or_after(date) {
                Some(d) if last.is_none_or(|l| d <= l) => {
                    out.push(d);
                    // Strictly increasing, so this always terminates.
                    from = d.succ_opt();
                }
                _ => break,
            }
        }
        out
    }

    /// The first series date on or after `date`, if the series hasn't ended.
    pub fn first_on_or_after(&self, date: NaiveDate) -> Option<NaiveDate> {
        let series = Series::new(self)?;
        let d = series.first_on_or_after(date)?;
        match series.last_date() {
            Some(last) if d > last => None,
            _ => Some(d),
        }
    }

    /// The next occurrence after the one scheduled for `current` is done on
    /// `completed_on` (early, on time or late). `None` if the series has
    /// ended.
    ///
    /// * `FromSchedule`: the first series date strictly after both `current`
    ///   and `completed_on`. Completing early doesn't bring the next one
    ///   forward; completing late skips the dates that passed meanwhile.
    /// * `FromCompletion`: `completed_on` plus `interval` of the rule's unit
    ///   (days, weeks, months, years). Weekdays and day-of-month specs are
    ///   ignored. Adding months clamps to the end of the month (31 January +
    ///   1 month = 28/29 February). `start` is not consulted; `Until` is.
    pub fn next_after_completion(
        &self,
        current: NaiveDate,
        completed_on: NaiveDate,
    ) -> Option<NaiveDate> {
        self.validate().ok()?;
        match self.anchor {
            RecurrenceAnchor::FromSchedule => {
                self.first_on_or_after(current.max(completed_on).succ_opt()?)
            }
            RecurrenceAnchor::FromCompletion => {
                let next = match self.rule {
                    RecurrenceRule::Daily { interval } => {
                        completed_on.checked_add_days(Days::new(u64::from(interval)))
                    }
                    RecurrenceRule::Weekly { interval, .. } => {
                        completed_on.checked_add_days(Days::new(u64::from(interval) * 7))
                    }
                    RecurrenceRule::Monthly { interval, .. } => {
                        completed_on.checked_add_months(Months::new(interval))
                    }
                    RecurrenceRule::Yearly { interval, .. } => {
                        completed_on.checked_add_months(Months::new(interval.checked_mul(12)?))
                    }
                }?;
                match self.ends {
                    Some(RecurrenceEnd::Until(until)) if next > until => None,
                    _ => Some(next),
                }
            }
        }
    }

    /// Where a still-open occurrence scheduled for `current` should show up
    /// on `today` (rule 4: skip missed occurrences). Never stored; views call
    /// this.
    ///
    /// * `current` today or later: unchanged.
    /// * `FromSchedule`: the first series date on or after `today`. If the
    ///   series has ended, the final missed occurrence carries over as
    ///   `current`.
    /// * `FromCompletion`: `current`; the single open instance carries over.
    ///
    /// `current` and `today` must be in the same calendar: for a
    /// [`When::Zoned`](crate::When::Zoned) task pass today's date *in the
    /// task's zone*, not the device's, or an occurrence late in the evening
    /// in Berlin can look missed from Auckland while it hasn't happened yet.
    pub fn effective_occurrence(&self, current: NaiveDate, today: NaiveDate) -> NaiveDate {
        if current >= today {
            return current;
        }
        match self.anchor {
            RecurrenceAnchor::FromSchedule => self.first_on_or_after(today).unwrap_or(current),
            RecurrenceAnchor::FromCompletion => current,
        }
    }
}

fn validate_month_day(day: MonthDay) -> Result<(), RecurrenceError> {
    match day {
        MonthDay::Day(n) if !(1..=31).contains(&n) => Err(RecurrenceError::BadMonthDay(n)),
        MonthDay::Nth { n, .. } if !(n == -1 || (1..=4).contains(&n)) => {
            Err(RecurrenceError::BadNth(n))
        }
        _ => Ok(()),
    }
}

/// A validated recurrence, prepared for period arithmetic. Ignores `anchor`.
struct Series<'a> {
    rec: &'a Recurrence,
    kind: Kind,
}

enum Kind {
    Daily {
        interval: u64,
    },
    Weekly {
        interval: u64,
        /// Monday of the week containing `start`.
        monday0: NaiveDate,
        /// Days from Monday, sorted, deduplicated, non-empty.
        offsets: Vec<u64>,
    },
    Monthly {
        interval: i64,
        day: MonthDay,
    },
    Yearly {
        interval: i64,
        month: u32,
        day: MonthDay,
    },
}

impl<'a> Series<'a> {
    fn new(rec: &'a Recurrence) -> Option<Self> {
        rec.validate().ok()?;
        let start = rec.start;
        let kind = match &rec.rule {
            RecurrenceRule::Daily { interval } => Kind::Daily {
                interval: u64::from(*interval),
            },
            RecurrenceRule::Weekly { interval, weekdays } => {
                let mut offsets: Vec<u64> = if weekdays.is_empty() {
                    vec![days_from_monday(start.weekday())]
                } else {
                    weekdays.iter().map(|w| days_from_monday(*w)).collect()
                };
                offsets.sort_unstable();
                offsets.dedup();
                Kind::Weekly {
                    interval: u64::from(*interval),
                    monday0: start
                        .checked_sub_days(Days::new(days_from_monday(start.weekday())))?,
                    offsets,
                }
            }
            RecurrenceRule::Monthly { interval, day } => Kind::Monthly {
                interval: i64::from(*interval),
                day: *day,
            },
            RecurrenceRule::Yearly {
                interval,
                month,
                day,
            } => Kind::Yearly {
                interval: i64::from(*interval),
                month: *month,
                day: *day,
            },
        };
        Some(Series { rec, kind })
    }

    fn start(&self) -> NaiveDate {
        self.rec.start
    }

    /// The period `date` falls in. `date` must be on or after `start`.
    fn period_of(&self, date: NaiveDate) -> u64 {
        let start = self.start();
        // Non-negative because date >= start (and so >= monday0 / start's
        // month / start's year).
        match &self.kind {
            Kind::Daily { interval } => days_between(start, date) / interval,
            Kind::Weekly {
                interval, monday0, ..
            } => days_between(*monday0, date) / 7 / interval,
            Kind::Monthly { interval, .. } => {
                let months = month_index(date) - month_index(start);
                u64::try_from(months / interval).unwrap_or(0)
            }
            Kind::Yearly { interval, .. } => {
                let years = i64::from(date.year()) - i64::from(start.year());
                u64::try_from(years / interval).unwrap_or(0)
            }
        }
    }

    /// All dates of period `k`, sorted, before filtering by `start`. Empty if
    /// the period lies beyond the representable calendar.
    fn candidates(&self, k: u64) -> Vec<NaiveDate> {
        let start = self.start();
        match &self.kind {
            Kind::Daily { interval } => k
                .checked_mul(*interval)
                .and_then(|n| start.checked_add_days(Days::new(n)))
                .into_iter()
                .collect(),
            Kind::Weekly {
                interval,
                monday0,
                offsets,
            } => {
                let Some(week_start) = k
                    .checked_mul(*interval)
                    .and_then(|w| w.checked_mul(7))
                    .and_then(|n| monday0.checked_add_days(Days::new(n)))
                else {
                    return Vec::new();
                };
                offsets
                    .iter()
                    .filter_map(|o| week_start.checked_add_days(Days::new(*o)))
                    .collect()
            }
            Kind::Monthly { interval, day } => {
                let Some(target) = i64::try_from(k)
                    .ok()
                    .and_then(|k| k.checked_mul(*interval))
                    .and_then(|m| m.checked_add(month_index(start)))
                else {
                    return Vec::new();
                };
                let year = target.div_euclid(12);
                // rem_euclid(12) is in 0..12, so the cast is lossless.
                let month = u32::try_from(target.rem_euclid(12)).unwrap_or(0) + 1;
                resolve_month_day(year, month, *day).into_iter().collect()
            }
            Kind::Yearly {
                interval,
                month,
                day,
            } => {
                let Some(year) = i64::try_from(k)
                    .ok()
                    .and_then(|k| k.checked_mul(*interval))
                    .and_then(|y| y.checked_add(i64::from(start.year())))
                else {
                    return Vec::new();
                };
                resolve_month_day(year, *month, *day).into_iter().collect()
            }
        }
    }

    /// Dates of period `k` that are in the series (on or after `start`).
    fn series_dates(&self, k: u64) -> Vec<NaiveDate> {
        let mut dates = self.candidates(k);
        if k == 0 {
            let start = self.start();
            dates.retain(|d| *d >= start);
        }
        dates
    }

    /// Number of series dates in every period after the first.
    fn per_period(&self) -> u64 {
        match &self.kind {
            Kind::Weekly { offsets, .. } => offsets.len() as u64,
            _ => 1,
        }
    }

    /// The first series date on or after `date`, ignoring `ends`.
    fn first_on_or_after(&self, date: NaiveDate) -> Option<NaiveDate> {
        let date = date.max(self.start());
        let k = self.period_of(date);
        // Period k starts on or before `date`; period k + 1 starts after it
        // and always has at least one date, unless it is past the end of the
        // calendar. So two periods suffice; the third is pure belt and braces.
        for p in k..k.saturating_add(3) {
            if let Some(d) = self.series_dates(p).into_iter().find(|d| *d >= date) {
                return Some(d);
            }
        }
        None
    }

    /// The series date at zero-based `index`, ignoring `ends`. `None` if it
    /// lies beyond the representable calendar.
    fn nth_date(&self, index: u64) -> Option<NaiveDate> {
        let first = self.series_dates(0);
        let c0 = first.len() as u64;
        if index < c0 {
            return usize::try_from(index)
                .ok()
                .and_then(|i| first.get(i).copied());
        }
        let per = self.per_period();
        let rest = index - c0;
        let k = 1 + rest / per;
        let pos = usize::try_from(rest % per).ok()?;
        self.series_dates(k).get(pos).copied()
    }

    /// The last date allowed by `ends`, or `None` if unbounded. A `Count`
    /// whose last date lies beyond the representable calendar is unbounded.
    fn last_date(&self) -> Option<NaiveDate> {
        match self.rec.ends? {
            RecurrenceEnd::Until(d) => Some(d),
            RecurrenceEnd::Count(n) => self.nth_date(u64::from(n).checked_sub(1)?),
        }
    }
}

fn days_from_monday(w: Weekday) -> u64 {
    u64::from(w.num_days_from_monday())
}

/// Whole days from `a` to `b`, `b >= a`.
fn days_between(a: NaiveDate, b: NaiveDate) -> u64 {
    u64::try_from((b - a).num_days()).unwrap_or(0)
}

fn month_index(d: NaiveDate) -> i64 {
    i64::from(d.year()) * 12 + i64::from(d.month0())
}

fn days_in_month(year: i32, month: u32) -> Option<u32> {
    let (ny, nm) = if month == 12 {
        (year.checked_add(1)?, 1)
    } else {
        (year, month + 1)
    };
    match NaiveDate::from_ymd_opt(ny, nm, 1) {
        Some(next) => Some(next.pred_opt()?.day()),
        // December of the very last representable year.
        None if month == 12 => NaiveDate::from_ymd_opt(year, 12, 31).map(|_| 31),
        None => None,
    }
}

/// The date `day` refers to in `year`-`month`, clamping to the month's end.
fn resolve_month_day(year: i64, month: u32, day: MonthDay) -> Option<NaiveDate> {
    let year = i32::try_from(year).ok()?;
    let last = days_in_month(year, month)?;
    let dom = match day {
        MonthDay::Day(n) => u32::from(n).min(last),
        MonthDay::Last => last,
        MonthDay::Nth { n, weekday } if n > 0 => {
            let first = NaiveDate::from_ymd_opt(year, month, 1)?;
            let ahead =
                (7 + weekday.num_days_from_monday() - first.weekday().num_days_from_monday()) % 7;
            // n <= 4 (validated), so this is at most 1 + 6 + 21 = 28.
            1 + ahead + 7 * (u32::from(n.unsigned_abs()) - 1)
        }
        MonthDay::Nth { weekday, .. } => {
            // n == -1 (validated): the last such weekday.
            let last_date = NaiveDate::from_ymd_opt(year, month, last)?;
            let back = (7 + last_date.weekday().num_days_from_monday()
                - weekday.num_days_from_monday())
                % 7;
            last - back
        }
    };
    NaiveDate::from_ymd_opt(year, month, dom)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
    }

    fn rec(rule: RecurrenceRule, start: &str) -> Recurrence {
        Recurrence {
            rule,
            start: d(start),
            anchor: RecurrenceAnchor::FromSchedule,
            on_missed: OnMissed::SkipToNext,
            ends: None,
        }
    }

    #[test]
    fn invalid_rules_never_panic() {
        let bad = [
            rec(RecurrenceRule::Daily { interval: 0 }, "2026-01-01"),
            rec(
                RecurrenceRule::Weekly {
                    interval: 0,
                    weekdays: vec![],
                },
                "2026-01-01",
            ),
            rec(
                RecurrenceRule::Monthly {
                    interval: 1,
                    day: MonthDay::Day(0),
                },
                "2026-01-01",
            ),
            rec(
                RecurrenceRule::Monthly {
                    interval: 1,
                    day: MonthDay::Day(32),
                },
                "2026-01-01",
            ),
            rec(
                RecurrenceRule::Monthly {
                    interval: 1,
                    day: MonthDay::Nth {
                        n: 5,
                        weekday: Weekday::Mon,
                    },
                },
                "2026-01-01",
            ),
            rec(
                RecurrenceRule::Monthly {
                    interval: 1,
                    day: MonthDay::Nth {
                        n: 0,
                        weekday: Weekday::Mon,
                    },
                },
                "2026-01-01",
            ),
            rec(
                RecurrenceRule::Yearly {
                    interval: 1,
                    month: 13,
                    day: MonthDay::Last,
                },
                "2026-01-01",
            ),
            rec(
                RecurrenceRule::Yearly {
                    interval: 1,
                    month: 0,
                    day: MonthDay::Last,
                },
                "2026-01-01",
            ),
        ];
        for r in bad {
            assert!(r.validate().is_err(), "{r:?}");
            assert!(r.dates_after(d("2026-01-01"), 5).is_empty());
            assert_eq!(r.first_on_or_after(d("2026-01-01")), None);
            assert_eq!(
                r.next_after_completion(d("2026-01-01"), d("2026-01-02")),
                None
            );
            assert_eq!(
                r.effective_occurrence(d("2026-01-01"), d("2026-02-01")),
                d("2026-01-01")
            );
        }
    }

    #[test]
    fn validate_errors() {
        let mut r = rec(RecurrenceRule::Daily { interval: 1 }, "2026-01-01");
        assert_eq!(r.validate(), Ok(()));
        r.ends = Some(RecurrenceEnd::Count(0));
        assert_eq!(r.validate(), Err(RecurrenceError::ZeroCount));
        r.ends = Some(RecurrenceEnd::Count(3));
        r.anchor = RecurrenceAnchor::FromCompletion;
        assert_eq!(r.validate(), Err(RecurrenceError::CountWithFromCompletion));
        r.rule = RecurrenceRule::Monthly {
            interval: 1,
            day: MonthDay::Day(40),
        };
        r.ends = None;
        assert_eq!(r.validate(), Err(RecurrenceError::BadMonthDay(40)));
        r.rule = RecurrenceRule::Monthly {
            interval: 1,
            day: MonthDay::Nth {
                n: -2,
                weekday: Weekday::Fri,
            },
        };
        assert_eq!(r.validate(), Err(RecurrenceError::BadNth(-2)));
        r.rule = RecurrenceRule::Yearly {
            interval: 1,
            month: 13,
            day: MonthDay::Day(1),
        };
        assert_eq!(r.validate(), Err(RecurrenceError::BadMonth(13)));
        r.rule = RecurrenceRule::Yearly {
            interval: 0,
            month: 1,
            day: MonthDay::Day(1),
        };
        assert_eq!(r.validate(), Err(RecurrenceError::ZeroInterval));
    }

    #[test]
    fn edges_of_the_calendar_do_not_panic() {
        let huge = [
            rec(RecurrenceRule::Daily { interval: u32::MAX }, "2026-01-01"),
            rec(
                RecurrenceRule::Weekly {
                    interval: u32::MAX,
                    weekdays: vec![Weekday::Sun],
                },
                "2026-01-01",
            ),
            rec(
                RecurrenceRule::Monthly {
                    interval: u32::MAX,
                    day: MonthDay::Day(31),
                },
                "2026-01-01",
            ),
            rec(
                RecurrenceRule::Yearly {
                    interval: u32::MAX,
                    month: 2,
                    day: MonthDay::Day(29),
                },
                "2026-01-01",
            ),
        ];
        for mut r in huge {
            // At most the one date in period 0; the next is off the calendar.
            assert!(r.dates_after(d("2026-01-01"), 3).len() <= 1, "{r:?}");
            r.ends = Some(RecurrenceEnd::Count(u32::MAX));
            assert!(r.dates_after(d("2026-01-01"), 3).len() <= 1, "{r:?}");
            r.anchor = RecurrenceAnchor::FromCompletion;
            r.ends = None;
            let _ = r.next_after_completion(NaiveDate::MAX, NaiveDate::MAX);
        }
        let mut r = rec(RecurrenceRule::Daily { interval: 1 }, "2026-01-01");
        r.start = NaiveDate::MAX.pred_opt().unwrap();
        assert_eq!(
            r.dates_after(NaiveDate::MIN, 10),
            vec![r.start, NaiveDate::MAX]
        );
        assert!(r.dates_after(NaiveDate::MAX, 10).is_empty());
        r.ends = Some(RecurrenceEnd::Count(u32::MAX));
        assert_eq!(r.dates_after(NaiveDate::MIN, 10).len(), 2);
        let mut r = rec(
            RecurrenceRule::Monthly {
                interval: 1,
                day: MonthDay::Last,
            },
            "2026-01-01",
        );
        r.start = NaiveDate::from_ymd_opt(NaiveDate::MAX.year(), 11, 15).unwrap();
        assert_eq!(r.dates_after(NaiveDate::MIN, 10).len(), 2);
        let mut r = rec(
            RecurrenceRule::Weekly {
                interval: 1,
                weekdays: vec![Weekday::Mon],
            },
            "2026-01-01",
        );
        r.start = NaiveDate::MIN;
        let _ = r.dates_after(NaiveDate::MIN, 3);
    }

    #[test]
    fn huge_count_request_does_not_preallocate() {
        let mut r = rec(RecurrenceRule::Daily { interval: 1 }, "2026-01-01");
        r.ends = Some(RecurrenceEnd::Count(3));
        assert_eq!(r.dates_after(d("2025-01-01"), usize::MAX).len(), 3);
    }
}
