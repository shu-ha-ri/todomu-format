use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Offset, TimeDelta, TimeZone, Utc};
use chrono_tz::Tz;
use serde::{Deserialize, Serialize};

/// When something is planned or due.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum When {
    /// All day, on a calendar date.
    Date(NaiveDate),
    /// A wall-clock time that follows the device's current time zone. The
    /// default for timed tasks: "take meds at 08:00" means 08:00 wherever
    /// you are.
    Floating(NaiveDateTime),
    /// A wall-clock time pinned to a zone, e.g. a call at 15:00 Berlin time.
    Zoned {
        /// The wall-clock time in `tz`.
        at: NaiveDateTime,
        /// The IANA zone it is pinned to.
        tz: Tz,
    },
}

impl When {
    /// The calendar date as written (in the value's own zone, if any).
    pub fn date(&self) -> NaiveDate {
        match *self {
            When::Date(d) => d,
            When::Floating(at) | When::Zoned { at, .. } => at.date(),
        }
    }

    /// The time of day as written, if this is a timed value.
    pub fn time(&self) -> Option<NaiveTime> {
        match *self {
            When::Date(_) => None,
            When::Floating(at) | When::Zoned { at, .. } => Some(at.time()),
        }
    }

    /// The same kind of value (same time of day, same zone) on another date.
    /// This is how a recurring task moves to its next occurrence.
    pub fn with_date(&self, date: NaiveDate) -> When {
        match *self {
            When::Date(_) => When::Date(date),
            When::Floating(at) => When::Floating(date.and_time(at.time())),
            When::Zoned { at, tz } => When::Zoned {
                at: date.and_time(at.time()),
                tz,
            },
        }
    }

    /// The instant this refers to, for a device whose current zone is
    /// `device_tz`. All-day dates resolve to the start of that day.
    pub fn resolve(&self, device_tz: Tz) -> DateTime<Utc> {
        match *self {
            When::Date(d) => resolve_local(d.and_time(NaiveTime::MIN), device_tz),
            When::Floating(at) => resolve_local(at, device_tz),
            When::Zoned { at, tz } => resolve_local(at, tz),
        }
    }

    /// The calendar date this falls on for a device in `device_tz`. Differs
    /// from [`date`](Self::date) only for zoned values seen from another zone.
    pub fn local_date(&self, device_tz: Tz) -> NaiveDate {
        match *self {
            When::Date(d) => d,
            When::Floating(at) => at.date(),
            When::Zoned { .. } => self
                .resolve(device_tz)
                .with_timezone(&device_tz)
                .date_naive(),
        }
    }
}

/// Converts a wall-clock time in `tz` to an instant.
///
/// * Times that occur twice (clocks go back) resolve to the **earlier** one,
///   so a reminder fires at the first 01:30, not an hour late.
/// * Times that don't exist (clocks go forward) shift **forward by the length
///   of the gap**: 02:30 on a spring-forward night becomes 03:30. The task
///   still happens that day, as close as possible to the time written.
pub fn resolve_local(local: NaiveDateTime, tz: Tz) -> DateTime<Utc> {
    if let Some(dt) = tz.from_local_datetime(&local).earliest() {
        return dt.with_timezone(&Utc);
    }
    // In a gap. Find where it ends, read the offset in force just before it,
    // and apply that offset to the requested time.
    let step = TimeDelta::minutes(1);
    let mut probe = local;
    for _ in 0..(24 * 60) {
        probe += step;
        if let Some(after_gap) = tz.from_local_datetime(&probe).earliest() {
            let just_before = after_gap.with_timezone(&Utc) - TimeDelta::seconds(1);
            let offset_before = tz.offset_from_utc_datetime(&just_before.naive_utc()).fix();
            return (local - TimeDelta::seconds(i64::from(offset_before.local_minus_utc())))
                .and_utc();
        }
    }
    unreachable!("no time zone has a gap longer than a day")
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono_tz::Europe::Berlin;

    fn dt(s: &str) -> NaiveDateTime {
        NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M").unwrap()
    }

    #[test]
    fn spring_forward_gap_shifts_forward() {
        // 2026-03-29: Berlin jumps 02:00 CET -> 03:00 CEST.
        let utc = resolve_local(dt("2026-03-29 02:30"), Berlin);
        assert_eq!(utc, dt("2026-03-29 01:30").and_utc()); // = 03:30 CEST
    }

    #[test]
    fn fall_back_overlap_takes_earlier() {
        // 2026-10-25: Berlin repeats 02:00-03:00.
        let utc = resolve_local(dt("2026-10-25 02:30"), Berlin);
        assert_eq!(utc, dt("2026-10-25 00:30").and_utc()); // first 02:30, CEST
    }
}
