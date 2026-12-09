use chrono::{NaiveDate, Weekday};
use serde::{Deserialize, Serialize};

/// A recurring schedule attached to a task.
///
/// The task's `planned_for` holds the current occurrence (with its time of
/// day and zone); this struct holds the series.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Recurrence {
    /// Which dates match.
    pub rule: RecurrenceRule,
    /// The date the series starts from. The series is every date on or after
    /// `start` that matches `rule`; `start` itself is included only if it
    /// matches.
    pub start: NaiveDate,
    /// What the next occurrence is measured from.
    pub anchor: RecurrenceAnchor,
    /// What happens to an occurrence that passes undone.
    pub on_missed: OnMissed,
    /// When the series stops; `None` never stops.
    pub ends: Option<RecurrenceEnd>,
}

/// The supported subset of RFC 5545 RRULE.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RecurrenceRule {
    /// Every `interval` days.
    Daily {
        /// Days between occurrences, at least 1.
        interval: u32,
    },
    /// Every `interval` weeks on the given weekdays (empty = the weekday of
    /// `start`). Weeks start on Monday and are counted from the week that
    /// contains `start`, so "every 3 weeks on Tuesday" means the Tuesday of
    /// weeks 0, 3, 6 …
    Weekly {
        /// Weeks between occurrences, at least 1.
        interval: u32,
        /// The weekdays it falls on; empty means the weekday of `start`.
        weekdays: Vec<Weekday>,
    },
    /// Every `interval` months, counted from the month of `start`.
    Monthly {
        /// Months between occurrences, at least 1.
        interval: u32,
        /// Which day of the month.
        day: MonthDay,
    },
    /// Every `interval` years in `month` (1–12), counted from the year of
    /// `start`.
    Yearly {
        /// Years between occurrences, at least 1.
        interval: u32,
        /// The month, 1–12.
        month: u32,
        /// Which day of that month.
        day: MonthDay,
    },
}

/// Which day within a month.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MonthDay {
    /// Day 1–31. In shorter months it **clamps** to the last day: "the 31st"
    /// is 30 April and 28/29 February; "29 February" yearly is 28 February
    /// in common years. Nobody misses rent because February is short.
    Day(u8),
    /// The last day of the month.
    Last,
    /// The nth weekday: `n` in 1..=4, or -1 for the last one in the month.
    Nth {
        /// Which one: 1..=4, or -1 for the last.
        n: i8,
        /// The weekday counted.
        weekday: Weekday,
    },
}

/// What the next occurrence is measured from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RecurrenceAnchor {
    /// Fixed calendar schedule ("every Monday").
    FromSchedule,
    /// Relative to when it was last done ("3 days after I last did it").
    /// Only `interval` and the unit of the rule are used.
    FromCompletion,
}

/// What happens to an occurrence that passes without being done.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OnMissed {
    /// Move on to the next occurrence; never pile up past ones (anti-guilt
    /// rule 4). The only option in v1; the enum leaves room for more.
    #[default]
    SkipToNext,
}

/// When a series stops.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RecurrenceEnd {
    /// No occurrences after this date (the date itself is included).
    Until(NaiveDate),
    /// At most this many occurrences, counted from `start`. Only valid with
    /// [`RecurrenceAnchor::FromSchedule`]. These are calendar dates of the
    /// series, not completions: occurrences skipped under
    /// [`OnMissed::SkipToNext`] use up the count too.
    Count(u32),
}

/// Why a [`Recurrence`] is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RecurrenceError {
    /// The rule's interval is 0.
    #[error("interval must be at least 1")]
    ZeroInterval,
    /// A [`MonthDay::Day`] outside 1..=31.
    #[error("day of month must be 1..=31, got {0}")]
    BadMonthDay(u8),
    /// A [`MonthDay::Nth`] whose `n` is not 1..=4 or -1.
    #[error("nth weekday must be 1..=4 or -1, got {0}")]
    BadNth(i8),
    /// A yearly rule's month outside 1..=12.
    #[error("month must be 1..=12, got {0}")]
    BadMonth(u32),
    /// A [`RecurrenceEnd::Count`] with [`RecurrenceAnchor::FromCompletion`].
    #[error("Count ends are only supported for FromSchedule series")]
    CountWithFromCompletion,
    /// A [`RecurrenceEnd::Count`] of 0.
    #[error("count must be at least 1")]
    ZeroCount,
}
