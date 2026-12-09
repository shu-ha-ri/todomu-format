//! The rules of the task's editors, once for all three apps: which day a
//! quick choice means, what the day editor starts with and saves, the
//! defaults of a new repeat rule, and the reminder presets.
//!
//! No clock here. The caller passes today (or now) in, once per call, so
//! one answer never mixes two days.

use crate::{Recurrence, ReminderBase, ReminderOffset, ReminderRule, Tz, When};
use chrono::{Datelike, Days, NaiveDate, NaiveDateTime, NaiveTime, Timelike, Weekday};
use todomu_recurrence::resolve_local;

// ---- the day editor (planned-for and deadline) ----

/// A quick choice of the day editor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WhenChoice {
    /// Today.
    Today,
    /// The day after today.
    Tomorrow,
    /// The coming Saturday. On Saturday and on Sunday: today.
    Weekend,
    /// The next Monday, never today.
    NextWeek,
}

impl WhenChoice {
    /// In the order the editor shows them.
    pub const ALL: [WhenChoice; 4] = [
        WhenChoice::Today,
        WhenChoice::Tomorrow,
        WhenChoice::Weekend,
        WhenChoice::NextWeek,
    ];

    /// The day this choice means on `today`.
    ///
    /// The weekend is always Saturday and Sunday and the week always starts
    /// on Monday, whatever the device's region says. These are calendar
    /// days, so a daylight-saving change can't move one.
    pub fn day(self, today: NaiveDate) -> NaiveDate {
        // Monday is 0, Sunday is 6.
        let weekday = u64::from(today.weekday().num_days_from_monday());
        let ahead = match self {
            WhenChoice::Today => 0,
            WhenChoice::Tomorrow => 1,
            WhenChoice::Weekend => 5u64.saturating_sub(weekday),
            WhenChoice::NextWeek => 7 - weekday,
        };
        today
            .checked_add_days(Days::new(ahead))
            .unwrap_or(NaiveDate::MAX)
    }
}

/// `current` moved to `day`. A timed value keeps its time of day and its
/// zone; anything else becomes the day.
///
/// A value pinned to a zone gets `day` as written there. `day` is the
/// device's day, so near midnight in the other zone it can be a day off
/// from what the device shows. The apps have always done this.
pub fn move_to_day(current: Option<When>, day: NaiveDate) -> When {
    match current {
        Some(when) => when.with_date(day),
        None => When::Date(day),
    }
}

/// What the day editor starts with: a day and a time on this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WhenForm {
    /// The day, as the device shows it.
    pub day: NaiveDate,
    /// To the minute. What "At a time" starts with when `timed` is false.
    pub time: NaiveTime,
    /// The value has a time of day.
    pub timed: bool,
}

/// The day editor's form for `current`. `now` is the device's wall time
/// and `device_tz` its zone.
///
/// * No value: today and now, not timed.
/// * An all-day date: that day at 00:00, not timed.
/// * A floating time: as written.
/// * A time pinned to a zone: the same moment as the device shows it.
pub fn when_form(current: Option<When>, now: NaiveDateTime, device_tz: Tz) -> WhenForm {
    let (at, timed) = match current {
        None => (now, false),
        Some(When::Date(day)) => (day.and_time(NaiveTime::MIN), false),
        Some(When::Floating(at)) => (at, true),
        Some(when @ When::Zoned { .. }) => (
            when.resolve(device_tz)
                .with_timezone(&device_tz)
                .naive_local(),
            true,
        ),
    };
    WhenForm {
        day: at.date(),
        time: to_the_minute(at.time()),
        timed,
    }
}

fn to_the_minute(time: NaiveTime) -> NaiveTime {
    time.with_second(0)
        .and_then(|t| t.with_nanosecond(0))
        .unwrap_or(time)
}

/// What the day editor saves: `day`, with `time` if "At a time" is on, as
/// picked on a device in `device_tz`.
///
/// * No time: the all-day date.
/// * A time: a floating time, as picked.
/// * A time, and `current` is pinned to a zone: the picked moment written
///   as wall time in that zone. The value stays pinned there.
pub fn when_picked(
    day: NaiveDate,
    time: Option<NaiveTime>,
    current: Option<When>,
    device_tz: Tz,
) -> When {
    let Some(time) = time else {
        return When::Date(day);
    };
    let local = day.and_time(time);
    match current {
        Some(When::Zoned { tz, .. }) => When::Zoned {
            at: resolve_local(local, device_tz)
                .with_timezone(&tz)
                .naive_local(),
            tz,
        },
        _ => When::Floating(local),
    }
}

// ---- the repeat editor ----

/// A new rule ends after this many times, once "after a number of times"
/// is picked.
pub const REPEAT_DEFAULT_COUNT: u32 = 10;
/// The editor's steppers stop here. The engine itself takes more.
pub const REPEAT_MAX_INTERVAL: u32 = 99;
/// The most times "after a number of times" can be set to in the editor.
pub const REPEAT_MAX_COUNT: u32 = 999;
/// "First" to "fourth" and "last" weekday of a month, as the editor lists
/// them.
pub const REPEAT_NTH: [i8; 5] = [1, 2, 3, 4, -1];
/// How many dates the editor previews.
pub const REPEAT_PREVIEW_COUNT: usize = 4;

/// What the repeat editor starts a new rule with, and its limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RepeatDefaults {
    /// The series starts here: the task's planned day, or today.
    pub start: NaiveDate,
    /// The weekday of `start`: a weekly rule starts with this one day.
    pub weekday: Weekday,
    /// The day of the month of `start` (1–31).
    pub day: u8,
    /// The month of `start` (1–12).
    pub month: u32,
    /// The weekday "the first … of the month" starts with.
    pub nth_weekday: Weekday,
    /// "Ends on a date" starts with today.
    pub until: NaiveDate,
    /// "Ends after a number of times" starts with [`REPEAT_DEFAULT_COUNT`].
    pub count: u32,
    /// The interval stepper's limit, [`REPEAT_MAX_INTERVAL`].
    pub max_interval: u32,
    /// The count stepper's limit, [`REPEAT_MAX_COUNT`].
    pub max_count: u32,
    /// The nth weekdays the editor lists, [`REPEAT_NTH`].
    pub nth: [i8; 5],
}

/// The repeat editor's defaults for a task planned for `planned_for`.
///
/// The start is the planned date as written (in the value's own zone, if
/// it has one), which is also where the series' occurrences are written.
pub fn repeat_defaults(today: NaiveDate, planned_for: Option<When>) -> RepeatDefaults {
    let start = planned_for.map_or(today, |when| when.date());
    RepeatDefaults {
        start,
        weekday: start.weekday(),
        day: u8::try_from(start.day()).unwrap_or(1),
        month: start.month(),
        nth_weekday: Weekday::Mon,
        until: today,
        count: REPEAT_DEFAULT_COUNT,
        max_interval: REPEAT_MAX_INTERVAL,
        max_count: REPEAT_MAX_COUNT,
        nth: REPEAT_NTH,
    }
}

/// The next dates of a series from `today` on (today included), for the
/// editor's preview. Empty when the series has ended or the rule is
/// invalid.
pub fn repeat_preview(recurrence: &Recurrence, today: NaiveDate) -> Vec<NaiveDate> {
    match today.pred_opt() {
        Some(yesterday) => recurrence.dates_after(yesterday, REPEAT_PREVIEW_COUNT),
        None => Vec::new(),
    }
}

// ---- the reminders editor ----

/// The reminders the editor offers, in minutes before: at the time, 5, 15
/// and 30 minutes, 1 and 2 hours, 1 and 2 days, 1 week.
pub const REMINDER_PRESETS: [u32; 9] = [0, 5, 15, 30, 60, 120, 1440, 2880, 10080];

/// One reminder the editor offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReminderChoice {
    /// The reminder: a base and one of [`REMINDER_PRESETS`].
    pub rule: ReminderRule,
    /// The task has this reminder already: shown, but not to pick.
    pub taken: bool,
}

/// Every preset for every date the task has, planned-for first. Empty when
/// the task has neither date: there is nothing to remind about.
///
/// The limit of [`MAX_REMINDERS`](crate::MAX_REMINDERS) isn't applied here;
/// setting a ninth reminder fails where it always did.
pub fn reminder_choices(
    planned_for: Option<When>,
    deadline: Option<When>,
    reminders: &[ReminderRule],
) -> Vec<ReminderChoice> {
    let bases = [
        (ReminderBase::PlannedFor, planned_for),
        (ReminderBase::Deadline, deadline),
    ];
    bases
        .into_iter()
        .filter(|(_, date)| date.is_some())
        .flat_map(|(base, _)| {
            REMINDER_PRESETS.map(|minutes| ReminderChoice {
                rule: ReminderRule {
                    base,
                    offset: ReminderOffset::from_minutes(minutes),
                },
                taken: reminders
                    .iter()
                    .any(|r| r.base == base && r.offset.minutes() == minutes),
            })
        })
        .collect()
}
