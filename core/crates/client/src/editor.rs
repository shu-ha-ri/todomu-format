//! The task editors' rules for the apps: quick days, the day editor's form
//! and what it saves, repeat defaults and preview, reminder choices.
//!
//! The rules live in `todomu_model`. This is their text form: dates and
//! times go in and out as the strings of [`crate::text`]. The functions
//! don't read the clock or need a client: the app passes today (or now) in.
//! The reminder choices are the exception, [`Client::reminder_times`]:
//! when a reminder goes off depends on the task, the device's zone, the
//! all-day time and the clock, which the client has.

use crate::text::*;
use crate::{Client, ClientError, Env, Recurrence, Reminder, Weekday, convert};
use serde::Serialize;
use todomu_model as m;
use todomu_model::When;

/// A quick choice of the day editor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
pub enum WhenChoiceId {
    /// Today.
    Today,
    /// The day after today.
    Tomorrow,
    /// The coming Saturday. On Saturday and on Sunday: today.
    Weekend,
    /// The next Monday, never today.
    NextWeek,
}

/// A quick choice and what picking it saves.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct WhenChoice {
    /// Which choice it is, for its label.
    pub id: WhenChoiceId,
    /// The value to save as it is: the choice's day, with the time and
    /// zone of the current value if it has a time.
    pub value: String,
}

/// What the day editor starts with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct WhenForm {
    /// `YYYY-MM-DD`, as the device shows the value.
    pub day: String,
    /// `HH:MM`. What "At a time" starts with when `timed` is false.
    pub time: String,
    /// The value has a time of day.
    pub timed: bool,
}

/// What the repeat editor starts a new rule with, and its limits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct RepeatDefaults {
    /// The series starts here (`YYYY-MM-DD`): the task's planned day, or
    /// today.
    pub start: String,
    /// The weekday of `start`: a weekly rule starts with this one day.
    pub weekday: Weekday,
    /// The day of the month of `start` (1–31).
    pub day: u8,
    /// The month of `start` (1–12).
    pub month: u32,
    /// The weekday "the first … of the month" starts with.
    pub nth_weekday: Weekday,
    /// "Ends on a date" starts with this day (`YYYY-MM-DD`): today.
    pub until: String,
    /// "Ends after a number of times" starts with this number.
    pub count: u32,
    /// The steppers stop here.
    pub max_interval: u32,
    /// The largest number "Ends after a number of times" takes.
    pub max_count: u32,
    /// "First" to "fourth" (1–4) and "last" (-1), in the editor's order.
    pub nth: Vec<i8>,
}

/// One reminder the editor offers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ReminderChoice {
    /// The reminder to add when picked.
    pub reminder: Reminder,
    /// The task has this reminder already: show it, but not to pick.
    pub taken: bool,
    /// When it would go off (see [`ReminderTime::fires_at`]).
    pub fires_at: Option<String>,
    /// Its time is before the current minute: picking it adds nothing, the
    /// app says it's in the past instead.
    pub past: bool,
}

/// One of the task's reminders and when it goes off.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ReminderTime {
    /// The reminder, as the task has it.
    pub reminder: Reminder,
    /// The next time it goes off, on this device's clock
    /// (`YYYY-MM-DDTHH:MM`): for a series the next occurrence whose time
    /// isn't past. Null when the task has no such date.
    pub fires_at: Option<String>,
    /// It won't go off again: its time has passed (or the task's date moved
    /// before now). Shown as such; it isn't removed.
    pub past: bool,
}

/// What the reminders editor shows for a task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ReminderTimes {
    /// The reminders asked about, in their order.
    pub reminders: Vec<ReminderTime>,
    /// Every preset for every date the task has, planned-for first. Empty
    /// when the task has neither date.
    pub choices: Vec<ReminderChoice>,
}

fn when(s: Option<&str>) -> Result<Option<When>, ClientError> {
    s.map(parse_when).transpose()
}

/// The day editor's quick choices on `today` (`YYYY-MM-DD`), in the order
/// to show them: today, tomorrow, this weekend, next week.
///
/// `current` is the value being edited, if any. Each choice's `value` is
/// ready to save: a timed `current` keeps its time and zone, anything else
/// becomes the day.
///
/// Ask again with a fresh `today` when a choice is tapped, so an editor
/// left open over midnight saves the right day.
pub fn when_choices(today: &str, current: Option<&str>) -> Result<Vec<WhenChoice>, ClientError> {
    let today = parse_date(today)?;
    let current = when(current)?;
    Ok(m::WhenChoice::ALL
        .into_iter()
        .map(|choice| WhenChoice {
            id: match choice {
                m::WhenChoice::Today => WhenChoiceId::Today,
                m::WhenChoice::Tomorrow => WhenChoiceId::Tomorrow,
                m::WhenChoice::Weekend => WhenChoiceId::Weekend,
                m::WhenChoice::NextWeek => WhenChoiceId::NextWeek,
            },
            value: when_text(&m::move_to_day(current, choice.day(today))),
        })
        .collect())
}

/// What the day editor shows for `current`: a day and a time on this
/// device.
///
/// `now` is the device's wall time (`YYYY-MM-DDTHH:MM`) and `time_zone` its
/// IANA zone. A value pinned to another zone shows as the device sees it.
/// Without a value the form starts at `now`, not timed.
pub fn when_form(
    current: Option<&str>,
    now: &str,
    time_zone: &str,
) -> Result<WhenForm, ClientError> {
    let When::Floating(now) = parse_when(now)? else {
        return Err(ClientError::invalid(format!(
            "not a local time (YYYY-MM-DDTHH:MM): {now:?}"
        )));
    };
    let form = m::when_form(when(current)?, now, parse_time_zone(time_zone)?);
    Ok(WhenForm {
        day: date_text(form.day),
        time: time_of_day_text(form.time),
        timed: form.timed,
    })
}

/// The value the day editor saves: `day` (`YYYY-MM-DD`), with `time`
/// (`HH:MM`) if "At a time" is on, picked on a device in `time_zone`.
///
/// `current` is the value being edited, if any. A value pinned to a zone
/// stays pinned there and takes the picked moment; anything else is saved
/// as picked.
pub fn when_picked(
    day: &str,
    time: Option<&str>,
    current: Option<&str>,
    time_zone: &str,
) -> Result<String, ClientError> {
    let picked = m::when_picked(
        parse_date(day)?,
        time.map(parse_time_of_day).transpose()?,
        when(current)?,
        parse_time_zone(time_zone)?,
    );
    Ok(when_text(&picked))
}

/// What the repeat editor starts a new rule with, for a task planned for
/// `planned_for` (or not planned), and the editor's limits.
pub fn repeat_defaults(
    today: &str,
    planned_for: Option<&str>,
) -> Result<RepeatDefaults, ClientError> {
    let d = m::repeat_defaults(parse_date(today)?, when(planned_for)?);
    Ok(RepeatDefaults {
        start: date_text(d.start),
        weekday: convert::weekday(d.weekday),
        day: d.day,
        month: d.month,
        nth_weekday: convert::weekday(d.nth_weekday),
        until: date_text(d.until),
        count: d.count,
        max_interval: d.max_interval,
        max_count: d.max_count,
        nth: d.nth.to_vec(),
    })
}

/// The next dates of a series from `today` on (today included), for the
/// repeat editor's preview. Empty when the series has ended. A rule that
/// can't be is invalid input.
pub fn repeat_preview(recurrence: &Recurrence, today: &str) -> Result<Vec<String>, ClientError> {
    let rec = convert::model_recurrence(recurrence)?;
    Ok(m::repeat_preview(&rec, parse_date(today)?)
        .into_iter()
        .map(date_text)
        .collect())
}

// App shell, not the library's API: see the `todomu` crate's docs.
#[doc(hidden)]
impl<E: Env> Client<E> {
    /// The reminders editor for `task` showing `reminders` (its reminders,
    /// or what the editor has just set): when each goes off, and what to
    /// offer.
    ///
    /// The same rule as [`Client::reminder_plan`]: the task's current
    /// occurrence or deadline, the all-day time for a date without a time,
    /// this device's zone and clock. A reminder in the current minute isn't
    /// past; it goes off at once. Ask again when a choice is picked, so an
    /// editor left open doesn't add one that has since passed.
    pub fn reminder_times(
        &mut self,
        task: &str,
        reminders: &[Reminder],
    ) -> Result<ReminderTimes, ClientError> {
        let task = self.task_model(parse_task_id(task)?)?;
        let (now, tz) = (self.now(), self.tz);
        let settings = self.reminder_settings();
        let when = |rule: m::ReminderRule| {
            let next = todomu_reminders::next_firing(&task, rule, now, tz, &settings);
            let fires_at =
                next.map(|n| when_text(&When::Floating(n.at.with_timezone(&tz).naive_local())));
            (fires_at, next.is_some_and(|n| n.past))
        };
        let has: Vec<_> = reminders.iter().map(crate::reminder_rule).collect();
        let times = has
            .iter()
            .zip(reminders)
            .map(|(&rule, r)| {
                let (fires_at, past) = when(rule);
                ReminderTime {
                    reminder: *r,
                    fires_at,
                    past,
                }
            })
            .collect();
        let choices = m::reminder_choices(task.planned_for, task.deadline, &has)
            .into_iter()
            .map(|c| {
                let (fires_at, past) = when(c.rule);
                ReminderChoice {
                    reminder: crate::reminder(&c.rule),
                    taken: c.taken,
                    fires_at,
                    past,
                }
            })
            .collect();
        Ok(ReminderTimes {
            reminders: times,
            choices,
        })
    }
}
