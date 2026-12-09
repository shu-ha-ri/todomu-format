//! The task editors' rules (the crate's editor functions), one to one.
//! Free functions: they need no client and never read the clock. The
//! reminders editor's call is the client's, at the end.

use super::Client;
use crate as client;
use crate::{
    ClientError, Recurrence, Reminder, ReminderTimes, RepeatDefaults, WhenChoice, WhenForm,
};

/// The day editor's quick choices on `today`, each with the value to save.
#[uniffi::export]
pub fn when_choices(
    today: String,
    current: Option<String>,
) -> Result<Vec<WhenChoice>, ClientError> {
    client::when_choices(&today, current.as_deref())
}

/// What the day editor shows for `current`, on a device in `time_zone`.
#[uniffi::export]
pub fn when_form(
    current: Option<String>,
    now: String,
    time_zone: String,
) -> Result<WhenForm, ClientError> {
    client::when_form(current.as_deref(), &now, &time_zone)
}

/// The value the day editor saves for a picked day and time.
#[uniffi::export]
pub fn when_picked(
    day: String,
    time: Option<String>,
    current: Option<String>,
    time_zone: String,
) -> Result<String, ClientError> {
    client::when_picked(&day, time.as_deref(), current.as_deref(), &time_zone)
}

/// What the repeat editor starts a new rule with, and its limits.
#[uniffi::export]
pub fn repeat_defaults(
    today: String,
    planned_for: Option<String>,
) -> Result<RepeatDefaults, ClientError> {
    client::repeat_defaults(&today, planned_for.as_deref())
}

/// The next dates of a series from `today` on, to preview while editing.
#[uniffi::export]
pub fn repeat_preview(recurrence: Recurrence, today: String) -> Result<Vec<String>, ClientError> {
    client::repeat_preview(&recurrence, &today)
}

// ---- the reminders editor: a client call, it needs the clock and zone ----

#[uniffi::export]
impl Client {
    /// The reminders editor for `task` showing `reminders`: when each goes
    /// off, and what to offer.
    pub fn reminder_times(
        &self,
        task: String,
        reminders: Vec<Reminder>,
    ) -> Result<ReminderTimes, ClientError> {
        self.lock().reminder_times(&task, &reminders)
    }
}
