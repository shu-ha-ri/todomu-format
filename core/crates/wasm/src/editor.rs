//! The task editors' rules (`todomu_client`'s editor functions), one to
//! one. Free functions: they need no client and never read the clock. The
//! reminders editor's call is the client's, at the end.

use super::{Client, R, from_js, js_error, to_js};
use todomu_client as client;
use wasm_bindgen::prelude::*;

/// The day editor's quick choices on `today`, each with the value to save.
#[wasm_bindgen(js_name = whenChoices, unchecked_return_type = "WhenChoice[]")]
pub fn when_choices(today: &str, current: Option<String>) -> R<JsValue> {
    to_js(&client::when_choices(today, current.as_deref()).map_err(js_error)?)
}

/// What the day editor shows for `current`, on a device in `time_zone`.
#[wasm_bindgen(js_name = whenForm, unchecked_return_type = "WhenForm")]
pub fn when_form(current: Option<String>, now: &str, time_zone: &str) -> R<JsValue> {
    to_js(&client::when_form(current.as_deref(), now, time_zone).map_err(js_error)?)
}

/// The value the day editor saves for a picked day and time.
#[wasm_bindgen(js_name = whenPicked)]
pub fn when_picked(
    day: &str,
    time: Option<String>,
    current: Option<String>,
    time_zone: &str,
) -> R<String> {
    client::when_picked(day, time.as_deref(), current.as_deref(), time_zone).map_err(js_error)
}

/// What the repeat editor starts a new rule with, and its limits.
#[wasm_bindgen(js_name = repeatDefaults, unchecked_return_type = "RepeatDefaults")]
pub fn repeat_defaults(today: &str, planned_for: Option<String>) -> R<JsValue> {
    to_js(&client::repeat_defaults(today, planned_for.as_deref()).map_err(js_error)?)
}

/// The next dates of a series from `today` on, to preview while editing.
#[wasm_bindgen(js_name = repeatPreview)]
pub fn repeat_preview(
    #[wasm_bindgen(unchecked_param_type = "Recurrence")] recurrence: JsValue,
    today: &str,
) -> R<Vec<String>> {
    let rec: client::Recurrence = from_js(recurrence, "recurrence")?;
    client::repeat_preview(&rec, today).map_err(js_error)
}

// ---- the reminders editor: a client call, it needs the clock and zone ----

#[wasm_bindgen]
impl Client {
    /// The reminders editor for `task` showing `reminders`: when each goes
    /// off, and what to offer.
    #[wasm_bindgen(js_name = reminderTimes, unchecked_return_type = "ReminderTimes")]
    pub fn reminder_times(
        &mut self,
        task: &str,
        #[wasm_bindgen(unchecked_param_type = "Reminder[]")] reminders: JsValue,
    ) -> R<JsValue> {
        let reminders: Vec<client::Reminder> = from_js(reminders, "reminders")?;
        to_js(
            &self
                .inner
                .reminder_times(task, &reminders)
                .map_err(js_error)?,
        )
    }
}
