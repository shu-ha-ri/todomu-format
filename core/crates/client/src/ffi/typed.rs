//! Dates, times and repeats typed in a task's title (docs/adr/0037), one
//! to one.

use super::Client;
use crate as client;
use crate::{ClientError, TypedTask};

/// What a typed title means at `now` (the device's wall time), leaving the
/// parts in `keep` as text. For the entry field's highlight.
#[uniffi::export]
pub fn typed_task(text: String, now: String, keep: Vec<String>) -> Result<TypedTask, ClientError> {
    client::typed_task(&text, &now, keep)
}

#[uniffi::export]
impl Client {
    /// Adds a task to `list` from what was typed; returns its id. When
    /// nothing typed plans it, `default_planned_for` does.
    pub fn add_typed_task(
        &self,
        list: String,
        text: String,
        keep: Vec<String>,
        default_planned_for: Option<String>,
    ) -> Result<String, ClientError> {
        self.lock()
            .add_typed_task(&list, &text, keep, default_planned_for.as_deref())
    }
}
