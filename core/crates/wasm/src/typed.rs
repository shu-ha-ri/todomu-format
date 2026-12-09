//! Dates, times and repeats typed in a task's title (docs/adr/0037), one
//! to one.

use super::{Client, R, js_error, to_js};
use todomu_client as client;
use wasm_bindgen::prelude::*;

/// What a typed title means at `now` (the device's wall time), leaving the
/// parts in `keep` as text. For the entry field's highlight.
#[wasm_bindgen(js_name = typedTask, unchecked_return_type = "TypedTask")]
pub fn typed_task(text: &str, now: &str, keep: Vec<String>) -> R<JsValue> {
    to_js(&client::typed_task(text, now, keep).map_err(js_error)?)
}

#[wasm_bindgen]
impl Client {
    /// Adds a task to `list` from what was typed; returns its id. When
    /// nothing typed plans it, `defaultPlannedFor` does.
    #[wasm_bindgen(js_name = addTypedTask)]
    pub fn add_typed_task(
        &mut self,
        list: &str,
        text: &str,
        keep: Vec<String>,
        default_planned_for: Option<String>,
    ) -> R<String> {
        self.inner
            .add_typed_task(list, text, keep, default_planned_for.as_deref())
            .map_err(js_error)
    }
}
