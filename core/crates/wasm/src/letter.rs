//! Reading a scanned letter (docs/adr/0048), one to one.

use super::{R, js_error, to_js};
use todomu_client as client;
use wasm_bindgen::prelude::*;

/// What a letter's text means, read on `today` (`YYYY-MM-DD`). For the
/// review sheet after a PDF is read.
#[wasm_bindgen(js_name = readLetter, unchecked_return_type = "LetterReading")]
pub fn read_letter(text: &str, today: &str) -> R<JsValue> {
    to_js(&client::read_letter(text, today).map_err(js_error)?)
}
