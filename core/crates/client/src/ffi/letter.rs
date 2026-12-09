//! Reading a scanned letter (docs/adr/0048), one to one.

use crate as client;
use crate::{ClientError, LetterReading};

/// What a letter's text means, read on `today` (`YYYY-MM-DD`). For the
/// review sheet after a scan.
#[uniffi::export]
pub fn read_letter(text: String, today: String) -> Result<LetterReading, ClientError> {
    client::read_letter(&text, &today)
}
