//! A task from another app's share menu (issue #111), one to one.

use super::Client;
use crate as client;
use crate::{ClientError, SharedTask};

/// The draft for what another app shared: its text, a URL given apart
/// from the text, and a subject (a page's title).
#[uniffi::export]
pub fn shared_task(
    text: Option<String>,
    url: Option<String>,
    subject: Option<String>,
) -> SharedTask {
    client::shared_task(text.as_deref(), url.as_deref(), subject.as_deref())
}

#[uniffi::export]
impl Client {
    /// Adds the task the share sheet shows; returns its id. Without
    /// `list` it goes to my Inbox.
    pub fn add_shared_task(
        &self,
        list: Option<String>,
        text: String,
        keep: Vec<String>,
        notes: Option<String>,
    ) -> Result<String, ClientError> {
        self.lock()
            .add_shared_task(list.as_deref(), &text, keep, notes)
    }
}
