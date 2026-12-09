//! Tags (docs/adr/0038), one to one.

use super::Client;
use crate::{ClientError, TagItem, TaskItem};

#[uniffi::export]
impl Client {
    /// Puts a tag on a task; returns the name it got.
    pub fn add_tag(&self, task: String, name: String) -> Result<String, ClientError> {
        self.lock().add_tag(&task, &name)
    }

    pub fn remove_tag(&self, task: String, name: String) -> Result<(), ClientError> {
        self.lock().remove_tag(&task, &name)
    }

    /// Gives a task exactly these tags (an import's labels).
    pub fn set_tags(&self, task: String, names: Vec<String>) -> Result<Vec<String>, ClientError> {
        self.lock().set_tags(&task, names)
    }

    /// The sidebar's tags, each with its open tasks.
    pub fn tags(&self) -> Vec<TagItem> {
        self.lock().tags()
    }

    /// A tag's open tasks from all my lists.
    pub fn tag_tasks(&self, name: String) -> Vec<TaskItem> {
        self.lock().tag_tasks(&name)
    }

    /// What the tag picker offers for a query on a task.
    pub fn tag_suggestions(&self, task: String, query: String) -> Result<Vec<String>, ClientError> {
        self.lock().tag_suggestions(&task, &query)
    }
}
