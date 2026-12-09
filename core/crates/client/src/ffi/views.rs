//! Saved views (docs/adr/0051), one to one.

use super::Client;
use crate::{ClientError, ViewDefinition, ViewItem, ViewSection};

#[uniffi::export]
impl Client {
    /// My saved views in sidebar order, each with its count of tasks.
    pub fn views(&self) -> Vec<ViewItem> {
        self.lock().views()
    }

    /// A view's definition, for the editor.
    pub fn view(&self, id: String) -> Result<ViewDefinition, ClientError> {
        self.lock().view(&id)
    }

    /// Saves a new view, after my others; returns its id.
    pub fn create_view(&self, def: ViewDefinition) -> Result<String, ClientError> {
        self.lock().create_view(def)
    }

    /// Changes a view, keeping its place and what newer apps wrote.
    pub fn update_view(&self, id: String, def: ViewDefinition) -> Result<(), ClientError> {
        self.lock().update_view(&id, def)
    }

    pub fn delete_view(&self, id: String) -> Result<(), ClientError> {
        self.lock().delete_view(&id)
    }

    /// Moves a view before `before`, or (`None`) to the end.
    pub fn move_view(&self, id: String, before: Option<String>) -> Result<(), ClientError> {
        self.lock().move_view(&id, before)
    }

    /// The tasks a view shows, in sections.
    pub fn view_tasks(&self, id: String) -> Result<Vec<ViewSection>, ClientError> {
        self.lock().view_tasks(&id)
    }
}
