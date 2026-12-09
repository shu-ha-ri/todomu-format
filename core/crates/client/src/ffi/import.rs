//! Importing from other apps (docs/adr/0041), one to one: reading a
//! Todoist export, Microsoft's sign-in and To Do's pages, and the
//! client's import call at the end.

use super::Client;
use crate as client;
use crate::{
    ClientError, HttpCall, ImportData, ImportListPreview, ImportSummary, MicrosoftSignIn,
    TodoListsPage, TodoTasksPage,
};

/// Reads a Todoist export: a project's CSV file or a backup zip.
/// `today` (`YYYY-MM-DD`) is what "tomorrow" counts from.
#[uniffi::export]
pub fn todoist_import(
    file_name: String,
    bytes: Vec<u8>,
    today: String,
) -> Result<ImportData, ClientError> {
    client::todoist_import(&file_name, &bytes, &today)
}

/// Reads an .ics file of tasks, or a zip of them (#115).
#[uniffi::export]
pub fn ics_import(file_name: String, bytes: Vec<u8>) -> Result<ImportData, ClientError> {
    client::ics_import(&file_name, &bytes)
}

/// Reads Todomu's own export file (docs/adr/0050) as an import.
#[uniffi::export]
pub fn todomu_file_import(text: String) -> Result<ImportData, ClientError> {
    client::todomu_file_import(&text)
}

/// The import screen's rows: each list with its open and done tasks.
#[uniffi::export]
pub fn import_preview(data: ImportData) -> Vec<ImportListPreview> {
    client::import_preview(&data)
}

/// Starts a Microsoft sign-in: the address to open, and the verifier and
/// state to keep in memory until the redirect.
#[uniffi::export]
pub fn microsoft_sign_in(
    client_id: String,
    redirect_uri: String,
) -> Result<MicrosoftSignIn, ClientError> {
    client::microsoft_sign_in(&client_id, &redirect_uri)
}

/// The code from the redirect, checked against the sign-in's state.
/// `NotAllowed`: the person cancelled.
#[uniffi::export]
pub fn microsoft_sign_in_code(redirect_url: String, state: String) -> Result<String, ClientError> {
    client::microsoft_sign_in_code(&redirect_url, &state)
}

/// The request that trades the code for an access token.
#[uniffi::export]
pub fn microsoft_token_call(
    client_id: String,
    redirect_uri: String,
    code: String,
    verifier: String,
) -> HttpCall {
    client::microsoft_token_call(&client_id, &redirect_uri, &code, &verifier)
}

/// The access token from the token request's answer. Memory only.
#[uniffi::export]
pub fn microsoft_token(status: u16, body: Vec<u8>) -> Result<String, ClientError> {
    client::microsoft_token(status, &body)
}

#[uniffi::export]
pub fn todo_lists_url() -> String {
    client::todo_lists_url()
}

#[uniffi::export]
pub fn todo_tasks_url(list_id: String) -> String {
    client::todo_tasks_url(&list_id)
}

/// A Graph request with the token; refused for any other host. Don't log
/// it.
#[uniffi::export]
pub fn todo_call(url: String, access_token: String) -> Result<HttpCall, ClientError> {
    client::todo_call(&url, &access_token)
}

#[uniffi::export]
pub fn todo_lists_page(status: u16, body: Vec<u8>) -> Result<TodoListsPage, ClientError> {
    client::todo_lists_page(status, &body)
}

#[uniffi::export]
pub fn todo_tasks_page(
    list_name: String,
    status: u16,
    body: Vec<u8>,
    time_zone: String,
) -> Result<TodoTasksPage, ClientError> {
    client::todo_tasks_page(&list_name, status, &body, &time_zone)
}

#[uniffi::export]
impl Client {
    /// Imports the lists at `lists` (all when empty) as new lists, and
    /// says what came and what was left out.
    pub fn import_lists(
        &self,
        data: ImportData,
        lists: Vec<u32>,
        include_done: bool,
    ) -> Result<ImportSummary, ClientError> {
        self.lock().import_lists(&data, &lists, include_done)
    }
}
