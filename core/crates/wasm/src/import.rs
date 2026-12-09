//! Importing from other apps (`todomu_client`'s import functions,
//! docs/adr/0041), one to one: reading a Todoist export, Microsoft's
//! sign-in and To Do's pages, and the client's import call at the end.

use super::{Client, R, from_js, http_call_js, js_error, to_js};
use todomu_client as client;
use wasm_bindgen::prelude::*;

/// Reads a Todoist export: a project's CSV file or a backup zip.
/// `today` (`YYYY-MM-DD`) is what "tomorrow" counts from.
#[wasm_bindgen(js_name = todoistImport, unchecked_return_type = "ImportData")]
pub fn todoist_import(file_name: &str, bytes: &[u8], today: &str) -> R<JsValue> {
    to_js(&client::todoist_import(file_name, bytes, today).map_err(js_error)?)
}

/// Reads an .ics file of tasks, or a zip of them (#115).
#[wasm_bindgen(js_name = icsImport, unchecked_return_type = "ImportData")]
pub fn ics_import(file_name: &str, bytes: &[u8]) -> R<JsValue> {
    to_js(&client::ics_import(file_name, bytes).map_err(js_error)?)
}

/// Reads Todomu's own export file (docs/adr/0050) as an import.
#[wasm_bindgen(js_name = todomuFileImport, unchecked_return_type = "ImportData")]
pub fn todomu_file_import(text: &str) -> R<JsValue> {
    to_js(&client::todomu_file_import(text).map_err(js_error)?)
}

/// The import screen's rows: each list with its open and done tasks.
#[wasm_bindgen(js_name = importPreview, unchecked_return_type = "ImportListPreview[]")]
pub fn import_preview(
    #[wasm_bindgen(unchecked_param_type = "ImportData")] data: JsValue,
) -> R<JsValue> {
    let data: client::ImportData = from_js(data, "import data")?;
    to_js(&client::import_preview(&data))
}

/// Starts a Microsoft sign-in: the address to open, and the verifier and
/// state to keep in memory until the redirect.
#[wasm_bindgen(js_name = microsoftSignIn, unchecked_return_type = "MicrosoftSignIn")]
pub fn microsoft_sign_in(client_id: &str, redirect_uri: &str) -> R<JsValue> {
    to_js(&client::microsoft_sign_in(client_id, redirect_uri).map_err(js_error)?)
}

/// The code from the redirect, checked against the sign-in's state.
/// `NotAllowed`: the person cancelled.
#[wasm_bindgen(js_name = microsoftSignInCode)]
pub fn microsoft_sign_in_code(redirect_url: &str, state: &str) -> R<String> {
    client::microsoft_sign_in_code(redirect_url, state).map_err(js_error)
}

/// The request that trades the code for an access token.
#[wasm_bindgen(js_name = microsoftTokenCall, unchecked_return_type = "HttpCall")]
pub fn microsoft_token_call(
    client_id: &str,
    redirect_uri: &str,
    code: &str,
    verifier: &str,
) -> JsValue {
    http_call_js(&client::microsoft_token_call(
        client_id,
        redirect_uri,
        code,
        verifier,
    ))
}

/// The access token from the token request's answer. Memory only.
#[wasm_bindgen(js_name = microsoftToken)]
pub fn microsoft_token(status: u16, body: &[u8]) -> R<String> {
    client::microsoft_token(status, body).map_err(js_error)
}

/// The address of the first page of the person's To Do lists, for
/// `todoCall`.
#[wasm_bindgen(js_name = todoListsUrl)]
pub fn todo_lists_url() -> String {
    client::todo_lists_url()
}

/// The address of the first page of a To Do list's tasks, with their steps,
/// for `todoCall`.
#[wasm_bindgen(js_name = todoTasksUrl)]
pub fn todo_tasks_url(list_id: &str) -> String {
    client::todo_tasks_url(list_id)
}

/// A Graph request with the token; refused for any other host. Don't log
/// it.
#[wasm_bindgen(js_name = todoCall, unchecked_return_type = "HttpCall")]
pub fn todo_call(url: &str, access_token: &str) -> R<JsValue> {
    Ok(http_call_js(
        &client::todo_call(url, access_token).map_err(js_error)?,
    ))
}

/// Reads a page of lists (the status and body of a `todoCall` answer), with
/// the next page's address.
#[wasm_bindgen(js_name = todoListsPage, unchecked_return_type = "TodoListsPage")]
pub fn todo_lists_page(status: u16, body: &[u8]) -> R<JsValue> {
    to_js(&client::todo_lists_page(status, body).map_err(js_error)?)
}

/// Reads a page of `listName`'s tasks (the status and body of a `todoCall`
/// answer); dates in the device's `timeZone`. A task's steps are its
/// sub-tasks; "Important" is its flag; categories are its labels.
#[wasm_bindgen(js_name = todoTasksPage, unchecked_return_type = "TodoTasksPage")]
pub fn todo_tasks_page(list_name: &str, status: u16, body: &[u8], time_zone: &str) -> R<JsValue> {
    to_js(&client::todo_tasks_page(list_name, status, body, time_zone).map_err(js_error)?)
}

#[wasm_bindgen]
impl Client {
    /// Imports the lists at `lists` (all when empty) as new lists, and
    /// says what came and what was left out.
    #[wasm_bindgen(js_name = importLists, unchecked_return_type = "ImportSummary")]
    pub fn import_lists(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ImportData")] data: JsValue,
        lists: Vec<u32>,
        include_done: bool,
    ) -> R<JsValue> {
        let data: client::ImportData = from_js(data, "import data")?;
        to_js(
            &self
                .inner
                .import_lists(&data, &lists, include_done)
                .map_err(js_error)?,
        )
    }
}
