//! Tags (docs/adr/0038), one to one.

use super::{Client, R, from_js, js_error, to_js};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
impl Client {
    /// Puts a tag on a task; returns the name it got.
    #[wasm_bindgen(js_name = addTag)]
    pub fn add_tag(&mut self, task: &str, name: &str) -> R<String> {
        self.inner.add_tag(task, name).map_err(js_error)
    }

    /// Takes tag `name` (in any case) off `task`.
    #[wasm_bindgen(js_name = removeTag)]
    pub fn remove_tag(&mut self, task: &str, name: &str) -> R<()> {
        self.inner.remove_tag(task, name).map_err(js_error)
    }

    /// Gives a task exactly these tags (an import's labels).
    #[wasm_bindgen(js_name = setTags)]
    pub fn set_tags(
        &mut self,
        task: &str,
        #[wasm_bindgen(unchecked_param_type = "string[]")] names: JsValue,
    ) -> R<Vec<String>> {
        let names: Vec<String> = from_js(names, "names")?;
        self.inner.set_tags(task, names).map_err(js_error)
    }

    /// The sidebar's tags, each with its open tasks.
    #[wasm_bindgen(unchecked_return_type = "TagItem[]")]
    pub fn tags(&self) -> R<JsValue> {
        to_js(&self.inner.tags())
    }

    /// A tag's open tasks from all my lists.
    #[wasm_bindgen(js_name = tagTasks, unchecked_return_type = "TaskItem[]")]
    pub fn tag_tasks(&self, name: &str) -> R<JsValue> {
        to_js(&self.inner.tag_tasks(name))
    }

    /// What the tag picker offers for a query on a task.
    #[wasm_bindgen(js_name = tagSuggestions)]
    pub fn tag_suggestions(&self, task: &str, query: &str) -> R<Vec<String>> {
        self.inner.tag_suggestions(task, query).map_err(js_error)
    }
}
