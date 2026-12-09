//! Saved views (docs/adr/0051), one to one.

use super::{Client, R, from_js, js_error, to_js};
use todomu_client::ViewDefinition;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
impl Client {
    /// My saved views in sidebar order, each with its count of tasks.
    #[wasm_bindgen(unchecked_return_type = "ViewItem[]")]
    pub fn views(&mut self) -> R<JsValue> {
        to_js(&self.inner.views())
    }

    /// A view's definition, for the editor.
    #[wasm_bindgen(unchecked_return_type = "ViewDefinition")]
    pub fn view(&self, id: &str) -> R<JsValue> {
        to_js(&self.inner.view(id).map_err(js_error)?)
    }

    /// Saves a new view, after my others; returns its id.
    #[wasm_bindgen(js_name = createView)]
    pub fn create_view(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ViewDefinition")] def: JsValue,
    ) -> R<String> {
        let def: ViewDefinition = from_js(def, "view")?;
        self.inner.create_view(def).map_err(js_error)
    }

    /// Changes a view, keeping its place and what newer apps wrote.
    #[wasm_bindgen(js_name = updateView)]
    pub fn update_view(
        &mut self,
        id: &str,
        #[wasm_bindgen(unchecked_param_type = "ViewDefinition")] def: JsValue,
    ) -> R<()> {
        let def: ViewDefinition = from_js(def, "view")?;
        self.inner.update_view(id, def).map_err(js_error)
    }

    /// Deletes a view on all my devices.
    #[wasm_bindgen(js_name = deleteView)]
    pub fn delete_view(&mut self, id: &str) -> R<()> {
        self.inner.delete_view(id).map_err(js_error)
    }

    /// Moves a view before `before`, or (`null`) to the end.
    #[wasm_bindgen(js_name = moveView)]
    pub fn move_view(&mut self, id: &str, before: Option<String>) -> R<()> {
        self.inner.move_view(id, before).map_err(js_error)
    }

    /// The tasks a view shows, in sections.
    #[wasm_bindgen(js_name = viewTasks, unchecked_return_type = "ViewSection[]")]
    pub fn view_tasks(&mut self, id: &str) -> R<JsValue> {
        to_js(&self.inner.view_tasks(id).map_err(js_error)?)
    }
}
