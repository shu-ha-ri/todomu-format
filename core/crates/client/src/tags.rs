//! Tags (docs/adr/0038): put on a task from its details, listed in the
//! sidebar, and a view of each tag's open tasks from all my lists.

use crate::text::*;
use crate::{Client, ClientError, Env, TaskItem, task_item};
use serde::Serialize;
use todomu_model::tag_key;

/// A tag as the sidebar lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct TagItem {
    /// As first written; what to pass to [`Client::tag_tasks`].
    pub name: String,
    /// Open tasks with the tag in lists that aren't archived.
    pub open_tasks: u32,
}

/// The most suggestions [`Client::tag_suggestions`] gives.
pub const MAX_TAG_SUGGESTIONS: usize = 20;

impl<E: Env> Client<E> {
    /// Puts tag `name` on `task` (docs/adr/0038) and returns the name it
    /// got: trimmed, without leading `#`s, and spelled as a tag of mine
    /// with that name already is, in any case. `InvalidInput` for an
    /// empty name or one over 50 characters.
    pub fn add_tag(&mut self, task: &str, name: &str) -> Result<String, ClientError> {
        let r = self.ws.add_tag(parse_task_id(task)?, name)?;
        self.saved(r)
    }

    /// Takes tag `name` (in any case) off `task`.
    pub fn remove_tag(&mut self, task: &str, name: &str) -> Result<(), ClientError> {
        self.ws.remove_tag(parse_task_id(task)?, name)?;
        self.save()
    }

    /// Gives `task` exactly the tags `names`, as an import does with its
    /// labels; returns them as named. Refused as a whole (`InvalidInput`)
    /// if any name is no tag name.
    pub fn set_tags(&mut self, task: &str, names: Vec<String>) -> Result<Vec<String>, ClientError> {
        let r = self.ws.set_tags(parse_task_id(task)?, &names)?;
        self.saved(r)
    }

    /// The sidebar's tags: those on open tasks in lists that aren't
    /// archived, by name ignoring case, each with its count.
    pub fn tags(&self) -> Vec<TagItem> {
        self.ws
            .snapshot()
            .tags()
            .into_iter()
            .map(|t| TagItem {
                name: t.name,
                open_tasks: u32::try_from(t.open).unwrap_or(u32::MAX),
            })
            .collect()
    }

    /// A tag's view: the open tasks with tag `name` (in any case) from all
    /// my lists that aren't archived, sub-tasks too, in list order and
    /// then as each list shows them. Empty for a tag no open task has.
    pub fn tag_tasks(&self, name: &str) -> Vec<TaskItem> {
        let snap = self.ws.snapshot();
        snap.tag_view(name)
            .into_iter()
            .filter_map(|id| snap.task(id))
            .map(|t| task_item(&snap, t))
            .collect()
    }

    /// What the tag picker offers for `query` on `task`: my tags (on any
    /// task I can see) that `task` doesn't have, whose name holds the
    /// query ignoring case and accents. Names that start with it come
    /// first, then the others, each by name; at most
    /// [`MAX_TAG_SUGGESTIONS`]. An empty query gives all of them.
    pub fn tag_suggestions(&self, task: &str, query: &str) -> Result<Vec<String>, ClientError> {
        let snap = self.ws.snapshot();
        let t = snap
            .task(parse_task_id(task)?)
            .ok_or(ClientError::UnknownTask)?;
        let query = fold(query.trim().trim_start_matches('#').trim());
        let mut hits: Vec<(bool, String, String)> = snap
            .all_tags()
            .into_iter()
            .filter(|name| !t.has_tag(name))
            .filter_map(|name| {
                let folded = fold(&name);
                let at = folded.find(&query)?;
                Some((at != 0, tag_key(&name), name))
            })
            .collect();
        hits.sort();
        Ok(hits
            .into_iter()
            .take(MAX_TAG_SUGGESTIONS)
            .map(|(_, _, name)| name)
            .collect())
    }
}
