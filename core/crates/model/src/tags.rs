//! Tags (docs/adr/0038): names that cut across lists. A tag is mine over
//! all my lists: "errands" on a task in one list and "Errands" on a task
//! in another are one tag. Tags match ignoring case and are shown as first
//! written.

use crate::{ListId, Snapshot, Task, TaskId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use todomu_hlc::Hlc;

/// The longest tag name, in characters.
pub const MAX_TAG_CHARS: usize = 50;

/// One tag on a task.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Tag {
    /// As shown: the spelling of the oldest write of this tag still
    /// standing anywhere in the snapshot ([`Snapshot::spell_tags`]).
    pub name: String,
    /// The write that put it on this task.
    pub at: Hlc,
}

/// `name` as a tag is stored: leading `#`s and white space dropped until
/// neither leads (`# #x` is `x`), the ends trimmed and every run of white
/// space made one space. `None` if nothing is left, it is longer than
/// [`MAX_TAG_CHARS`] or it holds a control character.
pub fn tag_name(name: &str) -> Option<String> {
    let name = name.trim_start_matches(|c: char| c == '#' || c.is_whitespace());
    let out = name.split_whitespace().collect::<Vec<_>>().join(" ");
    let ok = !out.is_empty()
        && out.chars().count() <= MAX_TAG_CHARS
        && !out.chars().any(char::is_control);
    ok.then_some(out)
}

/// What tags match by: the name in lower case.
pub fn tag_key(name: &str) -> String {
    name.to_lowercase()
}

/// A tag as the sidebar lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagCount {
    /// The tag's name, as shown.
    pub name: String,
    /// Open tasks with the tag in lists that aren't archived: what the
    /// tag's view shows.
    pub open: usize,
}

impl Task {
    /// Whether the task has the tag named `name`, in any case.
    pub fn has_tag(&self, name: &str) -> bool {
        let key = tag_key(name);
        self.tags.iter().any(|t| tag_key(&t.name) == key)
    }
}

impl Snapshot {
    /// Spells every tag as its oldest write still standing, so a tag looks
    /// the same on every task and in every list. Ties (one device's two
    /// writes in one op) go to the smaller spelling.
    pub fn spell_tags(&mut self) {
        let mut first: BTreeMap<String, (Hlc, String)> = BTreeMap::new();
        for tag in self.tasks.iter().flat_map(|t| &t.tags) {
            let key = tag_key(&tag.name);
            let mine = (tag.at, tag.name.clone());
            match first.get_mut(&key) {
                Some(old) if mine < *old => *old = mine,
                Some(_) => {}
                None => {
                    first.insert(key, mine);
                }
            }
        }
        for t in &mut self.tasks {
            for tag in &mut t.tags {
                if let Some((_, name)) = first.get(&tag_key(&tag.name)) {
                    tag.name.clone_from(name);
                }
            }
        }
    }

    /// Every tag on a task I can see, open or not and archived lists too,
    /// by name ignoring case: what the tag picker offers.
    pub fn all_tags(&self) -> Vec<String> {
        let mut out: BTreeMap<String, String> = BTreeMap::new();
        for tag in self.tasks.iter().flat_map(|t| &t.tags) {
            out.entry(tag_key(&tag.name))
                .or_insert_with(|| tag.name.clone());
        }
        out.into_values().collect()
    }

    /// The tags on open tasks in lists that aren't archived, by name
    /// ignoring case, each with how many such tasks have it: the sidebar's
    /// tags.
    pub fn tags(&self) -> Vec<TagCount> {
        let mut out: BTreeMap<String, TagCount> = BTreeMap::new();
        for tag in self.active().flat_map(|t| &t.tags) {
            out.entry(tag_key(&tag.name))
                .or_insert_with(|| TagCount {
                    name: tag.name.clone(),
                    open: 0,
                })
                .open += 1;
        }
        out.into_values().collect()
    }

    /// A tag's view: the open tasks with tag `name` (in any case) from
    /// every list that isn't archived, sub-tasks too. In list order, then
    /// as each list shows them: a sub-task right after its parent's place.
    pub fn tag_view(&self, name: &str) -> Vec<TaskId> {
        let ranks = self.list_ranks();
        let rank = |l: ListId| ranks.get(&l).copied().unwrap_or(usize::MAX);
        let mut out: Vec<_> = self
            .active()
            .filter(|t| t.has_tag(name))
            .map(|t| (rank(t.list_id), self.place(t), t.id))
            .collect();
        out.sort();
        out.into_iter().map(|(_, _, id)| id).collect()
    }
}
