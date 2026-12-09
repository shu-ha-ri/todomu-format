//! Groups in the sidebar: my own arrangement of my lists (ADR 0015).
//!
//! Groups are personal. List members never see them, and they aren't part
//! of any list's history. They sync to my other devices through my
//! personal list (`ListField::Layout`, ADR 0017), and nobody else's.
//!
//! The layout names lists by id. Lists it doesn't name (new ones, or ones
//! I was added to) appear ungrouped after the others, in the default
//! order; lists that are gone are dropped. Archived lists keep their
//! place, so unarchiving one puts it back where it was.

use crate::{Client, ClientError, ListItem};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use todomu_sync::Env;

/// The name of the record (`app/sidebar`).
pub(crate) const RECORD: &str = "sidebar";

/// My lists for the sidebar: archived ones left out.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct SidebarLists {
    /// Lists in no group, in my order.
    pub lists: Vec<ListItem>,
    /// My groups, in my order. A group can be empty.
    pub groups: Vec<GroupItem>,
}

/// A group of lists in the sidebar.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct GroupItem {
    /// The group's id, a UUID.
    pub id: String,
    /// What I called it.
    pub name: String,
    /// Shown folded: only the group's name.
    pub collapsed: bool,
    /// Its lists, in my order; archived ones left out.
    pub lists: Vec<ListItem>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Layout {
    lists: Vec<String>,
    groups: Vec<Group>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Group {
    id: String,
    name: String,
    collapsed: bool,
    lists: Vec<String>,
}

/// The stored form. A later layout becomes a new variant.
#[derive(Serialize, Deserialize)]
enum Stored {
    V1(Layout),
}

impl Layout {
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, ClientError> {
        match postcard::from_bytes(bytes) {
            Ok(Stored::V1(l)) => Ok(l),
            Err(_) => Err(ClientError::Storage {
                reason: "the sidebar layout doesn't read (from a newer version?)".into(),
            }),
        }
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(&Stored::V1(self.clone())).expect("a layout always serializes")
    }

    /// The layout for these lists (all of them, in the default order):
    /// each named once, unknown ones dropped, missing ones added ungrouped.
    fn resolved(&self, known: &[String]) -> Self {
        let known_set: HashSet<&str> = known.iter().map(String::as_str).collect();
        let mut seen: HashSet<String> = HashSet::new();
        let mut keep = |ids: &[String]| -> Vec<String> {
            ids.iter()
                .filter(|id| known_set.contains(id.as_str()) && seen.insert((*id).clone()))
                .cloned()
                .collect()
        };
        let mut lists = keep(&self.lists);
        let groups = self
            .groups
            .iter()
            .map(|g| Group {
                lists: keep(&g.lists),
                ..g.clone()
            })
            .collect();
        lists.extend(known.iter().filter(|id| !seen.contains(*id)).cloned());
        Self { lists, groups }
    }

    fn group_mut(&mut self, id: &str) -> Result<&mut Group, ClientError> {
        self.groups
            .iter_mut()
            .find(|g| g.id == id)
            .ok_or_else(unknown_group)
    }

    fn container_mut(&mut self, group: Option<&str>) -> Result<&mut Vec<String>, ClientError> {
        match group {
            None => Ok(&mut self.lists),
            Some(g) => Ok(&mut self.group_mut(g)?.lists),
        }
    }
}

/// The ids of the lists a layout arranges: all but my Inbox, which is
/// always first.
fn arranged(all: &[ListItem]) -> Vec<String> {
    all.iter()
        .filter(|l| !l.inbox)
        .map(|l| l.id.clone())
        .collect()
}

fn unknown_group() -> ClientError {
    ClientError::invalid("unknown group")
}

fn group_name(name: &str) -> Result<String, ClientError> {
    let name = name.trim();
    if name.is_empty() {
        return Err(ClientError::invalid("a group needs a name"));
    }
    Ok(name.to_string())
}

/// Inserts `item` before `before` (at the end without one). `before` must
/// be in `items`.
fn insert_before(
    items: &mut Vec<String>,
    item: String,
    before: Option<&str>,
) -> Result<(), ClientError> {
    let at = match before {
        None => items.len(),
        Some(b) => items
            .iter()
            .position(|i| i == b)
            .ok_or_else(|| ClientError::invalid(format!("{b} isn't there")))?,
    };
    items.insert(at, item);
    Ok(())
}

// App shell, not the library's API: see the `todomu` crate's docs.
#[doc(hidden)]
impl<E: Env> Client<E> {
    /// My lists arranged for the sidebar, without archived ones. My Inbox
    /// is always the first list in no group (docs/adr/0027).
    pub fn sidebar(&self) -> SidebarLists {
        let all = self.lists();
        let layout = self.current_layout().resolved(&arranged(&all));
        let items = |ids: &[String]| -> Vec<ListItem> {
            ids.iter()
                .filter_map(|id| all.iter().find(|l| &l.id == id))
                .filter(|l| !l.archived)
                .cloned()
                .collect()
        };
        let mut lists: Vec<ListItem> = all.iter().filter(|l| l.inbox).cloned().collect();
        lists.extend(items(&layout.lists));
        SidebarLists {
            lists,
            groups: layout
                .groups
                .iter()
                .map(|g| GroupItem {
                    id: g.id.clone(),
                    name: g.name.clone(),
                    collapsed: g.collapsed,
                    lists: items(&g.lists),
                })
                .collect(),
        }
    }

    /// Adds an empty group after the others and returns its id.
    pub fn create_group(&mut self, name: &str) -> Result<String, ClientError> {
        let name = group_name(name)?;
        let mut b = [0u8; 16];
        self.ws.env_mut().fill_random(&mut b);
        let id = uuid::Builder::from_random_bytes(b).into_uuid().to_string();
        self.change_layout(|l| {
            l.groups.push(Group {
                id: id.clone(),
                name,
                collapsed: false,
                lists: Vec::new(),
            });
            Ok(())
        })?;
        Ok(id)
    }

    pub fn rename_group(&mut self, group: &str, name: &str) -> Result<(), ClientError> {
        let name = group_name(name)?;
        self.change_layout(|l| {
            l.group_mut(group)?.name = name;
            Ok(())
        })
    }

    pub fn set_group_collapsed(&mut self, group: &str, collapsed: bool) -> Result<(), ClientError> {
        self.change_layout(|l| {
            l.group_mut(group)?.collapsed = collapsed;
            Ok(())
        })
    }

    /// Removes the group. Its lists stay, ungrouped, after the others.
    pub fn delete_group(&mut self, group: &str) -> Result<(), ClientError> {
        self.change_layout(|l| {
            let i = l
                .groups
                .iter()
                .position(|g| g.id == group)
                .ok_or_else(unknown_group)?;
            let g = l.groups.remove(i);
            l.lists.extend(g.lists);
            Ok(())
        })
    }

    /// Moves the group before the group `before`, or to the end.
    pub fn move_group(&mut self, group: &str, before: Option<&str>) -> Result<(), ClientError> {
        if before == Some(group) {
            return Ok(());
        }
        self.change_layout(|l| {
            let i = l
                .groups
                .iter()
                .position(|g| g.id == group)
                .ok_or_else(unknown_group)?;
            let g = l.groups.remove(i);
            let at = match before {
                None => l.groups.len(),
                Some(b) => l
                    .groups
                    .iter()
                    .position(|g| g.id == b)
                    .ok_or_else(unknown_group)?,
            };
            l.groups.insert(at, g);
            Ok(())
        })
    }

    /// Moves the list into `group` (`None`: no group), before the list
    /// `before` there, or to the end. My Inbox stays first (`InboxFixed`);
    /// before it means first after it.
    pub fn move_list(
        &mut self,
        list: &str,
        group: Option<&str>,
        before: Option<&str>,
    ) -> Result<(), ClientError> {
        let all = self.lists();
        let Some(item) = all.iter().find(|l| l.id == list) else {
            return Err(ClientError::UnknownList);
        };
        if item.inbox {
            return Err(ClientError::InboxFixed);
        }
        if before == Some(list) {
            return Ok(());
        }
        let first = self.sidebar().lists.into_iter().find(|l| !l.inbox);
        let before = match before {
            Some(b) if all.iter().any(|l| l.id == b && l.inbox) => match &first {
                Some(f) if group.is_none() && f.id == list => return Ok(()),
                Some(f) if group.is_none() => Some(f.id.as_str()),
                _ => None,
            },
            b => b,
        };
        self.change_layout(|l| {
            l.lists.retain(|i| i != list);
            for g in &mut l.groups {
                g.lists.retain(|i| i != list);
            }
            insert_before(l.container_mut(group)?, list.to_string(), before)
        })
    }

    /// Applies `change` to the current layout and saves it. Nothing
    /// changes if `change` fails.
    fn change_layout(
        &mut self,
        change: impl FnOnce(&mut Layout) -> Result<(), ClientError>,
    ) -> Result<(), ClientError> {
        let mut layout = self.current_layout().resolved(&arranged(&self.lists()));
        change(&mut layout)?;
        // Shared with my other devices through the personal list
        // (docs/adr/0017); kept here too.
        if self.ws.user_id().is_some() {
            self.ws.set_layout(layout.encode())?;
        }
        self.layout = layout;
        self.save()
    }

    /// The layout my devices share, or this device's own before there is
    /// one (or if it's from a newer version).
    fn current_layout(&self) -> Layout {
        self.ws
            .layout()
            .and_then(|b| Layout::decode(&b).ok())
            .unwrap_or_else(|| self.layout.clone())
    }
}
