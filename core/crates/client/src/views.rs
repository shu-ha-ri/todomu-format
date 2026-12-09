//! Saved views (docs/adr/0051): which tasks, in what order, grouped how,
//! saved in my personal list so every device and app of mine shows the
//! same ones, under the built-in views. Every app calls these, so every
//! app shows the same tasks in the same order. Nothing here logs a view's
//! name, its tags or the tasks it shows.

use crate::text::*;
use crate::{
    Client, ClientError, Env, TaskItem, ViewDates, ViewDefinition, ViewGroup, ViewItem,
    ViewSection, ViewSectionKind, ViewSort, ViewState, shown_name, task_item,
};
use chrono::NaiveDate;
use std::collections::{BTreeMap, BTreeSet};
use todomu_model::{
    ListId, SavedView, Snapshot, ViewDatesRule, ViewGroupRule, ViewMatch, ViewSortRule,
    ViewStateRule, list_order, tag_key, tag_name, view_name,
};

impl<E: Env> Client<E> {
    /// My saved views in sidebar order, each with how many tasks it shows.
    pub fn views(&mut self) -> Vec<ViewItem> {
        let (now, tz) = (self.now(), self.tz);
        let snap = self.ws.snapshot();
        self.ws
            .views()
            .into_iter()
            .map(|(id, v)| ViewItem {
                id: id.to_string(),
                count: u32::try_from(snap.saved_view(&v, now, tz, &self.settings).len())
                    .unwrap_or(u32::MAX),
                name: v.name,
            })
            .collect()
    }

    /// A view's definition, for the editor. A choice a newer app made that
    /// this app doesn't know reads as the default.
    pub fn view(&self, id: &str) -> Result<ViewDefinition, ClientError> {
        let v = self.ws.view(parse_view_id(id)?)?;
        Ok(ViewDefinition {
            lists: v.lists.iter().map(ToString::to_string).collect(),
            tags: v.tags.clone(),
            dates: dates(v.dates_rule()),
            flagged_only: v.flagged_only,
            state: state(v.state_rule()),
            sort: sort(v.sort_rule()),
            group: group(v.group_rule()),
            name: v.name,
        })
    }

    /// Saves a new view, after my others; returns its id. `InvalidInput`
    /// for a name that isn't 1–50 characters once trimmed, a malformed
    /// list id or tag, or a 101st view; `NeedsNewerApps` while a device
    /// of mine runs an app that can't read views.
    pub fn create_view(&mut self, def: ViewDefinition) -> Result<String, ClientError> {
        let (name, lists, tags) = parts(&def, &[])?;
        let view = SavedView {
            name,
            sort_key: todomu_model::FractionalIndex::first(),
            lists,
            tags,
            dates: dates_rule(def.dates).number(),
            flagged_only: def.flagged_only,
            state: state_rule(def.state).number(),
            sort: sort_rule(def.sort).number(),
            group: group_rule(def.group).number(),
            extensions: BTreeMap::new(),
        };
        let id = self.ws.create_view(view)?;
        self.saved(id.to_string())
    }

    /// Changes a view to `def`. Its place in the sidebar stays, and so
    /// does everything a newer app wrote: its options, and a choice this
    /// app doesn't know while `def` has the default it read as.
    pub fn update_view(&mut self, id: &str, def: ViewDefinition) -> Result<(), ClientError> {
        let id = parse_view_id(id)?;
        let old = self.ws.view(id)?;
        let (name, lists, tags) = parts(&def, &old.tags)?;
        let view = SavedView {
            name,
            lists,
            tags,
            dates: kept(
                old.dates,
                ViewDatesRule::from_number(old.dates).is_some(),
                dates_rule(def.dates).number(),
            ),
            flagged_only: def.flagged_only,
            state: kept(
                old.state,
                ViewStateRule::from_number(old.state).is_some(),
                state_rule(def.state).number(),
            ),
            sort: kept(
                old.sort,
                ViewSortRule::from_number(old.sort).is_some(),
                sort_rule(def.sort).number(),
            ),
            group: kept(
                old.group,
                ViewGroupRule::from_number(old.group).is_some(),
                group_rule(def.group).number(),
            ),
            sort_key: old.sort_key,
            extensions: old.extensions,
        };
        self.ws.update_view(id, view)?;
        self.save()
    }

    /// Deletes a view on all my devices.
    pub fn delete_view(&mut self, id: &str) -> Result<(), ClientError> {
        self.ws.delete_view(parse_view_id(id)?)?;
        self.save()
    }

    /// Moves a view before view `before` in the sidebar, or (`None`) after
    /// all the others.
    pub fn move_view(&mut self, id: &str, before: Option<String>) -> Result<(), ClientError> {
        let before = before.as_deref().map(parse_view_id).transpose()?;
        self.ws.move_view(parse_view_id(id)?, before)?;
        self.save()
    }

    /// The tasks a view shows (docs/adr/0051), sorted and in sections:
    /// one `All` section when it doesn't group (even when empty); a
    /// section per list with tasks, in the lists' order; or `Overdue`,
    /// each `Day` and `NoDate`, those with tasks (closed tasks by the day
    /// they were closed). Today and overdue mean what they mean in Today,
    /// on this device's clock and zone.
    pub fn view_tasks(&mut self, id: &str) -> Result<Vec<ViewSection>, ClientError> {
        let v = self.ws.view(parse_view_id(id)?)?;
        let (now, tz) = (self.now(), self.tz);
        let today = now.with_timezone(&tz).date_naive();
        let snap = self.ws.snapshot();
        let mut found = snap.saved_view(&v, now, tz, &self.settings);
        match v.sort_rule() {
            ViewSortRule::ListOrder => {}
            ViewSortRule::Date => found.sort_by_key(|m| (m.date.is_none(), m.date)),
            ViewSortRule::Deadline => found.sort_by_key(|m| (m.deadline.is_none(), m.deadline)),
            ViewSortRule::Title => found.sort_by_cached_key(|m| {
                snap.task(m.task)
                    .map(|t| fold(&t.title))
                    .unwrap_or_default()
            }),
        }
        let item = |m: &ViewMatch| snap.task(m.task).map(|t| task_item(&snap, t));
        let section =
            |kind, list: Option<String>, title: String, date: Option<NaiveDate>| ViewSection {
                kind,
                list,
                title,
                date: date.map(date_text),
                tasks: Vec::new(),
            };
        Ok(match v.group_rule() {
            ViewGroupRule::None => {
                let mut all = section(ViewSectionKind::All, None, String::new(), None);
                all.tasks = found.iter().filter_map(item).collect();
                vec![all]
            }
            ViewGroupRule::List => {
                let inbox = self.ws.inbox_id();
                let mut by: BTreeMap<ListId, Vec<TaskItem>> = BTreeMap::new();
                for m in &found {
                    by.entry(m.list).or_default().extend(item(m));
                }
                ordered_lists(&snap)
                    .into_iter()
                    .filter_map(|l| {
                        let tasks = by.remove(&l.id).filter(|t| !t.is_empty())?;
                        let mut s = section(
                            ViewSectionKind::List,
                            Some(l.id.to_string()),
                            shown_name(l, inbox),
                            None,
                        );
                        s.tasks = tasks;
                        Some(s)
                    })
                    .collect()
            }
            ViewGroupRule::Date => {
                let closed = v.state_rule() == ViewStateRule::Closed;
                let mut by: BTreeMap<DateGroup, Vec<TaskItem>> = BTreeMap::new();
                for m in &found {
                    let day = if closed { m.closed } else { m.date };
                    let key = match day {
                        None => DateGroup::NoDate,
                        Some(d) if d < today && !closed => DateGroup::Overdue,
                        Some(d) => DateGroup::Day(d),
                    };
                    by.entry(key).or_default().extend(item(m));
                }
                by.into_iter()
                    .filter(|(_, tasks)| !tasks.is_empty())
                    .map(|(key, tasks)| {
                        let mut s = match key {
                            DateGroup::Overdue => {
                                section(ViewSectionKind::Overdue, None, String::new(), None)
                            }
                            DateGroup::Day(d) => {
                                section(ViewSectionKind::Day, None, String::new(), Some(d))
                            }
                            DateGroup::NoDate => {
                                section(ViewSectionKind::NoDate, None, String::new(), None)
                            }
                        };
                        s.tasks = tasks;
                        s
                    })
                    .collect()
            }
        })
    }
}

/// A date section, in the order they show.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum DateGroup {
    Overdue,
    Day(NaiveDate),
    NoDate,
}

/// The lists in the order views show them: a tag's view's.
fn ordered_lists(snap: &Snapshot) -> Vec<&todomu_model::List> {
    let mut lists: Vec<_> = snap.lists.iter().collect();
    lists.sort_by(|a, b| list_order(a, b));
    lists
}

/// A definition's name, list ids and tags as a view stores them: the name
/// trimmed, each list and tag once (tags as tags are named, matched
/// ignoring case), in the order given. A tag in `stored` (as another app
/// may have written it) stays as it is.
fn parts(
    def: &ViewDefinition,
    stored: &[String],
) -> Result<(String, Vec<ListId>, Vec<String>), ClientError> {
    let name = view_name(&def.name)
        .ok_or_else(|| ClientError::invalid("a view needs a name of 1 to 50 characters"))?;
    let mut lists = Vec::new();
    let mut seen = BTreeSet::new();
    for l in &def.lists {
        let id = parse_list_id(l)?;
        if seen.insert(id) {
            lists.push(id);
        }
    }
    let mut tags = Vec::new();
    let mut keys = BTreeSet::new();
    for t in &def.tags {
        let tag = match tag_name(t) {
            _ if stored.contains(t) => t.clone(),
            Some(tag) => tag,
            None => return Err(ClientError::invalid("a tag needs a short name")),
        };
        if keys.insert(tag_key(&tag)) {
            tags.push(tag);
        }
    }
    Ok((name, lists, tags))
}

/// The number to store: the one stored, if this app doesn't know it and
/// the app passed the default (0) it read as; otherwise the app's choice.
fn kept(old: u64, known: bool, new: u64) -> u64 {
    if !known && new == 0 { old } else { new }
}

macro_rules! choices {
    ($record:ident, $rule:ident, $to_rule:ident, $from_rule:ident: $($variant:ident),+) => {
        fn $to_rule(c: $record) -> $rule {
            match c {
                $($record::$variant => $rule::$variant),+
            }
        }

        fn $from_rule(r: $rule) -> $record {
            match r {
                $($rule::$variant => $record::$variant),+
            }
        }
    };
}

choices!(ViewDates, ViewDatesRule, dates_rule, dates: Any, Overdue, Today, Next7Days, Next30Days, NoDate);
choices!(ViewState, ViewStateRule, state_rule, state: Open, Closed, Both);
choices!(ViewSort, ViewSortRule, sort_rule, sort: ListOrder, Date, Deadline, Title);
choices!(ViewGroup, ViewGroupRule, group_rule, group: None, List, Date);

#[cfg(test)]
mod tests {
    use super::kept;

    #[test]
    fn a_number_a_newer_app_wrote_stays_while_the_app_passes_its_default() {
        // Unknown here, read as the default and passed back: kept.
        assert_eq!(kept(9, false, 0), 9);
        // The person picked something else: written.
        assert_eq!(kept(9, false, 2), 2);
        // Known numbers are simply replaced.
        assert_eq!(kept(2, true, 0), 0);
        assert_eq!(kept(0, true, 3), 3);
    }
}
