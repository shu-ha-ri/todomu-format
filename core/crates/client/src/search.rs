//! Search everything on the device (docs/adr/0049): tasks, documents,
//! lists and vaults, by their titles, tags, notes, comments, file names
//! and the text read from files. One index, in the core's memory, so every
//! app finds the same things in the same order.
//!
//! The index is never stored or sent, and nothing here logs a query, a
//! snippet or anything indexed.

mod index;

use crate::records::{DocumentItem, ListItem, TaskItem, VaultItem};
use crate::{Client, Env};
pub(crate) use index::Index;
use index::{Found, Item, Key, QueryWord};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::HashMap;
use todomu_model::{ListKind, Snapshot, Task};

/// What a search can find.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify))]
pub enum SearchKind {
    /// A task or sub-task.
    Task,
    /// A document in a vault.
    Document,
    /// A list of tasks.
    List,
    /// A vault of documents.
    Vault,
}

/// Where a search matched, best first: a match in a title ranks above one
/// in a file's text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify))]
pub enum SearchField {
    /// A task's or document's title, a list's or vault's name.
    Title,
    /// A task's or document's tags.
    Tags,
    /// A task's or document's notes.
    Notes,
    /// A task's comments.
    Comments,
    /// The names of a task's or document's files.
    FileNames,
    /// The text read from a document's files (docs/adr/0048).
    FileText,
}

/// A stretch of a snippet to highlight, in UTF-16 code units.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
pub struct SearchRange {
    /// Where it starts.
    pub start: u32,
    /// Where it ends, not included.
    pub end: u32,
}

/// One thing a search found. Exactly one of `task`, `document`, `list` and
/// `vault` is set, as `kind` says.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct SearchHit {
    /// What it is: which of the four below is set.
    pub kind: SearchKind,
    /// The task, for `Task`.
    pub task: Option<TaskItem>,
    /// The document, for `Document`.
    pub document: Option<DocumentItem>,
    /// The list, for `List`.
    pub list: Option<ListItem>,
    /// The vault, for `Vault`.
    pub vault: Option<VaultItem>,
    /// The best field it matched in.
    pub field: SearchField,
    /// When that isn't the title: the line around the first match, at most
    /// [`SNIPPET_MAX`] characters, "…" where it was cut.
    pub snippet: Option<String>,
    /// The words in `snippet` that match the query.
    pub highlights: Vec<SearchRange>,
}

/// The longest snippet, in characters (an ellipsis on each side included).
pub const SNIPPET_MAX: usize = 160;

/// How a hit is ordered after its grade and field (docs/adr/0049).
struct Ranked<'a> {
    found: Found,
    kind: SearchKind,
    closed: bool,
    /// Its place in the order the apps already use, for tasks, lists and
    /// vaults; documents go by the Vault's order instead.
    place: usize,
    task: Option<&'a Task>,
    document: Option<DocumentItem>,
}

impl<E: Env> Client<E> {
    /// What matches `query`, best first (docs/adr/0049): every word of it
    /// must match a word of the same task, document, list or vault, in
    /// any of its fields; by the word itself, its start, another form of
    /// it in German or English, inside a longer word, or with a typo.
    /// `kinds` limits what is searched (empty: everything); `limit` caps the
    /// hits (0: no cap). Empty for a query with no words.
    pub fn search(&mut self, query: &str, kinds: &[SearchKind], limit: u32) -> Vec<SearchHit> {
        let words = self.search.query(query);
        if words.is_empty() {
            return Vec::new();
        }
        let snap = self.ws.snapshot();
        let inbox = self.ws.inbox_id();
        self.search.update(items(&snap, inbox));
        let today = self.today_date();
        let wanted = |k: SearchKind| kinds.is_empty() || kinds.contains(&k);

        // Where each task, list and vault stands in the apps' order.
        let lists = self.ordered_lists(&snap);
        let mut task_place: HashMap<_, (usize, bool)> = HashMap::new();
        if wanted(SearchKind::Task) {
            for list in &lists {
                let mut tops: Vec<&Task> = snap
                    .tasks
                    .iter()
                    .filter(|t| t.list_id == list.id && !t.is_subtask())
                    .collect();
                tops.sort_by(|a, b| todomu_model::sibling_order(a, b));
                for t in tops {
                    for row in std::iter::once(t).chain(snap.subtasks(t.id)) {
                        let closed = !(t.is_open() && row.is_open());
                        task_place.insert(row.id, (task_place.len(), closed));
                    }
                }
            }
        }
        let list_place: HashMap<_, usize> =
            lists.iter().enumerate().map(|(i, l)| (l.id, i)).collect();
        let mut vaults: Vec<&todomu_model::List> = snap
            .lists
            .iter()
            .filter(|l| l.kind == ListKind::Vault)
            .collect();
        vaults.sort_by(|a, b| todomu_model::list_order(a, b));
        let vault_place: HashMap<_, usize> =
            vaults.iter().enumerate().map(|(i, l)| (l.id, i)).collect();

        let mut ranked: Vec<Ranked> = self
            .search
            .find(&words)
            .into_iter()
            .filter_map(|found| {
                let r = match found.key {
                    Key::Task(id) => {
                        let &(place, closed) = task_place.get(&id)?;
                        Ranked {
                            task: snap.task(id),
                            kind: SearchKind::Task,
                            closed,
                            place,
                            document: None,
                            found,
                        }
                    }
                    Key::Document(id) => {
                        if !wanted(SearchKind::Document) {
                            return None;
                        }
                        let d = snap.document(id)?;
                        Ranked {
                            document: Some(crate::documents::item(
                                &snap,
                                d,
                                today,
                                self.ws.can_edit(d.list_id),
                            )),
                            kind: SearchKind::Document,
                            closed: false,
                            place: 0,
                            task: None,
                            found,
                        }
                    }
                    Key::List(id) => {
                        let l = snap.list(id)?;
                        let (kind, place) = match l.kind {
                            ListKind::Tasks => (SearchKind::List, *list_place.get(&id)?),
                            _ => (SearchKind::Vault, *vault_place.get(&id)?),
                        };
                        if !wanted(kind) {
                            return None;
                        }
                        Ranked {
                            kind,
                            closed: l.archived,
                            place,
                            task: None,
                            document: None,
                            found,
                        }
                    }
                };
                Some(r)
            })
            .collect();
        ranked.sort_by(order);
        if limit > 0 {
            ranked.truncate(limit as usize);
        }

        let has = |k: SearchKind| ranked.iter().any(|r| r.kind == k);
        let all_lists = if has(SearchKind::List) {
            self.lists()
        } else {
            Vec::new()
        };
        let all_vaults = if has(SearchKind::Vault) {
            self.vaults()
        } else {
            Vec::new()
        };
        ranked
            .into_iter()
            .map(|r| {
                let (snippet, highlights) = match r.found.field {
                    SearchField::Title => (None, Vec::new()),
                    field => {
                        let texts = field_texts(&snap, r.found.key, field);
                        snippet(&self.search, &words, &texts)
                    }
                };
                let list_id = match r.found.key {
                    Key::List(id) => Some(id.to_string()),
                    _ => None,
                };
                SearchHit {
                    kind: r.kind,
                    task: r.task.map(|t| crate::task_item(&snap, t)),
                    document: r.document,
                    list: (r.kind == SearchKind::List)
                        .then(|| {
                            all_lists
                                .iter()
                                .find(|l| Some(&l.id) == list_id.as_ref())
                                .cloned()
                        })
                        .flatten(),
                    vault: (r.kind == SearchKind::Vault)
                        .then(|| {
                            all_vaults
                                .iter()
                                .find(|v| Some(&v.id) == list_id.as_ref())
                                .cloned()
                        })
                        .flatten(),
                    field: r.found.field,
                    snippet,
                    highlights,
                }
            })
            .collect()
    }
}

/// Grade, then field, then open before closed, then the kinds in the
/// search screen's order, then each kind's own order.
fn order(a: &Ranked, b: &Ranked) -> Ordering {
    a.found
        .grade
        .cmp(&b.found.grade)
        .then(a.found.field.cmp(&b.found.field))
        .then(a.closed.cmp(&b.closed))
        .then(a.kind.cmp(&b.kind))
        .then_with(|| match (&a.document, &b.document) {
            (Some(x), Some(y)) => crate::documents::by_next_date(x, y),
            _ => a.place.cmp(&b.place),
        })
}

/// Everything the index holds, as the snapshot has it.
fn items(snap: &Snapshot, inbox: Option<todomu_model::ListId>) -> impl Iterator<Item = Item<'_>> {
    let tasks = snap.tasks.iter().map(|t| {
        let mut fields = vec![(SearchField::Title, t.title.as_str())];
        fields.extend(t.tags.iter().map(|g| (SearchField::Tags, g.name.as_str())));
        fields.extend(t.notes.iter().map(|n| (SearchField::Notes, n.as_str())));
        fields.extend(
            t.comments
                .iter()
                .map(|c| (SearchField::Comments, c.text.as_str())),
        );
        fields.extend(
            t.attachments
                .iter()
                .map(|a| (SearchField::FileNames, a.name.as_str())),
        );
        Item {
            key: Key::Task(t.id),
            fields,
        }
    });
    let documents = snap.documents.iter().map(|d| {
        let mut fields = vec![(SearchField::Title, d.title.as_str())];
        fields.extend(d.tags.iter().map(|g| (SearchField::Tags, g.name.as_str())));
        fields.extend(d.notes.iter().map(|n| (SearchField::Notes, n.as_str())));
        fields.extend(
            d.attachments
                .iter()
                .map(|a| (SearchField::FileNames, a.name.as_str())),
        );
        fields.extend(
            d.texts
                .values()
                .map(|t| (SearchField::FileText, t.as_str())),
        );
        Item {
            key: Key::Document(d.id),
            fields,
        }
    });
    let lists = snap.lists.iter().map(move |l| Item {
        key: Key::List(l.id),
        fields: vec![(
            SearchField::Title,
            if Some(l.id) == inbox {
                crate::INBOX_LABEL
            } else {
                l.name.as_str()
            },
        )],
    });
    tasks.chain(documents).chain(lists)
}

/// The texts of one field of an item, in the order it shows them.
fn field_texts(snap: &Snapshot, key: Key, field: SearchField) -> Vec<String> {
    match key {
        Key::Task(id) => {
            let Some(t) = snap.task(id) else {
                return Vec::new();
            };
            match field {
                SearchField::Tags => vec![tag_line(t.tags.iter().map(|g| g.name.as_str()))],
                SearchField::Notes => t.notes.iter().cloned().collect(),
                SearchField::Comments => t.comments.iter().map(|c| c.text.clone()).collect(),
                SearchField::FileNames => t.attachments.iter().map(|a| a.name.clone()).collect(),
                _ => Vec::new(),
            }
        }
        Key::Document(id) => {
            let Some(d) = snap.document(id) else {
                return Vec::new();
            };
            match field {
                SearchField::Tags => vec![tag_line(d.tags.iter().map(|g| g.name.as_str()))],
                SearchField::Notes => d.notes.iter().cloned().collect(),
                SearchField::FileNames => d.attachments.iter().map(|a| a.name.clone()).collect(),
                SearchField::FileText => d
                    .attachments
                    .iter()
                    .filter_map(|a| d.texts.get(&a.id).cloned())
                    .collect(),
                _ => Vec::new(),
            }
        }
        Key::List(_) => Vec::new(),
    }
}

fn tag_line<'a>(names: impl Iterator<Item = &'a str>) -> String {
    let mut names: Vec<&str> = names.collect();
    names.sort_by_key(|n| todomu_model::tag_key(n));
    names.join(", ")
}

/// The line around the first match in the first of `texts` that has one,
/// with the matching words as UTF-16 ranges.
fn snippet(
    index: &Index,
    words: &[QueryWord],
    texts: &[String],
) -> (Option<String>, Vec<SearchRange>) {
    for text in texts {
        let Some((start, end)) = index::words(text)
            .find(|(_, _, w)| index.matches(words, w))
            .map(|(s, e, _)| (s, e))
        else {
            continue;
        };
        let line_start = text[..start].rfind('\n').map_or(0, |i| i + 1);
        let line_end = text[end..].find('\n').map_or(text.len(), |i| end + i);
        let shown = cut(&text[line_start..line_end], start - line_start);
        let highlights = index::words(&shown)
            .filter(|(_, _, w)| index.matches(words, w))
            .map(|(s, e, _)| SearchRange {
                start: utf16_len(&shown[..s]),
                end: utf16_len(&shown[..e]),
            })
            .collect();
        return (Some(shown), highlights);
    }
    (None, Vec::new())
}

/// `line`, trimmed and cut to [`SNIPPET_MAX`] characters around the match
/// at byte `at`, at spaces where it can be.
fn cut(line: &str, at: usize) -> String {
    let chars: Vec<(usize, char)> = line.char_indices().collect();
    let at = chars.iter().position(|(i, _)| *i >= at).unwrap_or(0);
    let room = SNIPPET_MAX - 2;
    if chars.len() <= SNIPPET_MAX {
        return line.trim().to_string();
    }
    // A third of the room before the match, the rest after it.
    let mut from = at.saturating_sub(room / 3);
    let mut to = (from + room).min(chars.len());
    from = to.saturating_sub(room).min(from);
    if from > 0 {
        if let Some(sp) = chars[from..at].iter().position(|(_, c)| c.is_whitespace()) {
            from += sp + 1;
        }
    }
    if to < chars.len() {
        if let Some(sp) = chars[at..to].iter().rposition(|(_, c)| c.is_whitespace()) {
            to = at + sp;
        }
    }
    let byte = |i: usize| chars.get(i).map_or(line.len(), |(b, _)| *b);
    let mut out = String::new();
    if from > 0 {
        out.push('…');
    }
    out.push_str(line[byte(from)..byte(to)].trim());
    if to < chars.len() {
        out.push('…');
    }
    out
}

fn utf16_len(s: &str) -> u32 {
    s.encode_utf16().count() as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_line_is_cut_around_the_match_at_spaces() {
        let line = format!("{} Frist {}", "vorher ".repeat(40), "danach ".repeat(40));
        let at = line.find("Frist").unwrap();
        let s = cut(&line, at);
        assert!(s.starts_with('…') && s.ends_with('…'), "{s}");
        assert!(s.chars().count() <= SNIPPET_MAX, "{}", s.chars().count());
        assert!(s.contains("Frist"));
        assert!(
            !s.contains("vorh…") && !s.starts_with("…orher"),
            "cut at spaces: {s}"
        );
    }

    #[test]
    fn a_short_line_is_shown_whole() {
        assert_eq!(cut("  Bitte zahlen  ", 2), "Bitte zahlen");
    }

    #[test]
    fn the_snippet_is_the_matching_line_with_its_words_marked() {
        let ix = Index::default();
        let q = ix.query("frist");
        let texts =
            vec!["Sehr geehrte Frau Muster,\nIhre Frist endet am 15.12.\nGrüße".to_string()];
        let (s, h) = snippet(&ix, &q, &texts);
        assert_eq!(s.as_deref(), Some("Ihre Frist endet am 15.12."));
        assert_eq!(h, vec![SearchRange { start: 5, end: 10 }]);
    }

    #[test]
    fn highlights_count_utf16_units() {
        let ix = Index::default();
        let q = ix.query("zahlen");
        let texts = vec!["😀 bitte zahlen".to_string()];
        let (_, h) = snippet(&ix, &q, &texts);
        assert_eq!(h, vec![SearchRange { start: 9, end: 15 }]);
    }
}
