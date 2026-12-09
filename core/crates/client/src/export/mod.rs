//! Exporting my lists (docs/adr/0050): Todomu's own file (JSON, everything)
//! or .ics (VTODO, for other apps), written on the device. Nothing goes
//! through the relay. Nothing here logs what it writes.

mod ics;
mod json;
mod zip;

pub use json::{IMPORTED_QUICK_LIST, todomu_file_import};

use crate::text::{date_text, parse_list_id, when_text};
use crate::{Client, ClientError, Env};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use todomu_model::{ListKind, ReminderBase, Snapshot, Task, TaskState};

/// What to write.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify))]
pub enum ExportFormat {
    /// Todomu's own file: JSON with everything, which the import reads back.
    TodomuFile,
    /// iCalendar VTODOs, for other apps: one `.ics` per list, a zip of
    /// them for more than one.
    Ics,
}

/// What an export leaves out, for the line after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify))]
pub enum ExportReason {
    /// Files on tasks and documents: only their names are in the export.
    Files,
    /// Comments (.ics holds none).
    Comments,
    /// Repeats that count from completion, written as a fixed schedule
    /// (.ics has no such rule).
    RepeatFromCompletion,
    /// Vaults and their documents (.ics holds tasks only).
    Vaults,
}

/// What an export left out for one reason, and how much.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
pub struct ExportLeftOut {
    /// What was left out, and why.
    pub reason: ExportReason,
    /// How many: files, comments, tasks or vaults.
    pub count: u32,
}

/// A written export, for the app to save where the person chooses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ExportFile {
    /// A file name to suggest: "Todomu export 2026-12-05.json", "Home.ics".
    pub name: String,
    /// `application/json`, `text/calendar` or `application/zip`.
    pub media_type: String,
    /// The file's contents.
    pub bytes: Vec<u8>,
    /// Empty when nothing was left out.
    pub left_out: Vec<ExportLeftOut>,
}

/// Counts what was left out, by reason.
#[derive(Default)]
struct LeftOut(std::collections::BTreeMap<ExportReason, u32>);

impl LeftOut {
    fn add(&mut self, reason: ExportReason, n: usize) {
        if n > 0 {
            *self.0.entry(reason).or_default() += u32::try_from(n).unwrap_or(u32::MAX);
        }
    }

    fn list(self) -> Vec<ExportLeftOut> {
        self.0
            .into_iter()
            .map(|(reason, count)| ExportLeftOut { reason, count })
            .collect()
    }
}

fn rfc3339(wall_ms: u64) -> String {
    i64::try_from(wall_ms)
        .ok()
        .and_then(DateTime::from_timestamp_millis)
        .map(|t| t.to_rfc3339_opts(SecondsFormat::Secs, true))
        .unwrap_or_default()
}

/// A file name without characters file systems refuse.
fn file_name(name: &str) -> String {
    let clean: String = name
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '-',
            c if c.is_control() => '-',
            c => c,
        })
        .collect();
    match clean.trim().trim_start_matches('.') {
        "" => "List".to_string(),
        n => n.chars().take(100).collect(),
    }
}

/// A list's tasks in the list's order, each sub-task right after its task.
fn ordered_tasks(snap: &Snapshot, list: todomu_model::ListId) -> Vec<&Task> {
    let mut tops: Vec<&Task> = snap
        .tasks
        .iter()
        .filter(|t| t.list_id == list && !t.is_subtask())
        .collect();
    tops.sort_by(|a, b| todomu_model::sibling_order(a, b));
    let mut out = Vec::new();
    for t in tops {
        out.push(t);
        out.extend(snap.subtasks(t.id));
    }
    out
}

impl<E: Env> Client<E> {
    /// Writes `lists` (ids; empty: every list) as `format` (docs/adr/0050).
    /// For .ics, vaults are left out (and counted); the Todomu file holds
    /// them with their documents. `InvalidInput` for an id I don't have.
    pub fn export(
        &mut self,
        lists: &[String],
        format: ExportFormat,
    ) -> Result<ExportFile, ClientError> {
        let snap = self.ws.snapshot();
        let inbox = self.ws.inbox_id();
        let now = self.now();
        let today = date_text(self.today_date());
        let mut vaults: Vec<&todomu_model::List> = snap
            .lists
            .iter()
            .filter(|l| l.kind == ListKind::Vault)
            .collect();
        vaults.sort_by(|a, b| todomu_model::list_order(a, b));
        let mut all: Vec<&todomu_model::List> = self.ordered_lists(&snap);
        all.extend(vaults);
        let chosen: Vec<&todomu_model::List> = if lists.is_empty() {
            all
        } else {
            let wanted: BTreeSet<todomu_model::ListId> = lists
                .iter()
                .map(|l| parse_list_id(l))
                .collect::<Result<_, _>>()?;
            if let Some(missing) = wanted.iter().find(|id| !all.iter().any(|l| l.id == **id)) {
                return Err(ClientError::invalid(format!("no such list: {missing}")));
            }
            all.into_iter().filter(|l| wanted.contains(&l.id)).collect()
        };
        let mut left_out = LeftOut::default();
        let shown_name = |l: &todomu_model::List| crate::shown_name(l, inbox);

        match format {
            ExportFormat::TodomuFile => {
                let mut out = json::File {
                    format: json::FORMAT.into(),
                    version: json::VERSION,
                    about: json::ABOUT.into(),
                    exported_at: now.to_rfc3339_opts(SecondsFormat::Secs, true),
                    core: crate::core_version(),
                    lists: Vec::new(),
                };
                for l in &chosen {
                    let vault = l.kind == ListKind::Vault;
                    let mut list = json::List {
                        id: l.id.to_string(),
                        name: shown_name(l),
                        kind: if vault {
                            json::ListKind::Vault
                        } else {
                            json::ListKind::Tasks
                        },
                        icon: l.appearance.icon.clone(),
                        color: l.appearance.color.clone(),
                        archived: l.archived,
                        quick_list: Some(l.id) == inbox,
                        tasks: Vec::new(),
                        documents: Vec::new(),
                    };
                    if vault {
                        let mut docs: Vec<&todomu_model::Document> = snap
                            .documents
                            .iter()
                            .filter(|d| d.list_id == l.id)
                            .collect();
                        docs.sort_by(|a, b| a.sort_key.cmp(&b.sort_key).then(a.id.cmp(&b.id)));
                        for d in docs {
                            left_out.add(ExportReason::Files, d.attachments.len());
                            list.documents.push(json::Document {
                                id: d.id.to_string(),
                                title: d.title.clone(),
                                kind: crate::documents::kind(d.kind),
                                notes: d.notes.clone(),
                                valid_until: d.dates.valid_until.map(date_text),
                                renews_on: d.dates.renews_on.map(date_text),
                                cancel_by: d.dates.cancel_by.map(date_text),
                                tags: d.tags.iter().map(|g| g.name.clone()).collect(),
                                tasks: d.links.iter().map(|t| t.to_string()).collect(),
                                files: d
                                    .attachments
                                    .iter()
                                    .map(|a| json::FileInfo {
                                        name: a.name.clone(),
                                        media_type: a.media_type.clone(),
                                        size: a.size,
                                        text: d.texts.get(&a.id).cloned(),
                                    })
                                    .collect(),
                            });
                        }
                    } else {
                        for t in ordered_tasks(&snap, l.id) {
                            left_out.add(ExportReason::Files, t.attachments.len());
                            let task = self.json_task(t)?;
                            list.tasks.push(task);
                        }
                    }
                    out.lists.push(list);
                }
                let bytes = serde_json::to_vec_pretty(&out)
                    .map_err(|e| ClientError::invalid(format!("export: {e}")))?;
                Ok(ExportFile {
                    name: format!("Todomu export {today}.json"),
                    media_type: "application/json".into(),
                    bytes,
                    left_out: left_out.list(),
                })
            }
            ExportFormat::Ics => {
                let all_day_at = self.reminder_settings().all_day_at;
                let mut files: Vec<(String, Vec<u8>)> = Vec::new();
                for l in &chosen {
                    if l.kind == ListKind::Vault {
                        left_out.add(ExportReason::Vaults, 1);
                        continue;
                    }
                    let name = shown_name(l);
                    let mut cal = ics::Calendar::new(&name, now, all_day_at);
                    for t in ordered_tasks(&snap, l.id) {
                        left_out.add(ExportReason::Comments, t.comments.len());
                        left_out.add(ExportReason::Files, t.attachments.len());
                        if t.recurrence.as_ref().is_some_and(|r| {
                            r.anchor == todomu_model::recurrence::RecurrenceAnchor::FromCompletion
                        }) {
                            left_out.add(ExportReason::RepeatFromCompletion, 1);
                        }
                        cal.task(t);
                    }
                    // Two lists of one name get two files.
                    let base = file_name(&name);
                    let mut file = format!("{base}.ics");
                    let mut n = 2;
                    while files.iter().any(|(f, _)| f.eq_ignore_ascii_case(&file)) {
                        file = format!("{base} ({n}).ics");
                        n += 1;
                    }
                    files.push((file, cal.finish().into_bytes()));
                }
                let left_out = left_out.list();
                match files.len() {
                    0 => Err(ClientError::invalid("no list of tasks to export")),
                    1 => {
                        let (name, bytes) = files.pop().unwrap_or_default();
                        Ok(ExportFile {
                            name,
                            media_type: "text/calendar".into(),
                            bytes,
                            left_out,
                        })
                    }
                    _ => Ok(ExportFile {
                        name: format!("Todomu export {today}.zip"),
                        media_type: "application/zip".into(),
                        bytes: zip::write(&files),
                        left_out,
                    }),
                }
            }
        }
    }

    fn json_task(&self, t: &Task) -> Result<json::Task, ClientError> {
        let (state, closed) = match t.state {
            TaskState::Open => (json::State::Open, None),
            TaskState::Done { at } => (json::State::Done, Some(rfc3339(at.wall_ms))),
            TaskState::LetGo { at } => (json::State::LetGo, Some(rfc3339(at.wall_ms))),
        };
        let comments = if t.comments.is_empty() {
            Vec::new()
        } else {
            self.comments(&t.id.to_string())?
                .into_iter()
                .map(|c| json::Comment {
                    author: c.author_name,
                    mine: c.mine,
                    text: c.text,
                    written_at: DateTime::<Utc>::from_timestamp_millis(c.written_ms)
                        .map(|t| t.to_rfc3339_opts(SecondsFormat::Secs, true))
                        .unwrap_or_default(),
                })
                .collect()
        };
        Ok(json::Task {
            id: t.id.to_string(),
            parent: t.parent.map(|p| p.to_string()),
            title: t.title.clone(),
            notes: t.notes.clone(),
            state,
            closed_at: closed,
            planned: t.planned_for.as_ref().map(when_text),
            deadline: t.deadline.as_ref().map(when_text),
            repeat: t.recurrence.as_ref().map(|r| json::Repeat {
                rrule: crate::rrule::write(r, crate::rrule::UntilForm::Date),
                start: date_text(r.start),
                from_completion: r.anchor
                    == todomu_model::recurrence::RecurrenceAnchor::FromCompletion,
            }),
            reminders: t
                .reminders
                .iter()
                .map(|r| json::Reminder {
                    of: match r.base {
                        ReminderBase::PlannedFor => json::ReminderOf::Planned,
                        ReminderBase::Deadline => json::ReminderOf::Deadline,
                    },
                    minutes_before: r.offset.minutes(),
                })
                .collect(),
            flagged: t.flagged,
            tags: t.tags.iter().map(|g| g.name.clone()).collect(),
            comments,
            files: t
                .attachments
                .iter()
                .map(|a| json::FileInfo {
                    name: a.name.clone(),
                    media_type: a.media_type.clone(),
                    size: a.size,
                    text: None,
                })
                .collect(),
            created_at: rfc3339(t.created_at.wall_ms),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_are_safe() {
        assert_eq!(file_name("Home/Work: 2026?"), "Home-Work- 2026-");
        assert_eq!(file_name("  "), "List");
        assert_eq!(file_name(".hidden"), "hidden");
    }
}
