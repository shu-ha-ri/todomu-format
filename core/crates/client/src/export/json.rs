//! Todomu's own export file (docs/adr/0050): JSON with every list, task,
//! vault and document, and reading it back as an import (docs/adr/0041).

use crate::import::{
    ImportData, ImportLeftOut, ImportList, ImportReason, ImportReminder, ImportSource, ImportTask,
};
use crate::text::parse_date;
use crate::{ClientError, DocumentKind};
use serde::{Deserialize, Serialize};

pub(crate) const FORMAT: &str = "todomu-export";
pub(crate) const VERSION: u32 = 1;
/// Where the format is described, for whoever opens the file (#122).
pub(crate) const ABOUT: &str = "https://todomu.app/format";

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct File {
    pub format: String,
    pub version: u32,
    /// The format's page. Not read back.
    #[serde(default)]
    pub about: String,
    /// RFC 3339, UTC.
    #[serde(default)]
    pub exported_at: String,
    /// The core that wrote it.
    #[serde(default)]
    pub core: String,
    #[serde(default)]
    pub lists: Vec<List>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum ListKind {
    Tasks,
    Vault,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct List {
    pub id: String,
    pub name: String,
    pub kind: ListKind,
    #[serde(default)]
    pub icon: String,
    #[serde(default)]
    pub color: Option<String>,
    #[serde(default)]
    pub archived: bool,
    /// My Quick List (docs/adr/0045).
    #[serde(default)]
    pub quick_list: bool,
    /// In the list's order, each sub-task right after its task.
    #[serde(default)]
    pub tasks: Vec<Task>,
    #[serde(default)]
    pub documents: Vec<Document>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum State {
    Open,
    Done,
    LetGo,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Task {
    pub id: String,
    #[serde(default)]
    pub parent: Option<String>,
    pub title: String,
    #[serde(default)]
    pub notes: Option<String>,
    pub state: State,
    /// When it was done or let go, RFC 3339.
    #[serde(default)]
    pub closed_at: Option<String>,
    /// The core's text forms: `2026-12-05`, `2026-12-05T09:00`,
    /// `2026-12-05T09:00[Europe/Berlin]`.
    #[serde(default)]
    pub planned: Option<String>,
    #[serde(default)]
    pub deadline: Option<String>,
    #[serde(default)]
    pub repeat: Option<Repeat>,
    #[serde(default)]
    pub reminders: Vec<Reminder>,
    #[serde(default)]
    pub flagged: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub comments: Vec<Comment>,
    #[serde(default)]
    pub files: Vec<FileInfo>,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Repeat {
    /// An RRULE value, as RFC 5545 writes it.
    pub rrule: String,
    /// `YYYY-MM-DD`.
    pub start: String,
    #[serde(default)]
    pub from_completion: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum ReminderOf {
    Planned,
    Deadline,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Reminder {
    pub of: ReminderOf,
    pub minutes_before: u32,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Comment {
    /// The author's name, if they set one.
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub mine: bool,
    pub text: String,
    #[serde(default)]
    pub written_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FileInfo {
    pub name: String,
    #[serde(default)]
    pub media_type: String,
    #[serde(default)]
    pub size: u64,
    /// The text read from it (docs/adr/0048), documents only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Document {
    pub id: String,
    pub title: String,
    pub kind: DocumentKind,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub valid_until: Option<String>,
    #[serde(default)]
    pub renews_on: Option<String>,
    #[serde(default)]
    pub cancel_by: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    /// The tasks it links, by id.
    #[serde(default)]
    pub tasks: Vec<String>,
    #[serde(default)]
    pub files: Vec<FileInfo>,
}

/// The name an imported Quick List gets: it isn't taken for mine
/// (docs/adr/0041 does the same with Todoist's Inbox).
pub const IMPORTED_QUICK_LIST: &str = "Imported Quick List";

/// Todomu's export file (`text`) as an import (docs/adr/0041): every list
/// of tasks, with what the import can't bring named in the summary.
pub fn todomu_file_import(text: &str) -> Result<ImportData, ClientError> {
    let file: File =
        serde_json::from_str(text).map_err(|_| ClientError::invalid("not a Todomu export file"))?;
    if file.format != FORMAT {
        return Err(ClientError::invalid("not a Todomu export file"));
    }
    if file.version > VERSION {
        return Err(ClientError::invalid(
            "this file was made by a newer Todomu: update the app to import it",
        ));
    }
    let mut lists: Vec<ImportList> = Vec::new();
    let mut vaults = Vec::new();
    for l in file.lists {
        if l.kind == ListKind::Vault {
            vaults.push(l.name);
            continue;
        }
        let name = if l.quick_list {
            IMPORTED_QUICK_LIST.to_string()
        } else {
            l.name
        };
        let mut left_out = Vec::new();
        let tasks = l
            .tasks
            .into_iter()
            .map(|t| {
                if !t.files.is_empty() {
                    left_out.push(ImportLeftOut {
                        reason: ImportReason::Attachment,
                        list: name.clone(),
                        task: Some(t.title.clone()),
                        detail: Some(
                            t.files
                                .iter()
                                .map(|f| f.name.as_str())
                                .collect::<Vec<_>>()
                                .join(", "),
                        ),
                    });
                }
                let repeat = t.repeat.and_then(|r| {
                    let read =
                        crate::rrule::read(&r.rrule, parse_date(&r.start).ok(), r.from_completion);
                    if read.is_none() {
                        left_out.push(ImportLeftOut {
                            reason: ImportReason::Repeat,
                            list: name.clone(),
                            task: Some(t.title.clone()),
                            detail: Some(r.rrule.clone()),
                        });
                    }
                    read
                });
                let has_planned = t.planned.is_some();
                ImportTask {
                    level: u32::from(t.parent.is_some()),
                    reminders: t
                        .reminders
                        .iter()
                        .map(|r| match r.of {
                            ReminderOf::Deadline if has_planned => ImportReminder::BeforeDeadline {
                                minutes: r.minutes_before,
                            },
                            _ => ImportReminder::Before {
                                minutes: r.minutes_before,
                            },
                        })
                        .collect(),
                    title: t.title,
                    notes: t.notes,
                    planned_for: t.planned,
                    deadline: t.deadline,
                    repeat,
                    done: t.state != State::Open,
                    labels: t.tags,
                    priority: 0,
                    flagged: t.flagged,
                    comments: t.comments.into_iter().map(|c| c.text).collect(),
                }
            })
            .collect();
        lists.push(ImportList {
            name,
            tasks,
            left_out,
        });
    }
    // Vaults come in a later change; the summary names them.
    if let Some(first) = lists.first_mut() {
        for v in vaults {
            first.left_out.push(ImportLeftOut {
                reason: ImportReason::Vault,
                list: first.name.clone(),
                task: None,
                detail: Some(v),
            });
        }
    }
    Ok(ImportData {
        source: ImportSource::TodomuFile,
        lists,
    })
}
