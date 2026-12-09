//! Importing lists from other apps (issue #110, docs/adr/0041): Todoist's
//! export, Apple Reminders, Microsoft To Do, .ics files of tasks and
//! Todomu's own file.
//!
//! Every source becomes the same plain structure first, [`ImportData`]:
//! lists of tasks with what Todomu can keep of them. The core reads
//! Todoist's files ([`todoist_import`]) and Microsoft Graph's answers
//! (`todo`); the Apple app reads Reminders with EventKit and builds the
//! structure itself. [`Client::import_lists`] then writes the chosen lists
//! as new lists, through the same commands the editors use, and says what
//! it brought in and what it left out ([`ImportSummary`]).
//!
//! Nothing here talks to a network: the apps fetch, the core converts.

mod ics;
mod repeat;
mod todo;
mod todoist;
mod zip;

#[cfg(test)]
pub(crate) fn unzip_for_tests(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, ClientError> {
    zip::files(bytes)
}

pub use ics::ics_import;
pub use todo::*;
pub use todoist::todoist_import;

use crate::text::*;
use crate::{Client, ClientError, Env, Weekday};
use chrono::{NaiveDate, NaiveDateTime, NaiveTime};
use serde::{Deserialize, Serialize};
use todomu_model::{
    Comment, ListId, MAX_MINUTES_BEFORE, MAX_REMINDERS, ReminderBase, ReminderOffset, ReminderRule,
    TaskId, When, tag_name,
};

/// Where an import came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
pub enum ImportSource {
    /// Todoist's export (a zip of CSV files, or one CSV).
    Todoist,
    /// Apple Reminders, read by the Apple app with EventKit.
    AppleReminders,
    /// Microsoft To Do, fetched by the app from Microsoft Graph.
    MicrosoftToDo,
    /// Todomu's own export file (docs/adr/0050).
    TodomuFile,
    /// An .ics file of tasks: Nextcloud Tasks, Thunderbird, Tasks.org and
    /// others (#115).
    Ics,
}

/// What a source holds, read and converted on the device: its lists, each
/// to become a new Todomu list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ImportData {
    /// Where it came from.
    pub source: ImportSource,
    /// In the source's order.
    pub lists: Vec<ImportList>,
}

/// One list (a Todoist project, a Reminders list, a To Do list).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ImportList {
    /// The list's name in the source; the new list's name.
    pub name: String,
    /// In the source's order. A task's sub-tasks follow it.
    pub tasks: Vec<ImportTask>,
    /// What reading the source already left out (Todoist's sections, a
    /// date it couldn't read): it goes into the summary if the list is
    /// imported.
    pub left_out: Vec<ImportLeftOut>,
}

/// One task as the source has it.
///
/// Dates are the core's text forms ([`crate::text`]): `2026-11-05`,
/// `2026-11-05T15:00` (local) or `2026-11-05T15:00[Europe/Berlin]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ImportTask {
    /// The title as the source has it.
    pub title: String,
    /// The task's notes or description, if it has any.
    pub notes: Option<String>,
    /// 0 for a task; 1 for a sub-task of the nearest task before it with
    /// level 0. Deeper levels (Todoist has four) become sub-tasks of that
    /// same task: Todomu nests one level (docs/adr/0023).
    pub level: u32,
    /// The day or time it's planned for, in one of the date forms.
    pub planned_for: Option<String>,
    /// Its deadline, in one of the date forms.
    pub deadline: Option<String>,
    /// How it repeats, if it does. Dropped for a done task.
    pub repeat: Option<ImportRepeat>,
    /// Its reminders; empty without any.
    pub reminders: Vec<ImportReminder>,
    /// Done in the source: left out unless done tasks are asked for.
    pub done: bool,
    /// Todoist's labels, To Do's categories. Kept for tags (#107).
    pub labels: Vec<String>,
    /// 0 none, 1 low, 2 medium, 3 high. Kept for the flag (#108).
    pub priority: u8,
    /// The source's own flag or star (To Do's "Important"). Kept for the
    /// flag (#108).
    pub flagged: bool,
    /// Todoist's comments. Kept for comments (#109).
    pub comments: Vec<String>,
}

impl ImportTask {
    /// A task with only a title, for building one field by field.
    pub fn titled(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            notes: None,
            level: 0,
            planned_for: None,
            deadline: None,
            repeat: None,
            reminders: Vec::new(),
            done: false,
            labels: Vec::new(),
            priority: 0,
            flagged: false,
            comments: Vec::new(),
        }
    }
}

/// How a task repeats in the source, shaped like an RFC 5545 RRULE so
/// every source fits. The import turns it into Todomu's recurrence
/// (docs/adr/0005) when that can say the same, and leaves it out (with a
/// line in the summary) when it can't.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ImportRepeat {
    /// FREQ: the unit it repeats in.
    pub frequency: ImportFrequency,
    /// 1 for every day/week/…; 0 counts as 1.
    pub interval: u32,
    /// BYDAY: weekdays, each with `n` 0 for every such day, or 1–5 / -1
    /// for the nth / last in the month.
    pub weekdays: Vec<ImportWeekday>,
    /// BYMONTHDAY: 1–31, or -1 for the last day.
    pub month_days: Vec<i8>,
    /// BYMONTH: 1–12.
    pub months: Vec<u8>,
    /// BYSETPOS, as EventKit uses it with weekdays: 1–4 or -1.
    pub set_position: Option<i8>,
    /// Counts from when it was last done, not on a fixed schedule.
    pub from_completion: bool,
    /// The series starts here (`YYYY-MM-DD`). Without it: the task's
    /// planned day, or the day of the import.
    pub start: Option<String>,
    /// `YYYY-MM-DD`, included.
    pub until: Option<String>,
    /// COUNT: this many dates in all.
    pub count: Option<u32>,
    /// How the source says it, for the summary ("every 2nd tuesday").
    /// Empty: the core describes it.
    pub text: String,
}

/// An RRULE's FREQ: the unit a repeat counts in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
pub enum ImportFrequency {
    /// Every `interval` days.
    Daily,
    /// Every `interval` weeks.
    Weekly,
    /// Every `interval` months.
    Monthly,
    /// Every `interval` years.
    Yearly,
}

/// One BYDAY entry: a weekday, optionally the nth or last in the month.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ImportWeekday {
    /// The day of the week.
    pub weekday: Weekday,
    /// 0 for every such day; 1–5 for the nth in the month, -1 for the
    /// last.
    pub n: i8,
}

/// A reminder as the source has it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(tag = "type", rename_all_fields = "camelCase")]
pub enum ImportReminder {
    /// This many minutes before the planned time (or the deadline, for a
    /// task with only a deadline).
    Before {
        /// Minutes before; 0 is at the time.
        minutes: u32,
    },
    /// This many minutes before the deadline, on a task that has a planned
    /// date too (Todomu's own file, docs/adr/0050).
    BeforeDeadline {
        /// Minutes before; 0 is at the deadline.
        minutes: u32,
    },
    /// At a moment, in one of the date forms. A task without a planned
    /// date is planned for it.
    At {
        /// The moment, like `2026-11-05T09:00`.
        at: String,
    },
}

/// Why something wasn't brought in, or not all of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
pub enum ImportReason {
    /// A done task, left out (done tasks weren't asked for).
    DoneTask,
    /// A repeat Todomu can't express: the task came without it.
    Repeat,
    /// A date that couldn't be read: the task came without it.
    Date,
    /// A reminder Todomu can't express (after the planned time, more than
    /// 31 days before, more than 8): the task came without it.
    Reminder,
    /// A sub-task of a sub-task: it came as a sub-task of the task above.
    Nesting,
    /// Labels or categories that can't be a tag (empty, too long or
    /// with control characters); the others came as tags.
    Labels,
    /// A low or medium priority: only a high one (or the source's flag)
    /// comes as the flag.
    Priority,
    /// Comments longer than a comment may be (4,000 characters); the
    /// others came.
    Comments,
    /// A Todoist section: Todomu's lists have none. Its tasks came.
    Section,
    /// Files on a task: they stay in the source.
    Attachment,
    /// A vault and its documents (Todomu's own file, docs/adr/0050): not
    /// imported yet.
    Vault,
}

/// One thing left out, for the summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ImportLeftOut {
    /// What kind of thing was left out, and why.
    pub reason: ImportReason,
    /// The list's name.
    pub list: String,
    /// The task's title, if it's about one task.
    pub task: Option<String>,
    /// What exactly: the repeat or date as the source wrote it, the
    /// labels, the section's name.
    pub detail: Option<String>,
}

/// One list as the import screen shows it before importing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ImportListPreview {
    /// The list's name in the source.
    pub name: String,
    /// Open tasks, sub-tasks not counted.
    pub tasks: u32,
    /// Done tasks, sub-tasks not counted: left out unless asked for.
    pub done: u32,
}

/// What an import made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ImportSummary {
    /// The new lists, in the source's order.
    pub lists: Vec<ImportedList>,
    /// What wasn't brought in, or not all of it, by reason (in the
    /// reasons' order), then in the source's order.
    pub left_out: Vec<ImportLeftOut>,
}

/// One list an import made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ImportedList {
    /// The new list's id.
    pub id: String,
    /// The new list's name.
    pub name: String,
    /// Tasks made, sub-tasks not counted.
    pub tasks: u32,
    /// Sub-tasks made.
    pub subtasks: u32,
}

/// The import screen's rows: each list with its open and done tasks.
pub fn import_preview(data: &ImportData) -> Vec<ImportListPreview> {
    data.lists
        .iter()
        .map(|l| {
            let top = l.tasks.iter().filter(|t| t.level == 0);
            let done = crate::count(top.clone().filter(|t| t.done));
            ImportListPreview {
                name: l.name.clone(),
                tasks: crate::count(top).saturating_sub(done),
                done,
            }
        })
        .collect()
}

/// A list name for one that has none.
const UNNAMED_LIST: &str = "Imported";
/// A title for a task that has none.
const UNTITLED: &str = "Untitled";

impl<E: Env> Client<E> {
    /// Imports the lists of `data` at the indexes in `lists` (all of them
    /// when empty), each as a new list at the end: never into a list I
    /// have. Done tasks come only with `include_done` (ticked); done
    /// sub-tasks of an open task always come, ticked.
    ///
    /// What Todomu can't hold is left out and named in the summary. If a
    /// list can't be written (no room, storage), the lists made so far are
    /// deleted again and the error is returned.
    pub fn import_lists(
        &mut self,
        data: &ImportData,
        lists: &[u32],
        include_done: bool,
    ) -> Result<ImportSummary, ClientError> {
        let today = self.today_date();
        let mut made = Vec::new();
        let mut left_out = Vec::new();
        let chosen: Vec<&ImportList> = if lists.is_empty() {
            data.lists.iter().collect()
        } else {
            lists
                .iter()
                .map(|&i| {
                    usize::try_from(i)
                        .ok()
                        .and_then(|i| data.lists.get(i))
                        .ok_or_else(|| ClientError::invalid("no such list in the import"))
                })
                .collect::<Result<_, _>>()?
        };
        // A vault is the whole file's, not a list's: named whichever lists
        // were chosen.
        for list in data
            .lists
            .iter()
            .filter(|l| !chosen.iter().any(|c| std::ptr::eq(*c, *l)))
        {
            left_out.extend(
                list.left_out
                    .iter()
                    .filter(|l| l.reason == ImportReason::Vault)
                    .cloned(),
            );
        }
        for list in chosen {
            match self.import_list(list, include_done, today, &mut left_out) {
                Ok(m) => made.push(m),
                Err((id, e)) => {
                    for m in made.iter().map(|m: &ImportedList| m.id.as_str()) {
                        let _ = self.ws.delete_list(parse_list_id(m)?);
                    }
                    if let Some(id) = id {
                        let _ = self.ws.delete_list(id);
                    }
                    self.save()?;
                    return Err(e);
                }
            }
        }
        // Stable: within a reason, the source's order.
        left_out.sort_by_key(|l| l.reason);
        self.saved(ImportSummary {
            lists: made,
            left_out,
        })
    }

    /// Writes one list. On a failure, the list made (if any) and the error.
    fn import_list(
        &mut self,
        list: &ImportList,
        include_done: bool,
        today: NaiveDate,
        left_out: &mut Vec<ImportLeftOut>,
    ) -> Result<ImportedList, (Option<todomu_model::ListId>, ClientError)> {
        let name = match list.name.trim() {
            "" => UNNAMED_LIST,
            n => n,
        };
        let id = self
            .ws
            .create_list(name)
            .map_err(|e| (None, ClientError::from(e)))?;
        let fail = |e: ClientError| (Some(id), e);
        left_out.extend(list.left_out.iter().cloned());
        let mut out = ImportedList {
            id: id.to_string(),
            name: name.to_string(),
            tasks: 0,
            subtasks: 0,
        };
        // The task the next sub-tasks go under, if it was made.
        let mut parent: Option<TaskId> = None;
        // Skipping a done task's sub-tasks.
        let mut skipping = false;
        for t in &list.tasks {
            let note = |reason, detail: Option<String>| ImportLeftOut {
                reason,
                list: name.to_string(),
                task: Some(title(t).to_string()),
                detail,
            };
            if t.level == 0 || parent.is_none() && !skipping {
                skipping = false;
                if t.done && !include_done {
                    left_out.push(note(ImportReason::DoneTask, None));
                    skipping = true;
                    parent = None;
                    continue;
                }
                let task = self
                    .ws
                    .add_task(id, None, title(t))
                    .map_err(|e| fail(e.into()))?;
                self.import_fields(id, task, t, today, &mut |r, d| left_out.push(note(r, d)))
                    .map_err(fail)?;
                parent = Some(task);
                out.tasks += 1;
            } else if let Some(p) = parent {
                if t.level > 1 {
                    left_out.push(note(ImportReason::Nesting, None));
                }
                let task = self
                    .ws
                    .add_task(id, Some(p), title(t))
                    .map_err(|e| fail(e.into()))?;
                self.import_fields(id, task, t, today, &mut |r, d| left_out.push(note(r, d)))
                    .map_err(fail)?;
                out.subtasks += 1;
            }
            // Else a sub-task of a done task left out: it goes with it.
        }
        Ok(out)
    }

    /// Writes what Todomu holds of `t` onto the new task `id`; what it
    /// can't goes to `note`. Errors only for what stops the import.
    fn import_fields(
        &mut self,
        list: ListId,
        id: TaskId,
        t: &ImportTask,
        today: NaiveDate,
        note: &mut dyn FnMut(ImportReason, Option<String>),
    ) -> Result<(), ClientError> {
        let notes = t.notes.as_deref().map(str::trim).filter(|n| !n.is_empty());
        if let Some(n) = notes {
            self.ws.set_notes(id, Some(n.to_string()))?;
        }
        let all_day_at = self.reminder_settings().all_day_at;
        let plan = plan(t, self.tz, all_day_at, note);
        if plan.planned.is_some() {
            self.ws.set_planned_for(id, plan.planned)?;
        }
        if plan.deadline.is_some() {
            self.ws.set_deadline(id, plan.deadline)?;
        }
        // A done task comes as history: its repeat would only move it on.
        if let Some(r) = t.repeat.as_ref().filter(|_| !t.done) {
            let start = plan.planned.map(|w| w.date()).unwrap_or(today);
            match repeat::recurrence(r, start) {
                Some(rec) => self.ws.set_recurrence(id, Some(rec), today)?,
                None => note(ImportReason::Repeat, Some(repeat::text(r))),
            }
        }
        if !plan.reminders.is_empty() {
            self.ws.set_reminders(id, plan.reminders)?;
        }

        // Labels become tags (docs/adr/0038); one that can't be a tag is
        // left out.
        let (tags, bad): (Vec<&String>, Vec<&String>) =
            t.labels.iter().partition(|l| tag_name(l).is_some());
        if !tags.is_empty() {
            let tags: Vec<String> = tags.into_iter().cloned().collect();
            self.ws.set_tags(id, &tags)?;
        }
        if !bad.is_empty() {
            let bad: Vec<&str> = bad.iter().map(|l| l.as_str()).collect();
            note(ImportReason::Labels, Some(bad.join(", ")));
        }
        // The source's flag or a high priority becomes the flag
        // (docs/adr/0039); a lower priority is left out.
        if t.flagged || t.priority >= 3 {
            self.ws.set_flagged(id, true)?;
        } else if t.priority > 0 {
            note(ImportReason::Priority, Some(priority_text(t).to_string()));
        }
        // Comments come as mine (docs/adr/0040); one too long is left out.
        let mut too_long = 0;
        for c in t
            .comments
            .iter()
            .map(|c| c.trim())
            .filter(|c| !c.is_empty())
        {
            if c.chars().count() > Comment::MAX_TEXT {
                too_long += 1;
                continue;
            }
            self.ws.add_comment(list, id, c)?;
        }
        if too_long > 0 {
            note(ImportReason::Comments, Some(too_long.to_string()));
        }

        if t.done {
            let (now, tz) = (self.now(), self.tz);
            self.ws.complete(id, now, tz)?;
        }
        Ok(())
    }
}

fn title(t: &ImportTask) -> &str {
    match t.title.trim() {
        "" => UNTITLED,
        s => s,
    }
}

fn priority_text(t: &ImportTask) -> &'static str {
    match t.priority {
        2 => "medium",
        _ => "low",
    }
}

/// A task's dates and reminders as Todomu holds them.
#[derive(Debug, Default, PartialEq)]
struct Plan {
    planned: Option<When>,
    deadline: Option<When>,
    reminders: Vec<ReminderRule>,
}

/// Reads `t`'s dates and fits its reminders to them, in the device's zone
/// `tz`. A reminder at a moment becomes "N minutes before" the planned
/// time; a task planned for a day with reminders on that day is planned
/// for the latest of them instead, and one with no date is planned for
/// its first reminder.
fn plan(
    t: &ImportTask,
    tz: todomu_model::Tz,
    all_day_at: NaiveTime,
    note: &mut dyn FnMut(ImportReason, Option<String>),
) -> Plan {
    let mut read = |s: &Option<String>| -> Option<When> {
        let s = s.as_deref()?;
        match parse_when(s) {
            Ok(w) => Some(w),
            Err(_) => {
                note(ImportReason::Date, Some(s.to_string()));
                None
            }
        }
    };
    let mut planned = read(&t.planned_for);
    let deadline = read(&t.deadline);

    // Moments on this device's clock.
    let local = |w: &When| -> Option<NaiveDateTime> {
        Some(match *w {
            When::Date(d) => d.and_time(all_day_at),
            When::Floating(at) => at,
            When::Zoned { at, tz: z } => {
                use chrono::TimeZone;
                z.from_local_datetime(&at)
                    .earliest()?
                    .with_timezone(&tz)
                    .naive_local()
            }
        })
    };
    let mut before = Vec::new();
    let mut before_deadline = Vec::new();
    let mut moments = Vec::new();
    for r in &t.reminders {
        match r {
            ImportReminder::Before { minutes } => before.push(*minutes),
            ImportReminder::BeforeDeadline { minutes } => before_deadline.push(*minutes),
            ImportReminder::At { at } => match parse_when(at).ok().as_ref().and_then(local) {
                Some(m) => moments.push((m, at)),
                None => note(ImportReason::Reminder, Some(at.clone())),
            },
        }
    }
    moments.sort();
    match planned {
        None if !moments.is_empty() => {
            planned = Some(When::Floating(moments[0].0));
        }
        Some(When::Date(d)) => {
            if let Some(last) = moments.iter().rev().find(|(m, _)| m.date() == d) {
                planned = Some(When::Floating(last.0));
            }
        }
        _ => {}
    }

    let mut rules = Vec::new();
    let base = match (&planned, &deadline) {
        (Some(p), _) => Some((ReminderBase::PlannedFor, p)),
        (None, Some(d)) => Some((ReminderBase::Deadline, d)),
        (None, None) => None,
    };
    for minutes in before {
        match base {
            Some((b, _)) if minutes <= MAX_MINUTES_BEFORE => rules.push(ReminderRule {
                base: b,
                offset: ReminderOffset::from_minutes(minutes),
            }),
            _ => note(
                ImportReason::Reminder,
                Some(format!("{minutes} min before")),
            ),
        }
    }
    for minutes in before_deadline {
        match deadline {
            Some(_) if minutes <= MAX_MINUTES_BEFORE => rules.push(ReminderRule {
                base: ReminderBase::Deadline,
                offset: ReminderOffset::from_minutes(minutes),
            }),
            _ => note(
                ImportReason::Reminder,
                Some(format!("{minutes} min before the deadline")),
            ),
        }
    }
    let at = base.and_then(|(b, w)| Some((b, local(w)?)));
    for (m, text) in moments {
        let minutes = at.and_then(|(b, at)| {
            let m = u32::try_from((at - m).num_minutes()).ok()?;
            (m <= MAX_MINUTES_BEFORE).then_some((b, m))
        });
        match minutes {
            Some((b, m)) => rules.push(ReminderRule {
                base: b,
                offset: ReminderOffset::from_minutes(m),
            }),
            None => note(ImportReason::Reminder, Some(text.clone())),
        }
    }
    // More than Todomu keeps: the ones closest to the time stay.
    rules.sort_by_key(|r| (r.offset.minutes(), r.base));
    rules.dedup();
    if rules.len() > MAX_REMINDERS {
        for r in rules.split_off(MAX_REMINDERS) {
            note(
                ImportReason::Reminder,
                Some(format!("{} min before", r.offset.minutes())),
            );
        }
    }
    Plan {
        planned,
        deadline,
        reminders: todomu_model::normalize_reminders(rules).unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tz() -> todomu_model::Tz {
        "Europe/Berlin".parse().unwrap()
    }

    fn nine() -> NaiveTime {
        NaiveTime::from_hms_opt(9, 0, 0).unwrap()
    }

    fn planned(t: &ImportTask) -> (Plan, Vec<ImportReason>) {
        let mut notes = Vec::new();
        let p = plan(t, tz(), nine(), &mut |r, _| notes.push(r));
        (p, notes)
    }

    fn at(s: &str) -> ImportReminder {
        ImportReminder::At { at: s.into() }
    }

    #[test]
    fn a_reminder_on_the_planned_day_gives_it_a_time() {
        let mut t = ImportTask::titled("Call");
        t.planned_for = Some("2026-11-20".into());
        t.reminders = vec![at("2026-11-20T08:00[UTC]"), at("2026-11-19T18:00")];
        let (p, notes) = planned(&t);
        assert_eq!(p.planned, Some(parse_when("2026-11-20T09:00").unwrap()));
        let minutes: Vec<u32> = p.reminders.iter().map(|r| r.offset.minutes()).collect();
        assert_eq!(minutes, vec![15 * 60, 0]);
        assert!(notes.is_empty());
    }

    #[test]
    fn a_task_without_a_date_is_planned_for_its_first_reminder() {
        let mut t = ImportTask::titled("Bins");
        t.reminders = vec![at("2026-11-21T07:30"), at("2026-11-20T19:00")];
        let (p, notes) = planned(&t);
        assert_eq!(p.planned, Some(parse_when("2026-11-20T19:00").unwrap()));
        // The later one is after the planned time.
        assert_eq!(p.reminders.len(), 1);
        assert_eq!(notes, vec![ImportReason::Reminder]);
    }

    #[test]
    fn too_many_or_too_early_reminders_are_left_out() {
        let mut t = ImportTask::titled("Many");
        t.planned_for = Some("2026-11-20T10:00".into());
        t.reminders = (0..10)
            .map(|m| ImportReminder::Before { minutes: m * 5 })
            .collect();
        t.reminders.push(ImportReminder::Before {
            minutes: 40 * 24 * 60,
        });
        let (p, notes) = planned(&t);
        assert_eq!(p.reminders.len(), 8);
        assert_eq!(notes.len(), 3);
    }

    #[test]
    fn a_bad_date_is_left_out_not_fatal() {
        let mut t = ImportTask::titled("Odd");
        t.planned_for = Some("next blue moon".into());
        t.reminders = vec![ImportReminder::Before { minutes: 10 }];
        let (p, notes) = planned(&t);
        assert_eq!(p, Plan::default());
        assert_eq!(notes, vec![ImportReason::Date, ImportReason::Reminder]);
    }
}
