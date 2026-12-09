//! Copying tasks: duplicating one in its list (#92), and moving one to
//! another list (#91, #92). Lists are separate encryption domains, so a
//! move is a copy in the target list followed by a delete in the source;
//! the task gets a new id there (docs/adr/0027).

use crate::list_state::Actor;
use crate::op::{OpKind, TaskField};
use crate::workspace::{CommandError, Env, Workspace, siblings};
use todomu_model::*;

impl<E: Env> Workspace<E> {
    /// Duplicates `id`: a new open task right after it, with its title,
    /// notes, planned date, deadline, recurrence, reminders, assignee,
    /// attachments, tags and flag, and new copies of its open sub-tasks. A sub-task's
    /// duplicate is a sibling right after it, without sub-tasks of its own.
    /// Returns the new task's id.
    pub fn duplicate_task(&mut self, id: TaskId) -> Result<TaskId, CommandError> {
        let snapshot = self.snapshot();
        let task = snapshot.task(id).ok_or(CommandError::UnknownTask)?.clone();
        let list = task.list_id;
        self.check_task_writer(list)?;

        // Its siblings, as the log links them: the tasks born under the
        // same task (a sub-task shown through another sub-task is linked to
        // that one, docs/adr/0023).
        let link = task.via.or(task.parent);
        let mut peers: Vec<&Task> = match task.parent {
            None => siblings(&snapshot, list, None),
            Some(parent) => snapshot
                .tasks
                .iter()
                .filter(|t| t.list_id == list && t.parent == Some(parent) && t.via == task.via)
                .collect(),
        };
        peers.sort_by(|a, b| sibling_order(a, b));
        let next = peers
            .iter()
            .position(|t| t.id == id)
            .and_then(|i| peers.get(i + 1))
            .map(|t| t.sort_key.clone());
        let sort_key = self.key_between(Some(&task.sort_key), next.as_ref())?;

        let new = TaskId::from_random_bytes(self.random());
        let fields = copied_fields(&task, sort_key, false, task.assignee);
        self.commit(list, |_| OpKind::CreateTask {
            task: new,
            parent: link,
            fields,
        })?;
        self.copy_attachments(list, &task, new, false)?;
        self.copy_tags(list, &task, new)?;
        self.copy_flag(list, &task, new)?;

        if task.parent.is_none() {
            let subtasks: Vec<Task> = snapshot
                .subtasks(id)
                .into_iter()
                .filter(|s| s.is_open())
                .cloned()
                .collect();
            self.copy_subtasks(list, &subtasks, new, false, |a| a)?;
        }
        Ok(new)
    }

    /// Moves `id` to the end of `to`'s tasks and returns its id there: a
    /// copy in `to` (title, notes, state, dates, recurrence, reminders,
    /// attachments, tags, flag, and its sub-tasks with it), then a delete in its own
    /// list. The assignee stays only if they are in `to` too, and the
    /// task keeps its place in my Today (docs/adr/0043). A sub-task
    /// becomes a task of its own there, with the sub-tasks shown under it.
    ///
    /// Within its own list nothing is copied: a task stays as it is, and a
    /// sub-task becomes a task at the end of the list's open tasks.
    pub fn move_task_to_list(&mut self, id: TaskId, to: ListId) -> Result<TaskId, CommandError> {
        let snapshot = self.snapshot();
        let task = snapshot.task(id).ok_or(CommandError::UnknownTask)?.clone();
        let from = task.list_id;
        self.check_task_writer(from)?;
        self.check_task_writer(to)?;
        if from == to {
            if task.parent.is_some() {
                self.promote_to_task(id)?;
                self.move_task(id, usize::MAX)?;
            }
            return Ok(id);
        }

        let state = self.lists.get(&to).ok_or(CommandError::UnknownList)?;
        let admin = state.admin_view().into_owned();
        let keep = |a: Option<Assignee>| match a {
            Some(Assignee::Member(u)) if admin.members().any(|m| m.user == u) => a,
            Some(Assignee::Guest(l)) if admin.is_live(&l) => a,
            _ => None,
        };

        let last = siblings(&snapshot, to, None)
            .last()
            .map(|t| t.sort_key.clone());
        let sort_key = self.key_between(last.as_ref(), None)?;
        let new = TaskId::from_random_bytes(self.random());
        let fields = copied_fields(&task, sort_key, true, keep(task.assignee));
        self.commit(to, |_| OpKind::CreateTask {
            task: new,
            parent: None,
            fields,
        })?;
        self.copy_attachments(to, &task, new, true)?;
        self.copy_tags(to, &task, new)?;
        self.copy_flag(to, &task, new)?;

        let subtasks: Vec<Task> = snapshot
            .goes_with(id)
            .into_iter()
            .filter_map(|s| snapshot.task(s).cloned())
            .collect();
        self.copy_subtasks(to, &subtasks, new, true, keep)?;

        // Last, so being cut off leaves a copy too many, never none.
        self.delete_task(id)?;
        self.carry_today_place(id, new)?;
        Ok(new)
    }

    /// Refuses, before anything is written, unless I may add and change
    /// tasks in `list` now.
    fn check_task_writer(&self, list: ListId) -> Result<(), CommandError> {
        if self.declining.contains(&list) {
            return Err(CommandError::UnknownList);
        }
        let state = self.lists.get(&list).ok_or(CommandError::UnknownList)?;
        self.snapshot()
            .list(list)
            .ok_or(CommandError::UnknownList)?;
        state.keyring().ok_or(CommandError::NoKey)?;
        let admin = state.admin_view();
        match self.local_actor(state, &admin) {
            _ if !admin.is_created() => Err(CommandError::NotAllowed),
            Some(Actor::Viewer) => Err(CommandError::ReadOnly),
            Some(_) => Ok(()),
            None => Err(CommandError::NotAllowed),
        }
    }

    /// New copies of `subtasks`, in their order, at the end of `parent`'s
    /// sub-tasks in `list`.
    fn copy_subtasks(
        &mut self,
        list: ListId,
        subtasks: &[Task],
        parent: TaskId,
        keep_state: bool,
        assignee: impl Fn(Option<Assignee>) -> Option<Assignee>,
    ) -> Result<(), CommandError> {
        let mut last: Option<FractionalIndex> = None;
        for s in subtasks {
            let key = self.key_between(last.as_ref(), None)?;
            last = Some(key.clone());
            let new = TaskId::from_random_bytes(self.random());
            let fields = copied_fields(s, key, keep_state, assignee(s.assignee));
            self.commit(list, |_| OpKind::CreateTask {
                task: new,
                parent: Some(parent),
                fields,
            })?;
            self.copy_attachments(list, s, new, keep_state)?;
            self.copy_tags(list, s, new)?;
            self.copy_flag(list, s, new)?;
        }
        Ok(())
    }

    /// Writes `from`'s attachments onto `to` in `list`, one write each, as
    /// adding one does (an app without the field drops the whole write).
    /// The file itself isn't copied: the record names the same encrypted
    /// chunks. A move keeps the attachment ids (the original goes), so
    /// what this device knows about the file carries over; a duplicate
    /// gets new ones.
    fn copy_attachments(
        &mut self,
        list: ListId,
        from: &Task,
        to: TaskId,
        same_ids: bool,
    ) -> Result<(), CommandError> {
        for info in &from.attachments {
            let Some(attachment) = self.attachment(from.list_id, from.id, info.id) else {
                continue;
            };
            let id = if same_ids {
                info.id
            } else {
                AttachmentId::from_random_bytes(self.random())
            };
            self.commit(list, |_| OpKind::UpdateTask {
                task: to,
                fields: vec![TaskField::Attachment {
                    id,
                    attachment: Some(attachment),
                }],
            })?;
        }
        Ok(())
    }
}

impl<E: Env> Workspace<E> {
    /// Flags `to` in `list` when `from` is flagged (docs/adr/0039), in a
    /// write of its own as flagging does (an app without the field drops
    /// the whole write).
    fn copy_flag(&mut self, list: ListId, from: &Task, to: TaskId) -> Result<(), CommandError> {
        if !from.flagged {
            return Ok(());
        }
        self.commit(list, |_| OpKind::UpdateTask {
            task: to,
            fields: vec![TaskField::Flagged(true)],
        })?;
        Ok(())
    }
}

/// The fields a copy of `t` is created with. `keep_state`: a ticked or
/// let-go task stays so (a move); otherwise the copy is open.
fn copied_fields(
    t: &Task,
    sort_key: FractionalIndex,
    keep_state: bool,
    assignee: Option<Assignee>,
) -> Vec<TaskField> {
    let mut fields = vec![
        TaskField::Title(t.title.clone()),
        TaskField::SortKey(sort_key),
    ];
    if t.notes.is_some() {
        fields.push(TaskField::Notes(t.notes.clone()));
    }
    if keep_state && !t.is_open() {
        fields.push(TaskField::State(t.state));
    }
    if t.planned_for.is_some() {
        fields.push(TaskField::PlannedFor(t.planned_for));
    }
    if t.deadline.is_some() {
        fields.push(TaskField::Deadline(t.deadline));
    }
    if t.recurrence.is_some() {
        fields.push(TaskField::Recurrence(t.recurrence.clone()));
    }
    if t.occurrence.is_some() {
        fields.push(TaskField::Occurrence(t.occurrence));
    }
    if !t.reminders.is_empty() {
        fields.push(TaskField::Reminders(t.reminders.clone()));
    }
    if assignee.is_some() {
        fields.push(TaskField::Assignee(assignee));
    }
    fields
}
