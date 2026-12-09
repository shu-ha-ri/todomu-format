//! Moving a task under another task and back, and what a delete takes
//! along (docs/adr/0023).

use crate::text::*;
use crate::{Client, ClientError, DeleteInfo, Env, ParentChoice};

impl<E: Env> Client<E> {
    /// Makes `task` the last sub-task of `parent`. Its own sub-tasks follow
    /// it.
    pub fn make_subtask_of(&mut self, task: &str, parent: &str) -> Result<(), ClientError> {
        self.ws
            .make_subtask_of(parse_task_id(task)?, parse_task_id(parent)?)?;
        self.save()
    }

    /// Makes the sub-task `task` a task, right after its parent.
    pub fn promote_to_task(&mut self, task: &str) -> Result<(), ClientError> {
        self.ws.promote_to_task(parse_task_id(task)?)?;
        self.save()
    }

    /// The tasks `task` can become a sub-task of: the open top-level tasks
    /// of its list, in list order, without itself and its parent. Every
    /// word of `query` must be in the title; an empty query gives all.
    pub fn parent_choices(
        &self,
        task: &str,
        query: &str,
    ) -> Result<Vec<ParentChoice>, ClientError> {
        let snap = self.ws.snapshot();
        let t = snap
            .task(parse_task_id(task)?)
            .ok_or(ClientError::UnknownTask)?;
        let words: Vec<String> = fold(query).split_whitespace().map(str::to_string).collect();
        Ok(snap
            .list_view(t.list_id)
            .iter()
            .filter_map(|e| snap.task(e.task))
            .filter(|p| p.id != t.id && Some(p.id) != t.parent)
            .filter(|p| {
                let title = fold(&p.title);
                words.iter().all(|w| title.contains(w.as_str()))
            })
            .map(|p| ParentChoice {
                id: p.id.to_string(),
                title: p.title.clone(),
            })
            .collect())
    }

    /// What deleting `task` takes along, and whether to ask first: when
    /// sub-tasks go too, or `task` is a sub-task with more than a title.
    pub fn delete_info(&self, task: &str) -> Result<DeleteInfo, ClientError> {
        let id = parse_task_id(task)?;
        let snap = self.ws.snapshot();
        let t = snap.task(id).ok_or(ClientError::UnknownTask)?;
        let subtasks = crate::count(snap.goes_with(id).iter());
        let more_than_a_title = t.notes.is_some()
            || t.planned_for.is_some()
            || t.deadline.is_some()
            || t.recurrence.is_some()
            || !t.reminders.is_empty()
            || t.assignee.is_some()
            || !t.tags.is_empty();
        Ok(DeleteInfo {
            subtask_alone: t.is_subtask() && subtasks == 0,
            subtasks,
            // A sub-task with only a title is deleted at once, as a
            // checklist line always was.
            ask: subtasks > 0 || (t.is_subtask() && more_than_a_title),
        })
    }
}
