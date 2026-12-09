//! Structural invariants of a [`Snapshot`] (brief §6.6). The sync layer
//! guarantees these by construction; the simulator checks them after every
//! run.

use crate::{ListId, Snapshot, TaskId};
use std::collections::{HashMap, HashSet};

/// One broken invariant, found by [`check_invariants`], with the list or
/// task it is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Violation {
    /// Two lists with this id.
    DuplicateList(ListId),
    /// Two tasks with this id.
    DuplicateTask(TaskId),
    /// A task whose list isn't in the snapshot.
    TaskInMissingList(TaskId),
    /// A subtask whose parent isn't visible.
    OrphanSubtask(TaskId),
    /// A subtask of a subtask: only one level is allowed. Also a `via` that
    /// is not a subtask of the same parent, or that leads back to the task.
    SubtaskTooDeep(TaskId),
    /// A subtask whose parent is in another list.
    ParentInOtherList(TaskId),
    /// A recurrence that fails [`Recurrence::validate`](crate::Recurrence::validate).
    InvalidRecurrence(TaskId),
    /// `occurrence` set without a recurrence.
    OccurrenceWithoutRecurrence(TaskId),
    /// A list with the same user among its members twice.
    DuplicateMember(ListId),
    /// A list with the same share link id twice.
    DuplicateShareLink(ListId),
}

/// Returns every violated invariant (empty means healthy).
pub fn check_invariants(s: &Snapshot) -> Vec<Violation> {
    let mut out = Vec::new();
    let mut lists = HashSet::new();
    for l in &s.lists {
        if !lists.insert(l.id) {
            out.push(Violation::DuplicateList(l.id));
        }
        let members: HashSet<_> = l.members.iter().map(|m| m.user).collect();
        if members.len() != l.members.len() {
            out.push(Violation::DuplicateMember(l.id));
        }
        let links: HashSet<_> = l.share_links.iter().map(|k| k.id).collect();
        if links.len() != l.share_links.len() {
            out.push(Violation::DuplicateShareLink(l.id));
        }
    }
    let mut tasks = HashMap::new();
    for t in &s.tasks {
        if tasks.insert(t.id, t).is_some() {
            out.push(Violation::DuplicateTask(t.id));
        }
    }
    for t in &s.tasks {
        if !lists.contains(&t.list_id) {
            out.push(Violation::TaskInMissingList(t.id));
        }
        if let Some(pid) = t.parent {
            match tasks.get(&pid) {
                None => out.push(Violation::OrphanSubtask(t.id)),
                Some(p) => {
                    if p.parent.is_some() {
                        out.push(Violation::SubtaskTooDeep(t.id));
                    }
                    if p.list_id != t.list_id {
                        out.push(Violation::ParentInOtherList(t.id));
                    }
                }
            }
        }
        // `via` must lead to `parent` through its other subtasks. Followed
        // for as many steps as there are tasks: a longer way is a loop.
        let mut next = t.via;
        let mut steps = 0;
        while let Some(via) = next {
            steps += 1;
            match tasks.get(&via) {
                Some(v) if v.parent.is_some() && v.parent == t.parent && steps <= s.tasks.len() => {
                    next = v.via;
                }
                _ => {
                    out.push(Violation::SubtaskTooDeep(t.id));
                    break;
                }
            }
        }
        match &t.recurrence {
            Some(r) if r.validate().is_err() => out.push(Violation::InvalidRecurrence(t.id)),
            None if t.occurrence.is_some() => {
                out.push(Violation::OccurrenceWithoutRecurrence(t.id))
            }
            _ => {}
        }
    }
    out
}
