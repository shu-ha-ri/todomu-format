use crate::{Document, DocumentId, List, ListId, Task, TaskId};

/// The materialised, decrypted state a device shows: every visible list and
/// task. Produced by the sync layer; all views are pure functions of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Every visible list, of any kind.
    pub lists: Vec<List>,
    /// Every visible task, in all of `lists`.
    pub tasks: Vec<Task>,
    /// The documents of the vaults among `lists` (docs/adr/0047).
    pub documents: Vec<Document>,
}

impl Snapshot {
    /// The list with this id, if visible.
    pub fn list(&self, id: ListId) -> Option<&List> {
        self.lists.iter().find(|l| l.id == id)
    }

    /// The task with this id, if visible.
    pub fn task(&self, id: TaskId) -> Option<&Task> {
        self.tasks.iter().find(|t| t.id == id)
    }

    /// The document with this id, if visible.
    pub fn document(&self, id: DocumentId) -> Option<&Document> {
        self.documents.iter().find(|d| d.id == id)
    }

    /// The documents that link `task`, in the Vault's order.
    pub fn documents_of(&self, task: TaskId) -> Vec<&Document> {
        let mut out: Vec<&Document> = self
            .documents
            .iter()
            .filter(|d| d.links.contains(&task))
            .collect();
        out.sort_by(|a, b| crate::document_order(a, b));
        out
    }

    /// Subtasks of `parent`, in display order (docs/adr/0023, rule 5):
    /// the ones linked straight to it by sort key, then id; each followed
    /// by the ones shown through it, in the same order, all the way down.
    pub fn subtasks(&self, parent: TaskId) -> Vec<&Task> {
        let mut all: Vec<&Task> = self
            .tasks
            .iter()
            .filter(|t| t.parent == Some(parent))
            .collect();
        all.sort_by(|a, b| crate::sibling_order(a, b));
        let mut out = Vec::with_capacity(all.len());
        push_shown_through(None, &all, &mut out);
        // A `via` that names no sub-task of this parent breaks an invariant.
        // Such a task is still shown, last, rather than lost.
        for t in all {
            if !out.iter().any(|o| o.id == t.id) {
                out.push(t);
            }
        }
        out
    }

    /// Every shown task whose links lead to `id`, in display order: what a
    /// delete of `id` takes along (docs/adr/0023). For a top-level task all
    /// its sub-tasks, for a sub-task the ones shown through it.
    pub fn goes_with(&self, id: TaskId) -> Vec<TaskId> {
        let Some(task) = self.task(id) else {
            return Vec::new();
        };
        let Some(parent) = task.parent else {
            return self.subtasks(id).into_iter().map(|t| t.id).collect();
        };
        let siblings = self.subtasks(parent);
        let mut out = Vec::new();
        push_shown_through(Some(id), &siblings, &mut out);
        out.into_iter().map(|t| t.id).collect()
    }
}

/// Appends the tasks of `sorted` that are shown through `via`, each followed
/// by its own, keeping the order of `sorted`.
fn push_shown_through<'a>(via: Option<TaskId>, sorted: &[&'a Task], out: &mut Vec<&'a Task>) {
    for t in sorted.iter().filter(|t| t.via == via) {
        // Broken data only: a loop of `via` would never end.
        if out.iter().any(|o| o.id == t.id) {
            continue;
        }
        out.push(t);
        push_shown_through(Some(t.id), sorted, out);
    }
}
