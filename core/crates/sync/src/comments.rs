//! Comments on tasks (docs/adr/0040): a thread under a task, in the list's
//! log like every other change. Who may write what is judged per op, in log
//! order, against the comments before it ([`comments_permitted`]).

use crate::list_state::Actor;
use crate::op::{Op, OpKind, TaskField};
use crate::replica::{CommentState, Replica};
use crate::workspace::{CommandError, Env, Workspace};
use todomu_crypto::Author;
use todomu_model::*;

/// The author a signer writes comments as.
pub(crate) fn comment_author(author: &Author) -> CommentAuthor {
    match author {
        Author::Member(u) => CommentAuthor::Member(*u),
        Author::Guest { link_id, .. } => CommentAuthor::Guest(*link_id),
    }
}

/// The rules for comments, on top of [`crate::list_state::permitted`]
/// (which lets anyone who may edit tasks write task fields):
///
/// | change | who |
/// |---|---|
/// | a new comment, on a task of the list | anyone who may edit tasks, as its author |
/// | an edit | its author |
/// | a delete | its author, or an owner |
/// | anything after a delete | nobody |
///
/// Every write names the comment's author, and that is the signer. A
/// create op holds no comments: they go on a task that exists. `replica`
/// is the state before the op.
pub(crate) fn comments_permitted(
    actor: Option<Actor>,
    author: &Author,
    op: &Op,
    replica: &Replica,
) -> bool {
    let (task, fields, created) = match &op.kind {
        OpKind::CreateTask { task, fields, .. } => (task, fields, true),
        OpKind::UpdateTask { task, fields } => (task, fields, false),
        OpKind::CreateList { .. }
        | OpKind::UpdateList { .. }
        | OpKind::CreateDocument { .. }
        | OpKind::UpdateDocument { .. }
        | OpKind::Record { .. } => return true,
    };
    let signer = comment_author(author);
    fields.iter().all(|f| {
        let TaskField::Comment { id, comment } = f else {
            return true;
        };
        if created || actor.is_none() {
            return false;
        }
        match (comment, replica.comment_state(op.list, *task, *id)) {
            (Some(c), CommentState::Unknown) => {
                c.is_valid() && c.author == signer && replica.has_task(op.list, *task)
            }
            (Some(c), CommentState::Live(by)) => c.is_valid() && c.author == signer && by == signer,
            (None, CommentState::Live(by)) => by == signer || actor == Some(Actor::Owner),
            (_, CommentState::Deleted) | (None, CommentState::Unknown) => false,
        }
    })
}

/// Whether `op` writes a comment.
pub(crate) fn holds_comments(op: &Op) -> bool {
    matches!(
        &op.kind,
        OpKind::CreateTask { fields, .. } | OpKind::UpdateTask { fields, .. }
            if fields.iter().any(|f| matches!(f, TaskField::Comment { .. }))
    )
}

/// Who I write comments as in a list, and whether I own it: I may edit
/// and delete my own comments, and an owner may delete anyone's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommentRights {
    /// Who my comments are written as.
    pub me: CommentAuthor,
    /// I own the list.
    pub owner: bool,
}

impl CommentRights {
    /// Whether I may change the text of `c`: only if I wrote it.
    pub fn may_edit(&self, c: &CommentInfo) -> bool {
        c.author == self.me
    }

    /// Whether I may delete `c`: if I wrote it, or own the list.
    pub fn may_delete(&self, c: &CommentInfo) -> bool {
        c.author == self.me || self.owner
    }
}

impl<E: Env> Workspace<E> {
    /// Comments on `task` of `list`, as this device sees them (my pending
    /// ones too): writes a new one as me, trimmed. One write holding
    /// nothing else, so an app without the field loses no other edit.
    /// Refused as [`CommandError::NotAllowed`] when the text is empty or
    /// too long, or I may not edit the list.
    pub fn add_comment(
        &mut self,
        list: ListId,
        task: TaskId,
        text: &str,
    ) -> Result<CommentId, CommandError> {
        self.task_in_list(list, task)?;
        let comment = Comment {
            author: comment_author(&self.me_author()),
            text: text.trim().to_string(),
        };
        if !comment.is_valid() {
            return Err(CommandError::NotAllowed);
        }
        let id = CommentId::from_random_bytes(self.random());
        self.write_comment(list, task, id, Some(comment))?;
        Ok(id)
    }

    /// Changes the text of my comment `id`. Only its author may.
    pub fn edit_comment(
        &mut self,
        list: ListId,
        task: TaskId,
        id: CommentId,
        text: &str,
    ) -> Result<(), CommandError> {
        self.task_in_list(list, task)?;
        let comment = Comment {
            author: comment_author(&self.me_author()),
            text: text.trim().to_string(),
        };
        if !comment.is_valid() {
            return Err(CommandError::NotAllowed);
        }
        self.write_comment(list, task, id, Some(comment))
    }

    /// Deletes comment `id`, for good: mine, or anyone's if I own the list.
    pub fn delete_comment(
        &mut self,
        list: ListId,
        task: TaskId,
        id: CommentId,
    ) -> Result<(), CommandError> {
        self.task_in_list(list, task)?;
        self.write_comment(list, task, id, None)
    }

    /// What I may do with the comments in `list`, as this device sees it
    /// now (docs/adr/0040). `None` if I can't write to it.
    pub fn comment_rights(&self, list: ListId) -> Option<CommentRights> {
        let state = self.lists.get(&list)?;
        state.keyring()?;
        let admin = state.admin_view();
        let actor = self.local_actor(state, &admin)?;
        // A viewer doesn't comment (docs/adr/0053).
        if !actor.edits_tasks() {
            return None;
        }
        Some(CommentRights {
            me: comment_author(&self.me_author()),
            owner: actor == Actor::Owner,
        })
    }

    fn write_comment(
        &mut self,
        list: ListId,
        task: TaskId,
        id: CommentId,
        comment: Option<Comment>,
    ) -> Result<(), CommandError> {
        self.commit(list, |_| OpKind::UpdateTask {
            task,
            fields: vec![TaskField::Comment { id, comment }],
        })?;
        Ok(())
    }

    /// `task`, shown in `list`.
    fn task_in_list(&self, list: ListId, task: TaskId) -> Result<(), CommandError> {
        match self.snapshot().task(task) {
            Some(t) if t.list_id == list => Ok(()),
            _ => Err(CommandError::UnknownTask),
        }
    }

    /// Test only (the simulator): writes `fields` to `task` of `list`
    /// without the local checks, as a buggy or hostile app would. The log
    /// judges it like any other op.
    #[cfg(feature = "forge")]
    pub fn forge_task_write(
        &mut self,
        list: ListId,
        task: TaskId,
        fields: Vec<TaskField>,
    ) -> Result<(), CommandError> {
        self.commit_unchecked(list, |_| OpKind::UpdateTask { task, fields })?;
        Ok(())
    }

    /// Test only (the simulator): writes `kind` to `list` without the
    /// local checks, as a buggy or hostile app would (a viewer's change,
    /// docs/adr/0053). The log judges it like any other op.
    #[cfg(feature = "forge")]
    pub fn forge_write(&mut self, list: ListId, kind: OpKind) -> Result<(), CommandError> {
        self.commit_unchecked(list, |_| kind)?;
        Ok(())
    }
}
