//! Comments on tasks (issue #109, docs/adr/0040): a thread under a task,
//! each comment with its author and when it was written. What travels in
//! the list's log is a [`Comment`]: who wrote it and what it says.

use crate::ids::{CommentId, ShareLinkId, UserId};
use serde::{Deserialize, Serialize};
use std::fmt;
use todomu_hlc::Hlc;

/// Who wrote a comment: a member, or a browser guest on a share link (all
/// guests on one link are one author).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CommentAuthor {
    /// A member of the list.
    Member(UserId),
    /// The guests on this share link.
    Guest(ShareLinkId),
}

/// One comment, as each write of it carries it. Every write names the
/// same author, who signed it: the log refuses any other (docs/adr/0040).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Comment {
    /// Who wrote it: the op's signer.
    pub author: CommentAuthor,
    /// Encrypted. Trimmed, not empty, at most [`Comment::MAX_TEXT`]
    /// characters; line breaks inside are kept.
    pub text: String,
}

impl Comment {
    /// Characters. Even at four bytes each, the op fits a log entry.
    pub const MAX_TEXT: usize = 4000;

    /// Whether devices take it: trimmed, not empty, not too long. An op
    /// carrying one that isn't is refused whole (`comments_permitted`).
    pub fn is_valid(&self) -> bool {
        !self.text.is_empty()
            && self.text.trim() == self.text
            && self.text.chars().count() <= Self::MAX_TEXT
    }
}

/// The text stays out of logs.
impl fmt::Debug for Comment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Comment")
            .field("author", &self.author)
            .field(
                "text",
                &format_args!("<{} chars>", self.text.chars().count()),
            )
            .finish()
    }
}

/// A comment as a task shows it ([`crate::Task::comments`]), oldest first.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CommentInfo {
    /// The comment's id on its task.
    pub id: CommentId,
    /// Who wrote it.
    pub author: CommentAuthor,
    /// The text of the newest write.
    pub text: String,
    /// The first write: when it was written. Comments are shown in this
    /// order, then by id.
    pub written: Hlc,
    /// The newest edit, if it was edited.
    pub edited: Option<Hlc>,
}

impl fmt::Debug for CommentInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommentInfo")
            .field("id", &self.id)
            .field("author", &self.author)
            .field(
                "text",
                &format_args!("<{} chars>", self.text.chars().count()),
            )
            .field("written", &self.written)
            .field("edited", &self.edited)
            .finish()
    }
}
