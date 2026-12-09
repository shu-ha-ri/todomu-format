//! Comments on tasks (docs/adr/0040): the thread on the task screen, and
//! which comments a sync round brought, for the app to notify about.
//!
//! What's new is told by comparing the comments a round ended with to
//! those known when it began, in lists I was already in then. So nothing
//! is reported from a list that arrives in the round (one I just joined,
//! a restore, a new device), nor my own from another device. Nothing is
//! stored for it: an app that quits during a round misses those, and none
//! is ever reported twice.

use crate::text::*;
use crate::{Client, ClientError, CommentItem, CommentNotice, Env, SyncReport};
use std::collections::{BTreeMap, BTreeSet};
use todomu_model::{CommentAuthor, CommentId, CommentInfo, ListId, Profile, Snapshot, UserId};

/// Most comments one round reports: the newest. A device back after a
/// long time offline doesn't flood the person.
pub const MAX_REPORTED_COMMENTS: usize = 20;

/// The comments of each list I was in when a round began.
pub(crate) type Known = BTreeMap<ListId, BTreeSet<CommentId>>;

fn parse_comment_id(s: &str) -> Result<CommentId, ClientError> {
    uuid::Uuid::try_parse(s)
        .map(CommentId)
        .map_err(|_| ClientError::invalid(format!("not a comment id: {s:?}")))
}

/// Who wrote a comment, as shown.
struct Shown {
    id: String,
    guest: bool,
    name: Option<String>,
    avatar: Option<String>,
    color: Option<String>,
}

impl<E: Env> Client<E> {
    /// The task's comments, oldest first, with who wrote them and what I
    /// may do with each.
    pub fn comments(&self, task: &str) -> Result<Vec<CommentItem>, ClientError> {
        let snap = self.ws.snapshot();
        let t = snap
            .task(parse_task_id(task)?)
            .ok_or(ClientError::UnknownTask)?;
        let rights = self.ws.comment_rights(t.list_id);
        let me = self.ws.user_id().map(CommentAuthor::Member);
        Ok(t.comments
            .iter()
            .map(|c| {
                let by = self.author(&snap, t.list_id, c.author);
                CommentItem {
                    id: c.id.0.to_string(),
                    author_id: by.id,
                    guest: by.guest,
                    author_name: by.name,
                    author_avatar: by.avatar,
                    author_color: by.color,
                    mine: Some(c.author) == me,
                    text: c.text.clone(),
                    written_ms: ms(c.written.wall_ms),
                    edited_ms: c.edited.map(|h| ms(h.wall_ms)),
                    can_edit: rights.is_some_and(|r| r.may_edit(c)),
                    can_delete: rights.is_some_and(|r| r.may_delete(c)),
                }
            })
            .collect())
    }

    /// Writes a comment on the task as me, trimmed, for everyone in the
    /// list. Its id. `NotAllowed` when it is empty or longer than 4,000
    /// characters, or I can't edit the list; `ReadOnly` if I view it
    /// (docs/adr/0053).
    pub fn add_comment(&mut self, task: &str, text: &str) -> Result<String, ClientError> {
        let (list, task) = self.task_of(task)?;
        let id = self.ws.add_comment(list, task, text)?;
        self.saved(id.0.to_string())
    }

    /// Changes the text of a comment of mine.
    pub fn edit_comment(
        &mut self,
        task: &str,
        comment: &str,
        text: &str,
    ) -> Result<(), ClientError> {
        let (list, task) = self.task_of(task)?;
        self.ws
            .edit_comment(list, task, parse_comment_id(comment)?, text)?;
        self.save()
    }

    /// Deletes a comment, for everyone and for good: mine, or anyone's in
    /// a list I own.
    pub fn delete_comment(&mut self, task: &str, comment: &str) -> Result<(), ClientError> {
        let (list, task) = self.task_of(task)?;
        self.ws
            .delete_comment(list, task, parse_comment_id(comment)?)?;
        self.save()
    }

    fn task_of(&self, task: &str) -> Result<(ListId, todomu_model::TaskId), ClientError> {
        let id = parse_task_id(task)?;
        let list = self
            .ws
            .snapshot()
            .task(id)
            .map(|t| t.list_id)
            .ok_or(ClientError::UnknownTask)?;
        Ok((list, id))
    }

    /// The name, avatar and color a comment's author is shown with: their
    /// profile in the list (mine as I set it), or as I know them
    /// (docs/adr/0036); a guest by the link's label.
    fn author(&self, snap: &Snapshot, list: ListId, author: CommentAuthor) -> Shown {
        match author {
            CommentAuthor::Member(user) => {
                let profile = self.profile_of(list, user);
                let member = snap
                    .list(list)
                    .and_then(|l| l.members.iter().find(|m| m.user == user));
                Shown {
                    id: user_id_text(&user),
                    guest: false,
                    name: profile
                        .as_ref()
                        .map(|p| p.name.clone())
                        .filter(|n| !n.is_empty())
                        .or_else(|| member.and_then(|m| m.display_name.clone())),
                    avatar: profile.as_ref().and_then(|p| p.avatar.clone()),
                    color: profile.map(|p| p.color),
                }
            }
            CommentAuthor::Guest(link) => Shown {
                id: link.to_string(),
                guest: true,
                name: snap
                    .list(list)
                    .and_then(|l| l.share_links.iter().find(|s| s.id == link))
                    .and_then(|s| s.label.clone())
                    .filter(|n| !n.is_empty()),
                avatar: None,
                color: None,
            },
        }
    }

    fn profile_of(&self, list: ListId, user: UserId) -> Option<Profile> {
        if self.ws.user_id() == Some(user) {
            if let Some(p) = self.ws.profile() {
                return Some(p);
            }
        }
        self.ws.profiles(list).remove(&user).or_else(|| {
            self.ws
                .known_people()
                .into_iter()
                .find(|p| p.identity.user_id() == user)
                .and_then(|p| p.profile)
        })
    }

    /// At the start of a round: the comments known in each list I'm in,
    /// unless a round that stopped early left them for this one.
    pub(crate) fn note_comments_before(&mut self) {
        if self.comments_before.is_none() {
            self.comments_before = self.known_comments();
        }
    }

    fn known_comments(&self) -> Option<Known> {
        let me = self.ws.user_id()?;
        Some(
            self.ws
                .lists()
                .into_iter()
                .filter_map(|list| {
                    let confirmed = self.ws.confirmed(list)?;
                    let member = self
                        .ws
                        .admin(list)
                        .is_some_and(|a| a.members().any(|m| m.user == me));
                    (member && confirmed.list_created(list))
                        .then(|| (list, confirmed.comment_ids(list)))
                })
                .collect(),
        )
    }

    /// At the end of a round: the comments by others it brought into lists
    /// I was in, the newest [`MAX_REPORTED_COMMENTS`]. A round that
    /// stopped early reports none and keeps what was known for the next.
    pub(crate) fn report_comments(&mut self, report: &mut SyncReport) {
        if report.problem.is_some() {
            return;
        }
        let Some(before) = self.comments_before.take() else {
            return;
        };
        let Some(me) = self.ws.user_id() else {
            return;
        };
        let snap = self.ws.snapshot();
        let mut new: Vec<(&todomu_model::Task, &CommentInfo)> = snap
            .tasks
            .iter()
            .filter_map(|t| Some((t, before.get(&t.list_id)?)))
            .flat_map(|(t, known)| {
                t.comments
                    .iter()
                    .filter(move |c| !known.contains(&c.id))
                    .map(move |c| (t, c))
            })
            .filter(|(_, c)| c.author != CommentAuthor::Member(me))
            .collect();
        new.sort_by_key(|(_, c)| (c.written, c.id));
        let skip = new.len().saturating_sub(MAX_REPORTED_COMMENTS);
        for (t, c) in new.into_iter().skip(skip) {
            let by = self.author(&snap, t.list_id, c.author);
            report.comments.push(CommentNotice {
                id: format!("todomu-comment-{}", c.id.0),
                list_id: t.list_id.to_string(),
                list_name: snap
                    .list(t.list_id)
                    .map(|l| l.name.clone())
                    .unwrap_or_default(),
                task_id: t.id.to_string(),
                task_title: t.title.clone(),
                comment_id: c.id.0.to_string(),
                author_name: by.name,
                guest: by.guest,
                text: c.text.clone(),
            });
        }
    }
}

fn ms(wall_ms: u64) -> i64 {
    i64::try_from(wall_ms).unwrap_or(i64::MAX)
}
