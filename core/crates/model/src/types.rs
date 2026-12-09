//! The data model (brief §5). Fields marked *encrypted* never leave the
//! device in plaintext; only ids, list membership and op ordering are
//! visible to the server.

use crate::attachment::AttachmentInfo;
use crate::comment::CommentInfo;
use crate::ids::*;
use crate::tags::Tag;
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use todomu_hlc::Hlc;
use todomu_ordering::FractionalIndex;
use todomu_recurrence::{Recurrence, When};

// ---- Lists & sharing ----

/// A list: its own log, key and members (docs/spec/1-model.md, 1.2 and 1.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct List {
    /// Immutable.
    pub id: ListId,
    /// Encrypted.
    pub name: String,
    /// Position among the user's lists.
    pub sort_key: FractionalIndex,
    /// App users with access. Sorted by user id.
    pub members: Vec<Member>,
    /// Browser-guest links, including revoked ones (kept so their past edits
    /// stay attributable). Sorted by link id.
    pub share_links: Vec<ShareLink>,
    /// The current list-key epoch. Bumps on member removal or link
    /// revocation. Filled in by the sync layer from the key log.
    pub key_epoch: u32,
    /// Archived lists keep their tasks but leave Today, tags, saved views
    /// and the other views across lists.
    pub archived: bool,
    /// The HLC of the earliest create op.
    pub created_at: Hlc,
    /// Encrypted; the same for every member, like the name.
    pub appearance: ListAppearance,
    /// What the list holds (docs/adr/0047): set when it's made, never
    /// changed.
    pub kind: ListKind,
}

/// What a list holds (docs/adr/0047). Its number is the list's `Kind`
/// field; a list of a kind an app doesn't know is hidden.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ListKind {
    /// Tasks: every list from before kinds, and every list made as one.
    #[default]
    Tasks,
    /// Documents: a vault, shown in the Vault and nowhere else.
    Vault,
    /// One recovery helper's part of my recovery secret (docs/adr/0053):
    /// me its owner, the helper a viewer. Shown in no list of lists.
    Helper,
}

impl ListKind {
    /// The kind's number, as written in the list's `Kind` field.
    pub fn number(self) -> u32 {
        match self {
            ListKind::Tasks => 0,
            ListKind::Vault => 1,
            ListKind::Helper => 2,
        }
    }

    /// The kind numbered `n`, if this app knows it.
    pub fn from_number(n: u32) -> Option<ListKind> {
        match n {
            0 => Some(ListKind::Tasks),
            1 => Some(ListKind::Vault),
            2 => Some(ListKind::Helper),
            _ => None,
        }
    }
}

/// How a list is drawn (issue #52): a white icon on a circle of one of the
/// color themes. Ids are the apps' own, as in [`Profile`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ListAppearance {
    /// One of [`ListAppearance::ICONS`] (Bootstrap Icons names).
    pub icon: String,
    /// One of [`ListAppearance::COLORS`]; `None`: each viewer's own theme
    /// color.
    pub color: Option<String>,
}

impl ListAppearance {
    /// The icon of a list that never set one, and of an unknown icon.
    pub const DEFAULT_ICON: &str = "list-task";
    /// In the order the pickers show them.
    pub const ICONS: [&str; 24] = [
        "list-task",
        "bag-dash",
        "house-door",
        "cart",
        "fork-knife",
        "airplane",
        "balloon",
        "briefcase",
        "book",
        "pencil",
        "wrench",
        "cake",
        "gift",
        "mortarboard",
        "heart-pulse",
        "heart",
        "triangle",
        "bar-chart",
        "cash-stack",
        "calendar-event",
        "pin-angle",
        "lightning",
        "sun",
        "moon-stars",
    ];
    /// The color themes' names.
    pub const COLORS: [&str; 4] = ["green", "blue", "purple", "mono"];
    const MAX_ID: usize = 24;

    /// An icon or color id that is a plain lowercase word, known or not: a
    /// newer app may know more icons and colors.
    pub fn is_valid_id(id: &str) -> bool {
        !id.is_empty()
            && id.len() <= Self::MAX_ID
            && id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }

    /// Both ids are well formed.
    pub fn is_valid(&self) -> bool {
        Self::is_valid_id(&self.icon) && self.color.as_deref().is_none_or(Self::is_valid_id)
    }

    /// What this app can draw: an unknown icon becomes the default one, an
    /// unknown color the viewer's own.
    pub fn known(self) -> Self {
        Self {
            icon: if Self::ICONS.contains(&self.icon.as_str()) {
                self.icon
            } else {
                Self::DEFAULT_ICON.to_string()
            },
            color: self.color.filter(|c| Self::COLORS.contains(&c.as_str())),
        }
    }
}

impl Default for ListAppearance {
    fn default() -> Self {
        Self {
            icon: Self::DEFAULT_ICON.to_string(),
            color: None,
        }
    }
}

/// A list member: an app user with access to the list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    /// Must equal the id derived from `keys`; the sync layer rejects ops
    /// that say otherwise.
    pub user: UserId,
    /// The member's public keys: ops are verified and list keys wrapped
    /// with them.
    pub keys: MemberKeys,
    /// What the member may do in the list.
    pub role: Role,
    /// Encrypted; chosen by the member and shown to the list only.
    pub display_name: Option<String>,
}

/// What a member shows the people they share lists with (issue #5).
/// Encrypted like everything in a list. Ids are the apps' own: `avatar`
/// names one of the drawn avatars (`None`: the initial in a circle),
/// `color` one of the color themes.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Profile {
    /// At most [`Profile::MAX_NAME`] characters; may be empty.
    pub name: String,
    /// A drawn avatar's id, or `None` for the initial in a circle.
    pub avatar: Option<String>,
    /// A color theme's id.
    pub color: String,
}

impl Profile {
    /// Longest name, in characters.
    pub const MAX_NAME: usize = 60;
    const MAX_ID: usize = 24;

    /// Short, and ids that are plain lowercase words.
    pub fn is_valid(&self) -> bool {
        let id = |s: &str| {
            !s.is_empty()
                && s.len() <= Self::MAX_ID
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        self.name.chars().count() <= Self::MAX_NAME
            && self.avatar.as_deref().is_none_or(id)
            && id(&self.color)
    }
}

/// A member's public keys (Ed25519 for signatures, X25519 for key wrapping).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MemberKeys {
    /// Ed25519 public key: verifies the member's ops.
    pub sign: [u8; 32],
    /// X25519 public key: list keys are wrapped to it.
    pub agree: [u8; 32],
}

/// A member's role (docs/adr/0007, docs/adr/0053). The order is the wire
/// order: ops write a role as its index, so new roles go at the end.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Role {
    /// Edits, and also manages members and share links and can delete the
    /// list. A list always keeps an owner.
    Owner,
    /// Edits the list and its tasks.
    Editor,
    /// Reads everything and can leave; writes only the fields every member
    /// writes for themselves (docs/adr/0053).
    Viewer,
}

impl Role {
    /// Whether this role may change what the list holds (owners and
    /// editors; a viewer only reads).
    pub fn can_edit(self) -> bool {
        matches!(self, Role::Owner | Role::Editor)
    }
}

/// A browser-guest link. The link secret lives only in the URL fragment,
/// which browsers never send to the server; it decrypts a copy of the list
/// key (see the `crypto` crate).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareLink {
    /// Immutable.
    pub id: ShareLinkId,
    /// The member who made the link.
    pub created_by: UserId,
    /// Encrypted, e.g. "Trip with Anna".
    pub label: Option<String>,
    /// Revoking rotates the list key. A link also stops working when its
    /// creator stops being a member.
    pub revoked: bool,
    /// The link's public keys, derived from its secret: `auth_key` checks
    /// guests (the server gets it too), `agree_key` receives list keys. The
    /// secret itself is never stored in the list, so people who can read
    /// the list can't use another link's access.
    pub auth_key: [u8; 32],
    /// X25519 public key that list keys are wrapped to (see `auth_key`).
    pub agree_key: [u8; 32],
}

// ---- Tasks ----

/// A task (docs/spec/1-model.md, 1.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Task {
    /// Immutable.
    pub id: TaskId,
    /// Immutable. Moving a task to another list is a copy plus a delete,
    /// because lists are separate encryption domains.
    pub list_id: ListId,
    /// The shown parent (docs/adr/0023): a shown top-level task of the same
    /// list, or `None`. Never a subtask, so one level only.
    pub parent: Option<TaskId>,
    /// The task this one is shown through: its link, when that link is
    /// itself a subtask. `None` when linked straight to `parent`, and for
    /// top-level tasks.
    pub via: Option<TaskId>,
    /// Encrypted.
    pub title: String,
    /// Encrypted.
    pub notes: Option<String>,
    /// Position among siblings. Ties (rare, from concurrent inserts) are
    /// broken by id; see [`crate::sibling_order`].
    pub sort_key: FractionalIndex,
    /// Open, done or let go.
    pub state: TaskState,
    /// When I intend to do it. Moves freely and is never "overdue".
    pub planned_for: Option<When>,
    /// A real hard deadline. Rare and explicit.
    pub deadline: Option<When>,
    /// The series, for a recurring task; `planned_for` holds the current
    /// occurrence. An invalid recurrence reads as `None`.
    pub recurrence: Option<Recurrence>,
    /// For recurring tasks: the series date of the current occurrence.
    /// Usually `planned_for`'s date, but differs when this one occurrence
    /// was moved ("edit this instance, not the series").
    pub occurrence: Option<NaiveDate>,
    /// Reminder rules. Writers normalise them ([`normalize_reminders`]);
    /// readers don't check.
    pub reminders: Vec<ReminderRule>,
    /// Shared lists only.
    pub assignee: Option<Assignee>,
    /// Files on the task (docs/adr/0026), by when they were added, then
    /// id. Without keys or bytes; the workspace hands out the full record.
    pub attachments: Vec<AttachmentInfo>,
    /// Immutable.
    pub created_at: Hlc,
    /// The latest edit to any field. Drives "fade to Someday"; derived by
    /// the sync layer, never written on its own.
    pub last_touched: Hlc,
    /// Tags (docs/adr/0038), by name ignoring case. Encrypted.
    pub tags: Vec<Tag>,
    /// Flagged as more important than the others (docs/adr/0039). Sorts
    /// first in Today; a list keeps its own order.
    pub flagged: bool,
    /// Comments on the task (docs/adr/0040), oldest first, deleted ones
    /// left out.
    pub comments: Vec<CommentInfo>,
}

impl Task {
    /// Neither done nor let go.
    pub fn is_open(&self) -> bool {
        matches!(self.state, TaskState::Open)
    }

    /// Whether the task has a parent.
    pub fn is_subtask(&self) -> bool {
        self.parent.is_some()
    }
}

/// Who a task is assigned to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Assignee {
    /// A member of the list.
    Member(UserId),
    /// A browser guest, identified only by the link they use.
    Guest(ShareLinkId),
}

/// Whether a task is open or closed (docs/spec/1-model.md, 1.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TaskState {
    /// Not closed. Reopening writes this.
    Open,
    /// Ticked off.
    Done {
        /// The HLC of the op that closed it; its wall time is when.
        at: Hlc,
    },
    /// First-class "not doing this", kept in history without guilt
    /// (anti-guilt rule 6).
    LetGo {
        /// The HLC of the op that closed it; its wall time is when.
        at: Hlc,
    },
}

// ---- Reminders ----

/// One reminder on a task: a base and an offset before it
/// (docs/spec/1-model.md, 1.4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ReminderRule {
    /// Which date it is relative to.
    pub base: ReminderBase,
    /// How long before the base it fires.
    pub offset: ReminderOffset,
}

/// Which date a reminder is relative to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ReminderBase {
    /// The task's `planned_for` (its current occurrence, if recurring).
    PlannedFor,
    /// The task's `deadline`.
    Deadline,
}

/// When a reminder fires, relative to its base. Whole days count in
/// calendar days (wall-clock time), so "1 day before 09:00" is 09:00 the day
/// before even across a daylight-saving change; the rest counts in real
/// minutes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ReminderOffset {
    /// At the base itself.
    AtTime,
    /// Some minutes before the base.
    Before {
        /// Minutes before, 1 to [`MAX_MINUTES_BEFORE`] when normalised.
        minutes: u32,
    },
}

impl ReminderOffset {
    /// Minutes before the base (0 for [`ReminderOffset::AtTime`]).
    pub fn minutes(&self) -> u32 {
        match *self {
            ReminderOffset::AtTime => 0,
            ReminderOffset::Before { minutes } => minutes,
        }
    }

    /// `AtTime` for 0, otherwise `Before`.
    pub fn from_minutes(minutes: u32) -> Self {
        match minutes {
            0 => ReminderOffset::AtTime,
            minutes => ReminderOffset::Before { minutes },
        }
    }
}

/// At most this many reminders per task.
pub const MAX_REMINDERS: usize = 8;
/// A reminder fires at most this long before its base: 31 days.
pub const MAX_MINUTES_BEFORE: u32 = 31 * 24 * 60;

/// Why [`normalize_reminders`] refused a task's reminders.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReminderError {
    /// More than [`MAX_REMINDERS`] rules, after removing duplicates.
    #[error("at most {MAX_REMINDERS} reminders per task")]
    TooMany,
    /// A rule more than [`MAX_MINUTES_BEFORE`] before its base.
    #[error("a reminder can be at most 31 days before")]
    TooEarly,
}

/// Checks a task's reminders and puts them in a canonical order: sorted,
/// without duplicates, `Before { minutes: 0 }` written as `AtTime`.
///
/// Reminders from other devices aren't checked on arrival; the planner
/// clamps what it reads instead.
pub fn normalize_reminders(
    mut rules: Vec<ReminderRule>,
) -> Result<Vec<ReminderRule>, ReminderError> {
    for r in &mut rules {
        if r.offset.minutes() > MAX_MINUTES_BEFORE {
            return Err(ReminderError::TooEarly);
        }
        r.offset = ReminderOffset::from_minutes(r.offset.minutes());
    }
    rules.sort_by_key(|r| (r.base, std::cmp::Reverse(r.offset.minutes())));
    rules.dedup();
    if rules.len() > MAX_REMINDERS {
        return Err(ReminderError::TooMany);
    }
    Ok(rules)
}
