//! What the apps receive: plain records with string ids and ISO dates, so
//! every binding (Swift, Kotlin, TypeScript) maps them one to one.
//!
//! Field names serialise as camelCase for the web binding. The UniFFI
//! binding (`todomu-ffi`) uses these definitions as they are: with the
//! `uniffi` feature they derive the UniFFI traits.
//!
//! The TypeScript declarations are derived from these definitions too
//! (the `ts` feature, which only `todomu-wasm` turns on).

use serde::{Deserialize, Serialize};

/// One list, as the list overview shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ListItem {
    /// The list's id.
    pub id: String,
    /// The list's name.
    pub name: String,
    /// Open top-level tasks.
    pub open_tasks: u32,
    /// More than one member, or any live share link.
    pub shared: bool,
    /// Archived for everyone in it
    /// ([`Client::set_list_archived`](crate::Client::set_list_archived)).
    pub archived: bool,
    /// My role here. A browser guest has none.
    pub my_role: Option<MemberRole>,
    /// Whether I may change the list and its tasks: an owner or editor
    /// (or a guest on a live link, who changes tasks). `false` for a
    /// viewer (docs/adr/0053): hide the new task field, check boxes,
    /// dragging, editing, comments, attachments and the list settings
    /// other than leaving; such a change is `ReadOnly`.
    pub can_edit: bool,
    /// One of the core's list icons, drawn white on a circle.
    pub icon: String,
    /// The circle's color, one of the core's list colors. Without one:
    /// my own theme color.
    pub color: Option<String>,
    /// My Inbox (docs/adr/0027): first in the lists, mine alone, and it
    /// can't be renamed, shared, archived or deleted. Show its name
    /// localized ("Inbox" is stored).
    pub inbox: bool,
}

/// A list an invitation link names that this device already follows
/// ([`Client::invitation_list`](crate::Client::invitation_list)).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct JoinedList {
    /// The list's (or vault's) id, from the link.
    pub id: String,
    /// `None` until the list arrives: joined, but no owner's device has
    /// synced since adding me. Also `None` for a vault.
    pub list: Option<ListItem>,
    /// The vault, when the link names one (docs/adr/0047).
    pub vault: Option<VaultItem>,
}

// ---- the Vault (docs/adr/0047) ----

/// One vault, as the Vault shows it. Its members, renaming, leaving and
/// deleting work as a list's, with the list calls and this id; it has no
/// share links.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct VaultItem {
    /// The vault's id; the list calls take it too.
    pub id: String,
    /// The vault's name.
    pub name: String,
    /// How many documents it holds.
    pub documents: u32,
    /// More than one member.
    pub shared: bool,
    /// My role here; `None` if I'm not among its members.
    pub my_role: Option<MemberRole>,
    /// Whether I may change the vault and its documents: an owner or
    /// editor. `false` for a viewer (docs/adr/0053): hide adding,
    /// scanning and editing documents and files.
    pub can_edit: bool,
}

/// What a document is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
pub enum DocumentKind {
    /// A contract.
    Contract,
    /// An insurance policy.
    Insurance,
    /// A tax document.
    Tax,
    /// An ID document, such as a passport.
    Id,
    /// A medical document.
    Medical,
    /// A warranty.
    Warranty,
    /// A letter.
    Letter,
    /// Also any kind a newer app knows.
    Other,
}

/// Which of a document's dates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
pub enum DocumentDate {
    /// When it expires, such as an ID.
    ValidUntil,
    /// When it renews, such as a policy.
    RenewsOn,
    /// The last day to cancel it.
    CancelBy,
}

/// A date of a document: which, and the day (`2026-01-31`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct DocumentDateItem {
    /// Which date it is.
    pub which: DocumentDate,
    /// The day, `YYYY-MM-DD`.
    pub date: String,
}

/// One document. Its files are attachments: the attachment calls take its
/// id where they take a task's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct DocumentItem {
    /// The document's id.
    pub id: String,
    /// The vault it's in.
    pub vault_id: String,
    /// That vault's name; empty if this device doesn't have the vault.
    pub vault_name: String,
    /// Its title.
    pub title: String,
    /// What it is.
    pub kind: DocumentKind,
    /// Its notes, if any.
    pub notes: Option<String>,
    /// Its dates, in the order valid until, renews on, cancel by; only
    /// the ones set.
    pub dates: Vec<DocumentDateItem>,
    /// The earliest date from today on: what the Vault sorts by.
    pub next_date: Option<DocumentDateItem>,
    /// How many files it holds (at most 20).
    pub file_count: u32,
    /// By name ignoring case.
    pub tags: Vec<String>,
    /// The linked tasks this device can see
    /// ([`Client::document_tasks`](crate::Client::document_tasks)).
    pub task_count: u32,
    /// Whether I may change the document: its vault's
    /// [`VaultItem::can_edit`].
    pub can_edit: bool,
}

/// A member's role in a list or vault (docs/adr/0053).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
pub enum MemberRole {
    /// Manages members, share links and the list itself.
    Owner,
    /// Edits the list and its tasks.
    Editor,
    /// Reads everything and can leave, nothing else (docs/adr/0053). Shown
    /// as "Viewer".
    Viewer,
}

/// Someone with the app who's in a list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct MemberItem {
    /// The member's user id (64 hex digits).
    pub user_id: String,
    /// What they may do here.
    pub role: MemberRole,
    /// This device's user.
    pub me: bool,
    /// From the member's profile (issue #5), if they set one.
    pub display_name: Option<String>,
    /// The member's avatar id. Without one: their initial in a circle.
    pub avatar: Option<String>,
    /// The member's color id (a color theme's name).
    pub color: Option<String>,
    /// Added, but hasn't joined yet: their profile isn't in the list
    /// (docs/adr/0022). Shown as "Invited".
    pub invited: bool,
}

/// An invitation waiting for my answer (docs/adr/0022): "Anna added you
/// to Groceries", "through your link Mathilda".
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct InvitationItem {
    /// Use as the id of its notification. The same invitation always has
    /// the same id.
    pub id: String,
    /// What to accept or decline.
    pub list_id: String,
    /// The list's name.
    pub list_name: String,
    /// The inviter's user id (64 hex digits).
    pub inviter_id: String,
    /// From the inviter's profile, which they chose themselves, if they
    /// set a name.
    pub inviter_name: Option<String>,
    /// The inviter's avatar id. Without one: their initial in a circle.
    pub inviter_avatar: Option<String>,
    /// The inviter's color id.
    pub inviter_color: Option<String>,
    /// What I would be in the list.
    pub role: MemberRole,
    /// What the list is. `Helper`: "Anna asks you to be one of her
    /// recovery helpers" (docs/adr/0053); accept or decline it as any.
    pub kind: InvitationKind,
    /// The contact link of mine it came through, and what I called it.
    /// `None` when it came from someone I know, without a link
    /// (docs/adr/0036): show no "through your link" line then.
    pub link_id: Option<String>,
    /// What I called that link; `None` when `link_id` is.
    pub link_name: Option<String>,
}

/// What an invitation is to (docs/adr/0047, docs/adr/0053).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
pub enum InvitationKind {
    /// A list of tasks.
    List,
    /// A vault, in Files.
    Vault,
    /// To be one of the inviter's recovery helpers: the list holds my
    /// part of their recovery secret, and shows nowhere but People I help.
    Helper,
}

/// Someone I know (docs/adr/0036): on a list I'm on, or remembered from
/// one. "Previously connected to" in Add a person.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct PersonItem {
    /// What to add or forget.
    pub user_id: String,
    /// From their profile, if they set a name.
    pub display_name: Option<String>,
    /// Their avatar id. Without one: their initial in a circle.
    pub avatar: Option<String>,
    /// Their color id.
    pub color: Option<String>,
}

/// One of my contact links (docs/adr/0022).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ContactLinkItem {
    /// The link's id.
    pub id: String,
    /// What I called it; only my devices know.
    pub name: String,
    /// The day it was made, like `2026-11-05`.
    pub made: String,
    /// Stopped for good: invitations through it are no longer shown.
    pub stopped: bool,
}

/// A contact link just made. The URL holds the link's secret: show it as
/// a QR code or share it, but don't log it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct NewContactLink {
    /// The new link's id.
    pub id: String,
    /// The link, `<base>/contact#…`. It holds the link's secret.
    pub url: String,
}

/// What I show the people I share lists with (issue #5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ProfileItem {
    /// The name I show.
    pub name: String,
    /// One of the apps' avatar ids. Without one: my initial in a circle.
    pub avatar: Option<String>,
    /// A color theme's name, e.g. `green`.
    pub color: String,
}

/// A browser-guest link of a list. Its URL holds a secret that's stored
/// nowhere, so it's only available when the link is created.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ShareLinkItem {
    /// The link's id.
    pub id: String,
    /// What the link was named, such as who it's for; guests' comments
    /// show it as their name.
    pub label: Option<String>,
    /// The member who made it.
    pub created_by: String,
    /// Revoked, or its creator left: guests can't use it any more.
    pub revoked: bool,
}

/// A link just created: share `url` (it contains the link's secret).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
pub struct NewShareLink {
    /// The new link's id.
    pub id: String,
    /// The link, `<base>/l/…#…`. It holds the link's secret.
    pub url: String,
}

/// Who a task is assigned to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(tag = "type", rename_all_fields = "camelCase")]
pub enum Assignee {
    /// A member of the list.
    Member {
        /// The member's user id (64 hex digits).
        user_id: String,
    },
    /// The browser guests using one share link.
    Guest {
        /// The share link's id.
        link_id: String,
    },
}

/// How a task repeats (docs/adr/0005). Occurrences keep the time of day
/// and zone of the task's planned date.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct Recurrence {
    /// The schedule.
    pub rule: RecurrenceRule,
    /// The series starts here (`YYYY-MM-DD`); this date counts only if it
    /// matches the rule.
    pub start: String,
    /// "N days/weeks/… after I last did it" instead of a fixed schedule.
    /// Only the rule's interval and unit count then.
    pub from_completion: bool,
    /// When the series ends; `None`: never.
    pub ends: Option<RecurrenceEnd>,
}

/// A recurrence's schedule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(tag = "type", rename_all_fields = "camelCase")]
pub enum RecurrenceRule {
    /// Every `interval` days.
    Daily {
        /// At least 1.
        interval: u32,
    },
    /// No weekdays means the weekday of `start`.
    Weekly {
        /// At least 1.
        interval: u32,
        /// The weekdays it falls on.
        weekdays: Vec<Weekday>,
    },
    /// Every `interval` months, counted from the month of `start`.
    Monthly {
        /// At least 1.
        interval: u32,
        /// Which day of the month.
        day: MonthDay,
    },
    /// Every `interval` years in `month`, counted from the year of `start`.
    Yearly {
        /// At least 1.
        interval: u32,
        /// The month, 1–12.
        month: u32,
        /// Which day of that month.
        day: MonthDay,
    },
}

/// Which day of a month. Day 29–31 fall back to the last day of shorter
/// months.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(tag = "type", rename_all_fields = "camelCase")]
pub enum MonthDay {
    /// A day of the month.
    Day {
        /// 1–31.
        day: u8,
    },
    /// The last day of the month.
    Last,
    /// The `n`th (1–4) or last (-1) such weekday.
    Nth {
        /// 1–4, or -1 for the last.
        n: i8,
        /// Which weekday.
        weekday: Weekday,
    },
}

/// A day of the week.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
pub enum Weekday {
    /// Monday.
    Mon,
    /// Tuesday.
    Tue,
    /// Wednesday.
    Wed,
    /// Thursday.
    Thu,
    /// Friday.
    Fri,
    /// Saturday.
    Sat,
    /// Sunday.
    Sun,
}

/// When a series of occurrences ends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(tag = "type", rename_all_fields = "camelCase")]
pub enum RecurrenceEnd {
    /// No occurrences after this date (`YYYY-MM-DD`; it's included).
    Until {
        /// The last day, `YYYY-MM-DD`.
        date: String,
    },
    /// This many dates from the first match (fixed schedules only).
    Count {
        /// How many occurrences.
        count: u32,
    },
}

/// Where a task stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
pub enum TaskStatus {
    /// Not done yet.
    Open,
    /// Ticked off.
    Done,
    /// "Let go": a guilt-free "not doing this".
    LetGo,
}

/// A sub-task as its parent's editor shows it (docs/adr/0023).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct SubtaskItem {
    /// The sub-task's id.
    pub id: String,
    /// Its title.
    pub title: String,
    /// Not open: ticked or let go.
    pub done: bool,
    /// Open, done or let go.
    pub status: TaskStatus,
    /// The same text forms as in [`TaskItem`].
    pub planned_for: Option<String>,
    /// Its deadline, if it has one.
    pub deadline: Option<String>,
    /// Who it's assigned to, if anyone.
    pub assignee: Option<Assignee>,
    /// It has notes.
    pub has_notes: bool,
    /// For print only.
    pub notes: Option<String>,
    /// It repeats.
    pub repeats: bool,
    /// It has reminders.
    pub has_reminders: bool,
    /// Open: "Promote to task" is offered.
    pub can_promote: bool,
    /// Its tags, by name ignoring case (docs/adr/0038).
    pub tags: Vec<String>,
    /// Flagged (docs/adr/0039).
    pub flagged: bool,
}

/// A task that another task can become a sub-task of.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ParentChoice {
    /// The task's id.
    pub id: String,
    /// Its title.
    pub title: String,
}

/// What deleting a task takes along.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct DeleteInfo {
    /// A sub-task that takes nothing along: the question says "this
    /// sub-task", not "this task".
    pub subtask_alone: bool,
    /// How many sub-tasks go too.
    pub subtasks: u32,
    /// Ask before deleting: sub-tasks go too, or the task is a sub-task
    /// with more than a title.
    pub ask: bool,
}

/// One task with its sub-tasks.
///
/// Dates are text in one of three forms: `2026-11-05` (a day),
/// `2026-11-05T15:00` (a local time) or `2026-11-05T15:00[Europe/Berlin]`
/// (a time pinned to a zone).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct TaskItem {
    /// The task's id.
    pub id: String,
    /// The list it's in.
    pub list_id: String,
    /// The shown parent, for a sub-task.
    pub parent_id: Option<String>,
    /// The shown parent's title, for a sub-task.
    pub parent_title: Option<String>,
    /// An open sub-task: "Promote to task" is offered.
    pub can_promote: bool,
    /// Its title.
    pub title: String,
    /// Its notes, if any.
    pub notes: Option<String>,
    /// Open, done or let go.
    pub status: TaskStatus,
    /// When it's planned for, if it is.
    pub planned_for: Option<String>,
    /// Its deadline, if it has one.
    pub deadline: Option<String>,
    /// How it repeats, if it does.
    pub recurrence: Option<Recurrence>,
    /// Who it's assigned to, if anyone.
    pub assignee: Option<Assignee>,
    /// Its reminders; empty without.
    pub reminders: Vec<Reminder>,
    /// Empty for a sub-task.
    pub subtasks: Vec<SubtaskItem>,
    /// Files on the task (docs/adr/0026), for a paperclip in task rows.
    pub attachment_count: u32,
    /// Its tags, by name ignoring case, spelled as first written
    /// (docs/adr/0038).
    pub tags: Vec<String>,
    /// Flagged (docs/adr/0039): a flag in task rows, first in Today.
    pub flagged: bool,
    /// Comments on the task (docs/adr/0040), for a speech bubble in task
    /// rows.
    pub comment_count: u32,
}

// ---- comments (docs/adr/0040) ----

/// One comment, as the task screen shows it. Its text is the person's:
/// don't log it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct CommentItem {
    /// The comment's id.
    pub id: String,
    /// The member's user id, or for a guest the share link's id.
    pub author_id: String,
    /// A browser guest on a share link: show `author_name` (the link's
    /// label, if it has one) with "Guest".
    pub guest: bool,
    /// From the author's profile, if they set a name.
    pub author_name: Option<String>,
    /// The author's avatar id. Without one: their initial in a circle.
    pub author_avatar: Option<String>,
    /// The author's color id.
    pub author_color: Option<String>,
    /// Written by me (on any of my devices).
    pub mine: bool,
    /// What they wrote.
    pub text: String,
    /// When it was written, in ms since 1970.
    pub written_ms: i64,
    /// When it was last edited, if it was.
    pub edited_ms: Option<i64>,
    /// Edit is offered: mine.
    pub can_edit: bool,
    /// Delete is offered: mine, or I own the list.
    pub can_delete: bool,
}

/// A comment by someone else that this device's sync just brought in
/// (docs/adr/0040): what to notify about, "Anna on Buy milk".
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct CommentNotice {
    /// Use as the id of its notification.
    pub id: String,
    /// The list the task is in.
    pub list_id: String,
    /// That list's name.
    pub list_name: String,
    /// What a tap opens.
    pub task_id: String,
    /// The task's title.
    pub task_title: String,
    /// The comment's id.
    pub comment_id: String,
    /// The author's name, if they set one (a guest: the link's label).
    pub author_name: Option<String>,
    /// A browser guest on a share link wrote it.
    pub guest: bool,
    /// What they wrote. Don't log it.
    pub text: String,
}

// ---- attachments (docs/adr/0026) ----

/// An encrypted file chunk for the app to store under its hash (lowercase
/// hex SHA-256 of `bytes`).
#[derive(Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct SealedChunk {
    /// Lowercase hex SHA-256 of `bytes`: the name to store it under.
    pub hash: String,
    /// The encrypted chunk.
    #[cfg_attr(feature = "ts", tsify(type = "Uint8Array"))]
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for SealedChunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SealedChunk({}, {} bytes)", self.hash, self.bytes.len())
    }
}

/// One file on a task, as the task screen shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct AttachmentItem {
    /// The attachment's id.
    pub id: String,
    /// The file's name.
    pub name: String,
    /// Its media type, such as `image/jpeg`.
    pub media_type: String,
    /// Plaintext bytes.
    pub size: u64,
    /// A small JPEG preview, if the file has one.
    #[cfg_attr(feature = "ts", tsify(type = "Uint8Array | null"))]
    pub thumbnail: Option<Vec<u8>>,
    /// Where it stands on this device.
    pub state: AttachmentState,
}

/// Where a file stands on this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify))]
#[cfg_attr(feature = "ts", serde(tag = "type"))]
pub enum AttachmentState {
    /// Every chunk is on this device (or the file is inline): open it.
    Here,
    /// Here; chunks still going to the relay.
    Uploading {
        /// Chunks sent so far.
        done: u32,
        /// All of its chunks.
        total: u32,
    },
    /// Coming from the relay.
    Downloading {
        /// Chunks received so far.
        done: u32,
        /// All of its chunks.
        total: u32,
    },
    /// Automatic downloads are off and nobody asked for it here.
    NotDownloaded,
    /// Asked for; it comes with the next sync rounds.
    Waiting,
    /// Not at the relay; the list's other devices were asked for it.
    Unavailable,
}

/// What a reminder counts from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
pub enum ReminderBase {
    /// The task's planned time.
    PlannedFor,
    /// The task's deadline.
    Deadline,
}

/// A reminder on a task: a number of minutes before its planned time or
/// deadline (0 fires at the time). Whole days count in calendar days. An
/// all-day date counts from the all-day reminder time (09:00 unless set).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct Reminder {
    /// What it counts from.
    pub base: ReminderBase,
    /// Minutes before that time; 0 fires at the time.
    pub minutes_before: u32,
}

/// The client's reminder plan: the notifications to register with the OS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ReminderPlan {
    /// The nearest notifications, in time order.
    pub notifications: Vec<ReminderNotification>,
    /// Every reminder before this instant (milliseconds since 1970) is in
    /// the plan. Plan again before then.
    pub complete_until_ms: i64,
}

/// One OS notification: every reminder due in one minute.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ReminderNotification {
    /// Use as the OS notification id. The same minute always has the same
    /// id, so registering a new plan replaces notifications in place.
    pub id: String,
    /// When to deliver it, in milliseconds since 1970.
    pub at_ms: i64,
    /// In list order; each task once.
    pub items: Vec<ReminderItem>,
}

/// One task in a notification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ReminderItem {
    /// Stable for this task, occurrence and reminder.
    pub key: String,
    /// The task.
    pub task: TaskItem,
    /// The name of its list.
    pub list_name: String,
    /// The planned time or the deadline this reminder is about, written
    /// like a task's dates. For a recurring task it is the occurrence's
    /// time, which may be later than the task's own planned time.
    pub due: String,
    /// The reminder that fires.
    pub reminder: Reminder,
}

/// A task on Today, with why it's there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct TodayEntry {
    /// The task.
    pub task: TaskItem,
    /// Planned for an earlier day. Shown softly, never as "overdue".
    pub carried_over: bool,
    /// Here because of a hard deadline rather than a plan.
    pub because_of_deadline: bool,
}

/// Today (docs/adr/0044): the flagged tasks under "Priority" (no heading
/// when there are none), then every other task for today. No cap.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct Today {
    /// Flagged tasks, under "Priority".
    pub priority: Vec<TodayEntry>,
    /// Every other task for today.
    pub rest: Vec<TodayEntry>,
}

/// One task on one upcoming day (a recurring task appears on each day).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct UpcomingEntry {
    /// The day, `YYYY-MM-DD`.
    pub date: String,
    /// The task.
    pub task: TaskItem,
}

/// Every error the apps can see. Messages are for logs, not for users.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error))]
pub enum ClientError {
    /// A malformed id, date, time zone or seed, or an impossible request
    /// (such as a subtask of a subtask).
    #[error("invalid input: {reason}")]
    InvalidInput {
        /// What was wrong, for logs.
        reason: String,
    },
    /// No such list on this device.
    #[error("unknown list")]
    UnknownList,
    /// No such task on this device.
    #[error("unknown task")]
    UnknownTask,
    /// The user's role in this list doesn't allow the change.
    #[error("not allowed")]
    NotAllowed,
    /// I'm a viewer of this list or vault (docs/adr/0053): I can read it
    /// and leave, nothing else. Refused before anything changed.
    #[error("view only")]
    ReadOnly,
    /// The list's key hasn't arrived yet (an invitation still syncing).
    #[error("no key for this list yet")]
    NoKey,
    /// No position left at that spot (very many inserts at one place).
    #[error("no room at that position")]
    NoRoom,
    /// A failure that isn't the caller's fault, such as no OS randomness.
    #[error("internal error: {reason}")]
    Internal {
        /// What failed, for logs.
        reason: String,
    },
    /// Reading or writing the device's storage failed, or the storage
    /// belongs to another identity or is damaged. After a failed write,
    /// reopen the client.
    #[error("storage: {reason}")]
    Storage {
        /// What failed, for logs.
        reason: String,
    },
    /// A file over the attachment limit (`limit` bytes, 10 MiB), refused
    /// before anything was read.
    #[error("the file is larger than {limit} bytes")]
    FileTooLarge {
        /// The limit in bytes.
        limit: u64,
    },
    /// The Inbox can't be renamed, shared, archived, deleted or left
    /// (docs/adr/0027).
    #[error("the Quick List can't be renamed, shared, archived or deleted")]
    InboxFixed,
    /// Someone on the list runs an app too old to read this change
    /// (docs/adr/0046): it can be made once they update.
    #[error("someone on this list needs to update their app first")]
    NeedsNewerApps,
    /// No such document on this device.
    #[error("unknown document")]
    UnknownDocument,
    /// A document holds at most 20 files (docs/adr/0047).
    #[error("a document holds at most 20 files")]
    TooManyFiles,
}

impl ClientError {
    /// The variant's name, stable across releases. The web binding uses it
    /// as the thrown error's `name`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::InvalidInput { .. } => "InvalidInput",
            Self::UnknownList => "UnknownList",
            Self::UnknownTask => "UnknownTask",
            Self::NotAllowed => "NotAllowed",
            Self::ReadOnly => "ReadOnly",
            Self::NoKey => "NoKey",
            Self::NoRoom => "NoRoom",
            Self::Internal { .. } => "Internal",
            Self::Storage { .. } => "Storage",
            Self::FileTooLarge { .. } => "FileTooLarge",
            Self::InboxFixed => "InboxFixed",
            Self::NeedsNewerApps => "NeedsNewerApps",
            Self::UnknownDocument => "UnknownDocument",
            Self::TooManyFiles => "TooManyFiles",
        }
    }

    pub(crate) fn invalid(reason: impl Into<String>) -> Self {
        Self::InvalidInput {
            reason: reason.into(),
        }
    }
}

impl From<todomu_sync::CommandError> for ClientError {
    fn from(e: todomu_sync::CommandError) -> Self {
        use todomu_sync::CommandError as E;
        match e {
            E::UnknownList => Self::UnknownList,
            E::UnknownTask => Self::UnknownTask,
            E::ParentIsSubtask
            | E::ParentInOtherList
            | E::ParentIsItself
            | E::ParentNotOpen
            | E::NotASubtask
            | E::SubtaskNotOpen
            | E::InvalidRecurrence(_)
            | E::InvalidReminders(_)
            | E::NotInList
            | E::InvalidName
            | E::UnknownContactLink
            | E::NoInvitation
            | E::UnknownPerson
            | E::InvalidTag
            | E::InvalidExtension
            | E::InvalidTitle
            | E::WrongKindOfList
            | E::NotInToday
            | E::UnknownView
            | E::InvalidView
            | E::InvalidHelpers
            | E::NotMySecret
            | E::NotAHelper => Self::invalid(e.to_string()),
            E::UnknownDocument => Self::UnknownDocument,
            E::TooManyFiles => Self::TooManyFiles,
            E::NeedsNewerApps => Self::NeedsNewerApps,
            E::NotAllowed => Self::NotAllowed,
            E::ReadOnly => Self::ReadOnly,
            E::NoKey => Self::NoKey,
            E::NoRoom(_) => Self::NoRoom,
            E::Crypto(c) => Self::Internal {
                reason: c.to_string(),
            },
        }
    }
}

// ---- saved views (docs/adr/0051) ----

/// A saved view as the sidebar lists it, under the built-in views.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ViewItem {
    /// The view's id.
    pub id: String,
    /// Its name.
    pub name: String,
    /// The tasks [`Client::view_tasks`](crate::Client::view_tasks) would
    /// show.
    pub count: u32,
}

/// What a view shows, how it sorts and groups: what the view editor
/// edits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ViewDefinition {
    /// 1–50 characters, trimmed.
    pub name: String,
    /// List ids; empty: all my lists that aren't archived. A list that's
    /// gone or archived is skipped (and kept).
    pub lists: Vec<String>,
    /// Tag names; empty: any. A task shows with at least one of them,
    /// ignoring case.
    pub tags: Vec<String>,
    /// Which dates it shows.
    pub dates: ViewDates,
    /// Only flagged tasks.
    pub flagged_only: bool,
    /// Open tasks, closed ones or both.
    pub state: ViewState,
    /// How it sorts.
    pub sort: ViewSort,
    /// How it groups.
    pub group: ViewGroup,
}

/// Which dates a view shows. A task's date is the earlier of the day it's
/// planned for, as Today counts it (carried over included), and its
/// deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify))]
pub enum ViewDates {
    /// Any date, or none.
    Any,
    /// Its date is before today (as Today's carried-over tasks).
    Overdue,
    /// Today or overdue, as Today shows.
    Today,
    /// Overdue to 6 days from today.
    Next7Days,
    /// Overdue to 29 days from today.
    Next30Days,
    /// Neither planned nor with a deadline.
    NoDate,
}

/// Open tasks, closed ones (done or let go), or both.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify))]
pub enum ViewState {
    /// Open tasks.
    Open,
    /// Done or let go.
    Closed,
    /// Open and closed tasks.
    Both,
}

/// How a view sorts. Ties keep the order of `ListOrder`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify))]
pub enum ViewSort {
    /// As each list shows them, lists in their order: a tag's view's
    /// order.
    ListOrder,
    /// By date, undated last.
    Date,
    /// By deadline, none last.
    Deadline,
    /// By title, ignoring case and accents.
    Title,
}

/// How a view groups its tasks into sections.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify))]
pub enum ViewGroup {
    /// One section.
    None,
    /// A section per list, in the lists' order.
    List,
    /// Overdue, then each day, then no date; with state `Closed`, by the
    /// day each task was closed.
    Date,
}

/// What a section of a view holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify))]
pub enum ViewSectionKind {
    /// Every task, for a view that doesn't group.
    All,
    /// One list's tasks.
    List,
    /// Tasks whose date is before today.
    Overdue,
    /// One day's tasks.
    Day,
    /// Tasks without a date.
    NoDate,
}

/// One section of a view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ViewSection {
    /// What the section holds.
    pub kind: ViewSectionKind,
    /// `List`: the list's id.
    pub list: Option<String>,
    /// `List`: the list's name, as [`ListItem`]'s; otherwise empty.
    pub title: String,
    /// `Day`: `YYYY-MM-DD`.
    pub date: Option<String>,
    /// Its tasks, in the view's order.
    pub tasks: Vec<TaskItem>,
}

// ---- sync ----

/// One HTTP header.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
pub struct HttpHeader {
    /// The header's name.
    pub name: String,
    /// Its value.
    pub value: String,
}

/// An HTTP request for the app to send with its own HTTP stack. Send it
/// as is. In a sync round, report the answer (any status) to the client,
/// or a network error if none came back.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[cfg_attr(feature = "ts", serde(rename_all = "camelCase"))]
pub struct HttpCall {
    /// `GET`, `POST`, `PUT` or `DELETE` (only the web app's push schedule
    /// uses `DELETE`).
    #[cfg_attr(
        feature = "ts",
        tsify(type = "\"GET\" | \"POST\" | \"PUT\" | \"DELETE\"")
    )]
    pub method: String,
    /// The full URL.
    pub url: String,
    /// The headers to send.
    pub headers: Vec<HttpHeader>,
    /// Empty for `GET`.
    #[cfg_attr(feature = "ts", tsify(type = "Uint8Array"))]
    pub body: Vec<u8>,
    /// Send the stored chunk with this hash as the raw body (`body` is
    /// empty). If the app no longer has it, don't send: answer
    /// `sync_response(410, [])`.
    pub chunk_body: Option<String>,
    /// On a 200: check that the SHA-256 of the body is this hash, store
    /// the body as that chunk, then pass it to `sync_response` as usual.
    /// A body with the wrong hash is not stored: pass status 502.
    pub keep_body_as: Option<String>,
}

/// What a sync round wants next.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[cfg_attr(feature = "ts", serde(tag = "type"))]
pub enum SyncStep {
    /// Send `request` with the app's HTTP stack and pass the answer to
    /// `sync_response` (or `sync_network_error` if none came back).
    Send {
        /// The request to send.
        request: HttpCall,
    },
    /// The round is over.
    Done {
        /// How the round went.
        report: SyncReport,
    },
}

/// How a sync round went.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct SyncReport {
    /// Changes uploaded.
    pub pushed: u32,
    /// Changes downloaded.
    pub received: u32,
    /// Lists found on the server and added (on a new device).
    pub joined: Vec<String>,
    /// Invitations this device hasn't told the app about before: notify
    /// about each. An invitation is here once per device. A round that
    /// stopped early has none; they come with the next one that didn't.
    pub invitations: Vec<InvitationItem>,
    /// Lists the server refused this device.
    pub no_access: Vec<String>,
    /// Lists this device was removed from; its unsent changes there were
    /// dropped.
    pub left: Vec<String>,
    /// Why the round stopped early, if it did.
    pub problem: Option<SyncProblem>,
    /// What went wrong in one list only; the other lists synced on
    /// (docs/adr/0028).
    pub list_problems: Vec<ListSyncProblem>,
    /// Identities sent to new devices this round (docs/adr/0017).
    pub paired: u32,
    /// Pairings refused (the code expired or was already used).
    pub pairing_failed: u32,
    /// My parts of others' recovery secrets sent to their new devices
    /// this round (docs/adr/0053).
    pub helped: u32,
    /// Parts the server refused (the request has all it takes, or I sent
    /// too many this week); dropped.
    pub help_failed: u32,
    /// The relay took my move to a new identity (docs/adr/0025): open
    /// the new identity from [`Client::moved_to`](crate::Client::moved_to).
    pub moved: bool,
    /// Attachment states changed: refresh the open task. With chunks
    /// still to move, sync again soon.
    pub files_changed: bool,
    /// Comments by others this round brought in (docs/adr/0040), oldest
    /// first: notify about each. None from lists that arrived this round
    /// (joined, restored, a new device) or from my own devices. A round
    /// that stopped early has none; they come with the next one.
    pub comments: Vec<CommentNotice>,
}

/// Where a move to a new identity stands (docs/adr/0025).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify))]
#[cfg_attr(feature = "ts", serde(tag = "type"))]
pub enum MoveStatus {
    /// No move.
    None,
    /// Waiting until every list is ready: the new identity gets the keys
    /// of the lists I own first. Keep syncing.
    Waiting,
    /// Done: switch to the new identity ([`Client::moved_to`](crate::Client::moved_to)).
    Done,
    /// The relay refused it (`reason`), for good: another move of this
    /// identity came first, or the relay can't check it.
    Refused {
        /// The relay's reason, for logs.
        reason: String,
    },
}

/// A new identity (docs/adr/0018). Keep both secrets where the device
/// keeps secrets: the seed to be this person, the recovery secret to
/// show the recovery phrase.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct NewIdentity {
    /// The seed that is this identity: store it as this device's identity
    /// seed. Secret.
    #[cfg_attr(feature = "ts", tsify(type = "Uint8Array"))]
    pub identity_seed: Vec<u8>,
    /// What the recovery phrase is made from. Secret.
    #[cfg_attr(feature = "ts", tsify(type = "Uint8Array"))]
    pub recovery_secret: Vec<u8>,
}

/// An identity brought back from its recovery phrase.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct RestoredIdentity {
    /// Store it as this device's identity seed. Secret.
    #[cfg_attr(feature = "ts", tsify(type = "Uint8Array"))]
    pub identity_seed: Vec<u8>,
    /// An identity made before recovery phrases has none.
    #[cfg_attr(feature = "ts", tsify(type = "Uint8Array | null"))]
    pub recovery_secret: Option<Vec<u8>>,
}

/// A new device's pairing code (docs/adr/0017).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct PairingStart {
    /// Show it as a QR code and offer to copy or share it. Not secret.
    pub link: String,
    /// Keep it in memory to poll for the identity and to read the
    /// result; never store it. Secret.
    #[cfg_attr(feature = "ts", tsify(type = "Uint8Array"))]
    pub request: Vec<u8>,
}

/// The identity that arrived on a new device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct PairedIdentity {
    /// Store it as this device's identity seed, then open a fresh
    /// database with it. Secret.
    #[cfg_attr(feature = "ts", tsify(type = "Uint8Array"))]
    pub identity_seed: Vec<u8>,
    /// Keep it with the seed, to show the recovery phrase. An identity
    /// made before recovery phrases has none. Secret.
    #[cfg_attr(feature = "ts", tsify(type = "Uint8Array | null"))]
    pub recovery_secret: Option<Vec<u8>>,
    /// The server the other device syncs with.
    pub server: String,
}

// ---- recovery helpers (docs/adr/0053) ----

/// Where one of my recovery helpers stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
pub enum HelperStatus {
    /// Asked: they haven't accepted yet.
    Asked,
    /// They accepted and keep their part.
    Helping,
    /// Their part is of an earlier split, or of the identity before a
    /// move (docs/adr/0025): set the helpers again.
    OutOfDate,
    /// They declined or left: set the helpers again without them, or ask
    /// them again.
    Left,
}

/// One of my recovery helpers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct HelperItem {
    /// Their user id (64 hex digits).
    pub user_id: String,
    /// From their profile, if they set a name.
    pub display_name: Option<String>,
    /// Their avatar id. Without one: their initial in a circle.
    pub avatar: Option<String>,
    /// Their color id.
    pub color: Option<String>,
    /// Where they stand.
    pub status: HelperStatus,
}

/// My recovery helpers (Settings › Recovery helpers): any `k` of the `n`
/// can help a new device of mine in. Both 0 without helpers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct RecoveryHelpers {
    /// How many helpers it takes.
    pub k: u32,
    /// How many helpers I have.
    pub n: u32,
    /// In the order I asked them.
    pub helpers: Vec<HelperItem>,
}

/// Someone I help (Settings › People I help): I keep a part of their
/// recovery secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct HelpedPerson {
    /// Whose part it is: pass it to `send_help`.
    pub user_id: String,
    /// From their profile, if they set a name.
    pub display_name: Option<String>,
    /// Their avatar id. Without one: their initial in a circle.
    pub avatar: Option<String>,
    /// Their color id.
    pub color: Option<String>,
    /// Any `k` of their `n` helpers can help them in.
    pub k: u32,
    /// How many helpers they have.
    pub n: u32,
}

/// A help link (`<base>/help#…`), as a helper's app reads it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct HelpLinkInfo {
    /// The five words the new device shows: "Call Anna. Does her new
    /// device show these words?"
    pub words: Vec<String>,
}

/// One of my helpers sent their part to a new device: "Anna sent her part
/// to help recover your account, on 6 Dec at 14:02".
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct HelpNotice {
    /// Use as the id of its notification.
    pub id: String,
    /// The helper's user id (64 hex digits).
    pub helper_id: String,
    /// From their profile, if they set a name.
    pub helper_name: Option<String>,
    /// When, in ms since 1970, by their device's clock.
    pub at_ms: i64,
}

/// A new device's request for help (docs/adr/0053).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct HelpRequestStart {
    /// Send it to each helper, or show it as a QR code. Not secret.
    pub link: String,
    /// The five words to compare with each helper on a call.
    pub words: Vec<String>,
    /// Keep it, sealed, until done or given up: polling and opening the
    /// parts need it, after a restart too. Secret.
    #[cfg_attr(feature = "ts", tsify(type = "Uint8Array"))]
    pub request: Vec<u8>,
}

/// What came for a request for help.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct HelpProgress {
    /// Parts that came for the identity they rebuild (the one with the
    /// most parts).
    pub parts_received: u32,
    /// How many it takes, once a part came.
    pub needed: Option<u32>,
    /// Enough came: restore it exactly as one from the recovery phrase
    /// (`restore_identity`). Secret.
    pub recovered: Option<RestoredIdentity>,
    /// The recovered identity's user id.
    pub user_id: Option<String>,
    /// Parts of more than one identity came: someone else posted to this
    /// request. Nothing is recovered; start again with a new request.
    pub conflict: bool,
}

/// What stopped a sync round early.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
pub enum SyncProblemKind {
    /// Saving what the round received failed; reopen the client.
    Storage,
    /// No answer: offline or timed out. Try again later.
    Network,
    /// The server refused (see `code`; `RateLimited` has `retry_after_ms`).
    Server,
    /// An answer that made no sense: wrong server, a proxy's error page.
    Unexpected,
    /// Decrypting or checking something the server sent failed.
    Crypto,
}

/// Why a sync round stopped early.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct SyncProblem {
    /// What kind of problem it is.
    pub kind: SyncProblemKind,
    /// The server's error code, such as `RateLimited` or `QuotaExceeded`.
    pub code: Option<String>,
    /// How long to wait before trying again, in ms, if the server said.
    pub retry_after_ms: Option<u32>,
    /// What happened, for logs.
    pub detail: String,
}

/// Something wrong in one list (docs/adr/0028).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct ListSyncProblem {
    /// The list's id.
    pub list_id: String,
    /// What went wrong.
    pub kind: ListProblemKind,
    /// The server's error code, for `Refused`.
    pub code: Option<String>,
    /// What happened, for logs.
    pub detail: String,
}

/// What went wrong in one list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
pub enum ListProblemKind {
    /// The server lost part of this list's history, or held it back. This
    /// device compared its copy and sends again what of its own is missing.
    RolledBack,
    /// The server showed this list's history differently to someone else
    /// in it (or to this device).
    Forked,
    /// Something in the list this app can't read: an update may help.
    Malformed,
    /// The server refused this list (see `code`).
    Refused,
}

/// Which push service issued a device's token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PushService {
    /// Apple's production service (App Store, TestFlight).
    Apns,
    /// Apple's sandbox (builds signed for development).
    ApnsSandbox,
    /// Google's Firebase Cloud Messaging (Android).
    Fcm,
}

/// One reminder a browser sealed for itself (docs/adr/0024): the minute
/// it fires, in minutes since the Unix epoch (UTC), and its Web Push
/// payload, encrypted by the browser to its own subscription, exactly
/// 1,126 bytes. Only the web app uses it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct WebPushEntry {
    /// When it fires, in minutes since 1970 (UTC).
    pub minute: u32,
    /// The encrypted Web Push payload, 1,126 bytes.
    #[cfg_attr(feature = "ts", tsify(type = "Uint8Array"))]
    pub payload: Vec<u8>,
}

impl std::fmt::Debug for WebPushEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "WebPushEntry({}, {} bytes)",
            self.minute,
            self.payload.len()
        )
    }
}

/// The answer to a watch.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct WatchResult {
    /// Lists that changed on the server: run a sync round.
    pub changed: Vec<String>,
    /// The watch couldn't run (session expired, server error): run a sync
    /// round, then watch again.
    pub sync_needed: bool,
}

// ---- storage (web) ----

/// A stored record, as the app keeps it (the web app, in IndexedDB).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
pub struct StoredRecord {
    /// The record's name: what to store it under.
    pub name: String,
    /// Its bytes.
    #[cfg_attr(feature = "ts", tsify(type = "Uint8Array"))]
    pub value: Vec<u8>,
}

/// A change for the app to store: put `value` under `name`, or delete
/// the record when there is no value.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
pub struct StoredWrite {
    /// Which record.
    pub name: String,
    /// The new bytes; `None`: delete the record.
    #[cfg_attr(feature = "ts", tsify(type = "Uint8Array | null"))]
    pub value: Option<Vec<u8>>,
}

impl From<todomu_store::StoreError> for ClientError {
    fn from(e: todomu_store::StoreError) -> Self {
        Self::Storage {
            reason: e.to_string(),
        }
    }
}

/// Which kind of Todomu link a text is ([`crate::link_kind`]): what an app
/// opens from the system and what its scanner takes (issue #71).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum LinkKind {
    /// An invitation to a list: `<base>/join#…`.
    Join,
    /// Someone's contact link: `<base>/contact#…`.
    Contact,
    /// A new device's pairing code: `<base>/pair#…`.
    Pair,
    /// One task, for the people in its list: `<base>/task#…`
    /// ([`Client::open_task_link`](crate::Client::open_task_link)).
    Task,
    /// A new device asking its owner's recovery helpers for help:
    /// `<base>/help#…` ([`Client::send_help`](crate::Client::send_help),
    /// docs/adr/0053).
    Help,
}

/// What a task link points at ([`Client::open_task_link`](crate::Client::open_task_link)).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct TaskLinkTarget {
    /// The list's id.
    pub list: String,
    /// The task's id.
    pub task: String,
    /// I can see that task: open it. Otherwise I'm not in its list (or not
    /// yet synced), or it's gone; the link gives nothing more.
    pub found: bool,
}
