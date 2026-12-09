//! The replicated state: per-field last-writer-wins registers.
//!
//! [`Replica::apply`] is a join: commutative, associative and idempotent.
//! Applying any set of ops, in any order, any number of times, gives the
//! same state. The simulator and property tests enforce this.

use crate::op::*;
use chrono::NaiveDate;
use std::collections::{BTreeMap, BTreeSet};
use todomu_model::*;

/// A last-writer-wins register.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Lww<T> {
    hlc: Hlc,
    value: T,
}

/// Writes `value` if `hlc` is at least the current one. `>=` (not `>`) so a
/// later write within the same op wins; distinct ops never share an HLC.
/// A time of day in minutes is below this.
pub const MINUTES_PER_DAY: u16 = 24 * 60;

fn write<T>(reg: &mut Option<Lww<T>>, hlc: Hlc, value: T) {
    if reg.as_ref().is_none_or(|r| hlc >= r.hlc) {
        *reg = Some(Lww { hlc, value });
    }
}

fn write_map<K: Ord, T>(map: &mut BTreeMap<K, Lww<T>>, key: K, hlc: Hlc, value: T) {
    let mut slot = map.remove(&key);
    write(&mut slot, hlc, value);
    map.insert(key, slot.expect("written"));
}

fn get<T: Clone>(reg: &Option<Lww<T>>) -> Option<T> {
    reg.as_ref().map(|r| r.value.clone())
}

/// A task's date field `key`: its register, unless a newer write is kept
/// because its zone isn't one this app knows. That one shows as the same
/// wall-clock time in the device's zone until an update knows the zone
/// (spec 2.8.5).
fn date_field(reg: &Option<Lww<Option<When>>>, kept: &Kept, key: u32) -> Option<When> {
    let newer = kept
        .get(&(key, None))
        .filter(|k| reg.as_ref().is_none_or(|r| k.hlc > r.hlc));
    match newer {
        Some(k) => crate::op::time_in_unknown_zone(&k.value).map(When::Floating),
        None => get(reg).flatten(),
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ListRecord {
    /// HLC of the earliest create op seen (deterministic if duplicated).
    created: Option<Hlc>,
    name: Option<Lww<String>>,
    sort_key: Option<Lww<FractionalIndex>>,
    archived: Option<Lww<bool>>,
    deleted: Option<Lww<bool>>,
    members: BTreeMap<UserId, Lww<Option<Member>>>,
    share_links: BTreeMap<ShareLinkId, Lww<Option<ShareLink>>>,
    personal: Option<Lww<bool>>,
    followed: BTreeMap<ListId, Lww<Option<UserId>>>,
    layout: Option<Lww<Vec<u8>>>,
    profiles: BTreeMap<UserId, Lww<Option<Profile>>>,
    my_profile: Option<Lww<Profile>>,
    icon: Option<Lww<String>>,
    color: Option<Lww<Option<String>>>,
    contact_links: BTreeMap<[u8; 16], ContactLinkState>,
    declined: BTreeMap<ListId, Declined>,
    device_wraps: BTreeMap<DeviceId, u8>,
    all_day_at: Option<Lww<Option<u16>>>,
    people: BTreeMap<UserId, Lww<KnownPerson>>,
    forgotten: BTreeMap<UserId, Lww<bool>>,
    today_places: BTreeMap<TaskId, Lww<Option<FractionalIndex>>>,
    /// My saved views (docs/adr/0051); `None` once deleted.
    views: BTreeMap<ViewId, Lww<Option<SavedView>>>,
    extensions: BTreeMap<String, Lww<Option<Vec<u8>>>>,
    kept: Kept,
    ops_versions: BTreeMap<UserId, u8>,
    device_ops: BTreeMap<DeviceId, u8>,
    /// What the list holds, a [`ListKind`] number (docs/adr/0047): from
    /// the create op only.
    kind: Option<Lww<u32>>,
    /// A recovery helper's list (docs/adr/0053): the part it holds.
    helper_part: Option<Lww<Vec<u8>>>,
    /// A recovery helper's list: when each member sent their part.
    help_sent: BTreeMap<UserId, Lww<u64>>,
}

/// A document's writes (docs/adr/0047).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct DocumentRecord {
    /// The earliest create's clock.
    created: Option<Hlc>,
    title: Option<Lww<String>>,
    kind: Option<Lww<u8>>,
    notes: Option<Lww<Option<String>>>,
    sort_key: Option<Lww<FractionalIndex>>,
    /// By [`DocumentDate`] number, ones this app doesn't know too.
    dates: BTreeMap<u8, Lww<Option<NaiveDate>>>,
    /// By attachment id; `None` once removed.
    files: BTreeMap<AttachmentId, Lww<Option<Attachment>>>,
    /// As a task's.
    tags: BTreeMap<String, Lww<(String, bool)>>,
    links: BTreeMap<TaskId, Lww<bool>>,
    deleted: Option<Lww<bool>>,
    extensions: BTreeMap<String, Lww<Option<Vec<u8>>>>,
    /// Text read from a file (docs/adr/0048), by attachment id.
    texts: BTreeMap<AttachmentId, Lww<Option<String>>>,
    kept: Kept,
}

impl DocumentRecord {
    fn write(&mut self, hlc: Hlc, field: &DocumentField) {
        use DocumentField as F;
        match field.clone() {
            // A title out of bounds (buggy or hostile client) is ignored.
            F::Title(v) => {
                if document_title_ok(&v) {
                    write(&mut self.title, hlc, v);
                }
            }
            F::Kind(v) => write(&mut self.kind, hlc, v),
            F::Notes(v) => write(&mut self.notes, hlc, v),
            F::SortKey(v) => write(&mut self.sort_key, hlc, v),
            F::Date { which, date } => write_map(&mut self.dates, which, hlc, date),
            F::File { id, attachment } => {
                if attachment.as_ref().is_none_or(|a| a.validate().is_ok()) {
                    write_map(&mut self.files, id, hlc, attachment);
                }
            }
            F::Tag { name, on } => {
                if tag_name(&name).as_ref() == Some(&name) {
                    write_map(&mut self.tags, tag_key(&name), hlc, (name, on));
                }
            }
            F::Link { task, on } => write_map(&mut self.links, task, hlc, on),
            F::Deleted(v) => write(&mut self.deleted, hlc, v),
            F::Extension { name, value } => {
                write_extension(&mut self.extensions, hlc, name, value);
            }
            // Text past the limit (buggy or hostile client) is ignored.
            F::FileText { id, text } => {
                if text.as_ref().is_none_or(|t| t.len() <= FILE_TEXT_MAX) {
                    write_map(&mut self.texts, id, hlc, text);
                }
            }
            F::Unknown { key, id, value } => {
                write_map(&mut self.kept, (key, id), hlc, value);
            }
        }
    }

    fn is_live(&self) -> bool {
        self.created.is_some() && !get(&self.deleted).unwrap_or(false)
    }

    fn last_touched(&self) -> Option<Hlc> {
        [
            self.created,
            self.title.as_ref().map(|r| r.hlc),
            self.kind.as_ref().map(|r| r.hlc),
            self.notes.as_ref().map(|r| r.hlc),
            self.sort_key.as_ref().map(|r| r.hlc),
            self.dates.values().map(|r| r.hlc).max(),
            self.files.values().map(|r| r.hlc).max(),
            self.tags.values().map(|r| r.hlc).max(),
            self.links.values().map(|r| r.hlc).max(),
            self.deleted.as_ref().map(|r| r.hlc),
        ]
        .into_iter()
        .flatten()
        .max()
    }

    /// The files shown: by when added, then id.
    fn files(&self) -> Vec<AttachmentInfo> {
        let mut out: Vec<AttachmentInfo> = self
            .files
            .iter()
            .filter_map(|(id, w)| Some(w.value.as_ref()?.info(*id, w.hlc)))
            .collect();
        out.sort_by_key(|a| (a.added, a.id));
        out
    }

    fn live_files(&self) -> usize {
        self.files.values().filter(|w| w.value.is_some()).count()
    }
}

/// Whether `title` is a document's title: 1 to 200 characters.
pub fn document_title_ok(title: &str) -> bool {
    let n = title.chars().count();
    (1..=DOCUMENT_TITLE_MAX).contains(&n)
}

/// A record of a kind this app doesn't know (docs/adr/0047): its fields
/// kept as they came, as [`Kept`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct KeptRecord {
    /// The earliest create's clock and kind.
    created: Option<(Hlc, u32)>,
    fields: Kept,
}

/// Someone I know (docs/adr/0036), as my personal list remembers them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownPerson {
    /// Their public keys.
    pub keys: MemberKeys,
    /// The profile they showed on a list we share, last time one did.
    pub profile: Option<Profile>,
}

/// One of my contact links (docs/adr/0022), keyed by its secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactLinkState {
    /// Of the write that named it last.
    pub hlc: Hlc,
    /// What I called it. Never leaves my devices.
    pub name: String,
    /// The day I made it.
    pub made: NaiveDate,
    /// Once stopped, always stopped: no write brings a link back.
    pub stopped: bool,
}

impl ContactLinkState {
    /// The newest write names the link; `stopped` only ever turns on.
    fn merge(&mut self, other: &ContactLinkState) {
        let stopped = self.stopped || other.stopped;
        if other.hlc >= self.hlc {
            *self = other.clone();
        }
        self.stopped = stopped;
    }
}

/// An extension field write, unless its name or size is wrong
/// (docs/adr/0046): then it's ignored.
fn write_extension(
    map: &mut BTreeMap<String, Lww<Option<Vec<u8>>>>,
    hlc: Hlc,
    name: String,
    value: Option<Vec<u8>>,
) {
    if extension_name(&name)
        && value
            .as_ref()
            .is_none_or(|v| v.len() <= EXTENSION_VALUE_MAX)
    {
        write_map(map, name, hlc, value);
    }
}

/// The live extension fields: name and value.
fn extensions(map: &BTreeMap<String, Lww<Option<Vec<u8>>>>) -> BTreeMap<String, Vec<u8>> {
    map.iter()
        .filter_map(|(n, w)| Some((n.clone(), w.value.clone()?)))
        .collect()
}

/// Fields this app doesn't know, by key and id's CBOR: the value's CBOR
/// as it came (docs/adr/0046).
type Kept = BTreeMap<(u32, Option<Vec<u8>>), Lww<Vec<u8>>>;

/// Extension field writes: name and value (`None` deletes).
type ExtensionWrites = Vec<(String, Option<Vec<u8>>)>;

/// At most this many bytes in one extension field's value (docs/adr/0046).
pub const EXTENSION_VALUE_MAX: usize = 4 * 1024;
/// At most this many extension fields on a task or list.
pub const EXTENSION_FIELDS_MAX: usize = 32;
/// At most this many bytes in all of a task's or list's extension fields:
/// names and values.
pub const EXTENSION_BYTES_MAX: usize = 16 * 1024;

/// Whether `fields` set as extension fields (`None` deletes) on top of
/// `now` stay within the limits (docs/adr/0046). Deleting is always
/// allowed.
pub fn extensions_fit(
    now: &BTreeMap<String, Vec<u8>>,
    fields: &[(String, Option<Vec<u8>>)],
) -> bool {
    let mut after = now.clone();
    let mut grows = false;
    for (name, value) in fields {
        match value {
            Some(v) => {
                if v.len() > EXTENSION_VALUE_MAX || !extension_name(name) {
                    return false;
                }
                grows |= after.get(name).is_none_or(|old| old.len() < v.len());
                after.insert(name.clone(), v.clone());
            }
            None => {
                after.remove(name);
            }
        }
    }
    let bytes: usize = after.iter().map(|(n, v)| n.len() + v.len()).sum();
    !grows || (after.len() <= EXTENSION_FIELDS_MAX && bytes <= EXTENSION_BYTES_MAX)
}

/// Whether `op`'s extension fields keep its task or list within the
/// limits (docs/adr/0046), judged against `r` in log order so every device
/// decides the same.
pub(crate) fn extensions_permitted(op: &Op, r: &Replica) -> bool {
    let (now, fields): (BTreeMap<String, Vec<u8>>, ExtensionWrites) = match &op.kind {
        OpKind::CreateDocument { document, fields }
        | OpKind::UpdateDocument { document, fields } => (
            r.document_extensions(op.list, *document),
            fields
                .iter()
                .filter_map(|f| match f {
                    DocumentField::Extension { name, value } => Some((name.clone(), value.clone())),
                    _ => None,
                })
                .collect(),
        ),
        OpKind::Record { .. } => return true,
        OpKind::CreateTask { task, fields, .. } | OpKind::UpdateTask { task, fields } => (
            r.task_extensions(op.list, *task),
            fields
                .iter()
                .filter_map(|f| match f {
                    TaskField::Extension { name, value } => Some((name.clone(), value.clone())),
                    _ => None,
                })
                .collect(),
        ),
        OpKind::CreateList { fields } | OpKind::UpdateList { fields } => (
            r.list_extensions(op.list),
            fields
                .iter()
                .filter_map(|f| match f {
                    ListField::Extension { name, value } => Some((name.clone(), value.clone())),
                    _ => None,
                })
                .collect(),
        ),
    };
    fields.is_empty() || extensions_fit(&now, &fields)
}

/// Whether `view` may be written (docs/adr/0051): its name is 1–50
/// characters, trimmed, and its extensions are within ADR 0046's limits.
/// One that arrives otherwise is ignored.
pub fn saved_view_ok(view: &SavedView) -> bool {
    let ext: ExtensionWrites = view
        .extensions
        .iter()
        .map(|(n, v)| (n.clone(), Some(v.clone())))
        .collect();
    view_name(&view.name).as_deref() == Some(view.name.as_str())
        && view
            .extensions
            .values()
            .all(|v| crate::op::extension_value_ok(v))
        && extensions_fit(&BTreeMap::new(), &ext)
}

/// Whether `op` keeps its list within [`VIEWS_MAX`] views (docs/adr/0051),
/// judged against `r` in log order. Deleting is always allowed.
pub(crate) fn views_permitted(op: &Op, r: &Replica) -> bool {
    let (OpKind::CreateList { fields } | OpKind::UpdateList { fields }) = &op.kind else {
        return true;
    };
    let mut live: BTreeSet<ViewId> = r
        .lists
        .get(&op.list)
        .map(|rec| {
            rec.views
                .iter()
                .filter(|(_, w)| w.value.is_some())
                .map(|(id, _)| *id)
                .collect()
        })
        .unwrap_or_default();
    let before = live.len();
    for f in fields {
        if let ListField::View { id, view } = f {
            match view {
                Some(v) if saved_view_ok(v) => live.insert(*id),
                Some(_) => false,
                None => live.remove(id),
            };
        }
    }
    live.len() <= before || live.len() <= VIEWS_MAX
}

/// Whether `op` keeps its document within [`DOCUMENT_FILES_MAX`] files
/// (docs/adr/0047), judged against `r` in log order. Removing is always
/// allowed.
pub(crate) fn documents_permitted(op: &Op, r: &Replica) -> bool {
    let (OpKind::CreateDocument { document, fields } | OpKind::UpdateDocument { document, fields }) =
        &op.kind
    else {
        return true;
    };
    let Some(rec) = r.documents.get(&(op.list, *document)) else {
        let added = fields
            .iter()
            .filter(|f| {
                matches!(
                    f,
                    DocumentField::File {
                        attachment: Some(_),
                        ..
                    }
                )
            })
            .count();
        return added <= DOCUMENT_FILES_MAX;
    };
    let mut live: BTreeSet<AttachmentId> = rec
        .files
        .iter()
        .filter(|(_, w)| w.value.is_some())
        .map(|(id, _)| *id)
        .collect();
    let before = live.len();
    for f in fields {
        if let DocumentField::File { id, attachment } = f {
            match attachment {
                Some(_) => live.insert(*id),
                None => live.remove(id),
            };
        }
    }
    live.len() <= before || live.len() <= DOCUMENT_FILES_MAX
}

fn merge_max(map: &mut BTreeMap<DeviceId, u8>, device: DeviceId, version: u8) {
    let v = map.entry(device).or_insert(version);
    *v = (*v).max(version);
}

fn merge_contact_link(
    map: &mut BTreeMap<[u8; 16], ContactLinkState>,
    secret: [u8; 16],
    link: &ContactLinkState,
) {
    match map.get_mut(&secret) {
        Some(mine) => mine.merge(link),
        None => {
            map.insert(secret, link.clone());
        }
    }
}

/// What a personal list holds (docs/adr/0017), each value with the HLC
/// that wrote it so several personal lists merge per key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Personal {
    /// Lists created by others: their creator while I follow them.
    pub followed: BTreeMap<ListId, (Hlc, Option<UserId>)>,
    /// My sidebar layout, in the client's encoding.
    pub layout: Option<(Hlc, Vec<u8>)>,
    /// My profile, which my devices copy into my shared lists.
    pub profile: Option<(Hlc, Profile)>,
    /// My contact links, by secret.
    pub contact_links: BTreeMap<[u8; 16], ContactLinkState>,
    /// Lists whose invitation I declined.
    pub declined: BTreeMap<ListId, Declined>,
    /// The newest key wrap version each device of mine reads
    /// (docs/adr/0030). A device never unlearns one, so the highest counts.
    pub device_wraps: BTreeMap<DeviceId, u8>,
    /// The newest op encoding each device of mine reads (docs/adr/0046).
    /// The highest counts.
    pub device_ops: BTreeMap<DeviceId, u8>,
    /// When all-day tasks remind me, minutes after midnight (docs/adr/0031).
    pub all_day_at: Option<(Hlc, Option<u16>)>,
    /// People I know (docs/adr/0036).
    pub people: BTreeMap<UserId, (Hlc, KnownPerson)>,
    /// Whether I forgot each of them (docs/adr/0036).
    pub forgotten: BTreeMap<UserId, (Hlc, bool)>,
    /// Where I put tasks in Today (docs/adr/0043); `None` once cleared.
    pub today_places: BTreeMap<TaskId, (Hlc, Option<FractionalIndex>)>,
    /// My saved views (docs/adr/0051); `None` once deleted.
    pub views: BTreeMap<ViewId, (Hlc, Option<SavedView>)>,
}

/// An invitation I declined (docs/adr/0022).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Declined {
    /// Of the write that declined it.
    pub hlc: Hlc,
    /// Who created the list, as the invitation said.
    pub creator: UserId,
    /// Where the invite sits in the list's log.
    pub invite: u64,
}

impl Personal {
    /// Per key, the newest write wins.
    pub fn merge(&mut self, other: &Personal) {
        for (list, (hlc, creator)) in &other.followed {
            if self.followed.get(list).is_none_or(|(h, _)| hlc > h) {
                self.followed.insert(*list, (*hlc, *creator));
            }
        }
        if let Some((hlc, bytes)) = &other.layout
            && self.layout.as_ref().is_none_or(|(h, _)| hlc > h)
        {
            self.layout = Some((*hlc, bytes.clone()));
        }
        if let Some((hlc, p)) = &other.profile
            && self.profile.as_ref().is_none_or(|(h, _)| hlc > h)
        {
            self.profile = Some((*hlc, p.clone()));
        }
        for (secret, link) in &other.contact_links {
            merge_contact_link(&mut self.contact_links, *secret, link);
        }
        for (list, d) in &other.declined {
            if self.declined.get(list).is_none_or(|mine| d.hlc > mine.hlc) {
                self.declined.insert(*list, *d);
            }
        }
        for (device, version) in &other.device_wraps {
            merge_max(&mut self.device_wraps, *device, *version);
        }
        for (device, version) in &other.device_ops {
            merge_max(&mut self.device_ops, *device, *version);
        }
        if let Some((hlc, at)) = other.all_day_at
            && self.all_day_at.is_none_or(|(h, _)| hlc > h)
        {
            self.all_day_at = Some((hlc, at));
        }
        for (user, (hlc, p)) in &other.people {
            if self.people.get(user).is_none_or(|(h, _)| hlc > h) {
                self.people.insert(*user, (*hlc, p.clone()));
            }
        }
        for (user, (hlc, f)) in &other.forgotten {
            if self.forgotten.get(user).is_none_or(|(h, _)| hlc > h) {
                self.forgotten.insert(*user, (*hlc, *f));
            }
        }
        for (task, (hlc, place)) in &other.today_places {
            if self.today_places.get(task).is_none_or(|(h, _)| hlc > h) {
                self.today_places.insert(*task, (*hlc, place.clone()));
            }
        }
        for (id, (hlc, view)) in &other.views {
            if self.views.get(id).is_none_or(|(h, _)| hlc > h) {
                self.views.insert(*id, (*hlc, view.clone()));
            }
        }
    }

    /// My saved views (docs/adr/0051), deleted ones left out.
    pub fn views(&self) -> BTreeMap<ViewId, SavedView> {
        self.views
            .iter()
            .filter_map(|(id, (_, v))| Some((*id, v.clone()?)))
            .collect()
    }

    /// Where I put tasks in Today (docs/adr/0043): the tasks that have a
    /// place, gone ones too.
    pub fn today_places(&self) -> BTreeMap<TaskId, FractionalIndex> {
        self.today_places
            .iter()
            .filter_map(|(t, (_, p))| Some((*t, p.clone()?)))
            .collect()
    }

    /// Whether I forgot `user` (docs/adr/0036).
    pub fn is_forgotten(&self, user: &UserId) -> bool {
        self.forgotten.get(user).is_some_and(|(_, f)| *f)
    }

    /// When all-day tasks remind me, if one of my devices set it: minutes
    /// after midnight (docs/adr/0031).
    pub fn all_day_reminder_time(&self) -> Option<u16> {
        self.all_day_at.and_then(|(_, at)| at)
    }

    /// Whether I declined `list`'s invitation and haven't joined it since
    /// (by its invitation link).
    pub fn has_declined(&self, list: &ListId) -> bool {
        self.declined(list).is_some()
    }

    /// The invitation to `list` I declined, unless I joined the list since.
    pub fn declined(&self, list: &ListId) -> Option<&Declined> {
        self.declined
            .get(list)
            .filter(|d| !matches!(self.followed.get(list), Some((hlc, Some(_))) if *hlc > d.hlc))
    }

    /// Whether the invite at `position` of `list`'s log is one I declined
    /// already: that one or an older one. A later invite is new.
    pub fn declined_invite(&self, list: &ListId, position: u64) -> bool {
        self.declined(list).is_some_and(|d| position <= d.invite)
    }

    /// The lists I follow, with their creators.
    pub fn following(&self) -> impl Iterator<Item = (ListId, UserId)> + '_ {
        self.followed
            .iter()
            .filter_map(|(l, (_, c))| c.map(|c| (*l, c)))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TaskIdentity {
    parent: Option<TaskId>,
    created_at: Hlc,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct TaskRecord {
    identity: Option<TaskIdentity>,
    title: Option<Lww<String>>,
    notes: Option<Lww<Option<String>>>,
    sort_key: Option<Lww<FractionalIndex>>,
    state: Option<Lww<TaskState>>,
    planned_for: Option<Lww<Option<When>>>,
    deadline: Option<Lww<Option<When>>>,
    recurrence: Option<Lww<Option<Recurrence>>>,
    occurrence: Option<Lww<Option<NaiveDate>>>,
    reminders: Option<Lww<Vec<ReminderRule>>>,
    assignee: Option<Lww<Option<Assignee>>>,
    deleted: Option<Lww<bool>>,
    /// `None`: never written, so the link is the creation parent ("born").
    parent: Option<Lww<Option<TaskId>>>,
    deleted_with: Option<Lww<Vec<TaskId>>>,
    /// By attachment id; `None` once removed.
    attachments: BTreeMap<AttachmentId, Lww<Option<Attachment>>>,
    /// By [`tag_key`]: the name as written and whether the tag is on.
    tags: BTreeMap<String, Lww<(String, bool)>>,
    flagged: Option<Lww<bool>>,
    /// By comment id (docs/adr/0040).
    comments: BTreeMap<CommentId, CommentRecord>,
    /// Extension fields by name (docs/adr/0046); `None` once deleted.
    extensions: BTreeMap<String, Lww<Option<Vec<u8>>>>,
    /// Fields this app doesn't know, by key and id, as they came
    /// (docs/adr/0046).
    kept: Kept,
}

/// One comment's writes, merged: the newest write, the first one's clock
/// and the newest delete. Each part is a join, so the record is one too.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct CommentRecord {
    comment: Option<Lww<Comment>>,
    /// The earliest write: when it was written.
    written: Option<Hlc>,
    /// The newest delete. Final: no write, however late, brings the
    /// comment back, so an edit racing a delete can't undo it.
    deleted: Option<Hlc>,
}

/// Where a comment stands, for judging a write to it (docs/adr/0040).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommentState {
    /// Never written here.
    Unknown,
    /// Written, and not deleted: by this author.
    Live(CommentAuthor),
    /// Deleted for good.
    Deleted,
}

impl CommentRecord {
    fn hlcs(&self) -> impl Iterator<Item = Hlc> + '_ {
        [
            self.comment.as_ref().map(|c| c.hlc),
            self.written,
            self.deleted,
        ]
        .into_iter()
        .flatten()
    }

    fn info(&self, id: CommentId) -> Option<CommentInfo> {
        if self.deleted.is_some() {
            return None;
        }
        let c = self.comment.as_ref()?;
        let written = self.written.unwrap_or(c.hlc);
        Some(CommentInfo {
            id,
            author: c.value.author,
            text: c.value.text.clone(),
            written,
            edited: (c.hlc > written).then_some(c.hlc),
        })
    }
}

/// A task's link to another task (docs/adr/0023).
#[derive(Clone, Copy)]
struct Link {
    to: TaskId,
    /// Of the `Parent` write; of the create for a born link.
    at: Hlc,
    born: bool,
}

/// Where the reading rule puts a created task.
#[derive(Clone, Copy)]
enum TreePlace {
    /// Not shown. `by`: the deleted task it is gone with, itself included.
    Gone {
        by: Option<TaskId>,
    },
    Top,
    Under {
        parent: TaskId,
        via: Option<TaskId>,
    },
}

/// The created tasks of one list, deleted ones too.
type Created<'a> = BTreeMap<TaskId, &'a TaskRecord>;

/// Rules 1 and 2 of the reading rule: the links that count, and the tasks
/// whose link closes a loop and is ignored, by id.
fn links(tasks: &Created) -> (BTreeMap<TaskId, Link>, Vec<TaskId>) {
    // Rule 1: a link to itself counts as no link.
    let mut links: BTreeMap<TaskId, Link> = tasks
        .iter()
        .filter_map(|(&id, r)| Some((id, r.link().filter(|l| l.to != id)?)))
        .collect();
    // Rule 2. A task has one link at most, so no two loops share a task and
    // each is found once, whichever task the walk starts from.
    let mut ignored = Vec::new();
    let mut walked: BTreeMap<TaskId, TaskId> = BTreeMap::new();
    for &start in tasks.keys() {
        let mut at = start;
        let closes = loop {
            if let Some(&walk) = walked.get(&at) {
                break walk == start;
            }
            walked.insert(at, start);
            match links.get(&at) {
                Some(l) => at = l.to,
                None => break false,
            }
        };
        if closes {
            let mut members = vec![at];
            let mut next = links[&at].to;
            while next != at {
                members.push(next);
                next = links[&next].to;
            }
            // The oldest link loses, so the newer change wins. Only two
            // writes of one device can have equal clocks; then the link on
            // the smaller task id loses.
            let oldest = members
                .into_iter()
                .min_by_key(|t| (links[t].at, *t))
                .expect("a loop has a task");
            ignored.push(oldest);
        }
    }
    ignored.sort();
    for t in &ignored {
        links.remove(t);
    }
    (links, ignored)
}

/// Rules 3 and 4: every created task's place, from the links that count.
fn places(tasks: &Created, links: &BTreeMap<TaskId, Link>) -> BTreeMap<TaskId, TreePlace> {
    let mut places: BTreeMap<TaskId, TreePlace> = BTreeMap::new();
    for &id in tasks.keys() {
        // Up the links to a task that is placed or hangs on nothing known,
        // then back down. The links have no loop, so this ends.
        let mut path = Vec::new();
        let mut at = id;
        while tasks.contains_key(&at) && !places.contains_key(&at) {
            path.push(at);
            match links.get(&at) {
                Some(l) => at = l.to,
                None => break,
            }
        }
        while let Some(t) = path.pop() {
            let place = if !tasks[&t].is_live() {
                TreePlace::Gone { by: Some(t) }
            } else {
                match links.get(&t) {
                    None => TreePlace::Top,
                    Some(link) => match places.get(&link.to) {
                        // Unknown, or of another list: as a gone task that
                        // no delete took.
                        None if link.born => TreePlace::Gone { by: None },
                        None => TreePlace::Top,
                        // Born under it (docs/adr/0001), or named by the
                        // delete: it goes too. A task moved here that the
                        // deleting device had not seen stays.
                        Some(&TreePlace::Gone { by }) => {
                            let named = by.is_some_and(|d| {
                                tasks[&d]
                                    .deleted_with
                                    .as_ref()
                                    .is_some_and(|w| w.value.contains(&t))
                            });
                            if link.born || named {
                                TreePlace::Gone { by }
                            } else {
                                TreePlace::Top
                            }
                        }
                        Some(TreePlace::Top) => TreePlace::Under {
                            parent: link.to,
                            via: None,
                        },
                        // One shown level: under that task's top-level task.
                        Some(&TreePlace::Under { parent, .. }) => TreePlace::Under {
                            parent,
                            via: Some(link.to),
                        },
                    },
                }
            };
            places.insert(t, place);
        }
    }
    places
}

impl TaskRecord {
    fn last_touched(&self) -> Option<Hlc> {
        let created = self.identity.as_ref().map(|i| i.created_at);
        [
            created,
            self.title.as_ref().map(|r| r.hlc),
            self.notes.as_ref().map(|r| r.hlc),
            self.sort_key.as_ref().map(|r| r.hlc),
            self.state.as_ref().map(|r| r.hlc),
            self.planned_for.as_ref().map(|r| r.hlc),
            self.deadline.as_ref().map(|r| r.hlc),
            self.recurrence.as_ref().map(|r| r.hlc),
            self.occurrence.as_ref().map(|r| r.hlc),
            self.reminders.as_ref().map(|r| r.hlc),
            self.assignee.as_ref().map(|r| r.hlc),
            self.deleted.as_ref().map(|r| r.hlc),
            self.parent.as_ref().map(|r| r.hlc),
            self.deleted_with.as_ref().map(|r| r.hlc),
            self.attachments.values().map(|r| r.hlc).max(),
            self.tags.values().map(|r| r.hlc).max(),
            self.flagged.as_ref().map(|r| r.hlc),
            self.comments.values().flat_map(CommentRecord::hlcs).max(),
        ]
        .into_iter()
        .flatten()
        .max()
    }

    fn is_live(&self) -> bool {
        self.identity.is_some() && !get(&self.deleted).unwrap_or(false)
    }

    /// The task this one hangs on: `Parent` if it was ever written
    /// ("moved"), otherwise the parent from its creation ("born").
    fn link(&self) -> Option<Link> {
        let identity = self.identity.as_ref()?;
        let (to, at, born) = match &self.parent {
            Some(w) => (w.value?, w.hlc, false),
            None => (identity.parent?, identity.created_at, true),
        };
        Some(Link { to, at, born })
    }

    fn write(&mut self, hlc: Hlc, field: &TaskField) {
        match field.clone() {
            TaskField::Title(v) => write(&mut self.title, hlc, v),
            TaskField::Notes(v) => write(&mut self.notes, hlc, v),
            TaskField::SortKey(v) => write(&mut self.sort_key, hlc, v),
            TaskField::State(v) => write(&mut self.state, hlc, v),
            TaskField::PlannedFor(v) => write(&mut self.planned_for, hlc, v),
            TaskField::Deadline(v) => write(&mut self.deadline, hlc, v),
            TaskField::Recurrence(v) => write(&mut self.recurrence, hlc, v),
            TaskField::Occurrence(v) => write(&mut self.occurrence, hlc, v),
            TaskField::Reminders(v) => write(&mut self.reminders, hlc, v),
            TaskField::Assignee(v) => write(&mut self.assignee, hlc, v),
            TaskField::Deleted(v) => write(&mut self.deleted, hlc, v),
            TaskField::Parent(v) => write(&mut self.parent, hlc, v),
            TaskField::DeletedWith(v) => write(&mut self.deleted_with, hlc, v),
            // An invalid attachment (buggy or hostile client) is ignored:
            // it neither adds nor removes anything.
            TaskField::Attachment { id, attachment } => {
                if attachment.as_ref().is_none_or(|a| a.validate().is_ok()) {
                    write_map(&mut self.attachments, id, hlc, attachment);
                }
            }
            // A name not written as `tag_name` writes it (buggy or hostile
            // client) is ignored.
            TaskField::Tag { name, on } => {
                if tag_name(&name).as_ref() == Some(&name) {
                    write_map(&mut self.tags, tag_key(&name), hlc, (name, on));
                }
            }
            TaskField::Flagged(v) => write(&mut self.flagged, hlc, v),
            // An invalid comment is ignored like an invalid attachment.
            TaskField::Comment { id, comment } => match comment {
                Some(c) if c.is_valid() => {
                    let r = self.comments.entry(id).or_default();
                    write(&mut r.comment, hlc, c);
                    r.written = Some(r.written.map_or(hlc, |w| w.min(hlc)));
                }
                Some(_) => {}
                None => {
                    let r = self.comments.entry(id).or_default();
                    r.deleted = Some(r.deleted.map_or(hlc, |d| d.max(hlc)));
                }
            },
            TaskField::Extension { name, value } => {
                write_extension(&mut self.extensions, hlc, name, value);
            }
            TaskField::Unknown { key, id, value } => {
                write_map(&mut self.kept, (key, id), hlc, value);
            }
        }
    }

    /// The tags on the task, by key, spelled as written here.
    fn tags(&self) -> Vec<Tag> {
        self.tags
            .values()
            .filter(|w| w.value.1)
            .map(|w| Tag {
                name: w.value.0.clone(),
                at: w.hlc,
            })
            .collect()
    }

    /// The comments shown: by when written, then id.
    fn comments(&self) -> Vec<CommentInfo> {
        let mut out: Vec<CommentInfo> = self
            .comments
            .iter()
            .filter_map(|(id, r)| r.info(*id))
            .collect();
        out.sort_by_key(|c| (c.written, c.id));
        out
    }

    /// The attachments shown: by when added, then id.
    fn attachments(&self) -> Vec<AttachmentInfo> {
        let mut out: Vec<AttachmentInfo> = self
            .attachments
            .iter()
            .filter_map(|(id, w)| Some(w.value.as_ref()?.info(*id, w.hlc)))
            .collect();
        out.sort_by_key(|a| (a.added, a.id));
        out
    }
}

impl ListRecord {
    fn is_live(&self) -> bool {
        self.created.is_some() && !get(&self.deleted).unwrap_or(false)
    }

    fn write(&mut self, hlc: Hlc, field: &ListField) {
        match field.clone() {
            ListField::Name(v) => write(&mut self.name, hlc, v),
            ListField::SortKey(v) => write(&mut self.sort_key, hlc, v),
            ListField::Archived(v) => write(&mut self.archived, hlc, v),
            ListField::Deleted(v) => write(&mut self.deleted, hlc, v),
            ListField::Member { user, member } => {
                // Keep the map key and the value's user consistent.
                let member = member.filter(|m| m.user == user);
                write_map(&mut self.members, user, hlc, member);
            }
            ListField::ShareLink { id, link } => {
                let link = link.filter(|l| l.id == id);
                write_map(&mut self.share_links, id, hlc, link);
            }
            ListField::Personal(v) => write(&mut self.personal, hlc, v),
            ListField::Followed { list, creator } => {
                write_map(&mut self.followed, list, hlc, creator);
            }
            ListField::Layout(v) => write(&mut self.layout, hlc, v),
            ListField::Profile { user, profile } => {
                let profile = profile.filter(Profile::is_valid);
                write_map(&mut self.profiles, user, hlc, profile);
            }
            ListField::MyProfile(v) => {
                if v.is_valid() {
                    write(&mut self.my_profile, hlc, v);
                }
            }
            ListField::Icon(v) => {
                if ListAppearance::is_valid_id(&v) {
                    write(&mut self.icon, hlc, v);
                }
            }
            ListField::Color(v) => {
                if v.as_deref().is_none_or(ListAppearance::is_valid_id) {
                    write(&mut self.color, hlc, v);
                }
            }
            ListField::ContactLink {
                secret,
                name,
                made,
                stopped,
            } => {
                let link = ContactLinkState {
                    hlc,
                    name,
                    made,
                    stopped,
                };
                merge_contact_link(&mut self.contact_links, secret, &link);
            }
            ListField::Declined {
                list,
                creator,
                invite,
            } => {
                if self.declined.get(&list).is_none_or(|d| hlc > d.hlc) {
                    self.declined.insert(
                        list,
                        Declined {
                            hlc,
                            creator,
                            invite,
                        },
                    );
                }
            }
            ListField::DeviceWraps { device, version } => {
                merge_max(&mut self.device_wraps, device, version);
            }
            ListField::AllDayReminderTime(at) => {
                if at.is_none_or(|m| m < MINUTES_PER_DAY) {
                    write(&mut self.all_day_at, hlc, at);
                }
            }
            ListField::Person {
                user,
                keys,
                profile,
            } => {
                // Keep the key and the keys consistent, as for members.
                let id = todomu_crypto::PublicIdentity {
                    sign: keys.sign,
                    agree: keys.agree,
                }
                .user_id();
                if id == user {
                    let profile = profile.filter(Profile::is_valid);
                    write_map(&mut self.people, user, hlc, KnownPerson { keys, profile });
                }
            }
            ListField::Forgotten { user, forgotten } => {
                write_map(&mut self.forgotten, user, hlc, forgotten);
            }
            ListField::TodayPlace { task, place } => {
                write_map(&mut self.today_places, task, hlc, place);
            }
            ListField::View { id, view } => {
                if view.as_ref().is_none_or(saved_view_ok) {
                    write_map(&mut self.views, id, hlc, view);
                }
            }
            ListField::Extension { name, value } => {
                write_extension(&mut self.extensions, hlc, name, value);
            }
            ListField::Unknown { key, id, value } => {
                write_map(&mut self.kept, (key, id), hlc, value);
            }
            ListField::OpsVersion { user, version } => {
                let v = self.ops_versions.entry(user).or_insert(version);
                *v = (*v).max(version);
            }
            ListField::DeviceOps { device, version } => {
                merge_max(&mut self.device_ops, device, version);
            }
            ListField::Kind(v) => write(&mut self.kind, hlc, v),
            // A part that doesn't read (buggy or hostile client) is
            // ignored.
            ListField::HelperPart(v) => {
                if todomu_crypto::HelperPart::from_bytes(&v).is_ok() {
                    write(&mut self.helper_part, hlc, v);
                }
            }
            ListField::HelpSent { user, at } => write_map(&mut self.help_sent, user, hlc, at),
            // Membership state, resolved in log order (`Admin`).
            ListField::RecoveryPin(_) | ListField::KemKey(_) => {}
        }
    }
}

/// A device's full replicated state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Replica {
    lists: BTreeMap<ListId, ListRecord>,
    /// Keyed by list too, so an op in one list's log can never touch a task
    /// in another list: a mismatched write lands in a record that has no
    /// identity and is never shown.
    tasks: BTreeMap<(ListId, TaskId), TaskRecord>,
    /// Keyed by list, as tasks (docs/adr/0047).
    documents: BTreeMap<(ListId, DocumentId), DocumentRecord>,
    /// Records of kinds this app doesn't know, by list, kind pair (the
    /// kind halved) and id's CBOR.
    records: BTreeMap<(ListId, u32, Vec<u8>), KeptRecord>,
}

impl Replica {
    /// An empty replica.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether this replica has seen task `id` created and then deleted:
    /// gone for sure, not just not read yet.
    pub fn deleted_task(&self, id: TaskId) -> bool {
        self.tasks
            .iter()
            .any(|((_, t), r)| *t == id && r.identity.is_some() && !r.is_live())
    }

    /// Merges one op. Safe to call with duplicates and in any order.
    pub fn apply(&mut self, op: &Op) {
        match &op.kind {
            OpKind::CreateList { fields } => {
                let rec = self.lists.entry(op.list).or_default();
                rec.created = Some(rec.created.map_or(op.hlc, |c| c.min(op.hlc)));
                fields.iter().for_each(|f| rec.write(op.hlc, f));
            }
            OpKind::UpdateList { fields } => {
                let rec = self.lists.entry(op.list).or_default();
                // What a list holds is said when it's made, only.
                fields
                    .iter()
                    .filter(|f| !matches!(f, ListField::Kind(_)))
                    .for_each(|f| rec.write(op.hlc, f));
            }
            OpKind::CreateDocument { document, fields } => {
                let rec = self.documents.entry((op.list, *document)).or_default();
                rec.created = Some(rec.created.map_or(op.hlc, |c| c.min(op.hlc)));
                fields.iter().for_each(|f| rec.write(op.hlc, f));
            }
            OpKind::UpdateDocument { document, fields } => {
                let rec = self.documents.entry((op.list, *document)).or_default();
                fields.iter().for_each(|f| rec.write(op.hlc, f));
            }
            OpKind::Record { kind, id, fields } => {
                let rec = self
                    .records
                    .entry((op.list, kind >> 1, id.clone()))
                    .or_default();
                if kind & 1 == 0 && rec.created.is_none_or(|(h, _)| op.hlc < h) {
                    rec.created = Some((op.hlc, *kind));
                }
                for f in fields {
                    write_map(
                        &mut rec.fields,
                        (f.key, f.id.clone()),
                        op.hlc,
                        f.value.clone(),
                    );
                }
            }
            OpKind::CreateTask {
                task,
                parent,
                fields,
            } => {
                let rec = self.tasks.entry((op.list, *task)).or_default();
                let candidate = TaskIdentity {
                    parent: *parent,
                    created_at: op.hlc,
                };
                // Two creates for one id only happen if a client misbehaves;
                // keep the earliest so every replica agrees.
                if rec
                    .identity
                    .as_ref()
                    .is_none_or(|i| candidate.created_at < i.created_at)
                {
                    rec.identity = Some(candidate);
                }
                fields.iter().for_each(|f| rec.write(op.hlc, f));
            }
            OpKind::UpdateTask { task, fields } => {
                let rec = self.tasks.entry((op.list, *task)).or_default();
                fields.iter().for_each(|f| rec.write(op.hlc, f));
            }
        }
    }

    /// Ops that build this replica again when applied to an empty one
    /// (docs/adr/0029): per record, one op for each clock that wrote a
    /// register still standing, carrying exactly those registers. Applying
    /// later ops on top then gives what applying them to this replica
    /// gives, since every register keeps its clock.
    pub(crate) fn to_ops(&self) -> Vec<Op> {
        let mut out = Vec::new();
        for (&list, r) in &self.lists {
            let mut by: BTreeMap<Hlc, Vec<ListField>> = BTreeMap::new();
            let mut put = |hlc: Hlc, f: ListField| by.entry(hlc).or_default().push(f);
            if let Some(w) = &r.name {
                put(w.hlc, ListField::Name(w.value.clone()));
            }
            if let Some(w) = &r.sort_key {
                put(w.hlc, ListField::SortKey(w.value.clone()));
            }
            if let Some(w) = &r.archived {
                put(w.hlc, ListField::Archived(w.value));
            }
            if let Some(w) = &r.deleted {
                put(w.hlc, ListField::Deleted(w.value));
            }
            for (user, w) in &r.members {
                put(
                    w.hlc,
                    ListField::Member {
                        user: *user,
                        member: w.value.clone(),
                    },
                );
            }
            for (id, w) in &r.share_links {
                put(
                    w.hlc,
                    ListField::ShareLink {
                        id: *id,
                        link: w.value.clone(),
                    },
                );
            }
            if let Some(w) = &r.personal {
                put(w.hlc, ListField::Personal(w.value));
            }
            for (l, w) in &r.followed {
                put(
                    w.hlc,
                    ListField::Followed {
                        list: *l,
                        creator: w.value,
                    },
                );
            }
            if let Some(w) = &r.layout {
                put(w.hlc, ListField::Layout(w.value.clone()));
            }
            for (user, w) in &r.profiles {
                put(
                    w.hlc,
                    ListField::Profile {
                        user: *user,
                        profile: w.value.clone(),
                    },
                );
            }
            if let Some(w) = &r.my_profile {
                put(w.hlc, ListField::MyProfile(w.value.clone()));
            }
            if let Some(w) = &r.icon {
                put(w.hlc, ListField::Icon(w.value.clone()));
            }
            if let Some(w) = &r.color {
                put(w.hlc, ListField::Color(w.value.clone()));
            }
            if let Some(w) = &r.all_day_at {
                put(w.hlc, ListField::AllDayReminderTime(w.value));
            }
            for (user, w) in &r.people {
                put(
                    w.hlc,
                    ListField::Person {
                        user: *user,
                        keys: w.value.keys,
                        profile: w.value.profile.clone(),
                    },
                );
            }
            for (user, w) in &r.forgotten {
                put(
                    w.hlc,
                    ListField::Forgotten {
                        user: *user,
                        forgotten: w.value,
                    },
                );
            }
            // Written in ops of these fields alone (docs/adr/0043), so
            // they come out in ops of their own: an app without the field
            // drops only those.
            for (task, w) in &r.today_places {
                put(
                    w.hlc,
                    ListField::TodayPlace {
                        task: *task,
                        place: w.value.clone(),
                    },
                );
            }
            for (id, w) in &r.views {
                put(
                    w.hlc,
                    ListField::View {
                        id: *id,
                        view: w.value.clone(),
                    },
                );
            }
            for (secret, c) in &r.contact_links {
                put(
                    c.hlc,
                    ListField::ContactLink {
                        secret: *secret,
                        name: c.name.clone(),
                        made: c.made,
                        stopped: c.stopped,
                    },
                );
            }
            for (l, d) in &r.declined {
                put(
                    d.hlc,
                    ListField::Declined {
                        list: *l,
                        creator: d.creator,
                        invite: d.invite,
                    },
                );
            }
            if let Some(w) = &r.kind {
                put(w.hlc, ListField::Kind(w.value));
            }
            if let Some(w) = &r.helper_part {
                put(w.hlc, ListField::HelperPart(w.value.clone()));
            }
            for (user, w) in &r.help_sent {
                put(
                    w.hlc,
                    ListField::HelpSent {
                        user: *user,
                        at: w.value,
                    },
                );
            }
            // Extension fields and kept ones (docs/adr/0046).
            for (name, w) in &r.extensions {
                put(
                    w.hlc,
                    ListField::Extension {
                        name: name.clone(),
                        value: w.value.clone(),
                    },
                );
            }
            for ((key, id), w) in &r.kept {
                put(
                    w.hlc,
                    ListField::Unknown {
                        key: *key,
                        id: id.clone(),
                        value: w.value.clone(),
                    },
                );
            }
            // What each member's and each of my devices' apps read
            // (docs/adr/0046): merged by the highest version, whatever an
            // op's clock, so in an op of their own at the record's clock,
            // which only an app without these fields drops.
            let reads: Vec<ListField> = r
                .ops_versions
                .iter()
                .map(|(user, version)| ListField::OpsVersion {
                    user: *user,
                    version: *version,
                })
                .chain(
                    r.device_ops
                        .iter()
                        .map(|(device, version)| ListField::DeviceOps {
                            device: *device,
                            version: *version,
                        }),
                )
                .collect();
            if !reads.is_empty() {
                out.push(Op {
                    hlc: r
                        .created
                        .unwrap_or_else(|| Hlc::zero(DeviceId::from_random_bytes([0; 16]))),
                    list,
                    kind: OpKind::UpdateList { fields: reads },
                });
            }
            // Which of my devices read hybrid wraps (docs/adr/0030): it
            // merges by the highest version, whatever an op's clock, so it
            // rides on the create op, or on its own op if there is none.
            let wraps = r
                .device_wraps
                .iter()
                .map(|(device, version)| ListField::DeviceWraps {
                    device: *device,
                    version: *version,
                });
            if let Some(created) = r.created {
                let mut fields = by.remove(&created).unwrap_or_default();
                fields.extend(wraps);
                out.push(Op {
                    hlc: created,
                    list,
                    kind: OpKind::CreateList { fields },
                });
            } else {
                let fields: Vec<ListField> = wraps.collect();
                if by.is_empty() || !fields.is_empty() {
                    // A record with nothing written still exists.
                    out.push(Op {
                        hlc: Hlc::zero(DeviceId::from_random_bytes([0; 16])),
                        list,
                        kind: OpKind::UpdateList { fields },
                    });
                }
            }
            out.extend(by.into_iter().map(|(hlc, fields)| Op {
                hlc,
                list,
                kind: OpKind::UpdateList { fields },
            }));
        }
        for (&(list, task), r) in &self.tasks {
            let mut by: BTreeMap<Hlc, Vec<TaskField>> = BTreeMap::new();
            let mut put = |hlc: Hlc, f: TaskField| by.entry(hlc).or_default().push(f);
            macro_rules! reg {
                ($field:ident, $variant:ident) => {
                    if let Some(w) = &r.$field {
                        put(w.hlc, TaskField::$variant(w.value.clone()));
                    }
                };
            }
            reg!(title, Title);
            reg!(notes, Notes);
            reg!(sort_key, SortKey);
            reg!(state, State);
            reg!(planned_for, PlannedFor);
            reg!(deadline, Deadline);
            reg!(recurrence, Recurrence);
            reg!(occurrence, Occurrence);
            reg!(reminders, Reminders);
            reg!(assignee, Assignee);
            reg!(deleted, Deleted);
            reg!(parent, Parent);
            reg!(deleted_with, DeletedWith);
            reg!(flagged, Flagged);
            for (id, w) in &r.attachments {
                put(
                    w.hlc,
                    TaskField::Attachment {
                        id: *id,
                        attachment: w.value.clone(),
                    },
                );
            }
            for w in r.tags.values() {
                let (name, on) = w.value.clone();
                put(w.hlc, TaskField::Tag { name, on });
            }
            // The newest write, the first one's clock (with the same
            // comment: only its clock counts), and the delete.
            for (id, c) in &r.comments {
                if let Some(w) = &c.comment {
                    let comment = |value: &Comment| TaskField::Comment {
                        id: *id,
                        comment: Some(value.clone()),
                    };
                    put(w.hlc, comment(&w.value));
                    if let Some(written) = c.written.filter(|&h| h != w.hlc) {
                        put(written, comment(&w.value));
                    }
                }
                if let Some(d) = c.deleted {
                    put(
                        d,
                        TaskField::Comment {
                            id: *id,
                            comment: None,
                        },
                    );
                }
            }
            for (name, w) in &r.extensions {
                put(
                    w.hlc,
                    TaskField::Extension {
                        name: name.clone(),
                        value: w.value.clone(),
                    },
                );
            }
            for ((key, id), w) in &r.kept {
                put(
                    w.hlc,
                    TaskField::Unknown {
                        key: *key,
                        id: id.clone(),
                        value: w.value.clone(),
                    },
                );
            }
            if let Some(identity) = &r.identity {
                let fields = by.remove(&identity.created_at).unwrap_or_default();
                out.push(Op {
                    hlc: identity.created_at,
                    list,
                    kind: OpKind::CreateTask {
                        task,
                        parent: identity.parent,
                        fields,
                    },
                });
            } else if by.is_empty() {
                out.push(Op {
                    hlc: Hlc::zero(DeviceId::from_random_bytes([0; 16])),
                    list,
                    kind: OpKind::UpdateTask {
                        task,
                        fields: Vec::new(),
                    },
                });
            }
            out.extend(by.into_iter().map(|(hlc, fields)| Op {
                hlc,
                list,
                kind: OpKind::UpdateTask { task, fields },
            }));
        }
        for (&(list, document), r) in &self.documents {
            let mut by: BTreeMap<Hlc, Vec<DocumentField>> = BTreeMap::new();
            let mut put = |hlc: Hlc, f: DocumentField| by.entry(hlc).or_default().push(f);
            if let Some(w) = &r.title {
                put(w.hlc, DocumentField::Title(w.value.clone()));
            }
            if let Some(w) = &r.kind {
                put(w.hlc, DocumentField::Kind(w.value));
            }
            if let Some(w) = &r.notes {
                put(w.hlc, DocumentField::Notes(w.value.clone()));
            }
            if let Some(w) = &r.sort_key {
                put(w.hlc, DocumentField::SortKey(w.value.clone()));
            }
            for (which, w) in &r.dates {
                put(
                    w.hlc,
                    DocumentField::Date {
                        which: *which,
                        date: w.value,
                    },
                );
            }
            for (id, w) in &r.files {
                put(
                    w.hlc,
                    DocumentField::File {
                        id: *id,
                        attachment: w.value.clone(),
                    },
                );
            }
            for w in r.tags.values() {
                let (name, on) = w.value.clone();
                put(w.hlc, DocumentField::Tag { name, on });
            }
            for (task, w) in &r.links {
                put(
                    w.hlc,
                    DocumentField::Link {
                        task: *task,
                        on: w.value,
                    },
                );
            }
            if let Some(w) = &r.deleted {
                put(w.hlc, DocumentField::Deleted(w.value));
            }
            for (name, w) in &r.extensions {
                put(
                    w.hlc,
                    DocumentField::Extension {
                        name: name.clone(),
                        value: w.value.clone(),
                    },
                );
            }
            for (id, w) in &r.texts {
                put(
                    w.hlc,
                    DocumentField::FileText {
                        id: *id,
                        text: w.value.clone(),
                    },
                );
            }
            for ((key, id), w) in &r.kept {
                put(
                    w.hlc,
                    DocumentField::Unknown {
                        key: *key,
                        id: id.clone(),
                        value: w.value.clone(),
                    },
                );
            }
            if let Some(created) = r.created {
                let fields = by.remove(&created).unwrap_or_default();
                out.push(Op {
                    hlc: created,
                    list,
                    kind: OpKind::CreateDocument { document, fields },
                });
            } else if by.is_empty() {
                out.push(Op {
                    hlc: Hlc::zero(DeviceId::from_random_bytes([0; 16])),
                    list,
                    kind: OpKind::UpdateDocument {
                        document,
                        fields: Vec::new(),
                    },
                });
            }
            out.extend(by.into_iter().map(|(hlc, fields)| Op {
                hlc,
                list,
                kind: OpKind::UpdateDocument { document, fields },
            }));
        }
        for ((list, pair, id), r) in &self.records {
            let mut by: BTreeMap<Hlc, Vec<RawField>> = BTreeMap::new();
            for ((key, field_id), w) in &r.fields {
                by.entry(w.hlc).or_default().push(RawField {
                    key: *key,
                    id: field_id.clone(),
                    value: w.value.clone(),
                });
            }
            if let Some((created, kind)) = r.created {
                out.push(Op {
                    hlc: created,
                    list: *list,
                    kind: OpKind::Record {
                        kind,
                        id: id.clone(),
                        fields: by.remove(&created).unwrap_or_default(),
                    },
                });
            } else if by.is_empty() {
                out.push(Op {
                    hlc: Hlc::zero(DeviceId::from_random_bytes([0; 16])),
                    list: *list,
                    kind: OpKind::Record {
                        kind: pair * 2 + 1,
                        id: id.clone(),
                        fields: Vec::new(),
                    },
                });
            }
            out.extend(by.into_iter().map(|(hlc, fields)| Op {
                hlc,
                list: *list,
                kind: OpKind::Record {
                    kind: pair * 2 + 1,
                    id: id.clone(),
                    fields,
                },
            }));
        }
        out
    }

    /// What `list` holds (docs/adr/0047): a [`ListKind`] number, `0` when
    /// its create op said nothing.
    pub fn list_kind(&self, list: ListId) -> u32 {
        self.lists
            .get(&list)
            .and_then(|r| get(&r.kind))
            .unwrap_or(0)
    }

    /// `document`'s extension fields (docs/adr/0046).
    pub fn document_extensions(
        &self,
        list: ListId,
        document: DocumentId,
    ) -> BTreeMap<String, Vec<u8>> {
        self.documents
            .get(&(list, document))
            .map(|r| extensions(&r.extensions))
            .unwrap_or_default()
    }

    /// Whether `document` was ever created in `list`, deleted or not.
    pub fn has_document(&self, list: ListId, document: DocumentId) -> bool {
        self.documents
            .get(&(list, document))
            .is_some_and(|r| r.created.is_some())
    }

    /// How many files `document` holds now.
    pub fn document_files(&self, list: ListId, document: DocumentId) -> usize {
        self.documents
            .get(&(list, document))
            .map_or(0, DocumentRecord::live_files)
    }

    /// The full record of file `id` on `document`, as
    /// [`attachment`](Self::attachment).
    pub fn document_file(
        &self,
        list: ListId,
        document: DocumentId,
        id: AttachmentId,
    ) -> Option<&Attachment> {
        self.documents
            .get(&(list, document))
            .filter(|r| r.created.is_some())?
            .files
            .get(&id)?
            .value
            .as_ref()
    }

    /// Whether the list's create op has been applied.
    pub fn list_created(&self, list: ListId) -> bool {
        self.lists.get(&list).is_some_and(|r| r.created.is_some())
    }

    /// Current members of `list` (whether or not it's deleted).
    pub fn members(&self, list: ListId) -> Vec<Member> {
        self.lists.get(&list).map_or_else(Vec::new, |r| {
            r.members.values().filter_map(|m| m.value.clone()).collect()
        })
    }

    /// Share links of `list`, including revoked ones.
    pub fn share_links(&self, list: ListId) -> Vec<ShareLink> {
        self.lists.get(&list).map_or_else(Vec::new, |r| {
            r.share_links
                .values()
                .filter_map(|l| l.value.clone())
                .collect()
        })
    }

    /// What `list` holds, if it is live and of a kind this app knows.
    pub fn live_kind(&self, list: ListId) -> Option<ListKind> {
        let r = self.lists.get(&list).filter(|r| r.is_live())?;
        ListKind::from_number(get(&r.kind).unwrap_or(0))
    }

    /// When `list` was made: the clock of its earliest create op.
    pub fn list_created_at(&self, list: ListId) -> Option<Hlc> {
        self.lists.get(&list)?.created
    }

    /// `list`'s name, shown or not (a recovery helper's list is never
    /// shown, docs/adr/0053).
    pub fn list_name(&self, list: ListId) -> Option<String> {
        let r = self.lists.get(&list).filter(|r| r.is_live())?;
        Some(get(&r.name).unwrap_or_default())
    }

    /// The part a recovery helper's list holds (docs/adr/0053), with the
    /// clock that wrote it.
    pub fn helper_part(&self, list: ListId) -> Option<(Hlc, Vec<u8>)> {
        let w = self.lists.get(&list)?.helper_part.as_ref()?;
        Some((w.hlc, w.value.clone()))
    }

    /// When each member of a recovery helper's list said they sent their
    /// part (docs/adr/0053), ms since 1970 by their clock.
    pub fn help_sent(&self, list: ListId) -> BTreeMap<UserId, u64> {
        self.lists
            .get(&list)
            .map(|r| r.help_sent.iter().map(|(u, w)| (*u, w.value)).collect())
            .unwrap_or_default()
    }

    /// Whether `list` is a live personal list.
    pub fn is_personal(&self, list: ListId) -> bool {
        self.lists
            .get(&list)
            .is_some_and(|r| r.is_live() && get(&r.personal).unwrap_or(false))
    }

    /// The profiles members wrote in `list`.
    pub fn profiles(&self, list: ListId) -> BTreeMap<UserId, Profile> {
        self.lists
            .get(&list)
            .map(|r| {
                r.profiles
                    .iter()
                    .filter_map(|(u, w)| w.value.clone().map(|p| (*u, p)))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The members who wrote a profile record in `list`, an empty one
    /// included: each has opened the list on a device of theirs.
    pub fn profile_writers(&self, list: ListId) -> BTreeSet<UserId> {
        self.lists
            .get(&list)
            .map(|r| r.profiles.keys().copied().collect())
            .unwrap_or_default()
    }

    /// What this replica's live personal lists hold, merged.
    pub fn personal(&self) -> Personal {
        let mut out = Personal::default();
        for r in self
            .lists
            .values()
            .filter(|r| r.is_live() && get(&r.personal).unwrap_or(false))
        {
            out.merge(&Personal {
                followed: r
                    .followed
                    .iter()
                    .map(|(l, w)| (*l, (w.hlc, w.value)))
                    .collect(),
                layout: r.layout.as_ref().map(|w| (w.hlc, w.value.clone())),
                profile: r.my_profile.as_ref().map(|w| (w.hlc, w.value.clone())),
                contact_links: r.contact_links.clone(),
                declined: r.declined.clone(),
                device_wraps: r.device_wraps.clone(),
                device_ops: r.device_ops.clone(),
                all_day_at: r.all_day_at.as_ref().map(|w| (w.hlc, w.value)),
                people: r
                    .people
                    .iter()
                    .map(|(u, w)| (*u, (w.hlc, w.value.clone())))
                    .collect(),
                forgotten: r
                    .forgotten
                    .iter()
                    .map(|(u, w)| (*u, (w.hlc, w.value)))
                    .collect(),
                today_places: r
                    .today_places
                    .iter()
                    .map(|(t, w)| (*t, (w.hlc, w.value.clone())))
                    .collect(),
                views: r
                    .views
                    .iter()
                    .map(|(id, w)| (*id, (w.hlc, w.value.clone())))
                    .collect(),
            });
        }
        out
    }

    /// The created tasks of `list`, deleted ones too.
    fn created(&self, list: ListId) -> Created<'_> {
        self.tasks
            .iter()
            .filter(|((l, _), r)| *l == list && r.identity.is_some())
            .map(|(&(_, id), r)| (id, r))
            .collect()
    }

    /// `task`'s extension fields (docs/adr/0046): name and value's CBOR.
    pub fn task_extensions(&self, list: ListId, task: TaskId) -> BTreeMap<String, Vec<u8>> {
        self.tasks
            .get(&(list, task))
            .map(|r| extensions(&r.extensions))
            .unwrap_or_default()
    }

    /// `list`'s extension fields (docs/adr/0046).
    pub fn list_extensions(&self, list: ListId) -> BTreeMap<String, Vec<u8>> {
        self.lists
            .get(&list)
            .map(|r| extensions(&r.extensions))
            .unwrap_or_default()
    }

    /// Whether `list` or one of its tasks holds a field this app doesn't
    /// know, an extension field or a saved view: what encoding `0x01`
    /// can't carry (docs/adr/0046, docs/adr/0051).
    pub fn holds_v2_fields(&self, list: ListId) -> bool {
        let rec = |r: &ListRecord| {
            !r.kept.is_empty()
                || !r.extensions.is_empty()
                || !r.views.is_empty()
                || get(&r.kind).is_some_and(|k| k != 0)
        };
        self.lists.get(&list).is_some_and(rec)
            || self.documents.keys().any(|(l, _)| *l == list)
            || self.records.keys().any(|(l, _, _)| *l == list)
            || self
                .tasks
                .iter()
                .filter(|((l, _), _)| *l == list)
                .any(|(_, r)| !r.kept.is_empty() || !r.extensions.is_empty())
    }

    /// The newest op encoding each member of `list` said all their
    /// devices read (docs/adr/0046).
    pub fn ops_versions(&self, list: ListId) -> BTreeMap<UserId, u8> {
        self.lists
            .get(&list)
            .map(|r| r.ops_versions.clone())
            .unwrap_or_default()
    }

    /// Whether `task` was ever created in `list`, deleted or not.
    pub fn has_task(&self, list: ListId, task: TaskId) -> bool {
        self.tasks
            .get(&(list, task))
            .is_some_and(|r| r.identity.is_some())
    }

    /// The tasks of `list` whose link the reading rule ignores because it
    /// closes a loop (docs/adr/0023, rule 2), by id. Deleted tasks count.
    pub fn ignored_links(&self, list: ListId) -> Vec<TaskId> {
        links(&self.created(list)).1
    }

    /// The full record of attachment `id` on `task` of `list`, key and
    /// inline bytes included, while it isn't removed. Also for a deleted
    /// task, so a device can drop its copy and the uploader the stored one.
    pub fn attachment(&self, list: ListId, task: TaskId, id: AttachmentId) -> Option<&Attachment> {
        self.tasks
            .get(&(list, task))
            .filter(|r| r.identity.is_some())?
            .attachments
            .get(&id)?
            .value
            .as_ref()
    }

    /// Where comment `id` on `task` of `list` stands: what a write to it
    /// is judged against (docs/adr/0040). Also on a deleted task.
    pub fn comment_state(&self, list: ListId, task: TaskId, id: CommentId) -> CommentState {
        let Some(r) = self
            .tasks
            .get(&(list, task))
            .and_then(|t| t.comments.get(&id))
        else {
            return CommentState::Unknown;
        };
        match (&r.comment, r.deleted) {
            (_, Some(_)) => CommentState::Deleted,
            (Some(c), None) => CommentState::Live(c.value.author),
            (None, None) => CommentState::Unknown,
        }
    }

    /// Every comment written in `list`, deleted ones and those on deleted
    /// tasks too.
    pub fn comment_ids(&self, list: ListId) -> BTreeSet<CommentId> {
        self.tasks
            .iter()
            .filter(|((l, _), _)| *l == list)
            .flat_map(|(_, r)| r.comments.keys().copied())
            .collect()
    }

    /// The visible state. Hides deleted lists and tasks and tasks of deleted
    /// or unknown lists, personal lists and recovery helpers' lists
    /// (docs/adr/0053), which no list of lists, search or export shows.
    ///
    /// The tree is worked out here and never stored (docs/adr/0023), per
    /// list, from each task's link:
    /// 1. A link to itself counts as no link.
    /// 2. In a loop of links the oldest is ignored.
    /// 3. A deleted task is gone. A task linked to a gone or unknown task
    ///    goes with it if its link is born or the delete named it, and is
    ///    top-level otherwise.
    /// 4. A task linked to a shown task is shown under that task's
    ///    top-level task, with the task it hangs on as its `via`.
    ///
    /// So every [`check_invariants`] rule holds by construction, whatever
    /// was written at the same time.
    pub fn snapshot(&self) -> Snapshot {
        let lists: Vec<List> = self
            .lists
            .iter()
            // A list of a kind this app doesn't know is hidden
            // (docs/adr/0047), and so is a recovery helper's list
            // (docs/adr/0053).
            .filter(|(_, r)| {
                r.is_live()
                    && !get(&r.personal).unwrap_or(false)
                    && ListKind::from_number(get(&r.kind).unwrap_or(0))
                        .is_some_and(|k| k != ListKind::Helper)
            })
            .map(|(&id, r)| List {
                id,
                name: get(&r.name).unwrap_or_default(),
                sort_key: get(&r.sort_key).unwrap_or_else(FractionalIndex::first),
                members: r.members.values().filter_map(|m| m.value.clone()).collect(),
                share_links: r
                    .share_links
                    .values()
                    .filter_map(|l| l.value.clone())
                    .collect(),
                // The sync layer fills this in from the key log.
                key_epoch: 0,
                archived: get(&r.archived).unwrap_or(false),
                created_at: r.created.expect("live lists have been created"),
                // What this app can draw; the registers keep ids only a
                // newer app knows.
                appearance: ListAppearance {
                    icon: get(&r.icon).unwrap_or_else(|| ListAppearance::DEFAULT_ICON.to_string()),
                    color: get(&r.color).flatten(),
                }
                .known(),
                kind: ListKind::from_number(get(&r.kind).unwrap_or(0)).unwrap_or_default(),
            })
            .collect();
        let tasks = lists
            .iter()
            .filter(|l| l.kind == ListKind::Tasks)
            .flat_map(|l| {
                let created = self.created(l.id);
                let places = places(&created, &links(&created).0);
                created
                    .into_iter()
                    .map(move |(id, r)| (l.id, id, r, places[&id]))
            })
            .filter_map(|(list_id, id, r, place)| {
                let identity = r.identity.as_ref()?;
                let (parent, via) = match place {
                    TreePlace::Gone { .. } => return None,
                    TreePlace::Top => (None, None),
                    TreePlace::Under { parent, via } => (Some(parent), via),
                };
                // An invalid rule (buggy or hostile client) is ignored rather
                // than allowed to break views.
                let recurrence = get(&r.recurrence)
                    .flatten()
                    .filter(|rec| rec.validate().is_ok());
                Some(Task {
                    id,
                    list_id,
                    parent,
                    via,
                    title: get(&r.title).unwrap_or_default(),
                    notes: get(&r.notes).flatten(),
                    sort_key: get(&r.sort_key).unwrap_or_else(FractionalIndex::first),
                    state: get(&r.state).unwrap_or(TaskState::Open),
                    planned_for: date_field(&r.planned_for, &r.kept, 4),
                    deadline: date_field(&r.deadline, &r.kept, 5),
                    recurrence: recurrence.clone(),
                    // Only meaningful alongside a recurrence.
                    occurrence: recurrence.and(get(&r.occurrence).flatten()),
                    reminders: get(&r.reminders).unwrap_or_default(),
                    assignee: get(&r.assignee).flatten(),
                    attachments: r.attachments(),
                    created_at: identity.created_at,
                    last_touched: r.last_touched().unwrap_or(identity.created_at),
                    tags: r.tags(),
                    flagged: get(&r.flagged).unwrap_or(false),
                    comments: r.comments(),
                })
            })
            .collect();
        let vaults: BTreeSet<ListId> = lists
            .iter()
            .filter(|l| l.kind == ListKind::Vault)
            .map(|l| l.id)
            .collect();
        let documents = self
            .documents
            .iter()
            .filter(|((l, _), r)| vaults.contains(l) && r.is_live())
            .map(|(&(list_id, id), r)| {
                let created_at = r.created.expect("live documents have been created");
                let mut dates = DocumentDates::default();
                for (which, w) in &r.dates {
                    if let Some(which) = DocumentDate::from_number(*which) {
                        dates.set(which, w.value);
                    }
                }
                Document {
                    id,
                    list_id,
                    title: get(&r.title).unwrap_or_default(),
                    kind: DocumentKind::from_number(get(&r.kind).unwrap_or(u8::MAX)),
                    notes: get(&r.notes).flatten(),
                    sort_key: get(&r.sort_key).unwrap_or_else(FractionalIndex::first),
                    dates,
                    attachments: r.files(),
                    tags: r
                        .tags
                        .values()
                        .filter(|w| w.value.1)
                        .map(|w| Tag {
                            name: w.value.0.clone(),
                            at: w.hlc,
                        })
                        .collect(),
                    links: r
                        .links
                        .iter()
                        .filter(|(_, w)| w.value)
                        .map(|(t, _)| *t)
                        .collect(),
                    texts: r
                        .texts
                        .iter()
                        .filter(|(id, _)| r.files.get(*id).is_some_and(|w| w.value.is_some()))
                        .filter_map(|(id, w)| Some((*id, w.value.clone()?)))
                        .collect(),
                    created_at,
                    last_touched: r.last_touched().unwrap_or(created_at),
                }
            })
            .collect();
        let mut snapshot = Snapshot {
            lists,
            tasks,
            documents,
        };
        snapshot.spell_tags();
        snapshot
    }
}
