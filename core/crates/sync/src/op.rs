use crate::log::LogHead;
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use todomu_model::*;

/// One change. On the wire it is [`Op::encode`]d, then signed and sealed
/// (crate `todomu-crypto`) into a list's server log.
///
/// Every field write in an op carries the op's [`Hlc`]; per field, the
/// highest HLC wins (docs/adr/0001-conflict-model.md). Several fields can
/// change in one op so related edits apply atomically (e.g. completing a
/// recurring task moves `planned_for` and `occurrence` together).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Op {
    /// Unique per op: devices never reuse an HLC.
    pub hlc: Hlc,
    /// The list (and so the log and encryption key) this op belongs to.
    pub list: ListId,
    /// What it changes.
    pub kind: OpKind,
}

/// What an op changes: a list, a task, a document or another record
/// (docs/spec/3-ops.md, 3.2). The variant order is the `0x01` wire order,
/// so new kinds go at the end.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpKind {
    /// Creates the list, the first op in its log (kind 0).
    CreateList {
        /// Its initial fields.
        fields: Vec<ListField>,
    },
    /// Changes the list's fields (kind 1).
    UpdateList {
        /// The fields written.
        fields: Vec<ListField>,
    },
    /// Creates a task with its initial fields. `parent` is where it is born;
    /// [`TaskField::Parent`] can move it later (docs/adr/0023).
    CreateTask {
        /// The new task's id.
        task: TaskId,
        /// The task it's born under; `None` for a top-level task.
        parent: Option<TaskId>,
        /// Its initial fields.
        fields: Vec<TaskField>,
    },
    /// Changes a task's fields (kind 3).
    UpdateTask {
        /// The task.
        task: TaskId,
        /// The fields written.
        fields: Vec<TaskField>,
    },
    /// Creates a document in a vault (docs/adr/0047). Only in `0x02` ops.
    CreateDocument {
        /// The new document's id.
        document: DocumentId,
        /// Its initial fields.
        fields: Vec<DocumentField>,
    },
    /// Changes a document's fields (kind 5). Only in `0x02` ops.
    UpdateDocument {
        /// The document.
        document: DocumentId,
        /// The fields written.
        fields: Vec<DocumentField>,
    },
    /// A record of a kind this app doesn't know (docs/adr/0047), kept as
    /// it came: its kind (even: a create, odd: an update), its id's CBOR
    /// and its fields. Only in `0x02` ops; never written on its own.
    Record {
        /// The op kind, 6 or more.
        kind: u32,
        /// The record's id, one CBOR item's bytes.
        id: Vec<u8>,
        /// Its field entries, as they came.
        fields: Vec<RawField>,
    },
}

/// A field as it came, in its CBOR (docs/adr/0046): its key, its id if it
/// has one, and its value.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RawField {
    /// The field's number.
    pub key: u32,
    /// The id's CBOR bytes, for a per-id field.
    pub id: Option<Vec<u8>>,
    /// The value's CBOR bytes.
    pub value: Vec<u8>,
}

/// A list's field (docs/spec/3-ops.md, 3.4). Most merge per field (or per
/// id) by clock; members and share links are judged in log order
/// (docs/spec/2-merge.md, 2.4.5). The variant order is the `0x01` wire
/// order, so new fields go at the end.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ListField {
    /// The list's name.
    Name(String),
    /// Where the list sits in the sidebar.
    SortKey(FractionalIndex),
    /// Archived: keeps its tasks, but leaves Today and the other views
    /// across lists.
    Archived(bool),
    /// A tombstone.
    Deleted(bool),
    /// Adds, changes or (with `None`) removes one member.
    Member {
        /// Who.
        user: UserId,
        /// Their membership; `None` removes them.
        member: Option<Member>,
    },
    /// Adds or changes one share link.
    ShareLink {
        /// The link.
        id: ShareLinkId,
        /// The link's record; `None` removes it.
        link: Option<ShareLink>,
    },
    /// Marks the list as its creator's personal list (docs/adr/0017): never
    /// shown, holds what's mine across my devices. Set in the create op.
    Personal(bool),
    /// Personal list: a list someone else created that I follow, with its
    /// creator from the invitation; `None` once I don't.
    Followed {
        /// The list I follow.
        list: ListId,
        /// Its creator; `None` once I don't follow it.
        creator: Option<UserId>,
    },
    /// Personal list: my sidebar layout (the client's encoding).
    Layout(Vec<u8>),
    /// A member's profile in this list, written by that member only.
    Profile {
        /// The member.
        user: UserId,
        /// Their profile; `None` clears it.
        profile: Option<Profile>,
    },
    /// Personal list: my profile, which my devices copy into my shared
    /// lists.
    MyProfile(Profile),
    /// The list's icon (issue #52), one of the model's
    /// [`ListAppearance::ICONS`]. Changed by whoever may rename the list.
    Icon(String),
    /// The list's color, one of [`ListAppearance::COLORS`]; `None`: each
    /// viewer's own theme color. A field of its own, so changing the color
    /// never writes the icon.
    Color(Option<String>),
    /// Personal list: one of my contact links (docs/adr/0022). `name` is
    /// what I called it, `made` the day I made it. `stopped`: invitations
    /// through it are ignored from now on.
    ContactLink {
        /// The link's secret, which names it.
        secret: [u8; 16],
        /// What I called it.
        name: String,
        /// The day I made it.
        made: NaiveDate,
        /// No more invitations through it.
        stopped: bool,
    },
    /// Personal list: I declined the invitation to `list` that sits at
    /// position `invite` of its log, so none of my devices shows that one
    /// again; a later invite is a new invitation. `creator` is who the
    /// invitation said created the list: any of my devices can follow the
    /// list just to leave it.
    Declined {
        /// The list I was invited to.
        list: ListId,
        /// Its creator, as the invitation said.
        creator: UserId,
        /// The invite's position in that list's log.
        invite: u64,
    },
    /// A member's signed `todomu_crypto::RecoveryPin` (docs/adr/0025),
    /// written by that member only. The first one in a list's log is the
    /// one a move is checked against; later ones change nothing. In my
    /// personal list it is where my devices find my pin.
    RecoveryPin(Vec<u8>),
    /// A member's signed ML-KEM-768 key, a `todomu_crypto::SignedKemKey`
    /// (docs/adr/0030), written by that member only. The first one in a
    /// list's log counts: from then on owners wrap the list's keys to that
    /// member with hybrid wraps (`0x02`). An app without this field drops
    /// the whole op, so it is written alone.
    KemKey(Vec<u8>),
    /// Personal list: the newest key wrap version device `device` of mine
    /// reads (docs/adr/0030). Each device writes its own, alone in its op.
    /// My key goes out only once every device of mine in use reads `0x02`.
    DeviceWraps {
        /// The device.
        device: DeviceId,
        /// The newest key wrap version it reads.
        version: u8,
    },
    /// Personal list: when all-day tasks remind me, in minutes after
    /// midnight on each device's clock; `None` once unset (docs/adr/0031).
    /// Last writer wins. An app without this field drops the whole op, so
    /// it is written alone.
    AllDayReminderTime(Option<u16>),
    /// Personal list: someone I know (docs/adr/0036), who is or was on a
    /// list I follow: their keys, to add them again without their link,
    /// and the profile they showed there last. Last writer wins. Written
    /// alone in its op.
    Person {
        /// Who; must match `keys`.
        user: UserId,
        /// Their public keys.
        keys: MemberKeys,
        /// The profile they showed last, if any.
        profile: Option<Profile>,
    },
    /// Personal list: whether I forgot someone I know (docs/adr/0036): not
    /// shown, and their invitations need a tag again. Last writer wins.
    /// Written alone in its op.
    Forgotten {
        /// Who.
        user: UserId,
        /// Forgotten (`true`), or known again (`false`).
        forgotten: bool,
    },
    /// Personal list: where I put `task` in Today (docs/adr/0043); `None`
    /// clears it. Last writer wins, per task. An app without this field
    /// drops the whole op, so it goes in ops of these fields alone: one op
    /// per drag, with as many tasks as the drag places.
    TodayPlace {
        /// The task, in any list.
        task: TaskId,
        /// Its place in Today; `None` clears it.
        place: Option<FractionalIndex>,
    },
    /// An extension field on the list, as [`TaskField::Extension`].
    Extension {
        /// The namespaced name, `domain/field`.
        name: String,
        /// One CBOR item's bytes; `None` deletes it.
        value: Option<Vec<u8>>,
    },
    /// The newest op encoding all of member `user`'s devices read
    /// (docs/adr/0046), written by that member only, alone in its op.
    /// A list's ops go out in `0x02` once every member wrote `2`. The
    /// highest counts.
    OpsVersion {
        /// The member.
        user: UserId,
        /// The newest op encoding all their devices read.
        version: u8,
    },
    /// Personal list: the newest op encoding device `device` of mine
    /// reads (docs/adr/0046). Each device writes its own, alone in its
    /// op.
    DeviceOps {
        /// The device.
        device: DeviceId,
        /// The newest op encoding it reads.
        version: u8,
    },
    /// What the list holds (docs/adr/0047), a [`ListKind`] number: in the
    /// create op only. A list of a kind an app doesn't know is hidden.
    Kind(u32),
    /// Personal list: one of my saved views (docs/adr/0051), `None` once
    /// deleted. The newest write per id wins. One that fails
    /// [`saved_view_ok`](crate::saved_view_ok) is ignored. Only in `0x02`
    /// ops.
    View {
        /// The view.
        id: ViewId,
        /// Its definition; `None` deletes it.
        view: Option<SavedView>,
    },
    /// A recovery helper's list (docs/adr/0053): my part of the split for
    /// its helper, a `todomu_crypto::HelperPart`, written by an owner whose
    /// part it is. Last writer wins. Written alone in its op.
    HelperPart(Vec<u8>),
    /// A recovery helper's list: `user` sent their part to a new device,
    /// at `at` (ms since 1970, their clock). Written by that member only,
    /// a viewer too: the one change a helper makes there. Last writer
    /// wins, per member. Written alone in its op.
    HelpSent {
        /// The helper who sent it.
        user: UserId,
        /// When, in ms since 1970, by their clock.
        at: u64,
    },
    /// A field this app doesn't know, as [`TaskField::Unknown`].
    Unknown {
        /// The field's number.
        key: u32,
        /// The id's CBOR bytes, for a per-id field.
        id: Option<Vec<u8>>,
        /// The value's CBOR bytes.
        value: Vec<u8>,
    },
}

/// A task's field (docs/spec/3-ops.md, 3.4). Each merges on its own, per
/// field or per id, the newest clock winning (docs/spec/2-merge.md,
/// 2.4.1). The variant order is the `0x01` wire order, so new fields go
/// at the end.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaskField {
    /// The task's title.
    Title(String),
    /// Its notes; `None` clears them.
    Notes(Option<String>),
    /// Its place among its siblings.
    SortKey(FractionalIndex),
    /// Open, done or let go.
    State(TaskState),
    /// When I intend to do it; for a recurring task, the current
    /// occurrence. `None`: some day.
    PlannedFor(Option<When>),
    /// A hard deadline, if any.
    Deadline(Option<When>),
    /// The series, for a recurring task; `None` makes it a one-off. An
    /// invalid rule reads as none.
    Recurrence(Option<Recurrence>),
    /// For a recurring task, the series date of the current occurrence
    /// (docs/adr/0005); read only while it has a recurrence.
    Occurrence(Option<NaiveDate>),
    /// Its reminder rules, the whole set.
    Reminders(Vec<ReminderRule>),
    /// Who it's assigned to, in a shared list; `None`: nobody.
    Assignee(Option<Assignee>),
    /// A tombstone. Only an undo writes `false` (`restore_tasks`,
    /// docs/adr/0033); last writer wins.
    Deleted(bool),
    /// The task's parent, once it was ever changed (docs/adr/0023). An app
    /// without this field drops the whole op, so it is written with
    /// nothing but a sort key.
    Parent(Option<TaskId>),
    /// The sub-tasks a delete took along. Written just before `Deleted`.
    DeletedWith(Vec<TaskId>),
    /// Adds, changes or (with `None`) removes one file (docs/adr/0026);
    /// the newest write per id wins. One that fails
    /// [`Attachment::validate`] is ignored. An app without this field drops
    /// the whole op, so it is written alone.
    Attachment {
        /// The attachment.
        id: AttachmentId,
        /// The file's record; `None` removes it.
        attachment: Option<Attachment>,
    },
    /// Puts tag `name` on the task (`on`) or takes it off (docs/adr/0038).
    /// Per tag, matched ignoring case, the newest write wins. A name that
    /// isn't as [`tag_name`] writes it is ignored. An app without this
    /// field drops the whole op, so it is written in an op of tags alone.
    Tag {
        /// The tag's name, as [`tag_name`] writes it.
        name: String,
        /// On the task, or taken off.
        on: bool,
    },
    /// Whether the task is flagged (docs/adr/0039). Last writer wins. An
    /// app without this field drops the whole op, so it is written alone.
    Flagged(bool),
    /// Writes or edits (`Some`) or deletes (`None`) one comment
    /// (docs/adr/0040). Every write names the comment's author, who
    /// signed it; edits are the author's, deletes the author's or an
    /// owner's, and a delete is final (`list_state` judges this). The
    /// newest write per id wins; an op with one that fails
    /// [`Comment::is_valid`] is refused whole. An app without this field drops the whole op, so it is
    /// written alone.
    Comment {
        /// The comment.
        id: CommentId,
        /// Its author and text; `None` deletes it.
        comment: Option<Comment>,
    },
    /// An extension field (docs/adr/0046): another app's field, which
    /// every app keeps and syncs. `name` is namespaced (`domain/field`,
    /// [`extension_name`]); `value` is one CBOR item's bytes, `None`
    /// deletes it. Per name the newest write wins. Only in `0x02` ops.
    Extension {
        /// The namespaced name, `domain/field`.
        name: String,
        /// One CBOR item's bytes; `None` deletes it.
        value: Option<Vec<u8>>,
    },
    /// A field this app doesn't know, kept as it came (docs/adr/0046):
    /// its key, its id's CBOR bytes if it has one, and its value's CBOR
    /// bytes. Per `(key, id)` the newest write wins. Only in `0x02` ops;
    /// never written by this app on its own.
    Unknown {
        /// The field's number.
        key: u32,
        /// The id's CBOR bytes, for a per-id field.
        id: Option<Vec<u8>>,
        /// The value's CBOR bytes.
        value: Vec<u8>,
    },
}

/// A document's field (docs/adr/0047, docs/spec/3-ops.md, 3.4). Each
/// merges as its task counterpart: the newest write wins, per id for the
/// keyed ones.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DocumentField {
    /// The document's title, 1 to 200 characters.
    Title(String),
    /// A [`DocumentKind`] number; one this app doesn't know shows as other.
    Kind(u8),
    /// Its notes; `None` clears them.
    Notes(Option<String>),
    /// Its place among the vault's documents.
    SortKey(FractionalIndex),
    /// One of its dates, by [`DocumentDate`] number; `None` clears it.
    Date {
        /// The [`DocumentDate`] number.
        which: u8,
        /// The date; `None` clears it.
        date: Option<NaiveDate>,
    },
    /// Adds, changes or (with `None`) removes one file, as
    /// [`TaskField::Attachment`].
    File {
        /// The attachment.
        id: AttachmentId,
        /// The file's record; `None` removes it.
        attachment: Option<Attachment>,
    },
    /// A tag, as [`TaskField::Tag`].
    Tag {
        /// The tag's name, as [`tag_name`] writes it.
        name: String,
        /// On the document, or taken off.
        on: bool,
    },
    /// Whether the document is about `task`, in any list.
    Link {
        /// The task.
        task: TaskId,
        /// Linked, or unlinked.
        on: bool,
    },
    /// A tombstone. Only an undo writes `false`.
    Deleted(bool),
    /// An extension field, as [`TaskField::Extension`].
    Extension {
        /// The namespaced name, `domain/field`.
        name: String,
        /// One CBOR item's bytes; `None` deletes it.
        value: Option<Vec<u8>>,
    },
    /// The text read from file `id` (docs/adr/0048), kept for search;
    /// `None` clears it.
    FileText {
        /// The file it was read from.
        id: AttachmentId,
        /// The text, at most 32 768 bytes.
        text: Option<String>,
    },
    /// A field this app doesn't know, as [`TaskField::Unknown`].
    Unknown {
        /// The field's number.
        key: u32,
        /// The id's CBOR bytes, for a per-id field.
        id: Option<Vec<u8>>,
        /// The value's CBOR bytes.
        value: Vec<u8>,
    },
}

/// Version byte of the op encoding. The body is postcard (a stable,
/// compact serde format). Enum variants and struct fields may only ever be
/// *appended*; anything else needs a new version.
pub const OP_ENCODING_V1: u8 = 0x01;

#[derive(Serialize)]
struct WireRef<'a> {
    hlc: &'a Hlc,
    kind: &'a OpKind,
}

#[derive(Deserialize)]
struct Wire {
    hlc: Hlc,
    kind: OpKind,
}

/// What follows the op in a sealed payload (docs/adr/0028). Apps from
/// before it read the op and never look further. Fields may only be
/// appended.
#[derive(Serialize, Deserialize, Default)]
struct WireMore {
    /// The sealing device's head of the list's log: `(len, chain hash)`.
    head: Option<(u64, [u8; 32])>,
}

/// Why an op couldn't be decoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// The leading version byte is neither `0x01` nor `0x02`.
    #[error("unsupported op encoding version {0:#04x}")]
    UnsupportedVersion(u8),
    /// The body doesn't parse, or isn't in the strict form its encoding
    /// asks for.
    #[error("malformed op")]
    Malformed,
    /// The op needs a field this app doesn't know (docs/adr/0046, `crit`).
    #[error("op needs field {0}, which this app doesn't know")]
    Critical(u32),
}

impl Op {
    /// `0x01 ‖ postcard(hlc, kind)`. The list id isn't encoded: it's bound by
    /// the encryption and implied by the log the op sits in.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![OP_ENCODING_V1];
        out.extend(
            postcard::to_allocvec(&WireRef {
                hlc: &self.hlc,
                kind: &self.kind,
            })
            .expect("ops always serialize"),
        );
        out
    }

    /// [`encode`](Self::encode), then the head of the list's log the
    /// sealing device has read (docs/adr/0028).
    pub fn encode_with_head(&self, head: Option<LogHead>) -> Vec<u8> {
        let mut out = self.encode();
        let more = WireMore {
            head: head.map(|h| (h.len, h.hash)),
        };
        out.extend(postcard::to_allocvec(&more).expect("ops always serialize"));
        out
    }

    /// The op in encoding `version` with `head`: what apps seal.
    /// [`OP_ENCODING_V2`] or else [`OP_ENCODING_V1`].
    pub fn encode_as(&self, version: u8, head: Option<LogHead>) -> Vec<u8> {
        if version >= OP_ENCODING_V2 {
            self.encode_v2(head)
        } else {
            self.encode_with_head(head)
        }
    }

    /// Whether encoding `0x01` can carry this op: it holds no kept or
    /// extension field (docs/adr/0046) and no saved view (docs/adr/0051).
    pub fn fits_v1(&self) -> bool {
        let fits = match &self.kind {
            OpKind::CreateList { fields } | OpKind::UpdateList { fields } => {
                !fields.iter().any(|f| {
                    matches!(
                        f,
                        ListField::Extension { .. }
                            | ListField::Unknown { .. }
                            | ListField::View { .. }
                    )
                })
            }
            OpKind::CreateTask { fields, .. } | OpKind::UpdateTask { fields, .. } => !fields
                .iter()
                .any(|f| matches!(f, TaskField::Extension { .. } | TaskField::Unknown { .. })),
            OpKind::CreateDocument { .. }
            | OpKind::UpdateDocument { .. }
            | OpKind::Record { .. } => false,
        };
        fits && !self.lists_kind()
    }

    /// Whether this op says what its list holds (docs/adr/0047).
    fn lists_kind(&self) -> bool {
        matches!(&self.kind, OpKind::CreateList { fields } | OpKind::UpdateList { fields }
            if fields.iter().any(|f| matches!(f, ListField::Kind(_))))
    }

    /// `0x02 ‖ CBOR(op)` in the core deterministic form (docs/adr/0046),
    /// with `head` (docs/adr/0028).
    pub fn encode_v2(&self, head: Option<LogHead>) -> Vec<u8> {
        let (kind, id, parent, entries): OpParts = match &self.kind {
            OpKind::CreateList { fields } => (0, None, None, list_entries(fields)),
            OpKind::UpdateList { fields } => (1, None, None, list_entries(fields)),
            OpKind::CreateTask {
                task,
                parent,
                fields,
            } => (2, Some(value(task)), *parent, task_entries(fields)),
            OpKind::UpdateTask { task, fields } => {
                (3, Some(value(task)), None, task_entries(fields))
            }
            OpKind::CreateDocument { document, fields } => (
                KIND_CREATE_DOCUMENT,
                Some(value(document)),
                None,
                document_entries(fields),
            ),
            OpKind::UpdateDocument { document, fields } => (
                KIND_CREATE_DOCUMENT + 1,
                Some(value(document)),
                None,
                document_entries(fields),
            ),
            OpKind::Record { kind, id, fields } => (
                *kind,
                Some(id.clone()),
                None,
                fields
                    .iter()
                    .map(|f| entry(f.key, f.id.clone(), f.value.clone()))
                    .collect(),
            ),
        };
        let mut map: Vec<(u8, Vec<u8>)> =
            vec![(KEY_HLC, value(&self.hlc)), (KEY_KIND, value(&kind))];
        if let Some(id) = id {
            map.push((KEY_TASK, id));
        }
        if let Some(p) = parent {
            map.push((KEY_PARENT, value(&p)));
        }
        let mut fields = Vec::new();
        array(&mut fields, entries.len());
        for e in entries {
            fields.extend(e);
        }
        map.push((KEY_FIELDS, fields));
        if let Some(h) = head {
            map.push((KEY_HEAD, value(&(h.len, h.hash))));
        }
        let mut out = vec![OP_ENCODING_V2];
        minicbor::Encoder::new(&mut out)
            .map(map.len() as u64)
            .expect("writing to a Vec can't fail");
        for (k, v) in map {
            minicbor::Encoder::new(&mut out)
                .u8(k)
                .expect("writing to a Vec can't fail");
            out.extend(v);
        }
        out
    }

    /// [`decode`](Self::decode), and the head that came with the op, if
    /// any. A head that doesn't parse is no head: the op still counts.
    pub fn decode_with_head(
        list: ListId,
        bytes: &[u8],
    ) -> Result<(Op, Option<LogHead>), DecodeError> {
        match bytes.first() {
            Some(&OP_ENCODING_V2) => return decode_v2(list, &bytes[1..]),
            Some(&OP_ENCODING_V1) => {}
            Some(&v) => return Err(DecodeError::UnsupportedVersion(v)),
            None => return Err(DecodeError::Malformed),
        }
        let op = Self::decode(list, bytes)?;
        let rest = postcard::take_from_bytes::<Wire>(&bytes[1..])
            .map(|(_, rest)| rest)
            .unwrap_or_default();
        let head = postcard::from_bytes::<WireMore>(rest)
            .ok()
            .and_then(|m| m.head)
            .map(|(len, hash)| LogHead::seeded(len, hash));
        Ok((op, head))
    }

    /// Reads an op in either encoding, as an op of `list` (the list isn't
    /// in the bytes). Any head that follows is ignored.
    pub fn decode(list: ListId, bytes: &[u8]) -> Result<Op, DecodeError> {
        match bytes.first() {
            Some(&OP_ENCODING_V1) => {}
            Some(&OP_ENCODING_V2) => return decode_v2(list, &bytes[1..]).map(|(op, _)| op),
            Some(&v) => return Err(DecodeError::UnsupportedVersion(v)),
            None => return Err(DecodeError::Malformed),
        }
        let wire: Wire = postcard::from_bytes(&bytes[1..]).map_err(|_| DecodeError::Malformed)?;
        Ok(Op {
            hlc: wire.hlc,
            list,
            kind: wire.kind,
        })
    }
}

/// An op's kind, id's CBOR, parent and field entries, as `0x02` writes
/// them.
type OpParts = (u32, Option<Vec<u8>>, Option<TaskId>, Vec<Vec<u8>>);

/// Version byte of the CBOR op encoding (docs/adr/0046).
pub const OP_ENCODING_V2: u8 = 0x02;

/// The newest op encoding this app reads.
pub const OP_ENCODING_NEWEST: u8 = OP_ENCODING_V2;

// The keys of an op's map (docs/adr/0046).
const KEY_HLC: u8 = 0;
const KEY_KIND: u8 = 1;
const KEY_TASK: u8 = 2;
const KEY_PARENT: u8 = 3;
const KEY_FIELDS: u8 = 4;
const KEY_HEAD: u8 = 5;
const KEY_CRIT: u8 = 6;

/// The key of a task's extension field.
pub const TASK_EXTENSION_KEY: u32 = 17;
/// The key of a list's extension field.
pub const LIST_EXTENSION_KEY: u32 = 22;
/// The key of a saved view in my personal list (docs/adr/0051).
pub const LIST_VIEW_KEY: u32 = 26;
/// The key of a document's extension field.
pub const DOCUMENT_EXTENSION_KEY: u32 = 9;
/// The kind of a document's create op; its update is the next one
/// (docs/adr/0047).
pub const KIND_CREATE_DOCUMENT: u32 = 4;
/// A record kind in `crit` (docs/adr/0047): this plus the kind.
pub const CRIT_KIND: u32 = 1000;

/// Whether `name` is an extension field's name: `domain/field`, lowercase
/// ASCII letters, digits, `.`, `-` and `_` on either side of one `/`, at
/// most 128 bytes.
pub fn extension_name(name: &str) -> bool {
    let ok = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
    };
    name.len() <= 128 && matches!(name.split_once('/'), Some((d, f)) if ok(d) && ok(f))
}

/// Whether `bytes` is one CBOR item in the core deterministic form, as an
/// extension field's value must be (docs/adr/0046).
pub fn extension_value_ok(bytes: &[u8]) -> bool {
    crate::cbor::check_deterministic(bytes).is_ok()
}

fn value<T: Serialize + ?Sized>(v: &T) -> Vec<u8> {
    crate::cbor::to_vec(v).expect("op values always serialize")
}

fn array(out: &mut Vec<u8>, len: usize) {
    minicbor::Encoder::new(out)
        .array(len as u64)
        .expect("writing to a Vec can't fail");
}

/// `[key, value]` or `[key, id, value]`, from their CBOR.
fn entry(key: u32, id: Option<Vec<u8>>, value: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    array(&mut out, if id.is_some() { 3 } else { 2 });
    minicbor::Encoder::new(&mut out)
        .u32(key)
        .expect("writing to a Vec can't fail");
    out.extend(id.unwrap_or_default());
    out.extend(value);
    out
}

/// An extension field's value: its CBOR, or `null` when deleted.
fn extension_value(v: &Option<Vec<u8>>) -> Vec<u8> {
    v.clone().unwrap_or_else(|| vec![0xf6])
}

fn task_entries(fields: &[TaskField]) -> Vec<Vec<u8>> {
    fields.iter().map(task_entry).collect()
}

fn list_entries(fields: &[ListField]) -> Vec<Vec<u8>> {
    fields.iter().map(list_entry).collect()
}

fn document_entries(fields: &[DocumentField]) -> Vec<Vec<u8>> {
    fields.iter().map(document_entry).collect()
}

fn document_entry(f: &DocumentField) -> Vec<u8> {
    use DocumentField as F;
    let plain = |k: u32, v: Vec<u8>| entry(k, None, v);
    let keyed = |k: u32, id: Vec<u8>, v: Vec<u8>| entry(k, Some(id), v);
    match f {
        F::Title(v) => plain(0, value(v)),
        F::Kind(v) => plain(1, value(v)),
        F::Notes(v) => plain(2, value(v)),
        F::SortKey(v) => plain(3, value(v)),
        F::Date { which, date } => keyed(4, value(which), value(date)),
        F::File { id, attachment } => keyed(5, value(id), value(attachment)),
        F::Tag { name, on } => keyed(6, value(name), value(on)),
        F::Link { task, on } => keyed(7, value(task), value(on)),
        F::Deleted(v) => plain(8, value(v)),
        F::Extension { name, value: v } => {
            keyed(DOCUMENT_EXTENSION_KEY, value(name), extension_value(v))
        }
        F::FileText { id, text } => keyed(10, value(id), value(text)),
        F::Unknown { key, id, value } => entry(*key, id.clone(), value.clone()),
    }
}

fn document_field(key: u32, id: Option<&[u8]>, v: &[u8]) -> Result<DocumentField, DecodeError> {
    use DocumentField as F;
    Ok(match key {
        4 => F::Date {
            which: strict(id_part(id)?)?,
            date: strict(v)?,
        },
        5 => F::File {
            id: strict(id_part(id)?)?,
            attachment: strict(v)?,
        },
        6 => F::Tag {
            name: strict(id_part(id)?)?,
            on: strict(v)?,
        },
        7 => F::Link {
            task: strict(id_part(id)?)?,
            on: strict(v)?,
        },
        DOCUMENT_EXTENSION_KEY => F::Extension {
            name: strict(id_part(id)?)?,
            value: extension_from(v),
        },
        10 => F::FileText {
            id: strict(id_part(id)?)?,
            text: strict(v)?,
        },
        _ => {
            plain_part(id)?;
            match key {
                0 => F::Title(strict(v)?),
                1 => F::Kind(strict(v)?),
                2 => F::Notes(strict(v)?),
                3 => F::SortKey(strict(v)?),
                8 => F::Deleted(strict(v)?),
                _ => return Err(DecodeError::Malformed),
            }
        }
    })
}

fn task_entry(f: &TaskField) -> Vec<u8> {
    use TaskField as F;
    let plain = |k: u32, v: Vec<u8>| entry(k, None, v);
    let keyed = |k: u32, id: Vec<u8>, v: Vec<u8>| entry(k, Some(id), v);
    match f {
        F::Title(v) => plain(0, value(v)),
        F::Notes(v) => plain(1, value(v)),
        F::SortKey(v) => plain(2, value(v)),
        F::State(v) => plain(3, value(v)),
        F::PlannedFor(v) => plain(4, value(v)),
        F::Deadline(v) => plain(5, value(v)),
        F::Recurrence(v) => plain(6, value(v)),
        F::Occurrence(v) => plain(7, value(v)),
        F::Reminders(v) => plain(8, value(v)),
        F::Assignee(v) => plain(9, value(v)),
        F::Deleted(v) => plain(10, value(v)),
        F::Parent(v) => plain(11, value(v)),
        F::DeletedWith(v) => plain(12, value(v)),
        F::Attachment { id, attachment } => keyed(13, value(id), value(attachment)),
        F::Tag { name, on } => keyed(14, value(name), value(on)),
        F::Flagged(v) => plain(15, value(v)),
        F::Comment { id, comment } => keyed(16, value(id), value(comment)),
        F::Extension { name, value: v } => {
            keyed(TASK_EXTENSION_KEY, value(name), extension_value(v))
        }
        F::Unknown { key, id, value } => entry(*key, id.clone(), value.clone()),
    }
}

fn list_entry(f: &ListField) -> Vec<u8> {
    use ListField as F;
    let plain = |k: u32, v: Vec<u8>| entry(k, None, v);
    let keyed = |k: u32, id: Vec<u8>, v: Vec<u8>| entry(k, Some(id), v);
    match f {
        F::Name(v) => plain(0, value(v)),
        F::SortKey(v) => plain(1, value(v)),
        F::Archived(v) => plain(2, value(v)),
        F::Deleted(v) => plain(3, value(v)),
        F::Member { user, member } => keyed(4, value(user), value(member)),
        F::ShareLink { id, link } => keyed(5, value(id), value(link)),
        F::Personal(v) => plain(6, value(v)),
        F::Followed { list, creator } => keyed(7, value(list), value(creator)),
        F::Layout(v) => plain(8, value(v)),
        F::Profile { user, profile } => keyed(9, value(user), value(profile)),
        F::MyProfile(v) => plain(10, value(v)),
        F::Icon(v) => plain(11, value(v)),
        F::Color(v) => plain(12, value(v)),
        F::ContactLink {
            secret,
            name,
            made,
            stopped,
        } => keyed(13, value(secret), value(&(name, made, stopped))),
        F::Declined {
            list,
            creator,
            invite,
        } => keyed(14, value(list), value(&(creator, invite))),
        F::RecoveryPin(v) => plain(15, value(v)),
        F::KemKey(v) => plain(16, value(v)),
        F::DeviceWraps { device, version } => keyed(17, value(device), value(version)),
        F::AllDayReminderTime(v) => plain(18, value(v)),
        F::Person {
            user,
            keys,
            profile,
        } => keyed(19, value(user), value(&(keys, profile))),
        F::Forgotten { user, forgotten } => keyed(20, value(user), value(forgotten)),
        F::TodayPlace { task, place } => keyed(21, value(task), value(place)),
        F::Extension { name, value: v } => {
            keyed(LIST_EXTENSION_KEY, value(name), extension_value(v))
        }
        F::OpsVersion { user, version } => keyed(23, value(user), value(version)),
        F::DeviceOps { device, version } => keyed(24, value(device), value(version)),
        F::Kind(v) => plain(25, value(v)),
        F::View { id, view } => keyed(LIST_VIEW_KEY, value(id), view_value(view.as_ref())),
        F::HelperPart(v) => plain(27, value(v)),
        F::HelpSent { user, at } => keyed(LIST_HELP_SENT_KEY, value(user), value(at)),
        F::Unknown { key, id, value } => entry(*key, id.clone(), value.clone()),
    }
}

/// The highest key this app knows among a task's fields.
const TASK_KEYS: u32 = TASK_EXTENSION_KEY;
/// The key of a helper's note that they sent their part (docs/adr/0053).
const LIST_HELP_SENT_KEY: u32 = 28;
/// The highest key this app knows among a list's fields.
const LIST_KEYS: u32 = LIST_HELP_SENT_KEY;
/// The highest key this app knows among a document's fields.
const DOCUMENT_KEYS: u32 = 10;

/// Reads a `T` from exactly `bytes`, which must be how this app writes
/// it: one encoding per value.
/// A [`When`] as written, its zone a plain name: the same encoding.
#[derive(Serialize, Deserialize)]
enum WrittenWhen {
    Date(NaiveDate),
    Floating(chrono::NaiveDateTime),
    Zoned {
        at: chrono::NaiveDateTime,
        tz: String,
    },
}

/// Whether `value` of task field `key` (`PlannedFor` or `Deadline`) is a
/// well-formed zoned time whose zone isn't in this app's tz database: a
/// newer one may know it (spec 2.8.5). Such a field is kept, not refused.
fn in_unknown_zone(key: u32, id: Option<&[u8]>, value: &[u8]) -> bool {
    matches!(key, 4 | 5) && id.is_none() && time_in_unknown_zone(value).is_some()
}

/// The wall-clock time of a kept zoned time whose zone this app doesn't
/// know, to show it in the device's zone meanwhile.
pub(crate) fn time_in_unknown_zone(value: &[u8]) -> Option<chrono::NaiveDateTime> {
    match strict::<Option<WrittenWhen>>(value) {
        Ok(Some(WrittenWhen::Zoned { at, tz })) if tz.parse::<Tz>().is_err() => Some(at),
        _ => None,
    }
}

fn strict<'a, T: Serialize + serde::Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, DecodeError> {
    let v: T = crate::cbor::from_slice(bytes).map_err(|_| DecodeError::Malformed)?;
    if value(&v) != bytes {
        return Err(DecodeError::Malformed);
    }
    Ok(v)
}

/// The items of `bytes` from `at`: each one's bytes.
fn items(bytes: &[u8], mut at: usize, n: u64) -> Result<(Vec<&[u8]>, usize), DecodeError> {
    let mut out = Vec::new();
    for _ in 0..n {
        let end = crate::cbor::item_end(bytes, at).map_err(|_| DecodeError::Malformed)?;
        out.push(&bytes[at..end]);
        at = end;
    }
    Ok((out, at))
}

/// The length of the array that starts `bytes`, and where its items start.
fn array_head(bytes: &[u8]) -> Result<(u64, usize), DecodeError> {
    let mut d = minicbor::Decoder::new(bytes);
    let n = d.array().ok().flatten().ok_or(DecodeError::Malformed)?;
    Ok((n, d.position()))
}

fn decode_v2(list: ListId, body: &[u8]) -> Result<(Op, Option<LogHead>), DecodeError> {
    crate::cbor::check_deterministic(body).map_err(|_| DecodeError::Malformed)?;
    let mut d = minicbor::Decoder::new(body);
    let n = d.map().ok().flatten().ok_or(DecodeError::Malformed)?;
    let mut parts: Vec<(u64, &[u8])> = Vec::new();
    let mut at = d.position();
    for _ in 0..n {
        let mut k = minicbor::Decoder::new(body);
        k.set_position(at);
        let key = k.u64().map_err(|_| DecodeError::Malformed)?;
        let start = k.position();
        let end = crate::cbor::item_end(body, start).map_err(|_| DecodeError::Malformed)?;
        parts.push((key, &body[start..end]));
        at = end;
    }
    let part = |key: u8| {
        parts
            .iter()
            .find(|(k, _)| *k == u64::from(key))
            .map(|(_, v)| *v)
    };
    let hlc: Hlc = strict(part(KEY_HLC).ok_or(DecodeError::Malformed)?)?;
    let kind: u32 = strict(part(KEY_KIND).ok_or(DecodeError::Malformed)?)?;
    let id = part(KEY_TASK);
    let parent: Option<TaskId> = part(KEY_PARENT).map(strict).transpose()?;
    let head: Option<(u64, [u8; 32])> = part(KEY_HEAD).map(strict).transpose()?;
    let crit: Vec<u32> = part(KEY_CRIT).map(strict).transpose()?.unwrap_or_default();
    let raw = part(KEY_FIELDS).ok_or(DecodeError::Malformed)?;
    let (count, start) = array_head(raw)?;
    let (entries, _) = items(raw, start, count)?;
    // The fields this app knows of this kind of op: none of a record kind
    // it doesn't know (docs/adr/0047).
    let known = match kind {
        0 | 1 => Some(LIST_KEYS),
        2 | 3 => Some(TASK_KEYS),
        k if k & !1 == KIND_CREATE_DOCUMENT => Some(DOCUMENT_KEYS),
        _ => None,
    };
    let knows_kind = |k: u32| k <= KIND_CREATE_DOCUMENT + 1;
    if let Some(&c) = crit.iter().find(|&&c| {
        if c >= CRIT_KIND {
            !knows_kind(c - CRIT_KIND)
        } else {
            known.is_none_or(|k| c > k)
        }
    }) {
        return Err(DecodeError::Critical(c));
    }
    let mut raws = Vec::new();
    for e in entries {
        let (len, start) = array_head(e)?;
        if !(2..=3).contains(&len) {
            return Err(DecodeError::Malformed);
        }
        let (parts, _) = items(e, start, len)?;
        let key: u32 = strict(parts[0])?;
        let (id, val) = if len == 3 {
            (Some(parts[1]), parts[2])
        } else {
            (None, parts[1])
        };
        raws.push((key, id, val));
    }
    let unknown = |(key, id, val): &(u32, Option<&[u8]>, &[u8])| RawField {
        key: *key,
        id: id.map(<[u8]>::to_vec),
        value: val.to_vec(),
    };
    let task_fields = || -> Result<Vec<TaskField>, DecodeError> {
        raws.iter()
            .map(|r| match r.0 <= TASK_KEYS {
                // A date in a zone this app doesn't know is kept as it
                // came, like a field it doesn't know, and isn't shown.
                true => task_field(r.0, r.1, r.2).or_else(|e| {
                    if in_unknown_zone(r.0, r.1, r.2) {
                        let RawField { key, id, value } = unknown(r);
                        Ok(TaskField::Unknown { key, id, value })
                    } else {
                        Err(e)
                    }
                }),
                false => {
                    let RawField { key, id, value } = unknown(r);
                    Ok(TaskField::Unknown { key, id, value })
                }
            })
            .collect()
    };
    let list_fields = || -> Result<Vec<ListField>, DecodeError> {
        raws.iter()
            .map(|r| match r.0 <= LIST_KEYS {
                true => list_field(r.0, r.1, r.2),
                false => {
                    let RawField { key, id, value } = unknown(r);
                    Ok(ListField::Unknown { key, id, value })
                }
            })
            .collect()
    };
    let document_fields = || -> Result<Vec<DocumentField>, DecodeError> {
        raws.iter()
            .map(|r| match r.0 <= DOCUMENT_KEYS {
                true => document_field(r.0, r.1, r.2),
                false => {
                    let RawField { key, id, value } = unknown(r);
                    Ok(DocumentField::Unknown { key, id, value })
                }
            })
            .collect()
    };
    let kind = match (kind, id, parent) {
        (0, None, None) => OpKind::CreateList {
            fields: list_fields()?,
        },
        (1, None, None) => OpKind::UpdateList {
            fields: list_fields()?,
        },
        (2, Some(task), parent) => OpKind::CreateTask {
            task: strict(task)?,
            parent,
            fields: task_fields()?,
        },
        (3, Some(task), None) => OpKind::UpdateTask {
            task: strict(task)?,
            fields: task_fields()?,
        },
        (KIND_CREATE_DOCUMENT, Some(document), None) => OpKind::CreateDocument {
            document: strict(document)?,
            fields: document_fields()?,
        },
        (5, Some(document), None) => OpKind::UpdateDocument {
            document: strict(document)?,
            fields: document_fields()?,
        },
        // A record of a kind this app doesn't know: kept as it came. Its id
        // is one item, as `items` read it.
        (k, Some(id), None) if !knows_kind(k) => OpKind::Record {
            kind: k,
            id: id.to_vec(),
            fields: raws.iter().map(unknown).collect(),
        },
        _ => return Err(DecodeError::Malformed),
    };
    Ok((
        Op { hlc, list, kind },
        head.map(|(len, hash)| LogHead::seeded(len, hash)),
    ))
}

fn plain_part(id: Option<&[u8]>) -> Result<(), DecodeError> {
    match id {
        None => Ok(()),
        Some(_) => Err(DecodeError::Malformed),
    }
}

fn id_part(id: Option<&[u8]>) -> Result<&[u8], DecodeError> {
    id.ok_or(DecodeError::Malformed)
}

/// An extension field's value from its CBOR: `null` deletes it.
fn extension_from(v: &[u8]) -> Option<Vec<u8>> {
    (v != [0xf6]).then(|| v.to_vec())
}

fn task_field(key: u32, id: Option<&[u8]>, v: &[u8]) -> Result<TaskField, DecodeError> {
    use TaskField as F;
    let p = |r: Result<(), DecodeError>| r;
    Ok(match key {
        13 => F::Attachment {
            id: strict(id_part(id)?)?,
            attachment: strict(v)?,
        },
        14 => F::Tag {
            name: strict(id_part(id)?)?,
            on: strict(v)?,
        },
        16 => F::Comment {
            id: strict(id_part(id)?)?,
            comment: strict(v)?,
        },
        TASK_EXTENSION_KEY => F::Extension {
            name: strict(id_part(id)?)?,
            value: extension_from(v),
        },
        _ => {
            p(plain_part(id))?;
            match key {
                0 => F::Title(strict(v)?),
                1 => F::Notes(strict(v)?),
                2 => F::SortKey(strict(v)?),
                3 => F::State(strict(v)?),
                4 => F::PlannedFor(strict(v)?),
                5 => F::Deadline(strict(v)?),
                6 => F::Recurrence(strict(v)?),
                7 => F::Occurrence(strict(v)?),
                8 => F::Reminders(strict(v)?),
                9 => F::Assignee(strict(v)?),
                10 => F::Deleted(strict(v)?),
                11 => F::Parent(strict(v)?),
                12 => F::DeletedWith(strict(v)?),
                15 => F::Flagged(strict(v)?),
                _ => return Err(DecodeError::Malformed),
            }
        }
    })
}

fn list_field(key: u32, id: Option<&[u8]>, v: &[u8]) -> Result<ListField, DecodeError> {
    use ListField as F;
    Ok(match key {
        4 => F::Member {
            user: strict(id_part(id)?)?,
            member: strict(v)?,
        },
        5 => F::ShareLink {
            id: strict(id_part(id)?)?,
            link: strict(v)?,
        },
        7 => F::Followed {
            list: strict(id_part(id)?)?,
            creator: strict(v)?,
        },
        9 => F::Profile {
            user: strict(id_part(id)?)?,
            profile: strict(v)?,
        },
        13 => {
            let (name, made, stopped) = strict(v)?;
            F::ContactLink {
                secret: strict(id_part(id)?)?,
                name,
                made,
                stopped,
            }
        }
        14 => {
            let (creator, invite) = strict(v)?;
            F::Declined {
                list: strict(id_part(id)?)?,
                creator,
                invite,
            }
        }
        17 => F::DeviceWraps {
            device: strict(id_part(id)?)?,
            version: strict(v)?,
        },
        19 => {
            let (keys, profile) = strict(v)?;
            F::Person {
                user: strict(id_part(id)?)?,
                keys,
                profile,
            }
        }
        20 => F::Forgotten {
            user: strict(id_part(id)?)?,
            forgotten: strict(v)?,
        },
        21 => F::TodayPlace {
            task: strict(id_part(id)?)?,
            place: strict(v)?,
        },
        LIST_EXTENSION_KEY => F::Extension {
            name: strict(id_part(id)?)?,
            value: extension_from(v),
        },
        23 => F::OpsVersion {
            user: strict(id_part(id)?)?,
            version: strict(v)?,
        },
        24 => F::DeviceOps {
            device: strict(id_part(id)?)?,
            version: strict(v)?,
        },
        LIST_VIEW_KEY => F::View {
            id: strict(id_part(id)?)?,
            view: view_from(v)?,
        },
        LIST_HELP_SENT_KEY => F::HelpSent {
            user: strict(id_part(id)?)?,
            at: strict(v)?,
        },
        _ => {
            plain_part(id)?;
            match key {
                0 => F::Name(strict(v)?),
                1 => F::SortKey(strict(v)?),
                2 => F::Archived(strict(v)?),
                3 => F::Deleted(strict(v)?),
                6 => F::Personal(strict(v)?),
                8 => F::Layout(strict(v)?),
                10 => F::MyProfile(strict(v)?),
                11 => F::Icon(strict(v)?),
                12 => F::Color(strict(v)?),
                15 => F::RecoveryPin(strict(v)?),
                16 => F::KemKey(strict(v)?),
                18 => F::AllDayReminderTime(strict(v)?),
                25 => F::Kind(strict(v)?),
                27 => F::HelperPart(strict(v)?),
                _ => return Err(DecodeError::Malformed),
            }
        }
    })
}

/// A saved view's value (docs/adr/0051): `null` once deleted, else
/// `[name, sort key, lists, tags, dates, flagged only, state, sort, group,
/// extensions]`, the extensions a map of name to one CBOR item, as it came.
fn view_value(view: Option<&SavedView>) -> Vec<u8> {
    let Some(v) = view else {
        return vec![0xf6];
    };
    let mut out = Vec::new();
    array(&mut out, VIEW_ITEMS);
    out.extend(value(&v.name));
    out.extend(value(&v.sort_key));
    out.extend(value(&v.lists));
    out.extend(value(&v.tags));
    out.extend(value(&v.dates));
    out.extend(value(&v.flagged_only));
    out.extend(value(&v.state));
    out.extend(value(&v.sort));
    out.extend(value(&v.group));
    // Keys in the order of their bytes, as the deterministic form has it.
    let mut pairs: Vec<(Vec<u8>, &Vec<u8>)> = v
        .extensions
        .iter()
        .map(|(name, item)| (value(name), item))
        .collect();
    pairs.sort();
    minicbor::Encoder::new(&mut out)
        .map(pairs.len() as u64)
        .expect("writing to a Vec can't fail");
    for (name, item) in pairs {
        out.extend(name);
        out.extend(item);
    }
    out
}

/// How many items a saved view's array holds; its shape never changes.
const VIEW_ITEMS: usize = 10;

/// A saved view from its value's CBOR, which must be exactly as
/// [`view_value`] writes it. An extension's value is kept as it came.
fn view_from(v: &[u8]) -> Result<Option<SavedView>, DecodeError> {
    if v == [0xf6] {
        return Ok(None);
    }
    let (n, start) = array_head(v)?;
    if n != VIEW_ITEMS as u64 {
        return Err(DecodeError::Malformed);
    }
    let (p, end) = items(v, start, n)?;
    if end != v.len() {
        return Err(DecodeError::Malformed);
    }
    let mut d = minicbor::Decoder::new(p[9]);
    let count = d.map().ok().flatten().ok_or(DecodeError::Malformed)?;
    let mut extensions = std::collections::BTreeMap::new();
    let mut at = d.position();
    for _ in 0..count {
        let (kv, next) = items(p[9], at, 2)?;
        let name: String = strict(kv[0])?;
        if extensions.insert(name, kv[1].to_vec()).is_some() {
            return Err(DecodeError::Malformed);
        }
        at = next;
    }
    if at != p[9].len() {
        return Err(DecodeError::Malformed);
    }
    let view = SavedView {
        name: strict(p[0])?,
        sort_key: strict(p[1])?,
        lists: strict(p[2])?,
        tags: strict(p[3])?,
        dates: strict(p[4])?,
        flagged_only: strict(p[5])?,
        state: strict(p[6])?,
        sort: strict(p[7])?,
        group: strict(p[8])?,
        extensions,
    };
    // One encoding per value.
    if view_value(Some(&view)) != v {
        return Err(DecodeError::Malformed);
    }
    Ok(Some(view))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op() -> Op {
        Op {
            hlc: HlcClock::new(DeviceId::from_random_bytes([2; 16])).now(1_000),
            list: ListId::from_random_bytes([1; 16]),
            kind: OpKind::UpdateList { fields: vec![] },
        }
    }

    #[test]
    fn a_head_rides_after_the_op_and_old_readers_skip_it() {
        let op = op();
        let head = LogHead::seeded(42, [7; 32]);
        let bytes = op.encode_with_head(Some(head));
        assert!(bytes.starts_with(&op.encode()));
        // An app from before docs/adr/0028 reads the same op.
        assert_eq!(Op::decode(op.list, &bytes), Ok(op.clone()));
        assert_eq!(
            Op::decode_with_head(op.list, &bytes),
            Ok((op.clone(), Some(head)))
        );
        // An op from such an app has no head.
        assert_eq!(
            Op::decode_with_head(op.list, &op.encode()),
            Ok((op.clone(), None))
        );
        assert_eq!(
            Op::decode_with_head(op.list, &op.encode_with_head(None)),
            Ok((op.clone(), None))
        );
        // A head that doesn't parse is no head.
        let mut junk = op.encode();
        junk.extend([1, 0xFF]);
        assert_eq!(Op::decode_with_head(op.list, &junk), Ok((op, None)));
    }

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn task_op(fields: Vec<TaskField>) -> Op {
        Op {
            hlc: Hlc {
                wall_ms: 1_000,
                counter: 1,
                device: DeviceId::from_random_bytes([2; 16]),
            },
            list: ListId::from_random_bytes([1; 16]),
            kind: OpKind::UpdateTask {
                task: TaskId::from_random_bytes([3; 16]),
                fields,
            },
        }
    }

    /// The key of the first entry of a `0x02` op.
    fn first_key(bytes: &[u8]) -> u32 {
        Op::decode(ListId::from_random_bytes([1; 16]), bytes).unwrap();
        // Re-read the raw entry: map, then key 4's array, then its first entry.
        let body = &bytes[1..];
        let mut d = minicbor::Decoder::new(body);
        let n = d.map().unwrap().unwrap();
        for _ in 0..n {
            let k = d.u64().unwrap();
            if k == u64::from(KEY_FIELDS) {
                d.array().unwrap();
                d.array().unwrap();
                return d.u32().unwrap();
            }
            d.skip().unwrap();
        }
        unreachable!()
    }

    #[test]
    fn field_keys_are_the_variants_numbers() {
        let s = TaskId::from_random_bytes([3; 16]);
        let task = [
            TaskField::Title("x".into()),
            TaskField::Notes(None),
            TaskField::Occurrence(None),
            TaskField::Reminders(vec![]),
            TaskField::Assignee(None),
            TaskField::Deleted(true),
            TaskField::Parent(Some(s)),
            TaskField::DeletedWith(vec![s]),
            TaskField::Tag {
                name: "home".into(),
                on: true,
            },
            TaskField::Flagged(true),
            TaskField::Extension {
                name: "example.app/energy".into(),
                value: Some(vec![0x01]),
            },
        ];
        for f in task {
            let postcard = postcard::to_allocvec(&f).unwrap()[0];
            let bytes = task_op(vec![f.clone()]).encode_v2(None);
            assert_eq!(first_key(&bytes), u32::from(postcard), "{f:?}");
        }
        assert_eq!(TASK_EXTENSION_KEY, 17);
        let list = ListId::from_random_bytes([4; 16]);
        let user = UserId([5; 32]);
        let device = DeviceId::from_random_bytes([6; 16]);
        let lists = [
            ListField::Name("x".into()),
            ListField::Archived(true),
            ListField::Deleted(false),
            ListField::Personal(true),
            ListField::Followed {
                list,
                creator: None,
            },
            ListField::Layout(vec![1, 2]),
            ListField::Icon("house".into()),
            ListField::Color(None),
            ListField::ContactLink {
                secret: [7; 16],
                name: "Ann".into(),
                made: NaiveDate::from_ymd_opt(2026, 11, 28).unwrap(),
                stopped: false,
            },
            ListField::Declined {
                list,
                creator: user,
                invite: 3,
            },
            ListField::RecoveryPin(vec![1]),
            ListField::KemKey(vec![2]),
            ListField::DeviceWraps { device, version: 2 },
            ListField::AllDayReminderTime(Some(540)),
            ListField::Forgotten {
                user,
                forgotten: true,
            },
            ListField::TodayPlace {
                task: TaskId::from_random_bytes([8; 16]),
                place: None,
            },
            ListField::Extension {
                name: "example.app/color".into(),
                value: None,
            },
            ListField::OpsVersion { user, version: 2 },
            ListField::DeviceOps { device, version: 2 },
            ListField::View {
                id: ViewId::from_random_bytes([9; 16]),
                view: None,
            },
            ListField::HelperPart(vec![1, 2, 3]),
            ListField::HelpSent { user, at: 1_000 },
        ];
        for f in lists {
            let postcard = postcard::to_allocvec(&f).unwrap()[0];
            let op = Op {
                kind: OpKind::UpdateList {
                    fields: vec![f.clone()],
                },
                ..task_op(vec![])
            };
            let bytes = op.encode_v2(None);
            let back = Op::decode(op.list, &bytes).unwrap();
            assert_eq!(back, op, "{f:?}");
            let body = &bytes[1..];
            // {0: hlc, 1: 1, 4: [[key, …]]}: the key follows `04 81 8x`.
            let at = body.windows(2).position(|w| w == [0x04, 0x81]).unwrap();
            let mut d = minicbor::Decoder::new(&body[at + 2..]);
            d.array().unwrap();
            assert_eq!(d.u32().unwrap(), u32::from(postcard), "{f:?}");
        }
    }

    #[test]
    fn a_test_vector() {
        let op = task_op(vec![
            TaskField::Title("Milk".into()),
            TaskField::Flagged(true),
        ]);
        let bytes = op.encode_v2(Some(LogHead::seeded(5, [9; 32])));
        let expected = hex("02 a5
             00 83 1903e8 01 50 02020202020242028202020202020202
             01 03
             02 50 03030303030343038303030303030303
             04 82 82 00 644d696c6b 82 0f f5
             05 82 05 5820 0909090909090909090909090909090909090909090909090909090909090909");
        assert_eq!(bytes, expected);
        assert_eq!(
            Op::decode_with_head(op.list, &bytes),
            Ok((op, Some(LogHead::seeded(5, [9; 32]))))
        );
    }

    #[test]
    fn a_field_this_app_doesnt_know_is_kept_as_it_came() {
        let op = task_op(vec![TaskField::Title("Milk".into())]);
        let mut bytes = op.encode_v2(None);
        // Field 40 with id "a" and value {1: [true]}, after the title.
        let at = bytes
            .windows(3)
            .position(|w| w == [0x04, 0x81, 0x82])
            .unwrap();
        bytes[at + 1] = 0x82;
        let tail = bytes.split_off(bytes.len());
        bytes.extend(hex("83 1828 6161 a1 01 81 f5"));
        bytes.extend(tail);
        let back = Op::decode(op.list, &bytes).unwrap();
        let OpKind::UpdateTask { fields, .. } = &back.kind else {
            unreachable!()
        };
        assert_eq!(
            fields[1],
            TaskField::Unknown {
                key: 40,
                id: Some(hex("6161")),
                value: hex("a10181f5"),
            }
        );
        // Written back the same, byte for byte.
        assert_eq!(back.encode_v2(None), bytes);
        assert!(!back.fits_v1());

        // Kept by a replica, through an edit by an app that doesn't know
        // it, and back out in what a snapshot holds.
        let mut r = crate::replica::Replica::new();
        let create = Op {
            hlc: Hlc {
                wall_ms: 1,
                ..op.hlc
            },
            list: op.list,
            kind: OpKind::CreateTask {
                task: TaskId::from_random_bytes([3; 16]),
                parent: None,
                fields: vec![TaskField::Title("x".into())],
            },
        };
        r.apply(&create);
        r.apply(&back);
        r.apply(&Op {
            hlc: Hlc {
                wall_ms: 2_000,
                ..op.hlc
            },
            ..task_op(vec![TaskField::Title("Oat milk".into())])
        });
        assert!(r.holds_v2_fields(op.list));
        let out: Vec<u8> = r.to_ops().iter().flat_map(|o| o.encode_v2(None)).collect();
        assert!(
            out.windows(9)
                .any(|w| w == hex("831828 6161 a10181f5").as_slice())
        );
        let mut again = crate::replica::Replica::new();
        r.to_ops().iter().for_each(|o| again.apply(o));
        assert_eq!(again, r);
    }

    #[test]
    fn a_time_in_a_zone_this_app_doesnt_know_is_kept_and_shown_as_device_time() {
        let at = chrono::NaiveDate::from_ymd_opt(2026, 11, 2)
            .unwrap()
            .and_hms_opt(9, 0, 0)
            .unwrap();
        let op = task_op(vec![TaskField::PlannedFor(Some(When::Zoned {
            at,
            tz: Tz::Europe__Berlin,
        }))]);
        let known = op.encode_v2(None);
        // The same op, its zone one a newer tz database might add.
        let name = b"Europe/Berlin";
        let pos = known.windows(name.len()).position(|w| w == name).unwrap();
        let mut bytes = known.clone();
        bytes[pos..pos + name.len()].copy_from_slice(b"Europe/Nowher");
        let back = Op::decode(op.list, &bytes).expect("the op isn't refused");
        let OpKind::UpdateTask { fields, .. } = &back.kind else {
            unreachable!()
        };
        assert!(matches!(
            fields[0],
            TaskField::Unknown {
                key: 4,
                id: None,
                ..
            }
        ));
        assert_eq!(back.encode_v2(None), bytes);
        // A zone name that isn't even text, or a value of the wrong shape,
        // is still refused.
        let mut junk = known.clone();
        junk[pos] = 0xff;
        assert!(Op::decode(op.list, &junk).is_err());

        // Shown as the same wall-clock time on the device, newer than the
        // date before it; an older write doesn't hide a newer known one.
        let task = TaskId::from_random_bytes([3; 16]);
        let create = Op {
            hlc: Hlc {
                wall_ms: 1,
                ..op.hlc
            },
            list: op.list,
            kind: OpKind::CreateTask {
                task,
                parent: None,
                fields: vec![
                    TaskField::Title("call".into()),
                    TaskField::PlannedFor(Some(When::Date(at.date()))),
                ],
            },
        };
        let mut r = crate::replica::Replica::new();
        r.apply(&Op {
            hlc: Hlc {
                wall_ms: 0,
                ..op.hlc
            },
            list: op.list,
            kind: OpKind::CreateList {
                fields: vec![ListField::Name("Work".into())],
            },
        });
        r.apply(&create);
        r.apply(&back);
        let shown = |r: &crate::replica::Replica| r.snapshot().task(task).unwrap().planned_for;
        assert_eq!(shown(&r), Some(When::Floating(at)));
        let later = When::Date(at.date().succ_opt().unwrap());
        r.apply(&Op {
            hlc: Hlc {
                wall_ms: 2_000,
                ..op.hlc
            },
            ..task_op(vec![TaskField::PlannedFor(Some(later))])
        });
        assert_eq!(shown(&r), Some(later));
        // Kept through a snapshot's state ops.
        let mut again = crate::replica::Replica::new();
        r.to_ops().iter().for_each(|o| again.apply(o));
        assert_eq!(again, r);
    }

    #[test]
    fn crit_refuses_an_op_whose_field_this_app_doesnt_know() {
        // {0: hlc, 1: 3, 2: task, 4: [], 6: [40]}
        let op = task_op(vec![]);
        let mut bytes = op.encode_v2(None);
        bytes[1] = 0xa5;
        bytes.extend(hex("06 81 1828"));
        assert_eq!(Op::decode(op.list, &bytes), Err(DecodeError::Critical(40)));
        // A key it knows in crit is fine.
        let mut ok = op.encode_v2(None);
        ok[1] = 0xa5;
        ok.extend(hex("06 81 0f"));
        assert_eq!(Op::decode(op.list, &ok), Ok(op));
    }

    #[test]
    fn only_one_encoding_of_an_op_is_read() {
        let op = task_op(vec![TaskField::Flagged(true)]);
        let good = op.encode_v2(None);
        // `true` as a number, the HLC's counter in two bytes, a bare
        // field key in a longer form: each a different encoding.
        let mut flag_as_number = good.clone();
        let at = flag_as_number.len() - 1;
        assert_eq!(flag_as_number[at], 0xf5);
        flag_as_number[at] = 0x01;
        assert_eq!(
            Op::decode(op.list, &flag_as_number),
            Err(DecodeError::Malformed)
        );
        let mut long_key = good.clone();
        let at = long_key.len() - 2;
        long_key.splice(at..at + 1, [0x18, 0x0f]);
        assert_eq!(Op::decode(op.list, &long_key), Err(DecodeError::Malformed));
        let mut wrong_arity = good;
        let at = wrong_arity.len() - 3;
        assert_eq!(wrong_arity[at], 0x82);
        wrong_arity[at] = 0x83;
        wrong_arity.push(0xf5);
        assert_eq!(
            Op::decode(op.list, &wrong_arity),
            Err(DecodeError::Malformed)
        );
    }

    fn document_op(fields: Vec<DocumentField>) -> Op {
        Op {
            kind: OpKind::UpdateDocument {
                document: DocumentId::from_random_bytes([4; 16]),
                fields,
            },
            ..task_op(vec![])
        }
    }

    #[test]
    fn document_field_keys_are_the_variants_numbers() {
        let fields = [
            DocumentField::Title("Car insurance".into()),
            DocumentField::Kind(1),
            DocumentField::Notes(Some("Policy 42".into())),
            DocumentField::SortKey(FractionalIndex::first()),
            DocumentField::Date {
                which: 2,
                date: NaiveDate::from_ymd_opt(2027, 1, 31),
            },
            DocumentField::File {
                id: AttachmentId::from_random_bytes([5; 16]),
                attachment: None,
            },
            DocumentField::Tag {
                name: "car".into(),
                on: true,
            },
            DocumentField::Link {
                task: TaskId::from_random_bytes([6; 16]),
                on: true,
            },
            DocumentField::Deleted(false),
            DocumentField::Extension {
                name: "example.app/insurer".into(),
                value: Some(vec![0x01]),
            },
            DocumentField::FileText {
                id: AttachmentId::from_random_bytes([5; 16]),
                text: Some("Steuerbescheid".into()),
            },
        ];
        for f in fields {
            let postcard = postcard::to_allocvec(&f).unwrap()[0];
            let op = document_op(vec![f.clone()]);
            let bytes = op.encode_v2(None);
            assert_eq!(first_key(&bytes), u32::from(postcard), "{f:?}");
            assert_eq!(Op::decode(op.list, &bytes), Ok(op.clone()), "{f:?}");
            assert!(!op.fits_v1());
        }
        // A create is kind 4, an update 5.
        let create = Op {
            kind: OpKind::CreateDocument {
                document: DocumentId::from_random_bytes([4; 16]),
                fields: vec![DocumentField::Title("x".into())],
            },
            ..task_op(vec![])
        };
        let bytes = create.encode_v2(None);
        assert!(bytes.windows(2).any(|w| w == [0x01, 0x04]));
        assert_eq!(Op::decode(create.list, &bytes), Ok(create));
        // What a list holds, key 25, in the create op.
        let list = Op {
            kind: OpKind::CreateList {
                fields: vec![ListField::Kind(1)],
            },
            ..task_op(vec![])
        };
        let bytes = list.encode_v2(None);
        assert_eq!(first_key(&bytes), 25);
        assert_eq!(postcard::to_allocvec(&ListField::Kind(1)).unwrap()[0], 25);
        assert_eq!(Op::decode(list.list, &bytes), Ok(list.clone()));
        assert!(!list.fits_v1());
    }

    /// `0x02` `{0: hlc, 1: kind, 2: id, 4: fields}`, with `fields` as CBOR.
    fn record_bytes(kind: u8, id: &str, fields: &str) -> Vec<u8> {
        let mut out = hex("02 a4 00 83 1903e8 01 50 02020202020242028202020202020202 01");
        out.extend(hex(&format!("18 {kind:02x}")));
        out.extend(hex("02"));
        out.extend(hex(id));
        out.extend(hex("04"));
        out.extend(hex(fields));
        out
    }

    #[test]
    fn a_record_of_a_kind_this_app_doesnt_know_is_kept() {
        let list = ListId::from_random_bytes([1; 16]);
        // Kind 42 (a create, even) with id "p1" and two fields; then kind
        // 43 (its update) changing field 0.
        let create = record_bytes(42, "6270 31", "82 82 00 6441 6e6e 61 83 01 01 f5");
        let update = record_bytes(43, "6270 31", "81 82 00 6342 6f62");
        let (c, u) = (
            Op::decode(list, &create).unwrap(),
            Op::decode(list, &update).unwrap(),
        );
        let OpKind::Record { kind, id, fields } = &c.kind else {
            panic!("{c:?}")
        };
        assert_eq!((*kind, id.as_slice()), (42, hex("627031").as_slice()));
        assert_eq!(fields.len(), 2);
        // Written back the same, byte for byte.
        assert_eq!(c.encode_v2(None), create);
        assert_eq!(u.encode_v2(None), update);
        assert!(!c.fits_v1());

        // Kept by a replica, newest write per field, and back out in what a
        // snapshot holds, in either order.
        let mut r = crate::replica::Replica::new();
        let later = Op {
            hlc: Hlc {
                wall_ms: 2_000,
                ..u.hlc
            },
            ..u
        };
        r.apply(&later);
        r.apply(&c);
        assert!(r.holds_v2_fields(list));
        let out = r.to_ops();
        assert!(out.iter().any(|o| matches!(&o.kind,
            OpKind::Record { kind: 42, fields, .. } if fields.len() == 1 && fields[0].key == 1)));
        assert!(out.iter().any(|o| matches!(&o.kind,
            OpKind::Record { kind: 43, fields, .. } if fields[0].value == hex("63426f62"))));
        let mut again = crate::replica::Replica::new();
        out.iter().for_each(|o| again.apply(o));
        assert_eq!(again, r);
        // Nothing of it is shown.
        assert!(r.snapshot().documents.is_empty() && r.snapshot().tasks.is_empty());
    }

    #[test]
    fn crit_refuses_a_record_kind_this_app_doesnt_know() {
        let list = ListId::from_random_bytes([1; 16]);
        // {0, 1: 42, 2, 4: [], 6: [1042]}
        let mut bytes = record_bytes(42, "01", "80");
        bytes[1] = 0xa5;
        bytes.extend(hex("06 81 19 0412"));
        assert_eq!(Op::decode(list, &bytes), Err(DecodeError::Critical(1042)));
        // A field of it in crit: refused too, as nothing of it is known.
        let mut field = record_bytes(42, "01", "80");
        field[1] = 0xa5;
        field.extend(hex("06 81 00"));
        assert_eq!(Op::decode(list, &field), Err(DecodeError::Critical(0)));
        // Documents are known: 1004 is fine.
        let doc = document_op(vec![DocumentField::Deleted(true)]);
        let mut ok = doc.encode_v2(None);
        ok[1] = 0xa5;
        ok.extend(hex("06 81 19 03ec"));
        assert_eq!(Op::decode(doc.list, &ok), Ok(doc));
    }

    #[test]
    fn a_list_of_a_kind_this_app_doesnt_know_is_hidden() {
        let mut r = crate::replica::Replica::new();
        let made = |kind: u32, byte: u8| Op {
            list: ListId::from_random_bytes([byte; 16]),
            kind: OpKind::CreateList {
                fields: vec![ListField::Name("x".into()), ListField::Kind(kind)],
            },
            ..task_op(vec![])
        };
        r.apply(&made(0, 1));
        r.apply(&made(1, 2));
        r.apply(&made(7, 3));
        // An update can't change it.
        r.apply(&Op {
            kind: OpKind::UpdateList {
                fields: vec![ListField::Kind(0)],
            },
            ..made(7, 3)
        });
        let kinds: Vec<ListKind> = r.snapshot().lists.iter().map(|l| l.kind).collect();
        assert_eq!(kinds, vec![ListKind::Tasks, ListKind::Vault]);
        assert_eq!(r.list_kind(ListId::from_random_bytes([3; 16])), 7);
    }

    fn saved_view() -> SavedView {
        SavedView {
            name: "Work".into(),
            sort_key: FractionalIndex::first(),
            lists: vec![ListId::from_random_bytes([4; 16])],
            tags: vec!["work".into(), "Calls".into()],
            dates: 3,
            flagged_only: true,
            state: 0,
            sort: 1,
            group: 2,
            // In CBOR's order the shorter key comes first.
            extensions: [
                ("example.app/zz".to_string(), hex("f5")),
                ("example.app/a".to_string(), hex("820102")),
            ]
            .into(),
        }
    }

    fn view_op(view: Option<SavedView>) -> Op {
        Op {
            kind: OpKind::UpdateList {
                fields: vec![ListField::View {
                    id: ViewId::from_random_bytes([5; 16]),
                    view,
                }],
            },
            ..task_op(vec![])
        }
    }

    /// The bytes of the first field's value in a `0x02` op that holds
    /// one keyed field.
    fn keyed_value(bytes: &[u8]) -> Vec<u8> {
        let body = &bytes[1..];
        let at = body.windows(2).position(|w| w == [0x04, 0x81]).unwrap() + 2;
        let (n, start) = array_head(&body[at..]).unwrap();
        assert_eq!(n, 3);
        let (parts, _) = items(&body[at..], start, 3).unwrap();
        parts[2].to_vec()
    }

    #[test]
    fn a_saved_view_goes_in_cbor_only() {
        let op = view_op(Some(saved_view()));
        assert!(!op.fits_v1());
        let bytes = op.encode_v2(None);
        assert_eq!(first_key(&bytes), 26);
        assert_eq!(Op::decode(op.list, &bytes), Ok(op.clone()));
        let value = keyed_value(&bytes);
        crate::cbor::check_deterministic(&value).unwrap();
        // [name, sort key, lists, tags, 3, true, 0, 1, 2, extensions]: the
        // map's keys in the order of their bytes, values as they came.
        let mut expected = hex("8a 64 576f726b");
        expected.extend(value_of(&FractionalIndex::first()));
        expected.extend(hex("81 50"));
        expected.extend(ListId::from_random_bytes([4; 16]).as_bytes());
        expected.extend(hex("82 64 776f726b 65 43616c6c73 03 f5 00 01 02 a2"));
        expected.extend(hex("6d 6578616d706c652e6170702f61 820102"));
        expected.extend(hex("6e 6578616d706c652e6170702f7a7a f5"));
        assert_eq!(value, expected);

        // Deleting writes null.
        let gone = view_op(None);
        assert!(!gone.fits_v1());
        let bytes = gone.encode_v2(None);
        assert_eq!(keyed_value(&bytes), hex("f6"));
        assert_eq!(Op::decode(gone.list, &bytes), Ok(gone));
    }

    #[test]
    fn numbers_and_extensions_a_newer_app_wrote_are_kept() {
        let mut v = saved_view();
        (v.dates, v.state, v.sort, v.group) = (40, 7, 1_000_000, 9);
        let op = view_op(Some(v.clone()));
        let bytes = op.encode_v2(None);
        let Ok(Op {
            kind: OpKind::UpdateList { fields },
            ..
        }) = Op::decode(op.list, &bytes)
        else {
            panic!()
        };
        assert_eq!(
            fields,
            vec![ListField::View {
                id: ViewId::from_random_bytes([5; 16]),
                view: Some(v.clone())
            }]
        );
        assert_eq!(view_op(Some(v)).encode_v2(None), bytes);
    }

    #[test]
    fn a_saved_view_has_one_shape() {
        let good = view_op(Some(saved_view())).encode_v2(None);
        let list = ListId::from_random_bytes([1; 16]);
        // The value is the op's last item.
        let at = good.len() - keyed_value(&good).len();
        assert_eq!(good[at], 0x8a);
        // An eleventh item.
        let mut longer = good.clone();
        longer[at] = 0x8b;
        longer.push(0x00);
        assert_eq!(Op::decode(list, &longer), Err(DecodeError::Malformed));
        // Nine.
        let mut shorter = good.clone();
        shorter[at] = 0x89;
        assert_eq!(Op::decode(list, &shorter), Err(DecodeError::Malformed));
        // A name that isn't text.
        let mut name = good.clone();
        name[at + 1] = 0x44;
        assert_eq!(Op::decode(list, &name), Err(DecodeError::Malformed));
        // Without an id.
        let plain = Op {
            kind: OpKind::UpdateList { fields: vec![] },
            ..task_op(vec![])
        };
        let mut bytes = plain.encode_v2(None);
        let at = bytes.windows(2).position(|w| w == [0x04, 0x80]).unwrap();
        bytes.splice(at + 1..at + 2, hex("81 82 181a f6"));
        assert_eq!(Op::decode(list, &bytes), Err(DecodeError::Malformed));
    }

    fn value_of<T: Serialize>(v: &T) -> Vec<u8> {
        value(v)
    }

    #[test]
    fn extension_names() {
        assert!(extension_name("example.app/energy"));
        assert!(extension_name("todomu.app/doc-kind_2"));
        for bad in [
            "",
            "energy",
            "/energy",
            "example.app/",
            "Example.app/x",
            "a/b/c",
            "a b/c",
        ] {
            assert!(!extension_name(bad), "{bad}");
        }
        assert!(!extension_name(&format!("a/{}", "x".repeat(127))));
    }
}
