//! Processing one list's server log.
//!
//! Every device processes the same log **in log order**, starting from the
//! list's genesis entry. Each entry is judged against the state built from
//! the entries before it:
//!
//! * a key epoch is valid only if it's the next epoch and its announcement
//!   is signed by a key owner (or, for epoch 0, it's the very first entry);
//! * a key grant counts only if a key owner signed it;
//! * an owner statement counts only if it's the next one and a key owner
//!   signed it;
//! * an op is applied only if it is sealed under the *current* epoch,
//!   decrypts, its signature verifies against a current member or live
//!   share link, and that author is allowed to make that change. Its clock
//!   is capped by the hour the server received it (field pinning).
//!
//! **Key owners** are tracked from framing the relay can read too
//! ([`KeyOwners`], docs/adr/0012), so the relay and devices agree on whose
//! key changes count. Roles for everything else come from the encrypted
//! membership; owner devices publish a statement whenever the two differ.
//!
//! Membership and share links are resolved **by log order**, not by
//! timestamp ([`Admin`]): the log is authoritative, so nobody can pin a
//! membership change with a far-future clock.
//!
//! Because the log order is the same for everyone and each decision depends
//! only on earlier entries, every device holding the keys reaches the same
//! accept/reject decisions and the same state (docs/adr/0007).

use crate::comments::comments_permitted;
use crate::log::{Grantee, ListProblem, LogEntry, LogHead, Received};
use crate::op::{DecodeError, ListField, OP_ENCODING_V1, OP_ENCODING_V2, Op, OpKind};
use crate::replica::{Replica, documents_permitted, extensions_permitted, views_permitted};
use crate::snapshot::{
    AdminWire, CheckpointHead, CompactionPolicy, Framing, SNAPSHOT_CONTEXT, Snapshot, SnapshotBody,
    StateWire, body_hash, decode_checkpoint, decode_state, encode_checkpoint, encode_state,
    judge_framing, snapshot_bytes, stored_len,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use todomu_crypto as crypto;
use todomu_crypto::{
    Author, CryptoError, Identity, KemPublicKey, KeyChangeReason, LinkAuthPublic, LinkPublic,
    ListKey, ListKeyring, PublicIdentity, Recipient, ShareLinkSecret, SignedKemKey,
    SignedKeyAnnouncement, SignedOwners, SignerDirectory,
};
use todomu_model::*;
use zeroize::Zeroizing;

/// Associated data for op envelopes in a list log.
pub const OP_CONTEXT: &[u8] = b"todomu/v1/list-log-op";

/// Who a device acts as.
#[derive(Debug)]
pub enum Principal {
    /// A member with the app, as their identity.
    Member(Identity),
    /// A browser guest on a share link.
    Guest(GuestPass),
}

/// Everything a browser guest holds: the link (from the URL) and its own
/// certified key.
#[derive(Debug)]
pub struct GuestPass {
    /// The list the link opens.
    pub list: ListId,
    /// The share link.
    pub link: ShareLinkId,
    /// The link's secret, from the URL.
    pub secret: ShareLinkSecret,
    /// This browser's own signing key.
    pub key: crypto::GuestKey,
    /// The link's certificate for `key` in `list`.
    pub cert: crypto::GuestCertificate,
}

impl GuestPass {
    /// The pass for `share_url` with `key`, and the list's creator the URL
    /// names. The certificate is derived again each time: signing is
    /// deterministic, so it is always the same one.
    pub fn new(share_url: &str, key: crypto::GuestKey) -> Result<(Self, UserId), CryptoError> {
        let crypto::SharedLink {
            link,
            secret,
            list,
            creator,
        } = crypto::parse_share_url(share_url)?;
        let cert = crypto::LinkKeys::derive(&secret, &link).certify(&list, &key);
        Ok((
            Self {
                list,
                link,
                secret,
                key,
                cert,
            },
            creator,
        ))
    }
}

impl Principal {
    fn grantee(&self) -> Grantee {
        match self {
            Principal::Member(id) => Grantee::Member(id.user_id()),
            Principal::Guest(p) => Grantee::Link(p.link),
        }
    }

    fn unwrap(&self, list: ListId, epoch: u32, wrapped: &[u8]) -> Result<ListKey, CryptoError> {
        match self {
            Principal::Member(id) => crypto::unwrap_list_key_as_member(id, &list, epoch, wrapped),
            Principal::Guest(p) => {
                crypto::unwrap_list_key_from_link(&p.secret, &p.link, &list, epoch, wrapped)
            }
        }
    }
}

/// An entry this device refused, and why. Kept for diagnostics and tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rejection {
    /// The entry's position in the log.
    pub position: usize,
    /// Why it was refused.
    pub reason: RejectReason,
}

/// Why an entry of a list's log was refused (docs/spec/4-log.md, 4.6.9).
/// A refused entry changes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RejectReason {
    /// Nothing valid at position 0, so nothing in this log can be trusted.
    NoGenesis,
    /// The first key announcement isn't a valid genesis: not at position
    /// 0, not epoch 0, not "list created", or not signed by the expected
    /// creator.
    BadGenesis,
    /// A key announcement that doesn't parse or verify.
    BadAnnouncement(CryptoError),
    /// A key announcement or owner statement naming another list.
    WrongList,
    /// A key epoch that isn't the next one (e.g. the loser of two concurrent
    /// rotations, or a re-uploaded duplicate).
    EpochOutOfOrder {
        /// The next epoch.
        expected: u32,
        /// The epoch announced.
        got: u32,
    },
    /// A key announcement whose signer isn't a key owner.
    UnauthorisedAnnouncement,
    /// A key grant whose signature doesn't check out.
    BadGrant(CryptoError),
    /// A key grant whose signer isn't a key owner.
    UnauthorisedGrant,
    /// An owner statement that doesn't parse or verify.
    BadOwners(CryptoError),
    /// An owner statement that isn't the next one (the loser of two
    /// concurrent statements, or a replay).
    OwnersOutOfOrder {
        /// The next statement number.
        expected: u32,
        /// The statement's number.
        got: u32,
    },
    /// An owner statement whose signer isn't a key owner.
    UnauthorisedOwners,
    /// An op sealed under an epoch not announced before it.
    UnknownEpoch(u32),
    /// An op sealed under an older epoch than the current one: whoever was
    /// removed by the rotation could read it. The author's device re-seals
    /// and re-uploads it.
    StaleEpoch {
        /// The epoch it was sealed under.
        epoch: u32,
        /// The list's current epoch.
        current: u32,
    },
    /// Decryption or signature check failed, or the author isn't a current
    /// member or live link.
    BadEnvelope(CryptoError),
    /// The payload isn't an op this app can decode.
    Decode(DecodeError),
    /// A valid author making a change their role doesn't allow.
    NotPermitted,
    /// A move (docs/adr/0025) that doesn't parse or whose signatures don't
    /// check out against the old identity's pinned recovery key.
    BadMove(CryptoError),
    /// A move of an identity with no recovery key pinned in this log.
    UnpinnedMove,
    /// A second move of the same identity: the first one counts.
    MovedAlready,
    /// A snapshot (docs/adr/0029) that doesn't check out: its head, its
    /// place, its body, its key history or its chain.
    BadSnapshot(&'static str),
    /// A snapshot written by someone who isn't a key owner.
    UnauthorisedSnapshot,
    /// The log, as this device has it, starts past the genesis at
    /// something other than a snapshot.
    NoBase,
}

/// What a list key epoch was given to.
#[derive(Debug)]
struct Epoch {
    announcement: SignedKeyAnnouncement,
    users: BTreeSet<UserId>,
    links: BTreeSet<ShareLinkId>,
    /// Some wrap of this epoch's key in the log isn't hybrid (docs/adr/0030),
    /// so a recording of the relay could be opened with X25519 alone.
    classic: bool,
}

/// Whether a key wrap is anything but hybrid X25519 + ML-KEM-768.
fn is_classic(wrap: &[u8]) -> bool {
    wrap.first() != Some(&crypto::MEMBER_WRAP_V2)
}

/// The role an op's author acts in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Actor {
    Owner,
    Editor,
    /// Reads, leaves, and writes only their own profile and keys
    /// (docs/adr/0053).
    Viewer,
    Guest,
}

impl Actor {
    /// Owners and editors: who changes the list and what it holds.
    pub(crate) fn edits(self) -> bool {
        matches!(self, Actor::Owner | Actor::Editor)
    }

    /// Who changes tasks: owners, editors, and guests on a live link.
    pub(crate) fn edits_tasks(self) -> bool {
        self != Actor::Viewer
    }

    /// Someone with the app (any member), not a browser guest.
    pub(crate) fn is_member(self) -> bool {
        self != Actor::Guest
    }
}

/// Key maintenance an owner device should do next.
#[derive(Debug)]
pub(crate) enum KeyAction {
    Rotate {
        reason: KeyChangeReason,
        /// With their ML-KEM keys where the log has one (hybrid wraps).
        members: Vec<Recipient>,
        links: Vec<(ShareLinkId, LinkPublic)>,
    },
    GrantMember(Recipient),
    GrantLink(ShareLinkId, LinkPublic),
    /// Make the key owners match the members with the owner role.
    SetOwners {
        version: u32,
        owners: Vec<UserId>,
    },
}

/// Who may rotate keys, grant history and change this set, built in log
/// order from framing the relay reads too (docs/adr/0012):
///
/// - the genesis makes the creator the only key owner;
/// - a key owner's rotation drops key owners it gives no key (if that
///   leaves none, its signer stays);
/// - the next owner statement, signed by a key owner, replaces the set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyOwners {
    /// The users whose key changes count.
    pub owners: BTreeSet<UserId>,
    /// The last accepted statement's number (0 before any).
    pub version: u32,
}

impl KeyOwners {
    /// The key owners after the genesis: the creator alone.
    pub fn genesis(creator: UserId) -> Self {
        Self {
            owners: BTreeSet::from([creator]),
            version: 0,
        }
    }

    /// Whether `user` is a key owner.
    pub fn contains(&self, user: &UserId) -> bool {
        self.owners.contains(user)
    }

    /// After a key owner's rotation that gave keys to `recipients`.
    pub fn rotated(&mut self, signer: UserId, recipients: &[UserId]) {
        self.owners.retain(|o| recipients.contains(o));
        if self.owners.is_empty() {
            self.owners.insert(signer);
        }
    }

    /// After `old` moved to `new` (docs/adr/0025): the new identity is a
    /// key owner if the old one was. The relay does the same.
    pub fn moved(&mut self, old: UserId, new: UserId) {
        if self.owners.remove(&old) {
            self.owners.insert(new);
        }
    }

    /// Applies statement `version` naming `owners`, if it's the next one;
    /// otherwise the number that would have been, as the error.
    pub fn restate(&mut self, version: u32, owners: &[UserId]) -> Result<(), u32> {
        let expected = self.version.wrapping_add(1);
        if version != expected {
            return Err(expected);
        }
        self.owners = owners.iter().copied().collect();
        self.version = version;
        Ok(())
    }
}

/// Membership and share links, resolved in log order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Admin {
    created: bool,
    members: BTreeMap<UserId, Member>,
    links: BTreeMap<ShareLinkId, ShareLink>,
    /// Per member removed and not added back: who wrote the latest removal
    /// (`None`: not known, as for my own changes not yet confirmed) and
    /// when (#78).
    removals: BTreeMap<UserId, (Option<UserId>, Hlc)>,
    /// Each identity's recovery key, the first one pinned in this log
    /// (docs/adr/0025): by its own signed pin, or by the move that made it.
    recovery: BTreeMap<UserId, PinnedRecovery>,
    /// Identities that moved, to the identity they became.
    moves: BTreeMap<UserId, UserId>,
    /// Each member's ML-KEM-768 key, the first one published in this log
    /// (docs/adr/0030): owners wrap to them with hybrid wraps.
    kem_keys: BTreeMap<UserId, KemPublicKey>,
    /// What the list holds, a [`ListKind`] number, from its create op
    /// (docs/adr/0047).
    kind: u32,
}

/// A recovery key pinned in a list's log.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PinnedRecovery {
    key: [u8; 32],
    /// The signed pin, if a pin made it (not a move).
    pin: Option<Vec<u8>>,
}

impl Admin {
    /// Applies `op`, written by `author` (`None` for my own pending ops).
    fn apply(&mut self, op: &Op, author: Option<&Author>) {
        let fields = match &op.kind {
            OpKind::CreateList { fields } => {
                self.created = true;
                for f in fields {
                    if let ListField::Kind(k) = f {
                        self.kind = *k;
                    }
                }
                fields
            }
            OpKind::UpdateList { fields } => fields,
            OpKind::CreateTask { .. }
            | OpKind::UpdateTask { .. }
            | OpKind::CreateDocument { .. }
            | OpKind::UpdateDocument { .. }
            | OpKind::Record { .. } => return,
        };
        for f in fields {
            match f {
                ListField::Member {
                    user,
                    member: Some(m),
                } => {
                    self.members.insert(*user, m.clone());
                    self.removals.remove(user);
                }
                ListField::Member { user, member: None } => {
                    if self.members.remove(user).is_some() {
                        let by = match author {
                            Some(Author::Member(u)) => Some(*u),
                            _ => None,
                        };
                        self.removals.insert(*user, (by, op.hlc));
                    }
                }
                ListField::ShareLink { id, link: Some(l) } => {
                    self.links.insert(*id, l.clone());
                }
                ListField::ShareLink { id, link: None } => {
                    self.links.remove(id);
                }
                ListField::RecoveryPin(bytes) => {
                    if let Ok(pin) = crypto::RecoveryPin::from_bytes(bytes) {
                        self.recovery
                            .entry(pin.user_id())
                            .or_insert_with(|| PinnedRecovery {
                                key: pin.recovery,
                                pin: Some(bytes.clone()),
                            });
                    }
                }
                ListField::KemKey(bytes) => {
                    // Checked in full by `permitted` for others' ops; my
                    // own pending ones were made by my identity.
                    if let Ok(s) = SignedKemKey::from_bytes(bytes) {
                        self.kem_keys.entry(s.user_id()).or_insert(s.kem);
                    }
                }
                _ => {}
            }
        }
    }

    /// What the list holds, as its create op said (docs/adr/0047).
    pub fn kind(&self) -> u32 {
        self.kind
    }

    /// `user`'s ML-KEM-768 key, as first published in this log
    /// (docs/adr/0030).
    pub fn kem_key(&self, user: &UserId) -> Option<&KemPublicKey> {
        self.kem_keys.get(user)
    }

    /// `user`, to wrap a key to: with their ML-KEM key if they published
    /// one here, so the wrap is hybrid.
    pub(crate) fn recipient(&self, identity: PublicIdentity) -> Recipient {
        Recipient {
            kem: self.kem_key(&identity.user_id()).cloned(),
            identity,
        }
    }

    /// `user`'s recovery key, as first pinned in this log.
    pub fn recovery_key(&self, user: &UserId) -> Option<[u8; 32]> {
        self.recovery.get(user).map(|p| p.key)
    }

    /// `user`'s signed recovery pin, as first pinned in this log.
    pub fn recovery_pin(&self, user: &UserId) -> Option<&[u8]> {
        self.recovery.get(user)?.pin.as_deref()
    }

    /// The identity `user` is now: itself, or the one it moved to (and so
    /// on, should that one have moved too).
    pub fn successor(&self, user: UserId) -> UserId {
        let mut u = user;
        // Each identity moves once, so a chain is at most as long as the
        // map; the bound only guards against a cycle.
        for _ in 0..=self.moves.len() {
            match self.moves.get(&u) {
                Some(next) => u = *next,
                None => break,
            }
        }
        u
    }

    /// Whether `user` was removed from the list and not added back (by
    /// anyone, themselves included).
    pub fn is_removed(&self, user: &UserId) -> bool {
        self.removals.contains_key(user)
    }

    /// Everyone removed from the list (or who left it) and not added
    /// back.
    pub fn removed(&self) -> impl Iterator<Item = &UserId> {
        self.removals.keys()
    }

    /// Whether identity `user` moved to a new one (docs/adr/0025).
    pub fn has_moved(&self, user: &UserId) -> bool {
        self.moves.contains_key(user)
    }

    /// `m`, already checked: the new identity takes the old one's place.
    fn apply_moved(&mut self, m: &crypto::Moved) {
        let (old, new) = (m.old_id(), m.new_id());
        let removal = self.removals.remove(&old);
        if let Some(was) = self.members.remove(&old) {
            self.members.entry(new).or_insert_with(|| Member {
                user: new,
                keys: MemberKeys {
                    sign: m.new.sign,
                    agree: m.new.agree,
                },
                role: was.role,
                display_name: was.display_name,
            });
        } else if let Some((by, at)) = removal {
            // Removed (or left) before the move: so is the new identity,
            // unless it is a member in its own right. A leave stays a
            // leave, now the new identity's.
            if !self.members.contains_key(&new) {
                let by = by.map(|b| if b == old { new } else { b });
                self.removals.entry(new).or_insert((by, at));
            }
        }
        for l in self.links.values_mut() {
            if l.created_by == old {
                l.created_by = new;
            }
        }
        self.recovery.entry(new).or_insert(PinnedRecovery {
            key: m.new_recovery,
            pin: None,
        });
        self.moves.insert(old, new);
    }

    /// When someone other than `user` removed them from the list, if that
    /// is how they left it: not a leave or a decline, which `user` writes
    /// themselves on one of their devices.
    pub fn removed_by_another(&self, user: &UserId) -> Option<Hlc> {
        match self.removals.get(user) {
            Some((Some(by), at)) if by != user && !self.members.contains_key(user) => Some(*at),
            _ => None,
        }
    }

    /// Whether the list's create op has been applied.
    pub fn is_created(&self) -> bool {
        self.created
    }

    pub(crate) fn to_wire(&self) -> AdminWire {
        AdminWire {
            created: self.created,
            members: self.members.values().cloned().collect(),
            links: self.links.values().cloned().collect(),
            removals: self
                .removals
                .iter()
                .map(|(u, (by, at))| (*u, *by, *at))
                .collect(),
            recovery: self
                .recovery
                .iter()
                .map(|(u, p)| (*u, p.key, p.pin.clone()))
                .collect(),
            moves: self.moves.iter().map(|(o, n)| (*o, *n)).collect(),
            kem_keys: self
                .kem_keys
                .iter()
                .map(|(u, k)| (*u, k.as_bytes().to_vec()))
                .collect(),
        }
    }

    pub(crate) fn from_wire(w: AdminWire) -> Self {
        Self {
            created: w.created,
            members: w.members.into_iter().map(|m| (m.user, m)).collect(),
            links: w.links.into_iter().map(|l| (l.id, l)).collect(),
            removals: w
                .removals
                .into_iter()
                .map(|(u, by, at)| (u, (by, at)))
                .collect(),
            recovery: w
                .recovery
                .into_iter()
                .map(|(u, key, pin)| (u, PinnedRecovery { key, pin }))
                .collect(),
            moves: w.moves.into_iter().collect(),
            kind: 0,
            kem_keys: w
                .kem_keys
                .into_iter()
                .filter_map(|(u, k)| Some((u, KemPublicKey::from_bytes(&k).ok()?)))
                .collect(),
        }
    }

    /// The list's current members.
    pub fn members(&self) -> impl Iterator<Item = &Member> {
        self.members.values()
    }

    /// All link records, including revoked and dead ones.
    pub fn links(&self) -> impl Iterator<Item = &ShareLink> {
        self.links.values()
    }

    /// A link works while it isn't revoked and its creator is still a
    /// member (whoever created it knows its secret).
    pub fn is_live(&self, link: &ShareLinkId) -> bool {
        self.links
            .get(link)
            .is_some_and(|l| !l.revoked && self.members.contains_key(&l.created_by))
    }

    fn live_links(&self) -> impl Iterator<Item = &ShareLink> {
        self.links.values().filter(|l| self.is_live(&l.id))
    }

    /// The role `author` acts in. Before the create op, the list's creator
    /// is its only owner.
    pub(crate) fn actor(&self, author: &Author, creator: Option<UserId>) -> Option<Actor> {
        match author {
            Author::Member(u) if !self.created => (creator == Some(*u)).then_some(Actor::Owner),
            Author::Member(u) => self.members.get(u).map(|m| match m.role {
                Role::Owner => Actor::Owner,
                Role::Editor => Actor::Editor,
                Role::Viewer => Actor::Viewer,
            }),
            Author::Guest { link_id, .. } => self.is_live(link_id).then_some(Actor::Guest),
        }
    }

    fn directory(&self, genesis: PublicIdentity) -> Directory {
        let mut members = BTreeMap::new();
        if !self.created {
            members.insert(genesis.user_id(), genesis);
        }
        for m in self.members.values() {
            let public = PublicIdentity {
                sign: m.keys.sign,
                agree: m.keys.agree,
            };
            if public.user_id() == m.user {
                members.insert(m.user, public);
            }
        }
        let links = self
            .live_links()
            .map(|l| (l.id, LinkAuthPublic(l.auth_key)))
            .collect();
        Directory { members, links }
    }
}

#[derive(Debug)]
pub(crate) struct ListState {
    pub(crate) id: ListId,
    /// Who the invitation said created the list. A log whose genesis is
    /// signed by anyone else is refused.
    expected_creator: Option<UserId>,
    log: Vec<Received>,
    confirmed: Replica,
    admin: Admin,
    key_owners: KeyOwners,
    keyring: Option<ListKeyring>,
    /// Keys unwrapped from the log but not yet matched to a valid epoch.
    pub(crate) candidates: Vec<ListKey>,
    epochs: Vec<Epoch>,
    genesis: Option<PublicIdentity>,
    /// An op was skipped because its key hadn't arrived yet. When keys
    /// arrive, the log is replayed from the start.
    skipped_for_keys: bool,
    /// My ops not yet seen in the log, with the exact bytes uploaded.
    pub(crate) pending: Vec<(Op, Vec<u8>)>,
    /// My ops refused for a stale epoch, to seal again with the current key.
    pub(crate) reseal: Vec<Op>,
    /// My key entries not yet seen in the log. No key maintenance while
    /// any are outstanding.
    pub(crate) in_flight: Vec<LogEntry>,
    /// Sealed invites for people I added, waiting for the log to show
    /// they hold the list's keys (docs/adr/0022).
    pub(crate) invites: Vec<(UserId, Vec<u8>)>,
    rejections: Vec<Rejection>,
    max_hlc: Option<Hlc>,
    /// Per member, the devices that signed ops in this log (by the device
    /// in the op's clock), with the hour the newest one arrived. Tells my
    /// devices which devices of mine are about (docs/adr/0030).
    writers: BTreeMap<UserId, BTreeMap<DeviceId, u32>>,
    /// Every member this log named since this device started judging it,
    /// current or not: a head in an op of one who is no member any more
    /// is still evidence (docs/adr/0028). Not saved; judging the log again
    /// finds them again.
    named: BTreeMap<UserId, PublicIdentity>,
    /// Log positions whose op signatures this device has verified. A
    /// signature's validity depends only on the entry and its author (whose
    /// key is bound to their id), so a replay of the stored log, which is
    /// sealed locally, needn't check them again (docs/adr/0010).
    pub(crate) verified: Bitset,
    /// Where this device's copy of the log starts (docs/adr/0029): the
    /// position of `log[0]`. 0 until a checkpoint or a snapshot let it
    /// drop what came before.
    start: usize,
    /// This device's checkpoint at `start`, encoded: judging the log again
    /// (when late keys arrive) starts from it. `None` when the log starts
    /// at the genesis or at a snapshot entry.
    checkpoint: Option<Zeroizing<Vec<u8>>>,
    /// The log starts at a snapshot this device can't read yet (no key):
    /// nothing after it can be judged until it can.
    base_unread: bool,
    /// The key history accepted so far, carried in checkpoints and
    /// snapshots.
    framing: Vec<Framing>,
    /// Entries and stored bytes since the latest snapshot (or the
    /// genesis): when a key owner's device writes the next one.
    since: (u64, u64),
    /// No snapshot from this device before the log is this long (the
    /// relay refused one). Not saved.
    snapshot_hold: usize,
    /// Since where its log starts, this device dropped an op it couldn't
    /// decode (written by a newer app, or garbage): what it judged lacks
    /// it, so it neither checkpoints nor writes a snapshot until it reads
    /// everything (after an update, judging the log again).
    incomplete: bool,
    /// The chain after each entry of `log` (docs/adr/0028): `chain[i]`
    /// commits to positions up to `start + i`.
    chain: Vec<[u8; 32]>,
    /// The head before `log[0]` (at `start`): the list's start, or what a
    /// checkpoint or a snapshot says it is (docs/adr/0029).
    base: LogHead,
    /// Entries the relay served as other bytes than this core encodes them
    /// (an app with a newer field, say), by position: the chain is over
    /// what was served, after a restart too.
    pub(crate) odd: BTreeMap<usize, Vec<u8>>,
    /// Positions of ops this device wrote that the log accepted.
    pub(crate) own: Bitset,
    /// Heads in the log this device's chain doesn't match (judged again on
    /// every replay), and the positions already reported.
    /// `true`: this device's chain differs from the head there, so the
    /// logs part before it (not only an author ahead of its op).
    evidence: Vec<(usize, ListProblem, bool)>,
    pub(crate) noticed: BTreeSet<usize>,
    /// One past the last entry that wasn't a checkpoint (or an invite).
    activity: usize,
    pub(crate) watch: Watch,
    /// The log was rewound: my ops from the dropped part wait in pending,
    /// and going up again after the next full pull isn't news. Not saved.
    pub(crate) rewound: bool,
    /// Test only: read the log as an app from before docs/adr/0023.
    #[cfg(feature = "old-reader")]
    pub(crate) old_reader: bool,
}

/// How a device keeps an eye on a list's log (docs/adr/0028). Saved.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Watch {
    /// The log length in the head I last sealed into an op, and when by
    /// my clock.
    pub(crate) last_head: Option<(u64, u64)>,
    /// No comparing on fork evidence, and no checkpoint for it, before
    /// this (my clock).
    pub(crate) quiet_until: u64,
    /// I found evidence of a fork: my head goes out at the next full pull.
    pub(crate) alarm: bool,
    /// I rewound past an entry that differed: the head I had goes out.
    pub(crate) had: Option<LogHead>,
    /// Comparing my log with the relay's, from this position.
    pub(crate) verify: Option<u64>,
    /// The comparing is for fork evidence: if nothing I hold differs, the
    /// difference is before where my log starts (a checkpoint), and the
    /// list is read again from the start.
    pub(crate) verify_fork: bool,
    /// The relay had compacted part of what I hold (docs/adr/0029): the
    /// comparing started at its base, not at my log's start.
    pub(crate) verify_skipped: bool,
    /// Look again at my last entry at the relay (once a day, my clock).
    pub(crate) tip_check: bool,
    pub(crate) tip_due: u64,
}

/// A head op (docs/adr/0028): a list change with no fields, written
/// only to carry its author's head.
pub(crate) fn is_head_op(op: &Op) -> bool {
    matches!(&op.kind, OpKind::UpdateList { fields } if fields.is_empty())
}

/// A growable set of log positions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Bitset(pub(crate) Vec<u8>);

impl Bitset {
    pub(crate) fn contains(&self, i: usize) -> bool {
        self.0.get(i / 8).is_some_and(|b| b & (1 << (i % 8)) != 0)
    }

    pub(crate) fn insert(&mut self, i: usize) {
        if self.0.len() <= i / 8 {
            self.0.resize(i / 8 + 1, 0);
        }
        self.0[i / 8] |= 1 << (i % 8);
    }

    /// Forgets every position from `len` on.
    pub(crate) fn truncate(&mut self, len: usize) {
        self.0.truncate(len.div_ceil(8));
        if let Some(last) = self.0.last_mut().filter(|_| len % 8 != 0) {
            *last &= (1u8 << (len % 8)) - 1;
        }
    }
}

impl ListState {
    pub(crate) fn joined(id: ListId, expected_creator: Option<UserId>) -> Self {
        Self {
            id,
            expected_creator,
            log: Vec::new(),
            confirmed: Replica::new(),
            admin: Admin::default(),
            key_owners: KeyOwners::default(),
            keyring: None,
            candidates: Vec::new(),
            epochs: Vec::new(),
            genesis: None,
            skipped_for_keys: false,
            pending: Vec::new(),
            reseal: Vec::new(),
            in_flight: Vec::new(),
            invites: Vec::new(),
            rejections: Vec::new(),
            max_hlc: None,
            writers: BTreeMap::new(),
            named: BTreeMap::new(),
            verified: Bitset::default(),
            start: 0,
            checkpoint: None,
            base_unread: false,
            framing: Vec::new(),
            since: (0, 0),
            snapshot_hold: 0,
            incomplete: false,
            chain: Vec::new(),
            base: LogHead::start(&id),
            odd: BTreeMap::new(),
            own: Bitset::default(),
            evidence: Vec::new(),
            noticed: BTreeSet::new(),
            activity: 0,
            watch: Watch::default(),
            rewound: false,
            #[cfg(feature = "old-reader")]
            old_reader: false,
        }
    }

    /// A list this device just created: it holds epoch 0 before the log
    /// confirms it.
    pub(crate) fn created(id: ListId, creator: UserId, keyring: ListKeyring) -> Self {
        let mut s = Self::joined(id, Some(creator));
        s.keyring = Some(keyring);
        s
    }

    pub(crate) fn cursor(&self) -> usize {
        self.start + self.log.len()
    }

    /// How much of the log this device has read, and the chain over it.
    pub(crate) fn head(&self) -> LogHead {
        LogHead::seeded(
            self.base.len + self.chain.len() as u64,
            self.chain.last().copied().unwrap_or(self.base.hash),
        )
    }

    /// The head after the first `len` entries, if this device has it.
    pub(crate) fn head_at(&self, len: u64) -> Option<LogHead> {
        let i = usize::try_from(len.checked_sub(self.base.len)?).ok()?;
        match i {
            0 => Some(self.base),
            _ => self.chain.get(i - 1).map(|h| LogHead::seeded(len, *h)),
        }
    }

    /// The entry at `pos` as the relay served it.
    pub(crate) fn entry_bytes(&self, pos: usize) -> Option<Vec<u8>> {
        match self.odd.get(&pos) {
            Some(raw) => Some(raw.clone()),
            None => self
                .log
                .get(pos.checked_sub(self.start)?)
                .map(Received::encode),
        }
    }

    /// Starts the chain again from `base`, the head at `start`, as a
    /// checkpoint or a snapshot states it.
    fn seed_chain(&mut self, base: LogHead) {
        self.base = base;
        self.chain.clear();
        let mut head = base;
        for i in 0..self.log.len() {
            let bytes = self
                .entry_bytes(self.start + i)
                .expect("an entry of the log");
            head = head.next(&bytes);
            self.chain.push(head.hash);
        }
    }

    /// The chain after entry `pos - 1`, from the log as held here.
    fn chain_before(&self, pos: usize) -> [u8; 32] {
        self.head_at(pos as u64).map_or(self.base.hash, |h| h.hash)
    }

    /// Appends entries to the log and the chain. `raw`: the bytes as the
    /// relay served them, where known.
    fn extend_log(&mut self, entries: Vec<Received>, raw: Option<&[Vec<u8>]>) {
        let mut head = self.head();
        for (i, entry) in entries.into_iter().enumerate() {
            let pos = self.cursor();
            let ours = entry.encode();
            let bytes = match raw.and_then(|r| r.get(i)) {
                Some(served) if *served != ours => {
                    self.odd.insert(pos, served.clone());
                    served.as_slice()
                }
                _ => ours.as_slice(),
            };
            head = head.next(bytes);
            self.chain.push(head.hash);
            self.log.push(entry);
        }
    }

    /// Evidence found since it was last asked for, each position once.
    /// And whether any of it says the logs part (see `evidence`).
    pub(crate) fn take_new_evidence(&mut self) -> (Vec<ListProblem>, bool) {
        let mut out = Vec::new();
        let mut parts = false;
        for (pos, problem, differs) in &self.evidence {
            if self.noticed.insert(*pos) {
                out.push(problem.clone());
                parts |= *differs;
            }
        }
        (out, parts)
    }

    /// Whether the log holds entries other than head ops past the head
    /// I last sent.
    pub(crate) fn active_since_my_head(&self) -> bool {
        let since = self.watch.last_head.map_or(0, |(len, _)| len);
        self.activity as u64 > since
    }

    /// The log as this device holds it, from [`log_start`](Self::log_start).
    pub(crate) fn log(&self) -> &[Received] {
        &self.log
    }

    pub(crate) fn log_start(&self) -> usize {
        self.start
    }

    /// The checkpoint the log starts at, encoded, if it starts at one.
    pub(crate) fn checkpoint(&self) -> Option<&Zeroizing<Vec<u8>>> {
        self.checkpoint.as_ref()
    }

    pub(crate) fn expected_creator(&self) -> Option<UserId> {
        self.expected_creator
    }

    /// A list rebuilt from saved local state and its log: the log is
    /// replayed with every key known up front, which is where live
    /// processing ends up too (a key arriving late triggers a replay).
    ///
    /// The log may start at `start`, past the genesis (docs/adr/0029): at
    /// `checkpoint`, if given (already checked by
    /// [`check_checkpoint`](Self::check_checkpoint)), or else at a
    /// snapshot entry.
    pub(crate) fn restore(
        id: ListId,
        local: crate::persist::ListLocal,
        checkpoint: Option<Zeroizing<Vec<u8>>>,
        start: usize,
        log: Vec<Received>,
        me: &Principal,
    ) -> Self {
        let mut s = Self::joined(id, local.expected_creator);
        s.keyring = local.keyring;
        s.pending = local.pending;
        s.reseal = local.reseal;
        s.in_flight = local.in_flight;
        s.invites = local.invites;
        s.verified = local.verified;
        s.own = local.own;
        s.noticed = local.noticed;
        s.watch = local.watch;
        s.candidates = local.candidates;
        s.start = start;
        s.checkpoint = checkpoint;
        // Where the log starts past the genesis, the checkpoint or the
        // snapshot there gives the chain (`replay`).
        s.base = if start == 0 {
            LogHead::start(&id)
        } else {
            LogHead::seeded(start as u64, [0; 32])
        };
        let raw: Vec<Vec<u8>> = log
            .iter()
            .enumerate()
            .map(|(i, r)| {
                local
                    .odd
                    .get(&(start + i))
                    .cloned()
                    .unwrap_or_else(|| r.encode())
            })
            .collect();
        s.extend_log(log, Some(&raw));
        s.collect_candidates(me, start);
        s.replay();
        s.max_hlc = None;
        s
    }

    /// Where a stored checkpoint sits, if it decodes and its key history
    /// checks out.
    pub(crate) fn check_checkpoint(
        id: ListId,
        expected_creator: Option<UserId>,
        bytes: &[u8],
    ) -> Result<usize, &'static str> {
        let (head, _) = decode_checkpoint(bytes)?;
        judge_framing(id, expected_creator, &head.framing, head.position)?;
        usize::try_from(head.position).map_err(|_| "checkpoint position")
    }

    pub(crate) fn keyring(&self) -> Option<&ListKeyring> {
        self.keyring.as_ref()
    }

    pub(crate) fn rejections(&self) -> &[Rejection] {
        &self.rejections
    }

    pub(crate) fn current_epoch(&self) -> Option<u32> {
        self.epochs
            .len()
            .checked_sub(1)
            .and_then(|e| u32::try_from(e).ok())
    }

    /// Whether this device can read everything in the log so far.
    pub(crate) fn fully_readable(&self) -> bool {
        !self.skipped_for_keys
            && self.genesis.is_some()
            && self
                .keyring
                .as_ref()
                .is_some_and(|k| k.epochs().count() == self.epochs.len())
    }

    pub(crate) fn confirmed(&self) -> &Replica {
        &self.confirmed
    }

    pub(crate) fn admin(&self) -> &Admin {
        &self.admin
    }

    pub(crate) fn key_owners(&self) -> &KeyOwners {
        &self.key_owners
    }

    /// The op encoding this list's ops are sealed in (docs/adr/0046):
    /// `0x02` once every member said all their devices read it, else
    /// `0x01`. Share-link guests run the web app we deploy, so they don't
    /// hold it up.
    pub(crate) fn ops_version(&self) -> u8 {
        let versions = self.confirmed.ops_versions(self.id);
        let ready = !self.admin.members.is_empty()
            && self
                .admin
                .members
                .keys()
                .all(|u| versions.get(u).is_some_and(|&v| v >= OP_ENCODING_V2));
        if ready {
            OP_ENCODING_V2
        } else {
            OP_ENCODING_V1
        }
    }

    /// The op encoding `op` can go out in, with my own pending ops and
    /// `op` itself counted: they only add what my devices read, or
    /// members who read nothing yet (docs/adr/0047).
    pub(crate) fn ops_version_with(&self, op: &Op) -> u8 {
        let mut replica = self.overlay().into_owned();
        replica.apply(op);
        let mut admin = self.admin_view().into_owned();
        admin.apply(op, None);
        let versions = replica.ops_versions(self.id);
        let ready = !admin.members.is_empty()
            && admin
                .members
                .keys()
                .all(|u| versions.get(u).is_some_and(|&v| v >= OP_ENCODING_V2));
        if ready {
            OP_ENCODING_V2
        } else {
            OP_ENCODING_V1
        }
    }

    /// The encoding the judged state's ops are kept in: `0x02` once the
    /// list is, or when it holds what `0x01` can't carry.
    fn state_version(&self) -> u8 {
        if self.confirmed.holds_v2_fields(self.id) {
            OP_ENCODING_V2
        } else {
            self.ops_version()
        }
    }

    /// Confirmed state plus my not-yet-confirmed ops (local-first).
    pub(crate) fn overlay(&self) -> Cow<'_, Replica> {
        if self.pending.is_empty() {
            Cow::Borrowed(&self.confirmed)
        } else {
            let mut r = self.confirmed.clone();
            self.pending.iter().for_each(|(op, _)| r.apply(op));
            Cow::Owned(r)
        }
    }

    /// Membership as this device sees it: confirmed plus my pending changes.
    pub(crate) fn admin_view(&self) -> Cow<'_, Admin> {
        if self.pending.is_empty() {
            Cow::Borrowed(&self.admin)
        } else {
            let mut a = self.admin.clone();
            self.pending.iter().for_each(|(op, _)| a.apply(op, None));
            Cow::Owned(a)
        }
    }

    /// The genesis signer, or who the invitation said it would be.
    pub(crate) fn creator(&self) -> Option<UserId> {
        self.genesis.map(|g| g.user_id()).or(self.expected_creator)
    }

    /// The identity the creator is now, if they moved (docs/adr/0025):
    /// what decides whether a list is mine, such as my personal list.
    pub(crate) fn creator_now(&self) -> Option<UserId> {
        self.creator().map(|c| self.admin.successor(c))
    }

    /// For a device that started at a snapshot it can't open (docs/adr/0029):
    /// whether the current key epoch, from the snapshot's signed key
    /// history, went to `user` or to `link`. `None` when the list's state
    /// was read, or no epoch is known: the membership answers then.
    pub(crate) fn holds_current_epoch(
        &self,
        user: Option<&UserId>,
        link: Option<&ShareLinkId>,
    ) -> Option<bool> {
        if self.admin.is_created() || self.start == 0 {
            return None;
        }
        let e = self.epochs.last()?;
        Some(user.is_some_and(|u| e.users.contains(u)) || link.is_some_and(|l| e.links.contains(l)))
    }

    /// `user`'s devices that signed ops in this log, with the hour the
    /// newest one arrived.
    pub(crate) fn writers(&self, user: &UserId) -> impl Iterator<Item = (DeviceId, u32)> + '_ {
        self.writers
            .get(user)
            .into_iter()
            .flat_map(|m| m.iter().map(|(d, h)| (*d, *h)))
    }

    /// Whether the current key epoch went out in hybrid wraps only
    /// (docs/adr/0030): then a recording of the relay can't be opened by
    /// breaking X25519 alone. `None` before the first epoch.
    pub(crate) fn current_epoch_hybrid(&self) -> Option<bool> {
        self.epochs.last().map(|e| !e.classic)
    }

    /// Whether `user` holds every key epoch of the list so far.
    pub(crate) fn holds_every_epoch(&self, user: &UserId) -> bool {
        !self.epochs.is_empty() && self.epochs.iter().all(|e| e.users.contains(user))
    }

    /// Whether `me` may leave without stranding the list: another owner
    /// must already be a key owner and hold every key epoch.
    pub(crate) fn another_owner_has_all_keys(&self, me: &UserId) -> bool {
        self.admin.members.values().any(|m| {
            m.user != *me
                && m.role == Role::Owner
                && self.key_owners.contains(&m.user)
                && self.epochs.iter().all(|e| e.users.contains(&m.user))
        })
    }

    /// Takes the queued invites that can go out now: the log shows the
    /// invitee is a member holding the current key, and I'm a key owner
    /// (the relay accepts no other invite). An invite for someone who is
    /// no longer a member, even counting my unsent changes, is dropped.
    pub(crate) fn take_ready_invites(&mut self, me: &UserId) -> Vec<(UserId, Vec<u8>)> {
        if self.invites.is_empty() {
            return Vec::new();
        }
        let view = self.admin_view().into_owned();
        self.invites.retain(|(to, _)| view.members.contains_key(to));
        let i_may = self.key_owners.contains(me);
        let mut ready = Vec::new();
        let mut waiting = Vec::new();
        for (to, sealed) in std::mem::take(&mut self.invites) {
            let holds_key = self.epochs.last().is_some_and(|e| e.users.contains(&to));
            if i_may && holds_key && self.admin.members.contains_key(&to) {
                ready.push((to, sealed));
            } else {
                waiting.push((to, sealed));
            }
        }
        self.invites = waiting;
        ready
    }

    // ---- receiving ----

    /// Appends entries fetched from the server and processes them. Returns
    /// the highest HLC applied (for the device clock).
    pub(crate) fn receive(
        &mut self,
        me: &Principal,
        entries: Vec<Received>,
        raw: Option<&[Vec<u8>]>,
    ) -> Option<Hlc> {
        let start = self.cursor();
        self.extend_log(entries, raw);
        let new_keys = self.collect_candidates(me, start);
        self.process(start);
        // Ops skipped for want of a key (in this batch or earlier) can be
        // read now: replay the log so they're judged in order.
        if new_keys && self.skipped_for_keys {
            self.rebuild();
        }
        self.max_hlc.take()
    }

    /// Replays the whole log (after keys arrived for entries skipped earlier).
    fn rebuild(&mut self) {
        // Every key held stays a candidate: one this device made itself
        // (a list it created) is in no wrap the log still has once the
        // log starts past the genesis (docs/adr/0029).
        self.keys_to_candidates();
        self.replay();
    }

    /// Judges the whole log again with the keys held now: from the
    /// checkpoint it starts at, if any (docs/adr/0029).
    fn replay(&mut self) {
        self.forget_judgement();
        if let Some(cp) = self.checkpoint.clone() {
            self.load_checkpoint(&cp);
        }
        self.process(self.start);
    }

    /// Forgets everything judged from the log, keeping the log, the keys
    /// and what is only local.
    fn forget_judgement(&mut self) {
        self.confirmed = Replica::new();
        self.admin = Admin::default();
        self.key_owners = KeyOwners::default();
        self.epochs.clear();
        self.genesis = None;
        self.skipped_for_keys = false;
        self.base_unread = false;
        self.rejections.clear();
        self.evidence.clear();
        self.activity = 0;
        self.writers.clear();
        self.named.clear();
        self.framing.clear();
        self.since = (0, 0);
        self.incomplete = false;
    }

    /// Test only: reads the log again, as an app from before docs/adr/0023
    /// (`on`) or as this one. The log and the keys stay as they are, which
    /// is what updating an old app does.
    #[cfg(feature = "old-reader")]
    pub(crate) fn set_old_reader(&mut self, on: bool) {
        self.old_reader = on;
        self.replay();
        self.max_hlc = None;
    }

    /// Phase 1: unwrap every key addressed to me in `log[from..]`. Whether
    /// each key is *valid* is decided later, in order, by its epoch's
    /// announcement.
    fn collect_candidates(&mut self, me: &Principal, from: usize) -> bool {
        let mut found = false;
        let mut new = Vec::new();
        for (i, received) in self.log[from - self.start..].iter().enumerate() {
            match &received.entry {
                // The snapshot a log starts at holds the current key for
                // whoever held it then (docs/adr/0029). Later ones only
                // repeat what this device has.
                LogEntry::Snapshot(bytes) if from + i == self.start && self.start > 0 => {
                    let Ok(s) = Snapshot::parse(self.id, self.start as u64, bytes) else {
                        continue;
                    };
                    let epoch = s.body.epoch;
                    let wrap = match me {
                        Principal::Member(id) => s
                            .body
                            .member_wraps
                            .iter()
                            .find(|(u, _)| *u == id.user_id())
                            .map(|(_, w)| w),
                        Principal::Guest(p) => s
                            .body
                            .link_wraps
                            .iter()
                            .find(|(l, _)| *l == p.link)
                            .map(|(_, w)| w),
                    };
                    if let Some(key) = wrap.and_then(|w| me.unwrap(self.id, epoch, w).ok()) {
                        new.push(key);
                    }
                }
                LogEntry::KeyEpoch {
                    announcement,
                    member_wraps,
                    link_wraps,
                } => {
                    let Ok(ann) = SignedKeyAnnouncement::from_bytes(announcement) else {
                        continue;
                    };
                    if ann.verify().is_err() || ann.announcement.list_id != self.id {
                        continue;
                    }
                    let epoch = ann.announcement.epoch;
                    let wrap = match me {
                        Principal::Member(id) => member_wraps
                            .iter()
                            .find(|(u, _)| *u == id.user_id())
                            .map(|(_, w)| w),
                        Principal::Guest(p) => link_wraps
                            .iter()
                            .find(|(l, _)| *l == p.link)
                            .map(|(_, w)| w),
                    };
                    if let Some(key) = wrap.and_then(|w| me.unwrap(self.id, epoch, w).ok()) {
                        if ann.commits_to(&self.id, &key) {
                            new.push(key);
                        }
                    }
                }
                LogEntry::KeyGrant { to, wraps, .. } if *to == me.grantee() => {
                    new.extend(
                        wraps
                            .iter()
                            .filter_map(|(epoch, w)| me.unwrap(self.id, *epoch, w).ok()),
                    );
                }
                _ => {}
            }
        }
        for key in new {
            let known = self
                .candidates
                .iter()
                .any(|k| k.epoch() == key.epoch() && k.expose_bytes() == key.expose_bytes());
            if !known {
                self.candidates.push(key);
                found = true;
            }
        }
        found
    }

    /// Phase 2: judge and apply entries in order.
    fn process(&mut self, from: usize) {
        for pos in from..self.cursor() {
            let received = self.log[pos - self.start].clone();
            self.since.0 += 1;
            self.since.1 += stored_len(&received);
            let entry = received.entry;
            match &entry {
                LogEntry::Snapshot(bytes) => self.process_snapshot(pos, bytes),
                // The log, as held here, starts past the genesis: only a
                // snapshot can stand in for what came before.
                _ if pos == self.start && pos > 0 && self.checkpoint.is_none() => {
                    self.reject(pos, RejectReason::NoBase)
                }
                LogEntry::KeyEpoch {
                    announcement,
                    member_wraps,
                    link_wraps,
                } => {
                    let classic = member_wraps.iter().any(|(_, w)| is_classic(w))
                        || link_wraps.iter().any(|(_, w)| is_classic(w));
                    self.process_key_epoch(pos, announcement, classic)
                }
                LogEntry::KeyGrant {
                    to,
                    wraps,
                    signer,
                    signature,
                } => self.process_grant(pos, *to, wraps, signer, signature),
                LogEntry::Owners(bytes) => self.process_owners(pos, bytes),
                LogEntry::Op(blob) => self.process_op(pos, blob, received.hour),
                // For the invitee's devices before they follow the list
                // (docs/adr/0022). It changes nothing here.
                LogEntry::Invite { .. } => {}
                LogEntry::Moved(bytes) => self.process_moved(pos, bytes),
            }
            if !matches!(entry, LogEntry::Op(_) | LogEntry::Invite { .. }) {
                self.activity = pos + 1;
            }
            if let Some(i) = self.in_flight.iter().position(|e| *e == entry) {
                self.in_flight.remove(i);
            }
        }
    }

    fn reject(&mut self, position: usize, reason: RejectReason) {
        // What a newer app may have written: this device's view lacks it
        // (docs/adr/0029).
        if matches!(
            reason,
            RejectReason::Decode(_) | RejectReason::BadEnvelope(CryptoError::UnsupportedVersion(_))
        ) {
            self.incomplete = true;
        }
        self.rejections.push(Rejection { position, reason });
    }

    fn process_key_epoch(&mut self, pos: usize, bytes: &[u8], classic: bool) {
        let ann =
            match SignedKeyAnnouncement::from_bytes(bytes).and_then(|a| a.verify().map(|()| a)) {
                Ok(a) => a,
                Err(e) => return self.reject(pos, RejectReason::BadAnnouncement(e)),
            };
        let a = &ann.announcement;
        if a.list_id != self.id {
            return self.reject(pos, RejectReason::WrongList);
        }
        match self.genesis {
            None => {
                let creator_ok = self
                    .expected_creator
                    .is_none_or(|c| c == a.signer.user_id());
                if pos != 0
                    || a.epoch != 0
                    || a.reason != KeyChangeReason::ListCreated
                    || !creator_ok
                {
                    return self.reject(pos, RejectReason::BadGenesis);
                }
                self.genesis = Some(a.signer);
                self.key_owners = KeyOwners::genesis(a.signer.user_id());
            }
            Some(_) => {
                let expected = u32::try_from(self.epochs.len()).unwrap_or(u32::MAX);
                if a.epoch != expected {
                    return self.reject(
                        pos,
                        RejectReason::EpochOutOfOrder {
                            expected,
                            got: a.epoch,
                        },
                    );
                }
                if !self.key_owners.contains(&a.signer.user_id()) {
                    return self.reject(pos, RejectReason::UnauthorisedAnnouncement);
                }
                self.key_owners.rotated(a.signer.user_id(), &a.recipients);
            }
        }
        let users = a.recipients.iter().copied().collect();
        let links = a.links.iter().copied().collect();
        self.epochs.push(Epoch {
            announcement: ann,
            users,
            links,
            classic,
        });
        self.framing.push(Framing::Epoch {
            position: pos as u64,
            announcement: bytes.to_vec(),
        });
        self.adopt_candidates();
    }

    fn process_grant(
        &mut self,
        pos: usize,
        to: Grantee,
        wraps: &[(u32, Vec<u8>)],
        signer: &PublicIdentity,
        signature: &[u8; 64],
    ) {
        if self.genesis.is_none() {
            return self.reject(pos, RejectReason::NoGenesis);
        }
        if let Err(e) = crypto::verify_key_grant(signer, &self.id, &to, wraps, signature) {
            return self.reject(pos, RejectReason::BadGrant(e));
        }
        if !self.key_owners.contains(&signer.user_id()) {
            return self.reject(pos, RejectReason::UnauthorisedGrant);
        }
        for (epoch, wrap) in wraps {
            if let Some(e) = usize::try_from(*epoch)
                .ok()
                .and_then(|i| self.epochs.get_mut(i))
            {
                match to {
                    Grantee::Member(u) => e.users.insert(u),
                    Grantee::Link(l) => e.links.insert(l),
                };
                e.classic |= is_classic(wrap);
            }
        }
        self.adopt_candidates();
    }

    /// A move (docs/adr/0025), appended by the relay: checked against the
    /// recovery key this log pinned for the old identity, never against
    /// one the relay could supply.
    fn process_moved(&mut self, pos: usize, bytes: &[u8]) {
        if self.genesis.is_none() {
            return self.reject(pos, RejectReason::NoGenesis);
        }
        let m = match crypto::Moved::from_bytes(bytes) {
            Ok(m) => m,
            Err(e) => return self.reject(pos, RejectReason::BadMove(e)),
        };
        // Pins are in the membership this device can't read yet: judged
        // once it can (docs/adr/0029).
        if self.base_unread {
            self.skipped_for_keys = true;
            return;
        }
        let old = m.old_id();
        if self.admin.has_moved(&old) {
            return self.reject(pos, RejectReason::MovedAlready);
        }
        let Some(key) = self.admin.recovery_key(&old) else {
            return self.reject(pos, RejectReason::UnpinnedMove);
        };
        if let Err(e) = m.verify(&key) {
            return self.reject(pos, RejectReason::BadMove(e));
        }
        let pin = self.admin.recovery_pin(&old).map(<[u8]>::to_vec);
        self.admin.apply_moved(&m);
        self.key_owners.moved(old, m.new_id());
        self.framing.push(Framing::Moved {
            position: pos as u64,
            statement: bytes.to_vec(),
            pin,
        });
    }

    fn process_owners(&mut self, pos: usize, bytes: &[u8]) {
        if self.genesis.is_none() {
            return self.reject(pos, RejectReason::NoGenesis);
        }
        let s = match SignedOwners::from_bytes(bytes).and_then(|s| s.verify().map(|()| s)) {
            Ok(s) => s,
            Err(e) => return self.reject(pos, RejectReason::BadOwners(e)),
        };
        if s.statement.list_id != self.id {
            return self.reject(pos, RejectReason::WrongList);
        }
        if !self.key_owners.contains(&s.signer_id()) {
            return self.reject(pos, RejectReason::UnauthorisedOwners);
        }
        match self
            .key_owners
            .restate(s.statement.version, &s.statement.owners)
        {
            Ok(()) => self.framing.push(Framing::Owners {
                position: pos as u64,
                statement: bytes.to_vec(),
            }),
            Err(expected) => self.reject(
                pos,
                RejectReason::OwnersOutOfOrder {
                    expected,
                    got: s.statement.version,
                },
            ),
        }
    }

    /// Moves candidate keys that match a valid epoch's commitment into the
    /// keyring.
    fn adopt_candidates(&mut self) {
        for epoch in &self.epochs {
            let ann = &epoch.announcement;
            let e = ann.announcement.epoch;
            if self.keyring.as_ref().is_some_and(|k| k.get(e).is_some()) {
                continue;
            }
            if let Some(key) = self.candidates.iter().find(|k| ann.commits_to(&self.id, k)) {
                match &mut self.keyring {
                    Some(ring) => {
                        let _ = ring.insert(key.clone());
                    }
                    None => self.keyring = Some(ListKeyring::from_key(key.clone())),
                }
            }
        }
    }

    /// `hour`: the server received it then (field pinning: the op's clock is
    /// capped at the end of that hour plus a grace period).
    fn process_op(&mut self, pos: usize, blob: &[u8], hour: u32) {
        let latest_ms = crate::log::latest_ms(hour);
        // My own upload: decided now, whatever the outcome.
        let mine = self
            .pending
            .iter()
            .position(|(_, b)| b.as_slice() == blob)
            .map(|i| self.pending.remove(i).0);
        let Some(genesis) = self.genesis else {
            return self.reject(pos, RejectReason::NoGenesis);
        };
        // Who may write what is in the snapshot this device can't read
        // yet (docs/adr/0029): judged once it can.
        if self.base_unread {
            self.skipped_for_keys = true;
            return;
        }
        let epoch = match crypto::sealed_epoch(blob) {
            Ok(e) => e,
            Err(e) => return self.reject(pos, RejectReason::BadEnvelope(e)),
        };
        let Some(current) = self.current_epoch() else {
            return self.reject(pos, RejectReason::UnknownEpoch(epoch));
        };
        if epoch > current {
            // Sealed under a key this log never announced: its author saw
            // another log (docs/adr/0028). Mine (a rotation the relay
            // lost): seal it again.
            if mine.is_none() && !self.own.contains(pos) {
                self.evidence.push((
                    pos,
                    ListProblem::Forked {
                        position: pos as u64,
                        len: pos as u64,
                    },
                    // My log lacks a rotation its author's had.
                    true,
                ));
            }
            self.reseal.extend(mine);
            return self.reject(pos, RejectReason::UnknownEpoch(epoch));
        }
        if epoch < current {
            // Its author hadn't read the rotation. Refused, but the head it
            // carries still says what its author had read (docs/adr/0028):
            // a device shown a branch that never rotated sends its ops and
            // the head it had under the old key.
            if mine.is_none() && !self.own.contains(pos) {
                self.check_stale_head(pos, blob, genesis);
            }
            self.reseal.extend(mine);
            return self.reject(pos, RejectReason::StaleEpoch { epoch, current });
        }
        let Some(keyring) = self.keyring.as_ref().filter(|k| k.get(epoch).is_some()) else {
            self.skipped_for_keys = true;
            return;
        };
        let open = if self.verified.contains(pos) {
            crypto::open_op_verified_before
        } else {
            crypto::open_op
        };
        let opened = match open(
            keyring,
            &self.id,
            OP_CONTEXT,
            blob,
            &self.admin.directory(genesis),
        ) {
            Ok(o) => o,
            Err(e) => {
                // Someone who is no member here (any more): what they had
                // read still counts. A device shown a branch in which it
                // removed the others reads the real log's heads only so.
                if e == CryptoError::UnknownSigner && mine.is_none() && !self.own.contains(pos) {
                    self.check_former_head(pos, blob, epoch, genesis);
                }
                return self.reject(pos, RejectReason::BadEnvelope(e));
            }
        };
        self.verified.insert(pos);
        let (mut op, head) = match Op::decode_with_head(self.id, &opened.payload) {
            Ok(decoded) => decoded,
            Err(e) => return self.reject(pos, RejectReason::Decode(e)),
        };
        // Whoever wrote it had read this head (docs/adr/0028). My own heads
        // are what I saw: nothing to check.
        let was_mine = mine.is_some() || self.own.contains(pos);
        if let Some(head) = head.filter(|_| !was_mine) {
            self.check_head(pos, head);
        }
        if !is_head_op(&op) {
            self.activity = pos + 1;
        }
        // A device that signs as a member is one of theirs, whatever the
        // op is judged to be below.
        if let Author::Member(u) = opened.author {
            let seen = self
                .writers
                .entry(u)
                .or_default()
                .entry(op.hlc.device)
                .or_insert(hour);
            *seen = (*seen).max(hour);
        }
        // An app from before docs/adr/0023 can't decode an op that holds a
        // parent field, and drops it whole.
        #[cfg(feature = "old-reader")]
        if self.old_reader && holds_parent_fields(&op) {
            return self.reject(pos, RejectReason::Decode(DecodeError::Malformed));
        }
        // A clock ahead of the server's can't pin a field beyond this.
        op.hlc.wall_ms = op.hlc.wall_ms.min(latest_ms);
        let creator = genesis.user_id();
        let actor = self.admin.actor(&opened.author, Some(creator));
        if !permitted(actor, &opened.author, &op, &self.admin, creator)
            || !comments_permitted(actor, &opened.author, &op, &self.confirmed)
            || !extensions_permitted(&op, &self.confirmed)
            || !documents_permitted(&op, &self.confirmed)
            || !views_permitted(&op, &self.confirmed)
        {
            return self.reject(pos, RejectReason::NotPermitted);
        }
        self.confirmed.apply(&op);
        self.admin.apply(&op, Some(&opened.author));
        self.max_hlc = Some(self.max_hlc.map_or(op.hlc, |m| m.max(op.hlc)));
        if mine.is_some() {
            self.own.insert(pos);
        }
        self.name_members(&op);
    }

    /// Remembers the members `op` names, with their keys.
    fn name_members(&mut self, op: &Op) {
        let (OpKind::CreateList { fields } | OpKind::UpdateList { fields }) = &op.kind else {
            return;
        };
        for f in fields {
            if let ListField::Member {
                user,
                member: Some(m),
            } = f
            {
                let public = PublicIdentity {
                    sign: m.keys.sign,
                    agree: m.keys.agree,
                };
                if public.user_id() == *user {
                    self.named.insert(*user, public);
                }
            }
        }
    }

    /// The head of an op by a member this log once named and no longer
    /// has (or never had, in this device's reading), checked like any
    /// other where this device holds the key. Nothing else of the op
    /// counts, and it isn't marked verified.
    fn check_former_head(&mut self, pos: usize, blob: &[u8], epoch: u32, genesis: PublicIdentity) {
        let Some(keyring) = self.keyring.as_ref().filter(|k| k.get(epoch).is_some()) else {
            return;
        };
        let mut directory = self.admin.directory(genesis);
        directory.members.insert(genesis.user_id(), genesis);
        for (user, public) in &self.named {
            directory.members.entry(*user).or_insert(*public);
        }
        let Ok(opened) = crypto::open_op(keyring, &self.id, OP_CONTEXT, blob, &directory) else {
            return;
        };
        if let Ok((_, Some(head))) = Op::decode_with_head(self.id, &opened.payload) {
            self.check_head(pos, head);
        }
    }

    /// The head of an op refused for its stale epoch, checked like any
    /// other, where this device holds that epoch's key and the op is signed
    /// by someone it knows. Nothing else of the op counts, and it isn't
    /// marked verified: whether this device can open it depends on the keys
    /// it held when it got there.
    fn check_stale_head(&mut self, pos: usize, blob: &[u8], genesis: PublicIdentity) {
        let Some(keyring) = self.keyring.as_ref() else {
            return;
        };
        let Ok(opened) = crypto::open_op(
            keyring,
            &self.id,
            OP_CONTEXT,
            blob,
            &self.admin.directory(genesis),
        ) else {
            return;
        };
        if let Ok((_, Some(head))) = Op::decode_with_head(self.id, &opened.payload) {
            self.check_head(pos, head);
        }
    }

    /// An op at `pos` says its author had read `head`. Evidence of a fork
    /// if this device's chain disagrees, or if they had read entries that
    /// are no longer before the op (docs/adr/0028).
    fn check_head(&mut self, pos: usize, head: LogHead) {
        if head.len == 0 {
            return;
        }
        let ahead = head.len > pos as u64;
        let differs = !ahead && self.head_at(head.len).is_some_and(|h| h != head);
        if ahead || differs {
            self.evidence.push((
                pos,
                ListProblem::Forked {
                    position: pos as u64,
                    len: head.len,
                },
                differs,
            ));
        }
    }

    /// Drops the log from `to` on and judges the rest again (docs/adr/0028):
    /// the relay serves something else there. My ops from the dropped
    /// part go back to pending, as the bytes I uploaded, and go up again if
    /// the log doesn't bring them back (`Workspace::settle_lost`). My key
    /// entries in flight are forgotten; key upkeep works them out again.
    /// Returns the head I had.
    pub(crate) fn rewind(&mut self, to: usize, me: Option<UserId>) -> LogHead {
        let had = self.head();
        // Before where the log starts (a checkpoint stands in for it,
        // docs/adr/0029): nothing is held to go back to, so the list is
        // read again from the start (or the relay's base, which a fetch from
        // the start then says).
        if to < self.start {
            self.restart_at(0);
            return had;
        }
        let to = to.min(self.cursor());
        // Back to nothing, in a list I created: like one just created, it
        // keeps its key, and its genesis goes up again if the relay lost it
        // (`Workspace::settle_lost`).
        let my_genesis = self
            .log
            .first()
            .filter(|_| {
                to == 0
                    && self.start == 0
                    && me.is_some()
                    && self.genesis.map(|g| g.user_id()) == me
            })
            .map(|r| r.entry.clone());
        let old_ring = self.keyring.clone();
        let mut mine = Vec::new();
        if let (Some(genesis), Some(ring)) = (self.genesis, self.keyring.as_ref()) {
            let directory = self.admin.directory(genesis);
            for pos in (to..self.cursor()).filter(|p| self.own.contains(*p)) {
                let LogEntry::Op(blob) = &self.log[pos - self.start].entry else {
                    continue;
                };
                let op =
                    crypto::open_op_verified_before(ring, &self.id, OP_CONTEXT, blob, &directory)
                        .ok()
                        .and_then(|o| Op::decode(self.id, &o.payload).ok());
                if let Some(op) = op {
                    mine.push((op, blob.clone()));
                }
            }
        }
        self.log.truncate(to - self.start);
        self.chain.truncate(to - self.start);
        self.odd.retain(|p, _| *p < to);
        self.verified.truncate(to);
        self.own.truncate(to);
        self.noticed.retain(|p| *p < to);
        self.in_flight.clear();
        self.keys_to_candidates();
        self.replay();
        self.max_hlc = None;
        if let Some(genesis) = my_genesis {
            self.keyring = old_ring;
            self.in_flight.push(genesis);
        }
        for (op, blob) in mine {
            if !self.pending.iter().any(|(_, b)| *b == blob) {
                self.pending.push((op, blob));
            }
        }
        self.rewound = true;
        had
    }

    /// The keys held become candidates again: only those whose epoch is
    /// still in the log count once it is judged again.
    fn keys_to_candidates(&mut self) {
        if let Some(ring) = self.keyring.take() {
            for key in ring.keys() {
                let known = self
                    .candidates
                    .iter()
                    .any(|k| k.epoch() == key.epoch() && k.expose_bytes() == key.expose_bytes());
                if !known {
                    self.candidates.push(key.clone());
                }
            }
        }
    }

    // ---- checkpoints and snapshots (docs/adr/0029) ----

    /// A snapshot entry. The one the log starts at stands in for
    /// everything before it; any other only repeats what this device
    /// judged itself, and is checked against that.
    fn process_snapshot(&mut self, pos: usize, bytes: &[u8]) {
        let s = match Snapshot::parse(self.id, pos as u64, bytes) {
            Ok(s) => s,
            Err(why) => return self.reject(pos, RejectReason::BadSnapshot(why)),
        };
        if pos == self.start && pos > 0 && self.checkpoint.is_none() {
            return self.bootstrap(pos, s);
        }
        if self.genesis.is_none() {
            return self.reject(pos, RejectReason::NoGenesis);
        }
        if !self.key_owners.contains(&s.head.signer_id()) {
            return self.reject(pos, RejectReason::UnauthorisedSnapshot);
        }
        if s.body.framing != self.framing {
            return self.reject(pos, RejectReason::BadSnapshot("key history differs"));
        }
        if s.head.head.chain != self.chain_before(pos) {
            // Its writer had read another log up to here (docs/adr/0028).
            self.evidence.push((
                pos,
                ListProblem::Forked {
                    position: pos as u64,
                    len: pos as u64,
                },
                true,
            ));
            return self.reject(pos, RejectReason::BadSnapshot("log differs"));
        }
        self.count_snapshot_wraps(&s.body);
        self.since = (0, 0);
    }

    /// A snapshot's wraps went out like any other: a classic one leaves its
    /// key open to a recording, so the key is replaced once everyone reads
    /// hybrid wraps (docs/adr/0030). Snapshots wrapped classic always until
    /// 2026-12; new ones never wrap a key classic that isn't already.
    fn count_snapshot_wraps(&mut self, body: &SnapshotBody) {
        let classic = body.member_wraps.iter().any(|(_, w)| is_classic(w))
            || body.link_wraps.iter().any(|(_, w)| is_classic(w));
        if let Some(e) = usize::try_from(body.epoch)
            .ok()
            .and_then(|i| self.epochs.get_mut(i))
        {
            e.classic |= classic;
        }
    }

    /// Starts judging the log at the snapshot `s` at `pos`: its key
    /// history is judged again from the genesis the invitation names, so
    /// its writer is known to be a key owner; its state is read if this
    /// device holds the key, and otherwise once it does.
    fn bootstrap(&mut self, pos: usize, mut s: Snapshot) {
        let judged =
            match judge_framing(self.id, self.expected_creator, &s.body.framing, pos as u64) {
                Ok(j) => j,
                Err(why) => return self.reject(pos, RejectReason::BadSnapshot(why)),
            };
        if !judged.key_owners.contains(&s.head.signer_id()) {
            return self.reject(pos, RejectReason::UnauthorisedSnapshot);
        }
        if s.body.epoch as usize + 1 != judged.announcements.len() {
            return self.reject(pos, RejectReason::BadSnapshot("not the current key"));
        }
        self.genesis = Some(judged.genesis);
        self.key_owners = judged.key_owners;
        self.epochs = judged
            .announcements
            .into_iter()
            .map(|ann| Epoch {
                users: ann.announcement.recipients.iter().copied().collect(),
                links: ann.announcement.links.iter().copied().collect(),
                announcement: ann,
                // Until the state says otherwise: the wraps are gone.
                classic: true,
            })
            .collect();
        self.framing = std::mem::take(&mut s.body.framing);
        // The chain carries on from what the snapshot says it was
        // (docs/adr/0028).
        self.seed_chain(LogHead::seeded(pos as u64, s.head.head.chain));
        self.since = (0, 0);
        self.adopt_candidates();
        let state = self
            .keyring
            .as_ref()
            .filter(|k| k.get(s.body.epoch).is_some())
            .and_then(|k| crypto::open(k, &self.id, SNAPSHOT_CONTEXT, &s.body.sealed).ok())
            .and_then(|plain| decode_state(&plain).ok());
        match state {
            Some(state) => self.apply_state(state),
            None => {
                self.base_unread = true;
                self.skipped_for_keys = true;
            }
        }
        self.count_snapshot_wraps(&s.body);
    }

    /// Takes up a judged state: keys, who holds each epoch, membership and
    /// the replica.
    fn apply_state(&mut self, mut state: StateWire) {
        for (epoch, bytes) in &state.keys {
            let key = ListKey::from_bytes(*epoch, *bytes);
            let known = self
                .candidates
                .iter()
                .any(|k| k.epoch() == key.epoch() && k.expose_bytes() == key.expose_bytes());
            if !known {
                self.candidates.push(key);
            }
        }
        self.adopt_candidates();
        if state.epoch_users.len() == self.epochs.len()
            && state.epoch_links.len() == self.epochs.len()
        {
            let users = std::mem::take(&mut state.epoch_users);
            let links = std::mem::take(&mut state.epoch_links);
            for ((e, u), l) in self.epochs.iter_mut().zip(users).zip(links) {
                e.users = u.into_iter().collect();
                e.links = l.into_iter().collect();
            }
        }
        if state.epoch_classic.len() == self.epochs.len() {
            for (e, c) in self.epochs.iter_mut().zip(&state.epoch_classic) {
                e.classic = *c;
            }
        }
        for (user, devices) in std::mem::take(&mut state.writers) {
            let seen = self.writers.entry(user).or_default();
            for (device, hour) in devices {
                let h = seen.entry(device).or_insert(hour);
                *h = (*h).max(hour);
            }
        }
        self.admin = Admin::from_wire(std::mem::take(&mut state.admin));
        let mut replica = Replica::new();
        for bytes in &state.ops {
            let Ok(op) = Op::decode(self.id, bytes) else {
                // A newer app's field: this device's view lacks it.
                self.incomplete = true;
                continue;
            };
            #[cfg(feature = "old-reader")]
            if self.old_reader && holds_parent_fields(&op) {
                self.incomplete = true;
                continue;
            }
            self.max_hlc = Some(self.max_hlc.map_or(op.hlc, |m| m.max(op.hlc)));
            replica.apply(&op);
        }
        // What the list holds isn't in the wire's admin: its create op
        // said it, and the judged state keeps it (docs/adr/0047).
        self.admin.kind = replica.list_kind(self.id);
        self.confirmed = replica;
    }

    /// The judged state, as a snapshot seals it and a checkpoint keeps it.
    fn state_wire(&self) -> StateWire {
        StateWire {
            keys: self
                .keyring
                .as_ref()
                .map(|r| r.keys().map(|k| (k.epoch(), *k.expose_bytes())).collect())
                .unwrap_or_default(),
            epoch_users: self
                .epochs
                .iter()
                .map(|e| e.users.iter().copied().collect())
                .collect(),
            epoch_links: self
                .epochs
                .iter()
                .map(|e| e.links.iter().copied().collect())
                .collect(),
            epoch_classic: self.epochs.iter().map(|e| e.classic).collect(),
            writers: self
                .writers
                .iter()
                .map(|(u, d)| (*u, d.iter().map(|(d, h)| (*d, *h)).collect()))
                .collect(),
            admin: self.admin.to_wire(),
            ops: {
                let version = self.state_version();
                self.confirmed
                    .to_ops()
                    .iter()
                    .map(|op| op.encode_as(version, None))
                    .collect()
            },
        }
    }

    /// Takes up a checkpoint this device made (`replay`).
    fn load_checkpoint(&mut self, bytes: &[u8]) {
        let Ok((head, state)) = decode_checkpoint(bytes) else {
            return self.reject(self.start, RejectReason::NoBase);
        };
        let judged =
            match judge_framing(self.id, self.expected_creator, &head.framing, head.position) {
                Ok(j) => j,
                Err(why) => return self.reject(self.start, RejectReason::BadSnapshot(why)),
            };
        self.genesis = Some(judged.genesis);
        self.key_owners = judged.key_owners;
        self.epochs = judged
            .announcements
            .into_iter()
            .map(|ann| Epoch {
                users: ann.announcement.recipients.iter().copied().collect(),
                links: ann.announcement.links.iter().copied().collect(),
                announcement: ann,
                // Until the state says otherwise: the wraps are gone.
                classic: true,
            })
            .collect();
        self.framing = head.framing;
        self.seed_chain(LogHead::seeded(self.start as u64, head.chain));
        self.since = head.since;
        self.apply_state(state);
    }

    /// Whether this device should make a checkpoint now: `every` entries
    /// came since the log's start, and it judged all of them.
    pub(crate) fn checkpoint_due(&self, policy: &CompactionPolicy) -> bool {
        policy.checkpoint_every > 0
            && self.log.len() >= policy.checkpoint_every
            && self.fully_readable()
            && !self.incomplete
    }

    /// Makes a checkpoint at the cursor and lets go of the log before it.
    pub(crate) fn take_checkpoint(&mut self) {
        let position = self.cursor();
        let chain = self.chain_before(position);
        let head = CheckpointHead {
            position: position as u64,
            chain,
            framing: self.framing.clone(),
            since: self.since,
        };
        let bytes = encode_checkpoint(&head, &self.state_wire());
        self.checkpoint = Some(Zeroizing::new(bytes));
        self.log.clear();
        self.chain.clear();
        self.start = position;
        self.base = LogHead::seeded(position as u64, chain);
        self.odd.retain(|p, _| *p >= position);
        self.rejections.retain(|r| r.position >= position);
    }

    /// Whether `me` should write a snapshot now: a key owner who judged
    /// everything, with no key upkeep due or in flight, and the log grew
    /// enough since the latest one.
    pub(crate) fn snapshot_due(&self, me: &Identity, policy: &CompactionPolicy) -> bool {
        (self.since.0 >= policy.snapshot_entries || self.since.1 >= policy.snapshot_bytes)
            && self.cursor() >= self.snapshot_hold
            && self.key_owners.contains(&me.user_id())
            && self.admin.created
            && self.fully_readable()
            && !self.incomplete
            && self.in_flight.is_empty()
            && self.key_actions(me).is_empty()
            // What `0x01` can't carry waits until everyone reads `0x02`
            // (docs/adr/0046).
            && self.state_version() <= self.ops_version()
    }

    /// A snapshot of everything up to the cursor, signed by `me`, to
    /// append at the cursor.
    pub(crate) fn snapshot_entry(&mut self, me: &Identity) -> Result<LogEntry, CryptoError> {
        self.snapshot_entry_wrapped(me, false)
    }

    /// A snapshot as apps wrote them before 2026-12: every wrap classic
    /// (the simulator's old writers).
    #[cfg(feature = "forge")]
    pub(crate) fn classic_snapshot_entry(
        &mut self,
        me: &Identity,
    ) -> Result<LogEntry, CryptoError> {
        self.snapshot_entry_wrapped(me, true)
    }

    fn snapshot_entry_wrapped(
        &mut self,
        me: &Identity,
        classic_only: bool,
    ) -> Result<LogEntry, CryptoError> {
        let position = self.cursor();
        let chain = self.chain_before(position);
        let current = self
            .epochs
            .last()
            .ok_or(CryptoError::Malformed("no key epoch"))?;
        let epoch = current.announcement.announcement.epoch;
        let key = self
            .keyring
            .as_ref()
            .and_then(|r| r.get(epoch))
            .ok_or(CryptoError::Malformed("no current key"))?;
        // Whoever holds the current key: key upkeep is done, so they are
        // exactly the members and live links. Each member's wrap is the
        // one a grant would get: hybrid where they published an ML-KEM key
        // here (docs/adr/0030).
        let mut member_wraps = Vec::new();
        for u in &current.users {
            let Some(m) = self.admin.members.get(u) else {
                continue;
            };
            let public = PublicIdentity {
                sign: m.keys.sign,
                agree: m.keys.agree,
            };
            let wrap = if classic_only {
                crypto::wrap_list_key_for_member(key, &self.id, &public)?
            } else {
                self.admin.recipient(public).wrap(key, &self.id)?
            };
            // Snapshot wraps don't make an epoch classic, so a key that
            // went out in hybrid wraps only never goes out in a classic
            // one here: no snapshot until key upkeep has caught up.
            if is_classic(&wrap) && !current.classic && !classic_only {
                return Err(CryptoError::Malformed("a classic wrap of a hybrid key"));
            }
            member_wraps.push((*u, wrap));
        }
        let mut link_wraps = Vec::new();
        for l in &current.links {
            let Some(link) = self.admin.links.get(l) else {
                continue;
            };
            let public = LinkPublic {
                auth: LinkAuthPublic(link.auth_key),
                agree: link.agree_key,
            };
            // Links only read classic wraps; a link holding the key has
            // already made the epoch classic through its grant.
            if !current.classic && !classic_only {
                return Err(CryptoError::Malformed("a classic wrap of a hybrid key"));
            }
            link_wraps.push((
                *l,
                crypto::wrap_list_key_for_link_public(&public, l, key, &self.id)?,
            ));
        }
        let sealed = crypto::seal(
            key,
            &self.id,
            SNAPSHOT_CONTEXT,
            &encode_state(&self.state_wire()),
        )?;
        let body = postcard::to_allocvec(&SnapshotBody {
            framing: self.framing.clone(),
            epoch,
            member_wraps,
            link_wraps,
            sealed,
        })
        .expect("snapshots always serialize");
        let head = crypto::sign_snapshot(me, &self.id, position as u64, chain, body_hash(&body));
        Ok(LogEntry::Snapshot(snapshot_bytes(&head, &body)))
    }

    /// The relay refused this device's snapshot: none again until the log
    /// grew by `more` entries.
    pub(crate) fn hold_snapshots(&mut self, more: usize) {
        self.snapshot_hold = self.cursor().saturating_add(more);
    }

    /// The relay no longer has the log before `base` (docs/adr/0029):
    /// start again there, at its snapshot. What was judged goes; the keys
    /// stay. Key entries of mine not seen yet may be among what's gone:
    /// key upkeep decides again from the snapshot.
    pub(crate) fn restart_at(&mut self, base: usize) {
        // Kept as candidates: a key held for an epoch only a fork showed
        // must not stand in for that epoch's real key (docs/adr/0028).
        self.keys_to_candidates();
        self.start = base;
        self.log.clear();
        self.checkpoint = None;
        // Until the snapshot there says what the chain was.
        self.chain.clear();
        self.base = if base == 0 {
            LogHead::start(&self.id)
        } else {
            LogHead::seeded(base as u64, [0; 32])
        };
        self.odd.clear();
        // What comes from here on is read afresh: nothing of it counts as
        // checked or reported before.
        self.verified.truncate(base);
        self.own.truncate(base);
        self.noticed.retain(|p| *p < base);
        self.in_flight.clear();
        self.snapshot_hold = 0;
        self.forget_judgement();
    }

    // ---- key maintenance (owners) ----

    /// What key work an owner should do: rotate if anyone with access to the
    /// current epoch is no longer a member or live link; otherwise give the
    /// full history to members and links missing any epoch.
    pub(crate) fn key_actions(&self, me: &Identity) -> Vec<KeyAction> {
        let (Some(current), Some(ring)) = (self.epochs.last(), self.keyring.as_ref()) else {
            return vec![];
        };
        if !self.in_flight.is_empty()
            || !self.admin.created
            || !self.key_owners.contains(&me.user_id())
            || !self.fully_readable()
            || ring.get(current.announcement.announcement.epoch).is_none()
        {
            return vec![];
        }
        let public = |m: &Member| PublicIdentity {
            sign: m.keys.sign,
            agree: m.keys.agree,
        };
        let link_public = |l: &ShareLink| LinkPublic {
            auth: LinkAuthPublic(l.auth_key),
            agree: l.agree_key,
        };
        let members: Vec<&Member> = self.admin.members.values().collect();
        let live: Vec<&ShareLink> = self.admin.live_links().collect();

        let stale_user = current
            .users
            .iter()
            .any(|u| !self.admin.members.contains_key(u));
        let stale_link = current.links.iter().any(|l| !self.admin.is_live(l));
        let recipients = || {
            members
                .iter()
                .map(|m| self.admin.recipient(public(m)))
                .collect()
        };
        if stale_user || stale_link {
            let reason = if stale_user {
                KeyChangeReason::MemberRemoved
            } else {
                KeyChangeReason::LinkRevoked
            };
            return vec![KeyAction::Rotate {
                reason,
                members: recipients(),
                links: live.iter().map(|l| (l.id, link_public(l))).collect(),
            }];
        }
        // Hybrid wraps (docs/adr/0030): once every member has published an
        // ML-KEM key, and no live link needs a classic wrap, a key that
        // ever went out in a classic wrap is replaced by one that goes out
        // in hybrid wraps only. A new key, because the old one can already
        // be in a recording. Each member's key arrives once, so this
        // happens about once per list.
        let all_hybrid = members
            .iter()
            .all(|m| self.admin.kem_key(&m.user).is_some());
        if current.classic && all_hybrid && live.is_empty() {
            return vec![KeyAction::Rotate {
                reason: KeyChangeReason::Scheduled,
                members: recipients(),
                links: Vec::new(),
            }];
        }
        // Everyone with access needs *every* epoch: someone added while a
        // rotation was in flight gets the new key from the rotation but
        // not the history.
        let mut actions: Vec<KeyAction> = members
            .iter()
            .filter(|m| self.epochs.iter().any(|e| !e.users.contains(&m.user)))
            .map(|m| KeyAction::GrantMember(self.admin.recipient(public(m))))
            .collect();
        actions.extend(
            live.iter()
                .filter(|l| self.epochs.iter().any(|e| !e.links.contains(&l.id)))
                .map(|l| KeyAction::GrantLink(l.id, link_public(l))),
        );
        // The relay learns roles only from key owners' statements.
        let owners: BTreeSet<UserId> = members
            .iter()
            .filter(|m| m.role == Role::Owner)
            .map(|m| m.user)
            .collect();
        if !owners.is_empty() && owners != self.key_owners.owners {
            actions.push(KeyAction::SetOwners {
                version: self.key_owners.version.wrapping_add(1),
                owners: owners.into_iter().collect(),
            });
        }
        actions
    }
}

/// Whether an older app would fail to decode `op` (docs/adr/0023).
#[cfg(feature = "old-reader")]
fn holds_parent_fields(op: &Op) -> bool {
    use crate::op::TaskField;
    let fields = match &op.kind {
        OpKind::CreateTask { fields, .. } | OpKind::UpdateTask { fields, .. } => fields,
        // Newer than the parent field too (docs/adr/0043).
        OpKind::CreateList { fields } | OpKind::UpdateList { fields } => {
            return fields
                .iter()
                .any(|f| matches!(f, ListField::TodayPlace { .. }));
        }
        // Newer still (docs/adr/0047).
        OpKind::CreateDocument { .. } | OpKind::UpdateDocument { .. } | OpKind::Record { .. } => {
            return true;
        }
    };
    // Newer fields than those: such an app can't decode them either.
    fields.iter().any(|f| {
        matches!(
            f,
            TaskField::Parent(_)
                | TaskField::DeletedWith(_)
                | TaskField::Attachment { .. }
                | TaskField::Tag { .. }
                | TaskField::Flagged(_)
                | TaskField::Comment { .. }
        )
    })
}

/// Who may sign ops in a list, as of a point in its log.
struct Directory {
    members: BTreeMap<UserId, PublicIdentity>,
    links: BTreeMap<ShareLinkId, LinkAuthPublic>,
}

impl SignerDirectory for Directory {
    fn member(&self, user: &UserId) -> Option<PublicIdentity> {
        self.members.get(user).copied()
    }
    fn link(&self, link: &ShareLinkId) -> Option<LinkAuthPublic> {
        self.links.get(link).copied()
    }
}

/// The permission rules (docs/adr/0007):
///
/// | change | who |
/// |---|---|
/// | create the list | the genesis signer, once, naming themselves owner |
/// | tasks (create, edit, complete, delete), comments | owners, editors, guests on a live link |
/// | list name, position, archived, icon, color | owners, editors |
/// | extension fields, list fields this app doesn't know | owners, editors |
/// | my own profile, ML-KEM key, recovery pin, ops version | any member, for themselves only |
/// | leave the list | any member |
/// | members, share links, deleting the list | owners |
/// | documents, records of a kind this app doesn't know | owners, editors |
/// | a recovery helper's part (docs/adr/0053) | owners, their own part |
/// | "I sent my part" (docs/adr/0053) | any member, for themselves only |
///
/// A viewer (docs/adr/0053) is a member who may only leave and write
/// their own profile and keys, and in a recovery helper's list that they
/// sent their part: every other change of theirs is refused.
///
/// Tasks go in lists of tasks only, documents in vaults only, and a vault
/// has no share links (docs/adr/0047). A recovery helper's list holds its
/// part and who sent it, and no tasks, documents, records or share links
/// (docs/adr/0053). What a list holds is said in its create op, and never
/// again.
///
/// A list must always keep at least one owner. Member and link records
/// must carry valid public keys; an existing link's keys and creator can't
/// change, and a revoked link stays revoked.
pub(crate) fn permitted(
    actor: Option<Actor>,
    author: &Author,
    op: &Op,
    admin: &Admin,
    creator: UserId,
) -> bool {
    let Some(actor) = actor else { return false };
    match &op.kind {
        OpKind::CreateList { fields } => {
            !admin.created
                && *author == Author::Member(creator)
                && fields.iter().any(|f| {
                    matches!(f, ListField::Member { user, member: Some(m) } if *user == creator && m.role == Role::Owner)
                })
                && fields.iter().all(|f| {
                    matches!(f, ListField::Kind(_)) || field_allowed(Actor::Owner, author, admin, f)
                })
                && keeps_an_owner(admin, fields)
        }
        OpKind::UpdateList { fields } => {
            admin.created && fields.iter().all(|f| field_allowed(actor, author, admin, f)) && keeps_an_owner(admin, fields)
        }
        OpKind::CreateTask { .. } | OpKind::UpdateTask { .. } => {
            admin.created
                && actor.edits_tasks()
                && admin.kind != ListKind::Vault.number()
                && admin.kind != ListKind::Helper.number()
        }
        OpKind::CreateDocument { .. } | OpKind::UpdateDocument { .. } => {
            admin.created && actor.edits() && admin.kind == ListKind::Vault.number()
        }
        OpKind::Record { .. } => {
            admin.created && actor.edits() && admin.kind != ListKind::Helper.number()
        }
    }
}

fn field_allowed(actor: Actor, author: &Author, admin: &Admin, field: &ListField) -> bool {
    match field {
        ListField::Name(_) | ListField::SortKey(_) | ListField::Archived(_) => actor.edits(),
        ListField::Icon(icon) => actor.edits() && ListAppearance::is_valid_id(icon),
        ListField::Color(color) => {
            actor.edits() && color.as_deref().is_none_or(ListAppearance::is_valid_id)
        }
        ListField::Deleted(_) => actor == Actor::Owner,
        // Extension fields and fields this app doesn't know: whoever may
        // rename the list (docs/adr/0046).
        ListField::Extension { .. } | ListField::Unknown { .. } => actor.edits(),
        // Each member says what their own devices read (docs/adr/0046).
        ListField::OpsVersion { user, .. } => actor.is_member() && *author == Author::Member(*user),
        // The personal list's own fields (docs/adr/0017).
        ListField::Personal(_)
        | ListField::Followed { .. }
        | ListField::Layout(_)
        | ListField::MyProfile(_)
        | ListField::ContactLink { .. }
        | ListField::Declined { .. }
        | ListField::DeviceWraps { .. }
        | ListField::AllDayReminderTime(_)
        | ListField::Person { .. }
        | ListField::Forgotten { .. }
        | ListField::TodayPlace { .. }
        | ListField::View { .. }
        | ListField::DeviceOps { .. } => actor == Actor::Owner,
        // Each member publishes their own ML-KEM key, and nobody else's
        // (docs/adr/0030).
        ListField::KemKey(bytes) => {
            actor.is_member()
                && SignedKemKey::from_bytes(bytes)
                    .is_ok_and(|s| *author == Author::Member(s.user_id()) && s.verify().is_ok())
        }
        // Each member pins their own recovery key, and nobody else's.
        ListField::RecoveryPin(bytes) => {
            actor.is_member()
                && crypto::RecoveryPin::from_bytes(bytes)
                    .is_ok_and(|p| *author == Author::Member(p.user_id()) && p.verify().is_ok())
        }
        // Each member writes their own profile, and nobody else's.
        ListField::Profile { user, profile } => {
            actor.is_member()
                && *author == Author::Member(*user)
                && profile.as_ref().is_none_or(Profile::is_valid)
        }
        // An identity that moved away (docs/adr/0025) is never added back:
        // a device that hadn't seen the move yet may still name it.
        ListField::Member {
            user,
            member: Some(_),
        } if admin.has_moved(user) => false,
        ListField::Member { user, member } => {
            let leaving = member.is_none() && *author == Author::Member(*user);
            (actor == Actor::Owner || (leaving && actor.is_member()))
                && member.as_ref().is_none_or(|m| {
                    let public = PublicIdentity {
                        sign: m.keys.sign,
                        agree: m.keys.agree,
                    };
                    m.user == *user && public.user_id() == *user && public.validate().is_ok()
                })
        }
        // Said in the create op only (`permitted`).
        ListField::Kind(_) => false,
        // A recovery helper's list (docs/adr/0053): an owner writes the
        // part, their own, and it must read; each member, a viewer too,
        // says when they sent it, for themselves.
        ListField::HelperPart(bytes) => {
            actor == Actor::Owner
                && admin.kind == ListKind::Helper.number()
                && crypto::HelperPart::from_bytes(bytes)
                    .is_ok_and(|p| *author == Author::Member(p.owner()))
        }
        ListField::HelpSent { user, .. } => {
            actor.is_member()
                && admin.kind == ListKind::Helper.number()
                && *author == Author::Member(*user)
        }
        ListField::ShareLink { id, link } => {
            actor == Actor::Owner
                && admin.kind != ListKind::Vault.number()
                && admin.kind != ListKind::Helper.number()
                && link.as_ref().is_none_or(|l| {
                    let keys_ok = LinkPublic {
                        auth: LinkAuthPublic(l.auth_key),
                        agree: l.agree_key,
                    }
                    .validate()
                    .is_ok();
                    let consistent = match admin.links.get(id) {
                        // Only the label and (one way) the revoked flag change.
                        Some(old) => {
                            old.created_by == l.created_by
                                && old.auth_key == l.auth_key
                                && old.agree_key == l.agree_key
                                && (!old.revoked || l.revoked)
                        }
                        // A new link is created by its author.
                        None => *author == Author::Member(l.created_by),
                    };
                    l.id == *id && keys_ok && consistent
                })
        }
    }
}

/// Whether applying `fields` (in order) leaves the list with an owner.
fn keeps_an_owner(admin: &Admin, fields: &[ListField]) -> bool {
    if !fields.iter().any(|f| matches!(f, ListField::Member { .. })) {
        return true;
    }
    let mut roles: BTreeMap<UserId, Role> =
        admin.members.iter().map(|(u, m)| (*u, m.role)).collect();
    for f in fields {
        if let ListField::Member { user, member } = f {
            match member {
                Some(m) => roles.insert(*user, m.role),
                None => roles.remove(user),
            };
        }
    }
    roles.values().any(|r| *r == Role::Owner)
}
