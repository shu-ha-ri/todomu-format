//! Checkpoints and snapshots: judging a list's log from part-way through
//! (docs/adr/0029).
//!
//! * A **checkpoint** is this device's own record of a list's judged state
//!   at a log position. It is stored sealed beside the log, and the log
//!   records before it are dropped: a launch replays only what came after.
//! * A **snapshot** is a log entry a key owner's device writes: the same
//!   state, sealed under the list's current key, with the key history in
//!   the clear and the current key wrapped for everyone who holds it. The
//!   relay may then drop every entry before it; a device that is behind
//!   starts from it.
//!
//! Both carry the **key history** ([`Framing`]): every accepted key epoch,
//! owner statement and move, with its log position. A device that starts
//! from a snapshot judges that history again from the list's genesis
//! (signed by the creator its invitation names), so it knows the
//! snapshot's writer was a key owner without trusting the relay.

use crate::list_state::KeyOwners;
use crate::log::{LogEntry, Received};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use todomu_crypto as crypto;
use todomu_crypto::{KeyChangeReason, PublicIdentity, SignedKeyAnnouncement, SignedOwners};
use todomu_model::{Hlc, ListId, Member, ShareLink, ShareLinkId, UserId};
use zeroize::Zeroize;

/// Associated data for a snapshot's sealed state (crypto §3's `context`).
pub const SNAPSHOT_CONTEXT: &[u8] = b"todomu/v1/list-snapshot";

/// Version byte of a checkpoint and of a snapshot's sealed state. The
/// bodies are postcard; fields added later go in a further struct after
/// the existing ones, which readers that predate it ignore.
pub const CHECKPOINT_V1: u8 = 0x01;

/// When a device compacts (docs/adr/0029). The defaults suit real lists;
/// tests and the simulator use small numbers so it happens often.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactionPolicy {
    /// A checkpoint once this many entries came after the last one (or
    /// the start of the log). 0: never.
    pub checkpoint_every: usize,
    /// A key owner's device writes a snapshot once the log grew by this
    /// many entries since the latest snapshot (or the genesis)…
    pub snapshot_entries: u64,
    /// …or by this many bytes, as the relay stores them.
    pub snapshot_bytes: u64,
}

impl CompactionPolicy {
    /// Never compact (what devices did before docs/adr/0029).
    pub const OFF: Self = Self {
        checkpoint_every: 0,
        snapshot_entries: u64::MAX,
        snapshot_bytes: u64::MAX,
    };
}

impl Default for CompactionPolicy {
    fn default() -> Self {
        Self {
            // About 25 ms of replay on a Mac (docs/adr/0010).
            checkpoint_every: 5_000,
            // A quarter of the relay's caps (250,000 entries, 64 MiB): the
            // relay compacts at half, so a snapshot is always there first.
            snapshot_entries: 50_000,
            snapshot_bytes: 16 << 20,
        }
    }
}

/// One accepted entry of a list's key history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Framing {
    /// A key epoch's signed announcement (the genesis first).
    Epoch {
        position: u64,
        announcement: Vec<u8>,
    },
    /// A signed owner statement.
    Owners { position: u64, statement: Vec<u8> },
    /// A move, with the signed recovery pin it was checked against (`None`
    /// if an earlier move in this history pinned the old identity's key).
    Moved {
        position: u64,
        statement: Vec<u8>,
        pin: Option<Vec<u8>>,
    },
}

impl Framing {
    fn position(&self) -> u64 {
        match self {
            Framing::Epoch { position, .. }
            | Framing::Owners { position, .. }
            | Framing::Moved { position, .. } => *position,
        }
    }
}

/// What judging the key history gives: everything a device needs to judge
/// key entries after it.
#[derive(Debug)]
pub(crate) struct Judged {
    pub(crate) genesis: PublicIdentity,
    pub(crate) key_owners: KeyOwners,
    pub(crate) announcements: Vec<SignedKeyAnnouncement>,
}

/// Judges a key history again, by the rules a device applies to the log
/// (docs/adr/0007, 0012, 0025), from a genesis signed by
/// `expected_creator` (if known). Every item must have been accepted, and
/// sit before `before`.
pub(crate) fn judge_framing(
    list: ListId,
    expected_creator: Option<UserId>,
    items: &[Framing],
    before: u64,
) -> Result<Judged, &'static str> {
    let mut genesis: Option<PublicIdentity> = None;
    let mut owners = KeyOwners::default();
    let mut announcements: Vec<SignedKeyAnnouncement> = Vec::new();
    let mut recovery: BTreeMap<UserId, [u8; 32]> = BTreeMap::new();
    let mut moved: BTreeSet<UserId> = BTreeSet::new();
    let mut last: Option<u64> = None;
    for item in items {
        let pos = item.position();
        if last.is_some_and(|l| pos <= l) || pos >= before {
            return Err("key history out of order");
        }
        last = Some(pos);
        if genesis.is_none() && !matches!(item, Framing::Epoch { .. }) {
            return Err("key history without a genesis");
        }
        match item {
            Framing::Epoch { announcement, .. } => {
                let ann = SignedKeyAnnouncement::from_bytes(announcement)
                    .and_then(|a| a.verify().map(|()| a))
                    .map_err(|_| "bad announcement")?;
                let a = &ann.announcement;
                if a.list_id != list {
                    return Err("announcement of another list");
                }
                let signer = a.signer.user_id();
                match genesis {
                    None => {
                        if pos != 0
                            || a.epoch != 0
                            || a.reason != KeyChangeReason::ListCreated
                            || expected_creator.is_some_and(|c| c != signer)
                        {
                            return Err("bad genesis");
                        }
                        genesis = Some(a.signer);
                        owners = KeyOwners::genesis(signer);
                    }
                    Some(_) => {
                        if a.epoch as usize != announcements.len() || !owners.contains(&signer) {
                            return Err("announcement not allowed");
                        }
                        owners.rotated(signer, &a.recipients);
                    }
                }
                announcements.push(ann);
            }
            Framing::Owners { statement, .. } => {
                let s = SignedOwners::from_bytes(statement)
                    .and_then(|s| s.verify().map(|()| s))
                    .map_err(|_| "bad owner statement")?;
                if s.statement.list_id != list || !owners.contains(&s.signer_id()) {
                    return Err("owner statement not allowed");
                }
                owners
                    .restate(s.statement.version, &s.statement.owners)
                    .map_err(|_| "owner statement out of order")?;
            }
            Framing::Moved { statement, pin, .. } => {
                let m = crypto::Moved::from_bytes(statement).map_err(|_| "bad move")?;
                let old = m.old_id();
                if moved.contains(&old) {
                    return Err("moved twice");
                }
                let key = match pin {
                    Some(pin) => {
                        let p = crypto::RecoveryPin::from_bytes(pin).map_err(|_| "bad pin")?;
                        p.verify().map_err(|_| "bad pin")?;
                        if p.user_id() != old {
                            return Err("pin of another identity");
                        }
                        p.recovery
                    }
                    None => *recovery.get(&old).ok_or("move without its pin")?,
                };
                m.verify(&key).map_err(|_| "bad move")?;
                owners.moved(old, m.new_id());
                recovery.entry(m.new_id()).or_insert(m.new_recovery);
                moved.insert(old);
            }
        }
    }
    Ok(Judged {
        genesis: genesis.ok_or("key history without a genesis")?,
        key_owners: owners,
        announcements,
    })
}

/// Membership and links as resolved in log order (`Admin`), on the wire.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AdminWire {
    pub(crate) created: bool,
    pub(crate) members: Vec<Member>,
    pub(crate) links: Vec<ShareLink>,
    /// `(removed, by, when)`
    pub(crate) removals: Vec<(UserId, Option<UserId>, Hlc)>,
    /// `(identity, recovery key, signed pin if a pin made it)`
    pub(crate) recovery: Vec<(UserId, [u8; 32], Option<Vec<u8>>)>,
    /// `(old, new)`
    pub(crate) moves: Vec<(UserId, UserId)>,
    /// `(member, ML-KEM-768 public key)` (docs/adr/0030).
    pub(crate) kem_keys: Vec<(UserId, Vec<u8>)>,
}

/// A list's judged state at a position: what a snapshot seals and a
/// checkpoint stores.
#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct StateWire {
    /// Every key epoch, `(epoch, key)`. Everyone who can read the current
    /// one is owed the older ones anyway (key upkeep grants the history).
    pub(crate) keys: Vec<(u32, [u8; 32])>,
    /// Per epoch, who holds it.
    pub(crate) epoch_users: Vec<Vec<UserId>>,
    pub(crate) epoch_links: Vec<Vec<ShareLinkId>>,
    /// Per epoch, whether its key ever went out in a classic wrap
    /// (docs/adr/0030). The wraps themselves are gone with the log.
    pub(crate) epoch_classic: Vec<bool>,
    /// Per member, the devices that signed ops and the hour the newest
    /// one arrived (docs/adr/0030).
    pub(crate) writers: Vec<(UserId, Vec<(todomu_model::DeviceId, u32)>)>,
    pub(crate) admin: AdminWire,
    /// The list's replica as ops (`Op::encode`), which build it again when
    /// applied to an empty one (`Replica::to_ops`).
    pub(crate) ops: Vec<Vec<u8>>,
}

impl Drop for StateWire {
    fn drop(&mut self) {
        for (_, k) in &mut self.keys {
            k.zeroize();
        }
    }
}

/// Where a checkpoint sits and what came before it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct CheckpointHead {
    /// It covers entries `0..position`.
    pub(crate) position: u64,
    /// The chain after entry `position - 1`.
    pub(crate) chain: [u8; 32],
    pub(crate) framing: Vec<Framing>,
    /// Entries and bytes since the latest snapshot (or the genesis).
    pub(crate) since: (u64, u64),
}

/// `0x01 ‖ postcard(head) ‖ postcard(state)`.
pub(crate) fn encode_checkpoint(head: &CheckpointHead, state: &StateWire) -> Vec<u8> {
    let mut out = vec![CHECKPOINT_V1];
    out.extend(postcard::to_allocvec(head).expect("checkpoints always serialize"));
    out.extend(postcard::to_allocvec(state).expect("checkpoints always serialize"));
    out
}

pub(crate) fn decode_checkpoint(bytes: &[u8]) -> Result<(CheckpointHead, StateWire), &'static str> {
    let Some((&CHECKPOINT_V1, rest)) = bytes.split_first() else {
        return Err("unsupported checkpoint");
    };
    let (head, rest) = postcard::take_from_bytes(rest).map_err(|_| "undecodable checkpoint")?;
    let (state, _) = postcard::take_from_bytes(rest).map_err(|_| "undecodable checkpoint")?;
    Ok((head, state))
}

/// `0x01 ‖ postcard(state)`: what a snapshot seals.
pub(crate) fn encode_state(state: &StateWire) -> zeroize::Zeroizing<Vec<u8>> {
    let mut out = vec![CHECKPOINT_V1];
    out.extend(postcard::to_allocvec(state).expect("state always serializes"));
    zeroize::Zeroizing::new(out)
}

pub(crate) fn decode_state(bytes: &[u8]) -> Result<StateWire, &'static str> {
    let Some((&CHECKPOINT_V1, rest)) = bytes.split_first() else {
        return Err("unsupported snapshot state");
    };
    postcard::take_from_bytes(rest)
        .map(|(s, _)| s)
        .map_err(|_| "undecodable snapshot state")
}

/// What follows a snapshot's head.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct SnapshotBody {
    pub(crate) framing: Vec<Framing>,
    /// The current epoch: the key wrapped below, and the one `sealed` is
    /// sealed under.
    pub(crate) epoch: u32,
    pub(crate) member_wraps: Vec<(UserId, Vec<u8>)>,
    pub(crate) link_wraps: Vec<(ShareLinkId, Vec<u8>)>,
    /// `crypto::seal(key, list, SNAPSHOT_CONTEXT, encode_state(…))`.
    pub(crate) sealed: Vec<u8>,
}

/// A snapshot entry, parsed and checked on its own: its head's signature,
/// its list, its position and its body's hash. Whether its writer was a
/// key owner depends on the log.
#[derive(Debug)]
pub(crate) struct Snapshot {
    pub(crate) head: crypto::SignedSnapshotHead,
    pub(crate) body: SnapshotBody,
}

/// `head ‖ postcard(body)`: a snapshot entry's bytes
/// (`LogEntry::Snapshot`).
pub(crate) fn snapshot_bytes(head: &crypto::SignedSnapshotHead, body: &[u8]) -> Vec<u8> {
    let mut out = head.to_bytes();
    out.extend_from_slice(body);
    out
}

pub(crate) fn body_hash(body: &[u8]) -> [u8; 32] {
    Sha256::digest(body).into()
}

/// The member wraps a snapshot entry (`LogEntry::Snapshot`) carries, as
/// written: unchecked, for tools and tests that look at what went out.
pub fn snapshot_member_wraps(bytes: &[u8]) -> Option<Vec<(UserId, Vec<u8>)>> {
    let (_, body) = crypto::SignedSnapshotHead::split(bytes).ok()?;
    let body: SnapshotBody = postcard::from_bytes(body).ok()?;
    Some(body.member_wraps)
}

impl Snapshot {
    pub(crate) fn parse(list: ListId, position: u64, bytes: &[u8]) -> Result<Self, &'static str> {
        let (head, body) =
            crypto::SignedSnapshotHead::split(bytes).map_err(|_| "unreadable snapshot head")?;
        head.verify().map_err(|_| "bad snapshot signature")?;
        if head.head.list_id != list {
            return Err("snapshot of another list");
        }
        if head.head.position != position {
            return Err("snapshot out of place");
        }
        if body_hash(body) != head.head.body {
            return Err("snapshot body doesn't match its head");
        }
        let body: SnapshotBody =
            postcard::from_bytes(body).map_err(|_| "unreadable snapshot body")?;
        Ok(Self { head, body })
    }
}

/// How many bytes the relay stores for `r`: `0x01 ‖ hour(4) ‖ entry`.
pub(crate) fn stored_len(r: &Received) -> u64 {
    // An op, nearly every entry, without encoding it again: version, tag,
    // the blob's length as a varint, the blob.
    let varint = |n: usize| (usize::BITS - (n | 1).leading_zeros()).div_ceil(7) as usize;
    let entry = match &r.entry {
        LogEntry::Op(blob) => 2 + varint(blob.len()) + blob.len(),
        other => other.encode().len(),
    };
    5 + entry as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_lengths_are_the_stamped_bytes() {
        for n in [0, 1, 127, 128, 301, 16_383, 16_384, 70_000] {
            let r = Received {
                hour: 7,
                entry: LogEntry::Op(vec![1; n]),
            };
            assert_eq!(stored_len(&r), r.encode().len() as u64, "{n}");
        }
        let r = Received {
            hour: 7,
            entry: LogEntry::Snapshot(vec![1; 200]),
        };
        assert_eq!(stored_len(&r), r.encode().len() as u64);
    }
}
