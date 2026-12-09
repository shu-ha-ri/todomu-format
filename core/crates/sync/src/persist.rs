//! Saving and restoring a device's state (docs/adr/0010).
//!
//! Almost everything a device knows is derived from its lists' server logs,
//! so it saves the logs as received, plus the little that exists only
//! locally:
//!
//! * **device:** the clock and the outbox, the invitations waiting for my
//!   answer (as they came, sealed), the lists I'm leaving because I
//!   declined them, the invites already looked at and the declined ones
//!   it is done leaving (docs/adr/0022);
//! * **per list:** who the invitation said created it, the keys it holds,
//!   my ops not yet confirmed, ops to seal again, my key entries in
//!   flight, and invites waiting to go out.
//!
//! Restoring replays each log the same way receiving it did, so a restored
//! device is indistinguishable from one that never stopped. Saved list
//! state contains list keys and plaintext ops: the caller seals it
//! (`todomu_crypto::LocalStoreKey`) before it touches disk.
//!
//! Both encodings are `0x01 ‖ postcard(…)`; fields may only be appended.
//! Fields added later sit in a second struct right after the first, so
//! state saved before them (which simply ends earlier) still restores.

use crate::list_state::{GuestPass, ListState, Principal, Watch};
use crate::log::{LogEntry, LogHead, Received};
use crate::op::Op;
use crate::workspace::{Env, Outgoing, Workspace};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use todomu_crypto::{GuestKey, Identity, ListKey, ListKeyring};
use todomu_model::{DeviceId, Hlc, HlcClock, ListId, UserId};
use zeroize::{Zeroize, Zeroizing};

/// Version byte of the saved device and list state.
pub const SAVED_STATE_V1: u8 = 0x01;

/// Why saved state can't be restored.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RestoreError {
    /// The leading version byte isn't one this app reads.
    #[error("unsupported saved-state version {0:#04x}")]
    UnsupportedVersion(u8),
    /// The bytes don't decode, or don't fit together; the text says which
    /// part.
    #[error("malformed saved state: {0}")]
    Malformed(&'static str),
    /// The saved clock names another device than the one restoring it.
    #[error("saved state belongs to another device")]
    WrongDevice,
}

#[derive(Serialize, Deserialize)]
struct DeviceWire {
    clock: Hlc,
    outbox: Vec<(ListId, Vec<u8>)>,
}

/// Appended with docs/adr/0022.
#[derive(Serialize, Deserialize, Default)]
struct DeviceWireMore {
    /// `(list, log position, sealed invite)`
    invitations: Vec<(ListId, u64, Vec<u8>)>,
    declining: Vec<ListId>,
    /// `(list, log position, sealed invite if kept)`: invites this device
    /// looked at and doesn't show.
    ignored: Vec<(ListId, u64, Option<Vec<u8>>)>,
    /// `(list, log position)`: declined invites it is done leaving.
    left: Vec<(ListId, u64)>,
}

#[derive(Serialize, Deserialize, Default)]
struct ListWire {
    expected_creator: Option<UserId>,
    key_epochs: Vec<u32>,
    keys: Vec<[u8; 32]>,
    /// `(Op::encode_v2(), sealed envelope as uploaded)`; older saves hold
    /// `Op::encode()`
    pending: Vec<(Vec<u8>, Vec<u8>)>,
    reseal: Vec<Vec<u8>>,
    in_flight: Vec<Vec<u8>>,
    /// Log positions whose op signatures were verified (a bitset).
    verified: Vec<u8>,
}

/// Appended with docs/adr/0022.
#[derive(Serialize, Deserialize, Default)]
struct ListWireMore {
    /// `(invitee, sealed invite)`
    invites: Vec<(UserId, Vec<u8>)>,
}

/// Appended with docs/adr/0029, after [`ListWireMore`].
#[derive(Serialize, Deserialize, Default)]
struct ListWireMore2 {
    /// Where the log starts: past 0 once a checkpoint or a snapshot stands
    /// in for what came before. Says where an empty log starts, at a
    /// snapshot not downloaded yet.
    start: u64,
}

/// Appended with docs/adr/0028, after [`ListWireMore2`].
#[derive(Serialize, Deserialize, Default)]
struct ListWireWatch {
    /// Positions of my ops the log accepted (a bitset).
    own: Vec<u8>,
    /// `(position, bytes as served)` where they differ from this core's
    /// encoding.
    odd: Vec<(u64, Vec<u8>)>,
    /// Positions whose fork evidence was reported.
    noticed: Vec<u64>,
    /// `(log length, my clock)` of the head I last sent.
    last_head: Option<(u64, u64)>,
    quiet_until: u64,
    alarm: bool,
    /// `(log length, chain)` I had before a rewind, still to send.
    had: Option<(u64, [u8; 32])>,
    verify: Option<u64>,
    tip_check: bool,
    tip_due: u64,
    verify_fork: bool,
    verify_skipped: bool,
    /// Keys held but not (yet) matched to an epoch of the log, by epoch:
    /// after a rewind or a restart they wait for the log to say which
    /// count.
    candidates: Vec<(u32, [u8; 32])>,
}

impl Drop for ListWireWatch {
    fn drop(&mut self) {
        for (_, k) in &mut self.candidates {
            k.zeroize();
        }
    }
}

impl Drop for ListWire {
    fn drop(&mut self) {
        self.keys.zeroize();
    }
}

/// One list as storage holds it (docs/adr/0029).
#[derive(Debug)]
pub struct StoredList {
    /// The list.
    pub id: ListId,
    /// [`Workspace::save_list`].
    pub local: Zeroizing<Vec<u8>>,
    /// [`Workspace::save_checkpoint`], if the log starts at one.
    pub checkpoint: Option<Zeroizing<Vec<u8>>>,
    /// The position of `log[0]`: 0, the checkpoint's, or a snapshot's.
    pub start: usize,
    /// The stored log entries from `start` on, in log order.
    pub log: Vec<Received>,
}

impl From<(ListId, Zeroizing<Vec<u8>>, Vec<Received>)> for StoredList {
    /// A whole log, from the genesis.
    fn from((id, local, log): (ListId, Zeroizing<Vec<u8>>, Vec<Received>)) -> Self {
        Self {
            id,
            local,
            checkpoint: None,
            start: 0,
            log,
        }
    }
}

/// One list's saved local state, decoded.
pub(crate) struct ListLocal {
    pub(crate) expected_creator: Option<UserId>,
    pub(crate) keyring: Option<ListKeyring>,
    pub(crate) pending: Vec<(Op, Vec<u8>)>,
    pub(crate) reseal: Vec<Op>,
    pub(crate) in_flight: Vec<LogEntry>,
    pub(crate) verified: crate::list_state::Bitset,
    pub(crate) invites: Vec<(UserId, Vec<u8>)>,
    pub(crate) start: usize,
    pub(crate) own: crate::list_state::Bitset,
    pub(crate) odd: BTreeMap<usize, Vec<u8>>,
    pub(crate) noticed: BTreeSet<usize>,
    pub(crate) watch: Watch,
    pub(crate) candidates: Vec<ListKey>,
}

fn encode<T: Serialize, M: Serialize>(v: &T, more: &M) -> Vec<u8> {
    let mut out = vec![SAVED_STATE_V1];
    out.extend(postcard::to_allocvec(v).expect("saved state always serializes"));
    out.extend(postcard::to_allocvec(more).expect("saved state always serializes"));
    out
}

/// State saved before `M` existed ends after `T`: `M` is then its default.
/// What follows `M` (a later struct) is returned as it is.
fn decode<T, M>(bytes: &[u8]) -> Result<(T, M, &[u8]), RestoreError>
where
    T: for<'de> Deserialize<'de>,
    M: for<'de> Deserialize<'de> + Default,
{
    match bytes.split_first() {
        Some((&SAVED_STATE_V1, rest)) => {
            let (v, rest) = postcard::take_from_bytes(rest).map_err(|_| UNDECODABLE)?;
            let (more, rest) = more(rest)?;
            Ok((v, more, rest))
        }
        Some((&v, _)) => Err(RestoreError::UnsupportedVersion(v)),
        None => Err(RestoreError::Malformed("empty")),
    }
}

const UNDECODABLE: RestoreError = RestoreError::Malformed("undecodable");

/// A struct appended later, or its default if the state ends before it.
fn more<M>(bytes: &[u8]) -> Result<(M, &[u8]), RestoreError>
where
    M: for<'de> Deserialize<'de> + Default,
{
    if bytes.is_empty() {
        Ok((M::default(), bytes))
    } else {
        postcard::take_from_bytes(bytes).map_err(|_| UNDECODABLE)
    }
}

fn entry(bytes: &[u8]) -> Result<LogEntry, RestoreError> {
    LogEntry::decode(bytes).map_err(|_| RestoreError::Malformed("log entry"))
}

impl ListState {
    pub(crate) fn save(&self) -> Zeroizing<Vec<u8>> {
        let (key_epochs, keys) = self
            .keyring()
            .map(|r| r.keys().map(|k| (k.epoch(), *k.expose_bytes())).unzip())
            .unwrap_or_default();
        let wire = ListWire {
            expected_creator: self.expected_creator(),
            key_epochs,
            keys,
            pending: self
                .pending
                .iter()
                .map(|(op, blob)| (op.encode_v2(None), blob.clone()))
                .collect(),
            reseal: self.reseal.iter().map(|op| op.encode_v2(None)).collect(),
            in_flight: self.in_flight.iter().map(LogEntry::encode).collect(),
            verified: self.verified.0.clone(),
        };
        let more = ListWireMore {
            invites: self.invites.clone(),
        };
        let watch = ListWireWatch {
            own: self.own.0.clone(),
            odd: self
                .odd
                .iter()
                .map(|(p, b)| (*p as u64, b.clone()))
                .collect(),
            noticed: self.noticed.iter().map(|p| *p as u64).collect(),
            last_head: self.watch.last_head,
            quiet_until: self.watch.quiet_until,
            alarm: self.watch.alarm,
            had: self.watch.had.map(|h| (h.len, h.hash)),
            verify: self.watch.verify,
            tip_check: self.watch.tip_check,
            tip_due: self.watch.tip_due,
            verify_fork: self.watch.verify_fork,
            verify_skipped: self.watch.verify_skipped,
            candidates: self
                .candidates
                .iter()
                .map(|k| (k.epoch(), *k.expose_bytes()))
                .collect(),
        };
        let mut out = encode(&wire, &more);
        out.extend(
            postcard::to_allocvec(&ListWireMore2 {
                start: self.log_start() as u64,
            })
            .expect("saved state always serializes"),
        );
        out.extend(postcard::to_allocvec(&watch).expect("saved state always serializes"));
        Zeroizing::new(out)
    }

    pub(crate) fn decode_local(list: ListId, bytes: &[u8]) -> Result<ListLocal, RestoreError> {
        let (wire, more, rest): (ListWire, ListWireMore, _) = decode(bytes)?;
        let (more2, rest): (ListWireMore2, _) = self::more(rest)?;
        let (mut watch, _): (ListWireWatch, _) = self::more(rest)?;
        let candidates = watch
            .candidates
            .iter()
            .map(|(e, k)| ListKey::from_bytes(*e, *k))
            .collect();
        let position = |p: u64| usize::try_from(p).map_err(|_| RestoreError::Malformed("position"));
        if wire.key_epochs.len() != wire.keys.len() {
            return Err(RestoreError::Malformed("keys"));
        }
        let keyring = if wire.keys.is_empty() {
            None
        } else {
            let keys = wire
                .key_epochs
                .iter()
                .zip(&wire.keys)
                .map(|(e, k)| ListKey::from_bytes(*e, *k));
            Some(ListKeyring::from_keys(keys).map_err(|_| RestoreError::Malformed("keys"))?)
        };
        let op = |b: &Vec<u8>| Op::decode(list, b).map_err(|_| RestoreError::Malformed("op"));
        Ok(ListLocal {
            expected_creator: wire.expected_creator,
            keyring,
            pending: wire
                .pending
                .iter()
                .map(|(o, blob)| Ok((op(o)?, blob.clone())))
                .collect::<Result<_, RestoreError>>()?,
            reseal: wire.reseal.iter().map(op).collect::<Result<_, _>>()?,
            in_flight: wire
                .in_flight
                .iter()
                .map(|b| entry(b))
                .collect::<Result<_, _>>()?,
            verified: crate::list_state::Bitset(wire.verified.clone()),
            invites: more.invites,
            start: usize::try_from(more2.start).map_err(|_| RestoreError::Malformed("start"))?,
            own: crate::list_state::Bitset(std::mem::take(&mut watch.own)),
            odd: std::mem::take(&mut watch.odd)
                .into_iter()
                .map(|(p, b)| Ok((position(p)?, b)))
                .collect::<Result<_, RestoreError>>()?,
            noticed: std::mem::take(&mut watch.noticed)
                .into_iter()
                .map(position)
                .collect::<Result<_, _>>()?,
            watch: Watch {
                last_head: watch.last_head,
                quiet_until: watch.quiet_until,
                alarm: watch.alarm,
                had: watch.had.map(|(len, hash)| LogHead::seeded(len, hash)),
                verify: watch.verify,
                tip_check: watch.tip_check,
                tip_due: watch.tip_due,
                verify_fork: watch.verify_fork,
                verify_skipped: watch.verify_skipped,
            },
            candidates,
        })
    }
}

impl<E: Env> Workspace<E> {
    /// The device's clock, outbox and unanswered invitations, encoded. No
    /// secrets, but the outbox reveals which lists changed: seal it like
    /// everything else.
    pub fn save_device(&self) -> Vec<u8> {
        let wire = DeviceWire {
            clock: self.clock.last(),
            outbox: self
                .outbox
                .iter()
                .map(|o| (o.list, o.entry.encode()))
                .collect(),
        };
        let more = DeviceWireMore {
            invitations: self.saved_invitations(),
            declining: self.declining.iter().copied().collect(),
            ignored: self.saved_ignored(),
            left: self.saved_left(),
        };
        encode(&wire, &more)
    }

    /// One list's local state, encoded. Holds list keys and plaintext ops:
    /// seal it before storing.
    pub fn save_list(&self, list: ListId) -> Option<Zeroizing<Vec<u8>>> {
        self.lists.get(&list).map(ListState::save)
    }

    /// `list`'s server log as received, in order, from
    /// [`log_start`](Self::log_start).
    pub fn log(&self, list: ListId) -> &[Received] {
        self.lists.get(&list).map_or(&[], ListState::log)
    }

    /// Where this device's copy of `list`'s log starts (docs/adr/0029): 0,
    /// or the position of the checkpoint or snapshot it starts at.
    pub fn log_start(&self, list: ListId) -> usize {
        self.lists.get(&list).map_or(0, ListState::log_start)
    }

    /// Where `list`'s checkpoint sits, if its log starts at one
    /// (docs/adr/0029): it changes only with its position.
    pub fn checkpoint_at(&self, list: ListId) -> Option<usize> {
        let s = self.lists.get(&list)?;
        s.checkpoint().map(|_| s.log_start())
    }

    /// `list`'s checkpoint, encoded, if its log starts at one
    /// (docs/adr/0029). Holds list keys and plaintext: seal it before
    /// storing.
    pub fn save_checkpoint(&self, list: ListId) -> Option<Zeroizing<Vec<u8>>> {
        self.lists.get(&list)?.checkpoint().cloned()
    }

    /// Rebuilds a member's device from saved state: its device record and,
    /// per list, the saved list state and its log in order. Each log is
    /// replayed exactly as receiving it did.
    pub fn restore(
        device: DeviceId,
        env: E,
        identity: Identity,
        device_state: &[u8],
        lists: Vec<(ListId, Zeroizing<Vec<u8>>, Vec<Received>)>,
    ) -> Result<Self, RestoreError> {
        Self::restore_stored(
            device,
            env,
            identity,
            device_state,
            lists.into_iter().map(StoredList::from).collect(),
        )
    }

    /// [`restore`](Self::restore), with logs that may start at a
    /// checkpoint or a snapshot (docs/adr/0029).
    pub fn restore_stored(
        device: DeviceId,
        env: E,
        identity: Identity,
        device_state: &[u8],
        lists: Vec<StoredList>,
    ) -> Result<Self, RestoreError> {
        Self::restore_as(
            device,
            env,
            Principal::Member(identity),
            device_state,
            lists,
        )
    }

    /// Rebuilds a browser guest from saved state, as [`restore`](Self::restore)
    /// does a member: `share_url` and `key` are the link and guest key it
    /// had (docs/adr/0020).
    pub fn restore_guest(
        device: DeviceId,
        env: E,
        share_url: &str,
        key: GuestKey,
        device_state: &[u8],
        lists: Vec<(ListId, Zeroizing<Vec<u8>>, Vec<Received>)>,
    ) -> Result<Self, RestoreError> {
        Self::restore_guest_stored(
            device,
            env,
            share_url,
            key,
            device_state,
            lists.into_iter().map(StoredList::from).collect(),
        )
    }

    /// [`restore_guest`](Self::restore_guest), with logs that may start at
    /// a checkpoint or a snapshot (docs/adr/0029).
    pub fn restore_guest_stored(
        device: DeviceId,
        env: E,
        share_url: &str,
        key: GuestKey,
        device_state: &[u8],
        lists: Vec<StoredList>,
    ) -> Result<Self, RestoreError> {
        let (pass, _) = GuestPass::new(share_url, key)
            .map_err(|_| RestoreError::Malformed("not a share link"))?;
        if lists.iter().any(|l| l.id != pass.list) {
            return Err(RestoreError::Malformed(
                "a guest follows only its link's list",
            ));
        }
        Self::restore_as(device, env, Principal::Guest(pass), device_state, lists)
    }

    fn restore_as(
        device: DeviceId,
        env: E,
        principal: Principal,
        device_state: &[u8],
        lists: Vec<StoredList>,
    ) -> Result<Self, RestoreError> {
        let (saved, more, _): (DeviceWire, DeviceWireMore, _) = decode(device_state)?;
        if saved.clock.device != device {
            return Err(RestoreError::WrongDevice);
        }
        // The saved clock already reflects every timestamp the device
        // accepted (it's saved together with the logs); replaying must not
        // move it, or a far-future op refused live would be accepted now.
        let clock = HlcClock::resume(saved.clock);
        let mut states = BTreeMap::new();
        for mut l in lists {
            let local = ListState::decode_local(l.id, &l.local)?;
            // A log starts at the genesis, at a checkpoint, or at a
            // snapshot (docs/adr/0029).
            let start = match &l.checkpoint {
                Some(cp) => {
                    let at = ListState::check_checkpoint(l.id, local.expected_creator, cp)
                        .map_err(RestoreError::Malformed)?;
                    if l.log.is_empty() {
                        // Nothing after it yet.
                    } else if l.start <= at && at <= l.start + l.log.len() {
                        // Entries it stands in for, not deleted yet.
                        l.log.drain(..at - l.start);
                    } else {
                        return Err(RestoreError::Malformed(
                            "log doesn't start at its checkpoint",
                        ));
                    }
                    at
                }
                // At a snapshot not downloaded yet.
                None if l.log.is_empty() => local.start,
                None if l.start == 0 => 0,
                None if matches!(l.log[0].entry, LogEntry::Snapshot(_)) => l.start,
                None => return Err(RestoreError::Malformed("log starts mid-way")),
            };
            states.insert(
                l.id,
                ListState::restore(l.id, local, l.checkpoint, start, l.log, &principal),
            );
        }
        let outbox = saved
            .outbox
            .iter()
            .map(|(list, b)| {
                Ok(Outgoing {
                    list: *list,
                    entry: entry(b)?,
                })
            })
            .collect::<Result<_, RestoreError>>()?;
        let declining: BTreeSet<ListId> = more.declining.into_iter().collect();
        let mut ws = Self::from_parts(env, clock, principal, states, outbox, declining);
        ws.forget_declined();
        ws.restore_invitations(more.invitations, more.ignored, more.left);
        // As after a sync: kept invites from someone I now know count.
        ws.refresh_invitations();
        Ok(ws)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_state_saved_before_later_parts_still_restores() {
        let list = ListId::from_random_bytes([1; 16]);
        let mut state = ListState::joined(list, Some(UserId([2; 32])));
        state.invites.push((UserId([3; 32]), vec![4; 10]));
        state.own.insert(5);
        state.noticed.insert(7);
        state.odd.insert(2, vec![1, 2, 3]);
        state.watch.last_head = Some((8, 1_000));
        state.watch.had = Some(LogHead::seeded(6, [9; 32]));
        state.watch.verify = Some(3);
        let saved = state.save();

        let back = ListState::decode_local(list, &saved).unwrap();
        assert_eq!(back.invites, state.invites);
        assert_eq!(back.own, state.own);
        assert_eq!(back.noticed, state.noticed);
        assert_eq!(back.odd, state.odd);
        assert_eq!(back.watch, state.watch);

        // Before docs/adr/0028: no watch part.
        let (_, _, rest): (ListWire, ListWireMore, _) = decode(&saved).unwrap();
        let (_, watch): (ListWireMore2, _) = more(rest).unwrap();
        let before = &saved[..saved.len() - watch.len()];
        let back = ListState::decode_local(list, before).unwrap();
        assert_eq!(back.invites, state.invites);
        assert_eq!(back.watch, Watch::default());
        assert!(back.noticed.is_empty() && back.odd.is_empty());

        // Before docs/adr/0029 and 0022: no start, no invites either.
        let before = &saved[..saved.len() - rest.len()];
        let (_, more, _): (ListWire, ListWireMore, _) = decode(before).unwrap();
        let more = postcard::to_allocvec(&more).unwrap();
        let back = ListState::decode_local(list, &before[..before.len() - more.len()]).unwrap();
        assert!(back.invites.is_empty());
        assert_eq!(back.watch, Watch::default());
    }
}
