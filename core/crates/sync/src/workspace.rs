//! Local commands: what the apps call.
//!
//! Each command becomes one op. The op is applied locally at once
//! (local-first), then encoded, signed and sealed, and queued for the
//! list's server log. Nothing leaves the device in plaintext.

use crate::comments::{comments_permitted, holds_comments};
use crate::invitations::Pending;
pub use crate::invitations::{
    ContactLinkId, ContactLinkInfo, MAX_KEPT_INVITES, PendingInvitation, PersonInfo,
};
use crate::list_state::{
    Actor, Admin, GuestPass, KeyAction, KeyOwners, ListState, OP_CONTEXT, Principal, Rejection,
    permitted,
};
use crate::log::{Grantee, ListProblem, LogEntry, LogHead, Received};
use crate::op::*;
use crate::replica::{
    Personal, Replica, documents_permitted, extensions_fit, extensions_permitted, views_permitted,
};
use crate::snapshot::CompactionPolicy;
use chrono::NaiveDate;
use std::collections::{BTreeMap, BTreeSet};
use todomu_crypto as crypto;
use todomu_crypto::{
    Author, CryptoError, Identity, KeyChangeReason, PublicIdentity, ShareLinkSecret,
};
use todomu_model::*;
use zeroize::Zeroizing;

/// A device sends a head op at most this often in a list, unless it
/// found a fork (docs/adr/0028); and compares a list with the relay on fork
/// evidence at most this often.
pub const HEAD_EVERY_MS: u64 = 24 * 60 * 60 * 1000;

/// Time and randomness, injected so the core stays deterministic under test.
pub trait Env {
    /// Physical time, milliseconds since the Unix epoch.
    fn now_ms(&mut self) -> u64;
    /// Fills `buf` with random bytes for ids and sort-key jitter
    /// (deterministic in the simulator). Key material always comes from the
    /// OS inside the crypto crate.
    fn fill_random(&mut self, buf: &mut [u8]);
}

/// The real clock and OS randomness. Not for wasm (no `SystemTime` there);
/// the web binding supplies its own [`Env`].
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemEnv;

#[cfg(not(target_arch = "wasm32"))]
impl Env for SystemEnv {
    fn now_ms(&mut self) -> u64 {
        let since = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
    }
    fn fill_random(&mut self, buf: &mut [u8]) {
        getrandom::getrandom(buf).expect("OS random source unavailable");
    }
}

/// Why a command was refused. A refused command writes nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CommandError {
    /// No list with that id that this device shows.
    #[error("unknown list")]
    UnknownList,
    /// Someone on the list still runs an app that can't read this
    /// (docs/adr/0046): it waits until they update.
    #[error("someone on this list needs to update their app first")]
    NeedsNewerApps,
    /// An extension field's name isn't `domain/field`, its value isn't one
    /// deterministic CBOR item, or it's past the limits (docs/adr/0046).
    #[error("invalid extension field")]
    InvalidExtension,
    /// No task with that id that this device shows.
    #[error("unknown task")]
    UnknownTask,
    /// The parent is itself a sub-task: sub-tasks go one level deep.
    #[error("subtasks can't have subtasks (one level only)")]
    ParentIsSubtask,
    /// The parent is in another list than the task.
    #[error("a subtask must be in its parent's list")]
    ParentInOtherList,
    /// The recurrence rule isn't valid.
    #[error("invalid recurrence: {0}")]
    InvalidRecurrence(#[from] todomu_model::recurrence::RecurrenceError),
    /// The assignee isn't a member or live share link of the task's list.
    #[error("not a member or live link of this list")]
    NotInList,
    /// The reminder rules aren't valid.
    #[error("invalid reminders: {0}")]
    InvalidReminders(#[from] todomu_model::ReminderError),
    /// My role in the list doesn't allow the change, or the input breaks
    /// a rule of the command.
    #[error("your role in this list doesn't allow that")]
    NotAllowed,
    /// I'm a viewer of this list (docs/adr/0053): I can read it and leave,
    /// nothing else.
    #[error("you can only view this list")]
    ReadOnly,
    /// This device holds no key for the list yet: its invitation hasn't
    /// synced.
    #[error("no key for this list yet (waiting for an invitation to sync)")]
    NoKey,
    /// Signing, sealing or key handling failed.
    #[error("crypto: {0}")]
    Crypto(#[from] CryptoError),
    /// No sort key fits at that position (very many inserts at one spot).
    #[error("no room at that position")]
    NoRoom(#[from] todomu_model::OrderingError),
    /// A contact link needs a name, and a short one.
    #[error("a contact link needs a short name")]
    InvalidName,
    /// No contact link of mine with that id.
    #[error("unknown contact link")]
    UnknownContactLink,
    /// No pending invitation to that list.
    #[error("no invitation to that list")]
    NoInvitation,
    /// Not someone I know (docs/adr/0036), or someone I forgot.
    #[error("unknown person")]
    UnknownPerson,
    /// A task can't be its own parent.
    #[error("a task can't be its own sub-task")]
    ParentIsItself,
    /// The new parent is ticked or let go.
    #[error("the parent must be an open task")]
    ParentNotOpen,
    /// The task has no parent to promote it from.
    #[error("this is not a sub-task")]
    NotASubtask,
    /// Only an open sub-task can be promoted.
    #[error("a ticked or let-go sub-task can't be promoted")]
    SubtaskNotOpen,
    /// A tag needs a name, and a short one (docs/adr/0038).
    #[error("a tag needs a short name")]
    InvalidTag,
    /// Only a task in Today can be moved there (docs/adr/0043).
    #[error("the task isn't in Today")]
    NotInToday,
    /// No document with that id that this device shows.
    #[error("unknown document")]
    UnknownDocument,
    /// That list isn't a vault, or a vault where a list of tasks belongs
    /// (docs/adr/0047).
    #[error("documents go in a vault, tasks in a list")]
    WrongKindOfList,
    /// A document's title: 1 to 200 characters.
    #[error("a document needs a title of 1 to 200 characters")]
    InvalidTitle,
    /// A document holds at most 20 files (docs/adr/0047).
    #[error("a document holds at most 20 files")]
    TooManyFiles,
    /// No saved view of mine has that id (docs/adr/0051).
    #[error("unknown view")]
    UnknownView,
    /// A view's name isn't 1 to 50 characters, its extensions are past
    /// the limits, or it would be my 101st (docs/adr/0051).
    #[error("a view needs a name of 1 to 50 characters, and at most 100 views")]
    InvalidView,
    /// Recovery helpers (docs/adr/0053) are 2 to 5 different people I
    /// know, not me.
    #[error("recovery helpers are 2 to 5 different people you know")]
    InvalidHelpers,
    /// That recovery secret doesn't make my identity (or I have none:
    /// an identity from before recovery phrases).
    #[error("that recovery secret isn't this identity's")]
    NotMySecret,
    /// I'm not a recovery helper of that person (docs/adr/0053).
    #[error("not a recovery helper of that person")]
    NotAHelper,
}

/// A signed answer to a server's login challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthProof {
    /// A member, signing with their identity.
    Member {
        /// The member's public keys.
        identity: PublicIdentity,
        /// Ed25519 signature over the challenge.
        signature: [u8; 64],
    },
    /// A guest, signing with the share link's auth key.
    Link {
        /// The share link.
        link: ShareLinkId,
        /// Ed25519 signature over the challenge.
        signature: [u8; 64],
    },
}

/// An entry waiting to be uploaded, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outgoing {
    /// The list whose log it goes to.
    pub list: ListId,
    /// The entry.
    pub entry: LogEntry,
}

/// One device's local state.
#[derive(Debug)]
pub struct Workspace<E: Env> {
    env: E,
    pub(crate) clock: HlcClock,
    pub(crate) principal: Principal,
    pub(crate) lists: BTreeMap<ListId, ListState>,
    pub(crate) outbox: Vec<Outgoing>,
    /// Invitations waiting for my answer (docs/adr/0022).
    pub(crate) invitations: BTreeMap<ListId, Pending>,
    /// Lists whose invitation I declined, followed only until my leaving
    /// is in their log. The apps never see them.
    pub(crate) declining: BTreeSet<ListId>,
    /// Invite positions this device looked at and doesn't show. Saved, so
    /// each costs one fetch, ever, whatever came of it. A sealed invite
    /// that is really for me but matched no live contact link is kept (up
    /// to [`MAX_KEPT_INVITES`]): the link may have been made on another
    /// device of mine and not have reached this one yet.
    pub(crate) ignored: BTreeMap<(ListId, u64), Option<Vec<u8>>>,
    /// Declined invites, by position, whose list this device has followed
    /// to the end: my leaving is in the log, or there was nothing to
    /// leave. Saved, so it doesn't take the leaving up again.
    pub(crate) left: BTreeSet<(ListId, u64)>,
    /// What this device knows about attachment files (docs/adr/0026).
    /// Saved by the client, not with the lists.
    pub(crate) files: crate::files::FileIndex,
    /// What this device found wrong with how the relay serves a list's
    /// log, not yet taken by the sync engine (docs/adr/0028). Not saved.
    problems: Vec<(ListId, ListProblem)>,
    /// When to checkpoint and snapshot lists (docs/adr/0029). Not saved.
    compaction: CompactionPolicy,
    /// Test only: see [`set_old_reader`](Self::set_old_reader). Not saved.
    #[cfg(feature = "old-reader")]
    old_reader: bool,
}

impl<E: Env> Workspace<E> {
    /// A member device. Several devices of one person share the identity.
    pub fn new(device: DeviceId, env: E, identity: Identity) -> Self {
        Self {
            env,
            clock: HlcClock::new(device),
            principal: Principal::Member(identity),
            lists: BTreeMap::new(),
            outbox: Vec::new(),
            invitations: BTreeMap::new(),
            declining: BTreeSet::new(),
            ignored: BTreeMap::new(),
            left: BTreeSet::new(),
            files: crate::files::FileIndex::default(),
            problems: Vec::new(),
            compaction: CompactionPolicy::default(),
            #[cfg(feature = "old-reader")]
            old_reader: false,
        }
    }

    /// A browser guest arriving through a share link. The URL names the
    /// list and its creator, so the server can't open a different one.
    pub fn new_guest(device: DeviceId, env: E, share_url: &str) -> Result<Self, CommandError> {
        Self::new_guest_with_key(device, env, share_url, crypto::GuestKey::generate()?)
    }

    /// [`new_guest`](Self::new_guest) with the guest key it keeps
    /// (docs/adr/0020: a browser stores it to come back as the same guest).
    pub fn new_guest_with_key(
        device: DeviceId,
        env: E,
        share_url: &str,
        key: crypto::GuestKey,
    ) -> Result<Self, CommandError> {
        let (pass, creator) = GuestPass::new(share_url, key)?;
        let list = pass.list;
        let mut lists = BTreeMap::new();
        lists.insert(list, ListState::joined(list, Some(creator)));
        Ok(Self {
            env,
            clock: HlcClock::new(device),
            principal: Principal::Guest(pass),
            lists,
            outbox: Vec::new(),
            invitations: BTreeMap::new(),
            declining: BTreeSet::new(),
            ignored: BTreeMap::new(),
            left: BTreeSet::new(),
            files: crate::files::FileIndex::default(),
            problems: Vec::new(),
            compaction: CompactionPolicy::default(),
            #[cfg(feature = "old-reader")]
            old_reader: false,
        })
    }

    pub(crate) fn from_parts(
        env: E,
        clock: HlcClock,
        principal: Principal,
        lists: BTreeMap<ListId, ListState>,
        outbox: Vec<Outgoing>,
        declining: BTreeSet<ListId>,
    ) -> Self {
        Self {
            env,
            clock,
            principal,
            lists,
            outbox,
            invitations: BTreeMap::new(),
            declining,
            ignored: BTreeMap::new(),
            left: BTreeSet::new(),
            files: crate::files::FileIndex::default(),
            problems: Vec::new(),
            compaction: CompactionPolicy::default(),
            #[cfg(feature = "old-reader")]
            old_reader: false,
        }
    }

    /// This device's id.
    pub fn device(&self) -> DeviceId {
        self.clock.device()
    }

    /// The member's public identity (to share in an invitation), or `None`
    /// for a guest.
    pub fn public_identity(&self) -> Option<PublicIdentity> {
        match &self.principal {
            Principal::Member(id) => Some(*id.public()),
            Principal::Guest(_) => None,
        }
    }

    /// The member's user id, or `None` for a guest.
    pub fn user_id(&self) -> Option<UserId> {
        self.public_identity().map(|p| p.user_id())
    }

    /// The injected clock and randomness.
    pub fn env(&self) -> &E {
        &self.env
    }

    /// The injected clock and randomness, to change (e.g. move a test
    /// clock on).
    pub fn env_mut(&mut self) -> &mut E {
        &mut self.env
    }

    /// Everything this device can see: confirmed state plus its own
    /// not-yet-confirmed changes. A list I declined isn't shown while this
    /// device still follows it to leave.
    pub fn snapshot(&self) -> Snapshot {
        let mut out = Snapshot::default();
        for (id, state) in &self.lists {
            if self.declining.contains(id) {
                continue;
            }
            let mut s = state.overlay().snapshot();
            let epoch = state.current_epoch().unwrap_or(0);
            // Membership and links come from the log-ordered view, with a
            // link shown as revoked once it no longer works.
            let admin = state.admin_view();
            for l in &mut s.lists {
                l.key_epoch = epoch;
                l.members = admin.members().cloned().collect();
                l.share_links = admin
                    .links()
                    .map(|k| ShareLink {
                        revoked: !admin.is_live(&k.id),
                        ..k.clone()
                    })
                    .collect();
            }
            out.lists.extend(s.lists);
            out.tasks.extend(s.tasks);
            out.documents.extend(s.documents);
        }
        // One spelling per tag across my lists (docs/adr/0038).
        out.spell_tags();
        out
    }

    /// The confirmed membership and links of `list`, as every device that
    /// can read its log agrees.
    pub fn admin(&self, list: ListId) -> Option<&Admin> {
        self.lists.get(&list).map(ListState::admin)
    }

    // ---- sync plumbing ----

    /// Lists this device follows.
    pub fn lists(&self) -> Vec<ListId> {
        self.lists.keys().copied().collect()
    }

    /// How much of `list`'s server log this device has.
    pub fn cursor(&self, list: ListId) -> usize {
        self.lists.get(&list).map_or(0, ListState::cursor)
    }

    /// Entries not yet acknowledged by the server, oldest first. Upload
    /// them in this order.
    pub fn outbox(&self) -> &[Outgoing] {
        &self.outbox
    }

    /// Drops the first `count` outbox entries once the server stored them.
    pub fn acknowledge(&mut self, count: usize) {
        self.outbox.drain(..count.min(self.outbox.len()));
    }

    /// Drops the first `count` outbox entries *of `list`* once the server
    /// stored them. Order only matters within a list (each list has its own
    /// log), so lists can be uploaded independently.
    pub fn acknowledge_list(&mut self, list: ListId, count: usize) {
        let mut left = count;
        self.outbox.retain(|o| {
            if left > 0 && o.list == list {
                left -= 1;
                false
            } else {
                true
            }
        });
    }

    /// Drops everything waiting to be uploaded to `list`. For a list this
    /// device has been removed from: the server refuses the entries, and
    /// every other device would reject them anyway.
    pub fn discard_outgoing(&mut self, list: ListId) {
        self.outbox.retain(|o| o.list != list);
        if let Some(state) = self.lists.get_mut(&list) {
            state.pending.clear();
            state.reseal.clear();
            state.in_flight.clear();
        }
    }

    /// Called once `list`'s log has been read as far as the server has
    /// it: whatever of mine the server acknowledged (it left the outbox)
    /// but isn't in the log was lost, because everything acknowledged sits
    /// before the end of the log. A relay restored from a backup does that,
    /// or one that drops entries on purpose (docs/adr/0007, #60).
    ///
    /// * My key entries are forgotten, and key upkeep (which `caught_up`
    ///   runs next) works out afresh what the log needs now (another owner may have rotated
    ///   meanwhile). One that turns up late after all is judged where it
    ///   lands: a duplicate grant changes nothing, and a rotation that
    ///   lost its epoch to a newer one is refused. My genesis is the
    ///   exception: while the log is empty the list itself was lost (the
    ///   relay refuses it as unknown), so the same entry goes up again.
    /// * My ops go up again, the same bytes: an op is judged where it
    ///   lands, so one sealed under a key that is no longer current is
    ///   refused and sealed again as usual, and one that turns up twice
    ///   applies the same change twice, which changes nothing.
    pub(crate) fn settle_lost(&mut self, list: ListId) {
        let queued: Vec<&LogEntry> = self
            .outbox
            .iter()
            .filter(|o| o.list == list)
            .map(|o| &o.entry)
            .collect();
        let Some(state) = self.lists.get_mut(&list) else {
            return;
        };
        let empty = state.cursor() == 0;
        let genesis = state
            .in_flight
            .iter()
            .find(|e| empty && matches!(e, LogEntry::KeyEpoch { .. }) && !queued.contains(e))
            .cloned();
        let keys_before = state.in_flight.len();
        state
            .in_flight
            .retain(|e| queued.contains(&e) || Some(e) == genesis.as_ref());
        let lost: Vec<LogEntry> = state
            .pending
            .iter()
            .map(|(_, blob)| LogEntry::Op(blob.clone()))
            .filter(|e| !queued.contains(&e))
            .collect();
        // Lost by the relay (not mine from a rewind): it lost what it
        // acknowledged, or withholds it, or showed me another log where it
        // was. Compare with it (docs/adr/0028); a difference shows there.
        let lost_any =
            !lost.is_empty() || state.in_flight.len() != keys_before || genesis.is_some();
        if lost_any && !std::mem::take(&mut state.rewound) && state.watch.verify.is_none() {
            state.watch.verify = Some(state.log_start() as u64);
        }
        state.rewound = false;
        // The genesis goes ahead of the list's ops.
        if let Some(entry) = genesis {
            let at = self
                .outbox
                .iter()
                .position(|o| o.list == list)
                .unwrap_or(self.outbox.len());
            self.outbox.insert(at, Outgoing { list, entry });
        }
        self.outbox
            .extend(lost.into_iter().map(|entry| Outgoing { list, entry }));
    }

    // ---- the relay's honesty (docs/adr/0028) ----

    /// What this device found wrong with how the relay serves its lists
    /// since this was last called: rollbacks and fork evidence.
    pub fn take_list_problems(&mut self) -> Vec<(ListId, ListProblem)> {
        std::mem::take(&mut self.problems)
    }

    /// How much of `list`'s log this device has read, and the chain over it.
    pub fn log_head(&self, list: ListId) -> Option<LogHead> {
        self.lists.get(&list).map(ListState::head)
    }

    /// The head after the first `len` entries of `list`, if this device has
    /// read that far.
    pub fn log_head_at(&self, list: ListId, len: u64) -> Option<LogHead> {
        self.lists.get(&list)?.head_at(len)
    }

    /// The relay says `list`'s log has `len` entries, fewer than this
    /// device has read: a rollback. Reported, and the device compares its
    /// copy with the relay's from the start ([`verify_from`](Self::verify_from)).
    pub fn rolled_back(&mut self, list: ListId, len: u64) {
        let Some(state) = self.lists.get_mut(&list) else {
            return;
        };
        let had = state.cursor() as u64;
        if len >= had {
            return;
        }
        // Already comparing (from the relay's base, say): go on.
        if state.watch.verify.is_none() {
            state.watch.verify = Some(state.log_start() as u64);
        }
        self.problems
            .push((list, ListProblem::RolledBack { had, len }));
    }

    /// Where this device is comparing `list`'s log with the relay's: fetch
    /// from here and hand the answer to
    /// [`verify_entries`](Self::verify_entries) before downloading on.
    pub fn verify_from(&self, list: ListId) -> Option<u64> {
        let state = self.lists.get(&list)?;
        let w = &state.watch;
        w.verify.or_else(|| {
            // Only an entry this device still holds (not one a checkpoint
            // stands in for, docs/adr/0029).
            let last = (state.cursor() as u64).checked_sub(1)?;
            (w.tip_check && last >= state.log_start() as u64).then_some(last)
        })
    }

    /// The relay's entries of `list` from `after`, and its length, compared
    /// with this device's copy. At the first that differs, the log is
    /// rewound there; if all up to the relay's length match and the relay
    /// has fewer, it is rewound to that length.
    pub fn verify_entries(&mut self, list: ListId, after: u64, entries: &[Vec<u8>], len: u64) {
        let me = self.user_id();
        let Some(state) = self.lists.get_mut(&list) else {
            return;
        };
        let cursor = state.cursor() as u64;
        if state.watch.verify != Some(after) {
            // The daily look at my last entry: does the relay still have it?
            // If not, it showed me something else; compare from the start.
            if state.watch.tip_check && after + 1 == cursor {
                state.watch.tip_check = false;
                let at = usize::try_from(after).unwrap_or(usize::MAX);
                if let Some(served) = entries.first()
                    && let Some(mine) = state.entry_bytes(at)
                    && mine != *served
                {
                    state.watch.verify = Some(state.log_start() as u64);
                    state.watch.verify_fork = true;
                    state.watch.alarm = true;
                    self.problems.push((
                        list,
                        ListProblem::Forked {
                            position: after,
                            len: cursor,
                        },
                    ));
                }
            }
            return;
        }
        let end = cursor.min(len);
        let mut pos = after;
        for served in entries {
            if pos >= end {
                break;
            }
            let at = usize::try_from(pos).unwrap_or(usize::MAX);
            if state.entry_bytes(at).as_deref() != Some(served.as_slice()) {
                state.watch.verify = None;
                state.watch.verify_fork = false;
                // I was shown something else here: a fork, whatever made
                // me compare (my own entries gone missing, say).
                self.problems.push((
                    list,
                    ListProblem::Forked {
                        position: pos,
                        len: cursor,
                    },
                ));
                // The others should see what (a head op with the head I
                // had, at the next pull). Compared only from the relay's
                // base: what I hold before it may differ too, and can't be
                // compared. Read it all again.
                let had = if std::mem::take(&mut state.watch.verify_skipped) {
                    let had = state.head();
                    state.restart_at(0);
                    had
                } else {
                    state.rewind(at, me)
                };
                state.watch.had = Some(had);
                return self.reseal(list);
            }
            pos += 1;
        }
        if pos < end && !entries.is_empty() {
            state.watch.verify = Some(pos);
            return;
        }
        state.watch.verify = None;
        let fork = std::mem::take(&mut state.watch.verify_fork);
        let skipped = std::mem::take(&mut state.watch.verify_skipped);
        // All the relay has matches; it only has less of it. (No entries
        // short of that: a relay that says more than it gives; stop.)
        if pos >= end && len < cursor {
            // Before where my log starts (a checkpoint), I can't tell
            // whether what the relay lost differed: tell the others what I
            // had, as for a difference.
            let restarts = len < state.log_start() as u64;
            let had = state.rewind(usize::try_from(len).unwrap_or(usize::MAX), me);
            if restarts {
                state.watch.had = Some(had);
            }
            return self.reseal(list);
        }
        // Fork evidence, and everything compared matches: the difference is
        // before where my log starts, or before the relay's base, where
        // nothing could be compared. Read it all again.
        let start = state.log_start();
        if fork && (start > 0 || skipped) {
            let had = if start > 0 {
                state.rewind(start - 1, me)
            } else {
                let had = state.head();
                state.restart_at(0);
                had
            };
            state.watch.had = Some(had);
            self.reseal(list);
        }
    }

    /// The relay has `list`'s log only from `base` on (docs/adr/0029):
    /// compare from there, if this device has read that far.
    pub fn verify_from_base(&mut self, list: ListId, base: u64) {
        let Some(state) = self.lists.get_mut(&list) else {
            return;
        };
        // A look at my last entry: the relay dropped it with what came
        // before its base, so there is nothing to look at.
        state.watch.tip_check = false;
        let Some(at) = state.watch.verify else {
            return;
        };
        state.watch.verify = (base > at && base < state.cursor() as u64).then_some(base);
        state.watch.verify_skipped |= base > at;
    }

    /// Reports fork evidence the last entries brought, and on new evidence
    /// (at most once a day per list) starts comparing with the relay and
    /// has a head op go out.
    fn notice_forks(&mut self, list: ListId) {
        let now = self.env.now_ms();
        let Some(state) = self.lists.get_mut(&list) else {
            return;
        };
        let (fresh, parts) = state.take_new_evidence();
        if fresh.is_empty() {
            return;
        }
        if now >= state.watch.quiet_until {
            state.watch.quiet_until = now.saturating_add(HEAD_EVERY_MS);
            state.watch.alarm = true;
            if state.watch.verify.is_none() {
                state.watch.verify = Some(state.log_start() as u64);
                // Only a head my chain disagrees with says the logs part:
                // if nothing I hold differs, they part before it.
                state.watch.verify_fork = parts;
            }
        }
        self.problems.extend(fresh.into_iter().map(|p| (list, p)));
    }

    /// At the end of a pull that read the whole log: a head op carrying
    /// my head, when the log has news since the last head I sent and that
    /// was a day ago, or when I found a fork; and the head I had before a
    /// rewind past an entry that differed (docs/adr/0028).
    pub(crate) fn send_head(&mut self, list: ListId) {
        let now = self.env.now_ms();
        if self.declining.contains(&list) {
            return;
        }
        let Some(state) = self.lists.get_mut(&list) else {
            return;
        };
        if state.cursor() == 0 || state.watch.verify.is_some() {
            return;
        }
        // Once a day, a look at whether the relay still has my last entry:
        // that catches a fork no head crosses, where both sides went quiet.
        if now >= state.watch.tip_due {
            state.watch.tip_due = now.saturating_add(HEAD_EVERY_MS);
            state.watch.tip_check = true;
        }
        let mut heads = Vec::new();
        if let Some(had) = state.watch.had.take() {
            heads.push(Some(had));
        }
        // A device that never sent a head counts from its first full pull,
        // so a new device or member doesn't write one straight away.
        let last = *state
            .watch
            .last_head
            .get_or_insert((state.cursor() as u64, now));
        let due = state.active_since_my_head() && now >= last.1.saturating_add(HEAD_EVERY_MS);
        if std::mem::take(&mut state.watch.alarm) || due {
            heads.push(None);
        }
        // Sealed under an older key, it would be refused.
        let holds_key = state
            .keyring()
            .is_some_and(|k| Some(k.current().epoch()) == state.current_epoch());
        if !holds_key {
            return;
        }
        for head in heads {
            let _ = self.commit_with_head(list, |_| OpKind::UpdateList { fields: vec![] }, head);
        }
    }

    /// Whether this device still belongs to `list`, as far as the log it
    /// has read says: `Some(false)` once the list exists and I'm no longer
    /// a member (or my link no longer works), `None` while it can't tell.
    pub fn still_participant(&self, list: ListId) -> Option<bool> {
        let admin = self.lists.get(&list)?.admin();
        if !admin.is_created() {
            return None;
        }
        Some(match &self.principal {
            Principal::Member(id) => admin.members().any(|m| m.user == id.user_id()),
            Principal::Guest(p) => admin.is_live(&p.link),
        })
    }

    /// Whether this device started at a snapshot it can't open and the
    /// current key, by the snapshot's signed key history, didn't come here
    /// (docs/adr/0029). With the server refusing it too, it was removed:
    /// the membership that would say so is in the state it can't read.
    pub fn shut_out_at_snapshot(&self, list: ListId) -> bool {
        let Some(state) = self.lists.get(&list) else {
            return false;
        };
        let holds = match &self.principal {
            Principal::Member(id) => state.holds_current_epoch(Some(&id.user_id()), None),
            Principal::Guest(p) => state.holds_current_epoch(None, Some(&p.link)),
        };
        holds == Some(false)
    }

    /// The share link and list of a browser guest; `None` for a member.
    pub fn guest_link(&self) -> Option<(ShareLinkId, ListId)> {
        match &self.principal {
            Principal::Guest(p) => Some((p.link, p.list)),
            Principal::Member(_) => None,
        }
    }

    /// Whether a browser guest's link has stopped working: its list's log
    /// revokes it, or no longer has the member who made it. False for a
    /// member, and for a guest that hasn't read the link in the log yet.
    pub fn guest_link_ended(&self) -> bool {
        let Some((link, list)) = self.guest_link() else {
            return false;
        };
        self.lists
            .get(&list)
            .map(|l| l.admin_view())
            .is_some_and(|a| a.links().any(|k| k.id == link) && !a.is_live(&link))
    }

    /// Answers a server's login challenge: a member signs with their
    /// identity key, a guest with the key derived from its link's secret.
    /// The caller must check the challenge's origin is the server it meant
    /// to reach.
    pub fn sign_auth(&self, challenge: &crypto::AuthChallenge) -> Result<AuthProof, CryptoError> {
        Ok(match &self.principal {
            Principal::Member(id) => AuthProof::Member {
                identity: *id.public(),
                signature: id.sign_auth(challenge)?,
            },
            Principal::Guest(p) => AuthProof::Link {
                link: p.link,
                signature: crypto::LinkKeys::derive(&p.secret, &p.link).sign_auth(challenge)?,
            },
        })
    }

    /// Processes the next entries of `list`'s server log (in log order,
    /// starting at [`cursor`](Self::cursor)). Key maintenance waits until
    /// the whole log is read ([`caught_up`](Self::caught_up)): judged on
    /// part of it, an owner statement could drop a key owner the rest of
    /// the log makes an owner, for good once no key owner's device is
    /// left to correct it.
    pub fn receive(&mut self, list: ListId, entries: Vec<Received>) {
        self.receive_served(list, entries, None);
    }

    /// [`receive`](Self::receive) for entries exactly as the relay served
    /// them (stamped), which the log's chain is over (docs/adr/0028). If
    /// one doesn't decode, nothing is read and its position is the error.
    pub fn receive_bytes(&mut self, list: ListId, entries: &[Vec<u8>]) -> Result<(), ListProblem> {
        let start = self.cursor(list) as u64;
        let decoded = entries
            .iter()
            .enumerate()
            .map(|(i, e)| {
                Received::decode(e).map_err(|_| ListProblem::Malformed {
                    position: start + i as u64,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.receive_served(list, decoded, Some(entries));
        Ok(())
    }

    fn receive_served(&mut self, list: ListId, entries: Vec<Received>, raw: Option<&[Vec<u8>]>) {
        let Some(state) = self.lists.get_mut(&list) else {
            return;
        };
        // A list made after the switch was set takes it over here, before
        // its first entry is read.
        #[cfg(feature = "old-reader")]
        {
            state.old_reader = self.old_reader;
        }
        if let Some(hlc) = state.receive(&self.principal, entries, raw) {
            // A far-future clock is refused; the op still applied.
            let _ = self.clock.observe(hlc, self.env.now_ms());
        }
        // Enough log since the last checkpoint: a launch replays only
        // what comes after the next one (docs/adr/0029).
        if state.checkpoint_due(&self.compaction) {
            state.take_checkpoint();
        }
        self.notice_forks(list);
        self.reseal(list);
        if self.declining.contains(&list) {
            // I'm only here to leave: see `caught_up`.
            return;
        }
        self.flush_invites(list);
        if self
            .lists
            .get(&list)
            .is_some_and(|s| s.overlay().is_personal(list))
        {
            // Another device of mine may have answered an invitation, or
            // made or stopped a contact link.
            self.settle_answers();
            self.follow_personal();
            self.unfollow_personal();
            self.refresh_invitations();
            // My profile may have changed on another device.
            for l in self.lists() {
                self.publish_profile_in(l);
                self.publish_recovery_pin_in(l);
            }
            // Its people may have reached this device just now.
            for l in self.lists() {
                self.remember_people_in(l);
            }
        } else {
            self.publish_profile_in(list);
            self.publish_recovery_pin_in(list);
            self.remember_people_in(list);
            // Who I know may have changed with this list's members
            // (docs/adr/0036).
            self.refresh_invitations();
        }
    }

    /// When this device checkpoints and snapshots lists (docs/adr/0029).
    /// Not saved: set it again after a restore.
    pub fn set_compaction(&mut self, policy: CompactionPolicy) {
        self.compaction = policy;
    }

    /// When this device checkpoints and snapshots lists (docs/adr/0029).
    pub fn compaction(&self) -> CompactionPolicy {
        self.compaction
    }

    /// The relay no longer has `list`'s log before `base` (docs/adr/0029):
    /// this device starts again at the snapshot there. My ops it
    /// acknowledged but I haven't seen in the log may be among what's
    /// gone: they go out again (a duplicate changes nothing). Whether it
    /// restarted: `base` lies past what this device has.
    pub fn restart_from(&mut self, list: ListId, base: usize) -> bool {
        let Some(state) = self.lists.get_mut(&list) else {
            return false;
        };
        if base <= state.cursor() {
            return false;
        }
        let queued: BTreeSet<&[u8]> = self
            .outbox
            .iter()
            .filter(|o| o.list == list)
            .filter_map(|o| match &o.entry {
                LogEntry::Op(blob) => Some(blob.as_slice()),
                _ => None,
            })
            .collect();
        let (waiting, sent): (Vec<_>, Vec<_>) = std::mem::take(&mut state.pending)
            .into_iter()
            .partition(|(_, blob)| queued.contains(blob.as_slice()));
        state.pending = waiting;
        state.reseal.extend(sent.into_iter().map(|(op, _)| op));
        // Key entries waiting to go up: decided again from the snapshot.
        self.outbox.retain(|o| {
            o.list != list
                || !matches!(
                    o.entry,
                    LogEntry::KeyEpoch { .. } | LogEntry::KeyGrant { .. } | LogEntry::Owners(_)
                )
        });
        // What I had read goes out as a head (docs/adr/0028): what the
        // relay dropped can't be compared here any more, but the others can
        // compare it with theirs.
        let had = state.head();
        state.restart_at(base);
        if had.len > 0 {
            state.watch.had = Some(had);
        }
        true
    }

    /// Whether a list this device has read saw task `id` created and then
    /// deleted (docs/adr/0043: only such a task's Today place is cleared).
    pub(crate) fn deleted_task(&self, id: TaskId) -> bool {
        self.lists.values().any(|s| s.overlay().deleted_task(id))
    }

    /// Whether this device follows `list` (not to leave it) and holds
    /// nothing of its log yet: no entry, and no checkpoint standing in for
    /// some. So for a list just followed, or one it has to read again from
    /// the start.
    pub fn holds_nothing_of(&self, list: ListId) -> bool {
        !self.declining.contains(&list)
            && self
                .lists
                .get(&list)
                .is_some_and(|s| s.log().is_empty() && s.checkpoint().is_none())
    }

    /// Whether `list` was started again at the relay's base and its
    /// snapshot hasn't come yet (docs/adr/0029).
    pub fn awaits_snapshot(&self, list: ListId) -> bool {
        self.lists
            .get(&list)
            .is_some_and(|s| s.log_start() > 0 && s.log().is_empty() && s.checkpoint().is_none())
    }

    /// Whether this device should write a snapshot of `list` now: it is a
    /// key owner's, has judged everything, and the log grew enough since
    /// the latest one (docs/adr/0029).
    pub fn snapshot_due(&self, list: ListId) -> bool {
        let Principal::Member(me) = &self.principal else {
            return false;
        };
        !self.declining.contains(&list)
            && self
                .lists
                .get(&list)
                .is_some_and(|s| s.snapshot_due(me, &self.compaction))
    }

    /// A snapshot of `list` as far as this device has it, to append at its
    /// cursor (docs/adr/0029).
    pub fn snapshot_entry(&mut self, list: ListId) -> Option<LogEntry> {
        let Principal::Member(me) = &self.principal else {
            return None;
        };
        self.lists.get_mut(&list)?.snapshot_entry(me).ok()
    }

    /// [`snapshot_entry`](Self::snapshot_entry) as apps wrote it before
    /// 2026-12: every wrap classic, even of a hybrid key (the simulator's
    /// old writers).
    #[cfg(feature = "forge")]
    pub fn forge_classic_snapshot(&mut self, list: ListId) -> Option<LogEntry> {
        let Principal::Member(me) = &self.principal else {
            return None;
        };
        self.lists.get_mut(&list)?.classic_snapshot_entry(me).ok()
    }

    /// The relay refused my snapshot of `list` (too large, a relay that
    /// takes none): none again until the log grew by a tenth of what
    /// makes one due.
    pub fn snapshot_refused(&mut self, list: ListId) {
        let more = usize::try_from(self.compaction.snapshot_entries / 10)
            .unwrap_or(usize::MAX)
            .max(1);
        if let Some(s) = self.lists.get_mut(&list) {
            s.hold_snapshots(more);
        }
    }

    /// Seals my ops that were refused for a stale epoch again, under the
    /// current key, so offline edits survive a rotation. If this device
    /// doesn't hold the current key (it was removed), they're dropped.
    fn reseal(&mut self, list: ListId) {
        let Some(state) = self.lists.get_mut(&list) else {
            return;
        };
        let ops = std::mem::take(&mut state.reseal);
        let current = state.current_epoch();
        let Some(ring) = state
            .keyring()
            .filter(|k| Some(k.current().epoch()) == current)
        else {
            return;
        };
        let head = state.head();
        let list_version = state.ops_version();
        let mut sealed = Vec::new();
        for op in ops {
            // Sealed as it was, in `0x02` if `0x01` can't carry it.
            let version = if op.fits_v1() {
                list_version
            } else {
                OP_ENCODING_V2
            };
            let payload = Zeroizing::new(op.encode_as(version, Some(head)));
            let blob = match &self.principal {
                Principal::Member(id) => {
                    crypto::seal_member_op(id, ring, &list, OP_CONTEXT, &payload)
                }
                Principal::Guest(p) => {
                    crypto::seal_guest_op(&p.key, &p.cert, ring, &list, OP_CONTEXT, &payload)
                }
            };
            if let Ok(blob) = blob {
                sealed.push((op, blob));
            }
        }
        if !sealed.is_empty() {
            state.watch.last_head = Some((head.len, self.env.now_ms()));
        }
        for (op, blob) in sealed {
            state.pending.push((op, blob.clone()));
            self.outbox.push(Outgoing {
                list,
                entry: LogEntry::Op(blob),
            });
        }
    }

    /// Who may manage `list`'s keys, as the log says (and the relay agrees).
    pub fn key_owners(&self, list: ListId) -> Option<&KeyOwners> {
        self.lists.get(&list).map(ListState::key_owners)
    }

    /// Whether this device follows `list` as a member (#87): my own list,
    /// or one I joined or accepted, that I haven't declined, left or been
    /// removed from (my unsent leave included). A list joined whose log
    /// hasn't arrived, or doesn't name me yet, counts: an owner adds me
    /// and their device syncs later.
    pub fn follows(&self, list: ListId) -> bool {
        let (Some(state), Some(me)) = (self.lists.get(&list), self.user_id()) else {
            return false;
        };
        !self.declining.contains(&list)
            && !state.overlay().is_personal(list)
            && !state.admin_view().is_removed(&me)
    }

    /// Who created `list`: its genesis signer, or who the invitation said.
    pub fn creator(&self, list: ListId) -> Option<UserId> {
        self.lists.get(&list).and_then(ListState::creator)
    }

    /// Ops of mine in `list` the server hasn't confirmed yet.
    pub fn pending_ops(&self, list: ListId) -> Vec<Op> {
        self.lists.get(&list).map_or_else(Vec::new, |s| {
            s.pending.iter().map(|(op, _)| op.clone()).collect()
        })
    }

    /// Entries of `list`'s log this device refused, and why.
    pub fn rejections(&self, list: ListId) -> &[Rejection] {
        self.lists.get(&list).map_or(&[], ListState::rejections)
    }

    /// The confirmed state of one list (what every device with the keys
    /// agrees on).
    pub fn confirmed(&self, list: ListId) -> Option<&Replica> {
        self.lists.get(&list).map(ListState::confirmed)
    }

    /// Whether this device holds every key epoch of `list` and has read the
    /// whole log so far.
    pub fn fully_readable(&self, list: ListId) -> bool {
        self.lists.get(&list).is_some_and(ListState::fully_readable)
    }

    /// A fingerprint of this device's key for `list` at `epoch` (its
    /// announcement commitment; reveals nothing about the key).
    pub fn key_fingerprint(&self, list: ListId, epoch: u32) -> Option<[u8; 32]> {
        let key = self.lists.get(&list)?.keyring()?.get(epoch)?;
        Some(crypto::key_commitment(&list, key))
    }

    /// The key epochs this device holds for `list`.
    pub fn key_epochs(&self, list: ListId) -> Vec<u32> {
        self.lists
            .get(&list)
            .and_then(ListState::keyring)
            .map_or_else(Vec::new, |k| k.epochs().collect())
    }

    pub(crate) fn maintain_keys(&mut self, list: ListId) {
        let Principal::Member(me) = &self.principal else {
            return;
        };
        if self.declining.contains(&list) {
            return;
        }
        let Some(state) = self.lists.get(&list) else {
            return;
        };
        let Some(ring) = state.keyring() else { return };
        let mut entries = Vec::new();
        for action in state.key_actions(me) {
            match action {
                KeyAction::Rotate {
                    reason,
                    members,
                    links,
                } => {
                    // Rotate a copy: the new key is used only once the log
                    // confirms the announcement (concurrent rotations can lose).
                    let mut ring = ring.clone();
                    let Ok(rot) =
                        crypto::rotate_list_key_for(me, &mut ring, &list, reason, &members, &links)
                    else {
                        continue;
                    };
                    let Ok(announcement) = rot.announcement.to_bytes() else {
                        continue;
                    };
                    entries.push(LogEntry::KeyEpoch {
                        announcement,
                        member_wraps: rot
                            .member_wraps
                            .into_iter()
                            .map(|w| (w.user_id, w.wrapped))
                            .collect(),
                        link_wraps: rot
                            .link_wraps
                            .into_iter()
                            .map(|w| (w.link_id, w.wrapped))
                            .collect(),
                    });
                }
                KeyAction::GrantMember(member) => {
                    let Ok(wraps) = crypto::wrap_history_for(ring, &list, &member) else {
                        continue;
                    };
                    let wraps = wraps.into_iter().map(|w| (w.epoch, w.wrapped)).collect();
                    let to = Grantee::Member(member.identity.user_id());
                    entries.extend(grants(me, &list, to, wraps));
                }
                KeyAction::SetOwners { version, owners } => {
                    let Ok(bytes) =
                        crypto::sign_owners(me, &list, version, &owners).and_then(|s| s.to_bytes())
                    else {
                        continue;
                    };
                    entries.push(LogEntry::Owners(bytes));
                }
                KeyAction::GrantLink(link, public) => {
                    let Ok(wraps) = crypto::wrap_history_for_link(ring, &list, &link, &public)
                    else {
                        continue;
                    };
                    let wraps = wraps.into_iter().map(|w| (w.epoch, w.wrapped)).collect();
                    entries.extend(grants(me, &list, Grantee::Link(link), wraps));
                }
            }
        }
        let state = self.lists.get_mut(&list).expect("checked above");
        for entry in entries {
            state.in_flight.push(entry.clone());
            self.outbox.push(Outgoing { list, entry });
        }
    }

    // ---- committing ops ----

    pub(crate) fn me_author(&self) -> Author {
        match &self.principal {
            Principal::Member(id) => Author::Member(id.user_id()),
            Principal::Guest(p) => Author::Guest {
                link_id: p.link,
                guest_key: p.key.public(),
            },
        }
    }

    /// My role in `list`, judged on what this device currently sees.
    pub(crate) fn local_actor(&self, state: &ListState, admin: &Admin) -> Option<Actor> {
        admin.actor(&self.me_author(), state.creator())
    }

    /// My role in `list` as this device sees it now, my unsent changes
    /// included.
    fn my_actor(&self, list: ListId) -> Option<Actor> {
        let state = self.lists.get(&list)?;
        self.local_actor(state, &state.admin_view())
    }

    /// Whether I may change `list` and what it holds, as this device sees
    /// it now: an owner or editor, or a guest on a live link (who changes
    /// tasks). A viewer (docs/adr/0053) or someone not in the list may
    /// not.
    pub fn can_edit(&self, list: ListId) -> bool {
        self.my_actor(list).is_some_and(Actor::edits_tasks)
    }

    /// Refuses as [`CommandError::ReadOnly`] when I'm a viewer of `list`
    /// (docs/adr/0053). For commands that write more than one op, or to
    /// more than one list, before they write anything; anything else is
    /// left to the checks in `commit`.
    pub fn check_not_viewer(&self, list: ListId) -> Result<(), CommandError> {
        match self.my_actor(list) {
            Some(Actor::Viewer) => Err(CommandError::ReadOnly),
            _ => Ok(()),
        }
    }

    pub(crate) fn commit(
        &mut self,
        list: ListId,
        kind: impl FnOnce(Hlc) -> OpKind,
    ) -> Result<Op, CommandError> {
        self.commit_with_head(list, kind, None)
    }

    /// [`commit`](Self::commit), carrying `head` rather than this
    /// device's head now (docs/adr/0028).
    fn commit_with_head(
        &mut self,
        list: ListId,
        kind: impl FnOnce(Hlc) -> OpKind,
        head: Option<LogHead>,
    ) -> Result<Op, CommandError> {
        self.commit_checked(list, kind, head, true)
    }

    /// [`commit`](Self::commit) without the local checks (the simulator's
    /// hostile writes).
    #[cfg(feature = "forge")]
    pub(crate) fn commit_unchecked(
        &mut self,
        list: ListId,
        kind: impl FnOnce(Hlc) -> OpKind,
    ) -> Result<Op, CommandError> {
        self.commit_checked(list, kind, None, false)
    }

    fn commit_checked(
        &mut self,
        list: ListId,
        kind: impl FnOnce(Hlc) -> OpKind,
        head: Option<LogHead>,
        check: bool,
    ) -> Result<Op, CommandError> {
        let state = self.lists.get(&list).ok_or(CommandError::UnknownList)?;
        let keyring = state.keyring().ok_or(CommandError::NoKey)?;
        let now = self.env.now_ms();
        let hlc = self.clock.now(now);
        let op = Op {
            hlc,
            list,
            kind: kind(hlc),
        };

        // Check locally with the same rules the log applies, so the user
        // gets an error now rather than a silent rejection later.
        let admin = state.admin_view();
        let actor = self.local_actor(state, &admin);
        let creator = state.creator().ok_or(CommandError::UnknownList)?;
        // The comment rules read the comments this device sees: only for
        // an op that holds one.
        let allowed = permitted(actor, &self.me_author(), &op, &admin, creator)
            && (!holds_comments(&op)
                || comments_permitted(actor, &self.me_author(), &op, &state.overlay()));
        if check && !allowed {
            // A viewer's change is refused here, before it shows or is
            // queued (docs/adr/0053).
            return Err(if actor == Some(Actor::Viewer) {
                CommandError::ReadOnly
            } else {
                CommandError::NotAllowed
            });
        }
        drop(admin);
        if check && !extensions_permitted(&op, &state.overlay()) {
            return Err(CommandError::NotAllowed);
        }
        if check && !documents_permitted(&op, &state.overlay()) {
            return Err(CommandError::TooManyFiles);
        }
        if check && !views_permitted(&op, &state.overlay()) {
            return Err(CommandError::InvalidView);
        }
        // What `0x01` can't carry waits until everyone reads `0x02`
        // (docs/adr/0046).
        let mut version = state.ops_version();
        if version < OP_ENCODING_V2 && !op.fits_v1() {
            // My own pending ops count too: they say what my devices read
            // (docs/adr/0047), as a new vault's create op does.
            version = state.ops_version_with(&op);
            if check && version < OP_ENCODING_V2 {
                return Err(CommandError::NeedsNewerApps);
            }
        }

        // Every op this core writes reads back the same in `0x02`
        // (docs/adr/0046): in debug builds, so every test checks it.
        debug_assert_eq!(
            Op::decode(list, &op.encode_v2(Some(state.head()))),
            Ok(op.clone()),
            "0x02 round trip"
        );

        let mine_now = state.head();
        let payload = Zeroizing::new(op.encode_as(version, Some(head.unwrap_or(mine_now))));
        let blob = match &self.principal {
            Principal::Member(id) => {
                crypto::seal_member_op(id, keyring, &list, OP_CONTEXT, &payload)?
            }
            Principal::Guest(p) => {
                crypto::seal_guest_op(&p.key, &p.cert, keyring, &list, OP_CONTEXT, &payload)?
            }
        };
        let state = self.lists.get_mut(&list).expect("checked above");
        state.watch.last_head = Some((mine_now.len, now));
        state.pending.push((op.clone(), blob.clone()));
        self.outbox.push(Outgoing {
            list,
            entry: LogEntry::Op(blob),
        });
        Ok(op)
    }

    pub(crate) fn random<const N: usize>(&mut self) -> [u8; N] {
        let mut b = [0u8; N];
        self.env.fill_random(&mut b);
        b
    }

    fn task(&self, id: TaskId) -> Result<Task, CommandError> {
        self.snapshot()
            .task(id)
            .cloned()
            .ok_or(CommandError::UnknownTask)
    }

    fn update_task(&mut self, id: TaskId, fields: Vec<TaskField>) -> Result<(), CommandError> {
        let task = self.task(id)?;
        self.commit(task.list_id, |_| OpKind::UpdateTask { task: id, fields })?;
        Ok(())
    }

    fn update_list(&mut self, id: ListId, fields: Vec<ListField>) -> Result<(), CommandError> {
        if self.snapshot().list(id).is_none() && !self.is_helper_list(id) {
            return Err(CommandError::UnknownList);
        }
        self.commit(id, |_| OpKind::UpdateList { fields })?;
        Ok(())
    }

    /// Whether `list` is a live recovery helper's list (docs/adr/0053),
    /// which no snapshot shows, and not one I'm declining.
    pub(crate) fn is_helper_list(&self, list: ListId) -> bool {
        !self.declining.contains(&list)
            && self
                .lists
                .get(&list)
                .is_some_and(|s| s.overlay().live_kind(list) == Some(ListKind::Helper))
    }

    // ---- lists and sharing ----

    /// Creates a list: a fresh key (epoch 0), its signed announcement, and
    /// the create op naming this user the owner.
    pub fn create_list(&mut self, name: impl Into<String>) -> Result<ListId, CommandError> {
        self.create_list_with(name.into(), Vec::new())
    }

    pub(crate) fn create_list_with(
        &mut self,
        name: String,
        extra: Vec<ListField>,
    ) -> Result<ListId, CommandError> {
        let id = ListId::from_random_bytes(self.random());
        self.create_list_as(id, crypto::ListKeyring::new()?, name, extra)
    }

    /// Creates list `id` with `keyring` (epoch 0): a random one, or my
    /// Inbox's derived one (docs/adr/0027).
    fn create_list_as(
        &mut self,
        id: ListId,
        keyring: crypto::ListKeyring,
        name: String,
        extra: Vec<ListField>,
    ) -> Result<ListId, CommandError> {
        // Once all my devices read hybrid wraps, a new list's first key
        // goes out in one (docs/adr/0030).
        let now = self.env.now_ms();
        let hybrid = self.hybrid_ready_at(now);
        let Principal::Member(me) = &self.principal else {
            return Err(CommandError::NotAllowed);
        };
        let key = keyring.current();
        let announcement = crypto::announce_key(
            me,
            &id,
            key,
            KeyChangeReason::ListCreated,
            &[me.user_id()],
            &[],
        )?
        .to_bytes()?;
        let wrap = if hybrid {
            crypto::wrap_list_key_for_member_hybrid(key, &id, me.public(), me.kem_public())?
        } else {
            crypto::wrap_list_key_for_member(key, &id, me.public())?
        };
        let user = me.user_id();
        let keys = MemberKeys {
            sign: me.public().sign,
            agree: me.public().agree,
        };

        let genesis = LogEntry::KeyEpoch {
            announcement,
            member_wraps: vec![(user, wrap)],
            link_wraps: vec![],
        };
        let mut state = ListState::created(id, user, keyring);
        // In flight like any key entry of mine: if the relay loses it, it
        // goes up again (`settle_lost`).
        state.in_flight.push(genesis.clone());
        self.lists.insert(id, state);
        self.outbox.push(Outgoing {
            list: id,
            entry: genesis,
        });

        let snapshot = self.snapshot();
        let last = snapshot
            .lists
            .iter()
            .max_by(|a, b| list_order(a, b))
            .map(|l| l.sort_key.clone());
        let entropy = u16::from_le_bytes(self.random());
        let sort_key = FractionalIndex::between_jittered(last.as_ref(), None, entropy)?;
        let owner = Member {
            user,
            keys,
            role: Role::Owner,
            display_name: None,
        };
        let mut fields = vec![
            ListField::Name(name),
            ListField::SortKey(sort_key),
            ListField::Member {
                user,
                member: Some(owner),
            },
        ];
        fields.extend(extra);
        self.commit(id, |_| OpKind::CreateList { fields })?;
        Ok(id)
    }

    /// Follows a list this user was invited to. `creator` comes from the
    /// invitation: a server log whose genesis is signed by anyone else is
    /// refused, so the server can't substitute a list of its own.
    ///
    /// A list someone else created is also recorded in my personal list, so
    /// my other devices follow it too (docs/adr/0017).
    ///
    /// Joining counts as accepting: an invitation to `list` waiting for my
    /// answer goes away, and an earlier decline no longer holds.
    pub fn join_list(&mut self, list: ListId, creator: UserId) {
        self.invitations.remove(&list);
        self.declining.remove(&list);
        self.lists
            .entry(list)
            .or_insert_with(|| ListState::joined(list, Some(creator)));
        let Some(me) = self.user_id() else { return };
        let personal = self.personal();
        let recorded = personal.followed.get(&list).map(|(_, c)| *c) == Some(Some(creator))
            && !personal.has_declined(&list);
        // A list I created is recorded only once I left it: joining it
        // again (an invitation, or its link) undoes the leave. Discovery
        // doesn't join such a list (`stopped_following`).
        let mine_left = creator == me && personal.followed.contains_key(&list);
        if (creator != me || mine_left) && !recorded {
            // Best effort: the list is followed here either way.
            let _ = self.write_personal(ListField::Followed {
                list,
                creator: Some(creator),
            });
        }
    }

    // ---- my Inbox (docs/adr/0027) ----

    /// My Inbox's list id, derived from my identity seed: the same on all
    /// my devices and after a restore. `None` for a guest.
    pub fn inbox_id(&self) -> Option<ListId> {
        match &self.principal {
            Principal::Member(me) => Some(crypto::derive_inbox(me.seed()).list),
            Principal::Guest(_) => None,
        }
    }

    /// Whether `list` is my Inbox.
    pub fn is_inbox(&self, list: ListId) -> bool {
        self.inbox_id() == Some(list)
    }

    /// Makes my Inbox if this device doesn't follow it yet, and returns
    /// its id. Its id and first key come from my seed, so another device
    /// of mine that made it before they synced made the same list: the
    /// log keeps whichever start arrived first and refuses the other
    /// (a second genesis and a second create op), while both devices'
    /// tasks, sealed under the same key, count. Guests have none.
    pub fn ensure_inbox(&mut self, name: &str) -> Result<ListId, CommandError> {
        let crypto::InboxKeys { list, key } = match &self.principal {
            Principal::Member(me) => crypto::derive_inbox(me.seed()),
            Principal::Guest(_) => return Err(CommandError::NotAllowed),
        };
        if self.lists.contains_key(&list) {
            return Ok(list);
        }
        let keyring = crypto::ListKeyring::from_key(key);
        self.create_list_as(list, keyring, name.to_string(), Vec::new())
    }

    // ---- my devices (docs/adr/0017) ----

    /// What my personal lists hold, merged, my own unsent changes included.
    /// Whether my personal lists say I stopped following `list`: I left
    /// it, or an owner removed me (docs/adr/0017). Discovery doesn't
    /// follow such a list again, even one I created; being added back
    /// comes as an invitation.
    pub(crate) fn stopped_following(&self, list: ListId) -> bool {
        matches!(self.personal().followed.get(&list), Some((_, None)))
    }

    /// What's mine across my devices: every live personal list of mine,
    /// merged.
    pub fn personal(&self) -> Personal {
        let mut out = Personal::default();
        for id in self.personal_lists() {
            out.merge(&self.lists[&id].overlay().personal());
        }
        out
    }

    /// My personal lists: live, marked personal, created by me (anyone can
    /// mark a list personal and add me; only mine count).
    fn personal_lists(&self) -> Vec<ListId> {
        let Some(me) = self.user_id() else {
            return Vec::new();
        };
        self.lists
            .iter()
            .filter(|(id, s)| s.creator_now() == Some(me) && s.overlay().is_personal(**id))
            .map(|(id, _)| *id)
            .collect()
    }

    /// Writes to my personal list, creating it if there is none yet. With
    /// several (made on two devices before they synced), the smallest id.
    pub(crate) fn write_personal(&mut self, field: ListField) -> Result<(), CommandError> {
        self.write_personal_fields(vec![field])
    }

    /// [`write_personal`](Self::write_personal) with several fields, in
    /// one op. Nothing is written for none.
    pub(crate) fn write_personal_fields(
        &mut self,
        fields: Vec<ListField>,
    ) -> Result<(), CommandError> {
        if fields.is_empty() {
            return Ok(());
        }
        let id = match self.personal_lists().first() {
            Some(id) => *id,
            None => self.create_list_with(String::new(), vec![ListField::Personal(true)])?,
        };
        self.commit(id, |_| OpKind::UpdateList { fields })?;
        Ok(())
    }

    /// My identity sealed for the new device that showed `target`, followed
    /// by `extra` (docs/adr/0017). Members only.
    pub fn seal_identity_for(
        &self,
        target: &crypto::PairingTarget,
        extra: &[u8],
    ) -> Result<Vec<u8>, CommandError> {
        let Principal::Member(me) = &self.principal else {
            return Err(CommandError::NotAllowed);
        };
        let mut payload = Zeroizing::new(Vec::with_capacity(32 + extra.len()));
        payload.extend_from_slice(me.seed().expose_bytes());
        payload.extend_from_slice(extra);
        Ok(crypto::seal_for_pairing(target, &payload)?)
    }

    /// When all-day tasks remind me, as my devices share it: minutes after
    /// midnight, `None` until one of them set it (docs/adr/0031).
    pub fn all_day_reminder_time(&self) -> Option<u16> {
        self.personal().all_day_reminder_time()
    }

    /// Sets when all-day tasks remind me on all my devices (docs/adr/0031).
    /// Written only when it changes, alone in its op.
    pub fn set_all_day_reminder_time(&mut self, at: Option<u16>) -> Result<(), CommandError> {
        if at.is_some_and(|m| m >= crate::replica::MINUTES_PER_DAY) {
            return Err(CommandError::NotAllowed);
        }
        if self.all_day_reminder_time() != at {
            self.write_personal(ListField::AllDayReminderTime(at))?;
        }
        Ok(())
    }

    /// My profile (issue #5), shared by my devices.
    pub fn profile(&self) -> Option<Profile> {
        self.personal().profile.map(|(_, p)| p)
    }

    /// Sets my profile and shows it in every list I share with someone.
    pub fn set_profile(&mut self, profile: Profile) -> Result<(), CommandError> {
        if !profile.is_valid() {
            return Err(CommandError::NotAllowed);
        }
        if self.profile().as_ref() != Some(&profile) {
            self.write_personal(ListField::MyProfile(profile))?;
        }
        for list in self.lists() {
            self.publish_profile_in(list);
        }
        Ok(())
    }

    /// The profiles members show in `list`.
    pub fn profiles(&self, list: ListId) -> BTreeMap<UserId, Profile> {
        self.lists
            .get(&list)
            .map(|s| s.overlay().profiles(list))
            .unwrap_or_default()
    }

    /// The members of `list` who have opened it on a device of theirs:
    /// each wrote a profile record there, an empty one if they have no
    /// profile. Someone added who isn't among them hasn't accepted yet.
    pub fn joined(&self, list: ListId) -> BTreeSet<UserId> {
        self.lists
            .get(&list)
            .map(|s| s.overlay().profile_writers(list))
            .unwrap_or_default()
    }

    /// Writes my profile into `list` if someone else can see it there and
    /// it isn't there yet. Without a profile it writes an empty record,
    /// once: that is how the others see that I follow the list. Best
    /// effort: a list I can't write to is skipped.
    fn publish_profile_in(&mut self, list: ListId) {
        let Some(me) = self.user_id() else {
            return;
        };
        let profile = self.profile();
        let Some(state) = self.lists.get(&list) else {
            return;
        };
        if state.overlay().is_personal(list) || self.declining.contains(&list) {
            return;
        }
        let admin = state.admin_view();
        let i_am_member = admin.members().any(|m| m.user == me);
        let shared = admin.members().any(|m| m.user != me) || admin.links().next().is_some();
        drop(admin);
        if !i_am_member || !shared {
            return;
        }
        let there = match &profile {
            Some(p) => self.profiles(list).get(&me) == Some(p),
            None => self.joined(list).contains(&me),
        };
        if there {
            return;
        }
        let _ = self.commit(list, |_| OpKind::UpdateList {
            fields: vec![ListField::Profile { user: me, profile }],
        });
    }

    // ---- replacing an identity (docs/adr/0025) ----

    /// Whether this device has one of my personal lists yet. Before its
    /// first sync, a new device of mine hasn't: writing to one then would
    /// start a second.
    pub fn has_personal_list(&self) -> bool {
        !self.personal_lists().is_empty()
    }

    /// My signed recovery pin, as my personal lists hold it.
    pub fn my_recovery_pin(&self) -> Option<Vec<u8>> {
        let me = self.user_id()?;
        self.personal_lists().into_iter().find_map(|id| {
            self.lists[&id]
                .admin_view()
                .recovery_pin(&me)
                .map(<[u8]>::to_vec)
        })
    }

    /// Keeps my recovery pin in my personal lists, so every device of mine
    /// can pin it in my lists and at the relay without the recovery secret,
    /// and pins it in every list I'm in. The first pin stays: a different
    /// one later is ignored.
    pub fn set_recovery_pin(&mut self, pin: &crypto::RecoveryPin) -> Result<(), CommandError> {
        if self.user_id() != Some(pin.user_id()) || pin.verify().is_err() {
            return Err(CommandError::NotAllowed);
        }
        if self.my_recovery_pin().is_none() {
            self.write_personal(ListField::RecoveryPin(pin.to_bytes()))?;
        }
        for list in self.lists() {
            self.publish_recovery_pin_in(list);
        }
        Ok(())
    }

    /// Pins my recovery key in `list` if I'm a member and it has none for
    /// me yet. Best effort, like my profile.
    fn publish_recovery_pin_in(&mut self, list: ListId) {
        let (Some(me), Some(pin)) = (self.user_id(), self.my_recovery_pin()) else {
            return;
        };
        let Some(state) = self.lists.get(&list) else {
            return;
        };
        if self.declining.contains(&list) {
            return;
        }
        let admin = state.admin_view();
        if !admin.members().any(|m| m.user == me) || admin.recovery_key(&me).is_some() {
            return;
        }
        drop(admin);
        let _ = self.commit(list, |_| OpKind::UpdateList {
            fields: vec![ListField::RecoveryPin(pin)],
        });
    }

    // ---- hybrid key wraps (docs/adr/0030) ----

    /// The devices of mine that read hybrid key wraps, as my personal lists
    /// say (each writes its own record).
    fn hybrid_devices(&self) -> BTreeSet<DeviceId> {
        self.personal()
            .device_wraps
            .into_iter()
            .filter(|(_, v)| *v >= crypto::MEMBER_WRAP_V2)
            .map(|(d, _)| d)
            .collect()
    }

    /// Whether every device of mine in use reads hybrid wraps, so owners
    /// may send me one: this device has said so in my personal list, and
    /// so has every device that signed something as me, in any list this
    /// device follows, within [`DEVICE_IN_USE_HOURS`]. A device that has
    /// said nothing for longer (set aside, reinstalled, lost) no longer
    /// holds the switch up. Always false for a guest.
    pub fn hybrid_ready(&mut self) -> bool {
        let now = self.env.now_ms();
        self.hybrid_ready_at(now)
    }

    fn hybrid_ready_at(&self, now_ms: u64) -> bool {
        let Some(me) = self.user_id() else {
            return false;
        };
        let ready = self.hybrid_devices();
        if !ready.contains(&self.device()) {
            return false;
        }
        let since = Received::hour_of(now_ms).saturating_sub(DEVICE_IN_USE_HOURS);
        self.lists.values().all(|s| {
            s.writers(&me)
                .all(|(device, hour)| hour < since || ready.contains(&device))
        })
    }

    /// Hybrid wraps, my side (docs/adr/0030). Says in my personal list that
    /// this device reads them; once every device of mine in use has said
    /// so, publishes my ML-KEM key in every list I'm a member of, so owners
    /// wrap to me with hybrid wraps from then on.
    ///
    /// Run at the end of a sync round, once every list is downloaded, my
    /// personal lists too: then the records other devices of mine wrote
    /// are here. Only into a personal list I have already: none is made
    /// for this alone (the apps make one when they pin my recovery key,
    /// docs/adr/0025), and until there is one, my wraps stay classic.
    pub fn publish_hybrid_key(&mut self) {
        if self.user_id().is_none() || !self.has_personal_list() {
            return;
        }
        if !self.hybrid_devices().contains(&self.device()) {
            let device = self.device();
            // Best effort, like my profile: next round tries again.
            let _ = self.write_personal(ListField::DeviceWraps {
                device,
                version: crypto::MEMBER_WRAP_V2,
            });
        }
        if !self.hybrid_ready() {
            return;
        }
        for list in self.lists() {
            self.publish_kem_key_in(list);
        }
    }

    /// Publishes my ML-KEM key in `list` if I'm a member and it has none
    /// of mine yet. Best effort, like my profile.
    fn publish_kem_key_in(&mut self, list: ListId) {
        let Principal::Member(me) = &self.principal else {
            return;
        };
        let (user, statement) = (me.user_id(), me.kem_key_statement().to_bytes());
        let Some(state) = self.lists.get(&list) else {
            return;
        };
        if self.declining.contains(&list) {
            return;
        }
        let admin = state.admin_view();
        if !admin.members().any(|m| m.user == user) || admin.kem_key(&user).is_some() {
            return;
        }
        drop(admin);
        let _ = self.commit(list, |_| OpKind::UpdateList {
            fields: vec![ListField::KemKey(statement)],
        });
    }

    // ---- the op encoding (docs/adr/0046) ----

    /// The devices of mine that read ops in `0x02`, as my personal lists
    /// say (each writes its own record).
    fn ops_devices(&self) -> BTreeSet<DeviceId> {
        self.personal()
            .device_ops
            .into_iter()
            .filter(|(_, v)| *v >= OP_ENCODING_V2)
            .map(|(d, _)| d)
            .collect()
    }

    /// Whether every device of mine in use reads ops in `0x02`, counted as
    /// for hybrid wraps ([`hybrid_ready`](Self::hybrid_ready)), this one
    /// always. Always false for a guest.
    pub fn ops_ready(&mut self) -> bool {
        let Some(me) = self.user_id() else {
            return false;
        };
        // This device reads `0x02` whether or not it said so yet. My other
        // devices in use have to have said so.
        let mut ready = self.ops_devices();
        ready.insert(self.device());
        let since = Received::hour_of(self.env.now_ms()).saturating_sub(DEVICE_IN_USE_HOURS);
        self.lists.values().all(|s| {
            s.writers(&me)
                .all(|(device, hour)| hour < since || ready.contains(&device))
        })
    }

    /// The op encoding, my side (docs/adr/0046). Says in my personal list
    /// that this device reads `0x02`; once every device of mine in use has
    /// said so, says in every list I'm a member of that I do, so the list
    /// goes to `0x02` once everyone on it has.
    ///
    /// Run at the end of a sync round, like
    /// [`publish_hybrid_key`](Self::publish_hybrid_key), and only into a
    /// personal list I have already.
    pub fn publish_ops_version(&mut self) {
        if self.user_id().is_none() || !self.has_personal_list() {
            return;
        }
        if !self.ops_devices().contains(&self.device()) {
            let device = self.device();
            // Best effort, like my profile: next round tries again.
            let _ = self.write_personal(ListField::DeviceOps {
                device,
                version: OP_ENCODING_V2,
            });
        }
        if !self.ops_ready() {
            return;
        }
        for list in self.lists() {
            self.publish_ops_version_in(list);
        }
    }

    /// Says in `list` that all my devices read `0x02`, if I'm a member and
    /// haven't said so there yet. Best effort.
    fn publish_ops_version_in(&mut self, list: ListId) {
        let Some(me) = self.user_id() else {
            return;
        };
        let Some(state) = self.lists.get(&list) else {
            return;
        };
        if self.declining.contains(&list) {
            return;
        }
        if !state.admin_view().members().any(|m| m.user == me)
            || state
                .overlay()
                .ops_versions(list)
                .get(&me)
                .is_some_and(|&v| v >= OP_ENCODING_V2)
        {
            return;
        }
        let _ = self.commit(list, |_| OpKind::UpdateList {
            fields: vec![ListField::OpsVersion {
                user: me,
                version: OP_ENCODING_V2,
            }],
        });
    }

    /// The op encoding `list`'s ops go out in (docs/adr/0046), if this
    /// device knows the list.
    pub fn list_ops_version(&self, list: ListId) -> Option<u8> {
        Some(self.lists.get(&list)?.ops_version())
    }

    /// Whether `list`'s current key went out in hybrid wraps only
    /// (docs/adr/0030): then a recording of the relay can't be opened by
    /// breaking X25519 alone. `None` if this device doesn't know the list
    /// or its first key yet.
    pub fn list_hybrid(&self, list: ListId) -> Option<bool> {
        self.lists.get(&list)?.current_epoch_hybrid()
    }

    /// Before moving to `new`: adds it, as an owner, to every list I own,
    /// so it gets every key epoch through the usual grants while I can
    /// still give them.
    pub fn prepare_move(&mut self, new: &PublicIdentity) -> Result<(), CommandError> {
        let me = self.user_id().ok_or(CommandError::NotAllowed)?;
        let new_id = new.user_id();
        let owned: Vec<ListId> = self
            .lists
            .iter()
            .filter(|(id, _)| !self.declining.contains(id))
            .filter(|(_, s)| {
                let admin = s.admin_view();
                admin
                    .members()
                    .any(|m| m.user == me && m.role == Role::Owner)
                    && !admin.members().any(|m| m.user == new_id)
            })
            .map(|(id, _)| *id)
            .collect();
        let member = Member {
            user: new_id,
            keys: MemberKeys {
                sign: new.sign,
                agree: new.agree,
            },
            role: Role::Owner,
            display_name: None,
        };
        // My personal lists too, which `add_member` doesn't show.
        for list in owned {
            self.commit(list, |_| OpKind::UpdateList {
                fields: vec![ListField::Member {
                    user: new_id,
                    member: Some(member.clone()),
                }],
            })?;
        }
        Ok(())
    }

    /// Whether the move in `statement` can go out: nothing waits to be
    /// uploaded, and in every list I'm in, the log pins my recovery key and,
    /// where I'm a key owner, the new identity is a member holding every
    /// key epoch. Otherwise the move would leave a list nobody can manage.
    pub fn move_ready(&self, statement: &[u8]) -> bool {
        let (Some(me), Ok(m)) = (self.user_id(), crypto::Moved::from_bytes(statement)) else {
            return false;
        };
        let new = m.new_id();
        if m.old_id() != me || !self.outbox.is_empty() {
            return false;
        }
        self.lists
            .iter()
            .filter(|(id, _)| !self.declining.contains(id))
            .all(|(_, s)| {
                let admin = s.admin();
                // After a full download, a list with no valid start holds
                // nothing to move (one made on a device that never
                // uploaded it, say).
                if !admin.is_created() || !admin.members().any(|m| m.user == me) {
                    return true;
                }
                admin.recovery_key(&me).is_some()
                    && (!s.key_owners().contains(&me)
                        || (admin.members().any(|m| m.user == new) && s.holds_every_epoch(&new)))
            })
    }

    /// My sidebar layout, as the client encodes it, shared by my devices.
    pub fn layout(&self) -> Option<Vec<u8>> {
        self.personal().layout.map(|(_, b)| b)
    }

    /// Saves my sidebar layout to my personal list, unless it's unchanged.
    pub fn set_layout(&mut self, layout: Vec<u8>) -> Result<(), CommandError> {
        if self.layout().as_deref() == Some(&layout[..]) {
            return Ok(());
        }
        self.write_personal(ListField::Layout(layout))
    }

    /// Records in my personal lists that I left `list`, so a new device of
    /// mine doesn't follow it (docs/adr/0017, #63). A list I created too:
    /// discovery would otherwise follow it again, and my other devices
    /// keep it. Not for a removal read in the log: a device can't tell an
    /// owner removing me from another device of mine leaving because I
    /// declined, and recording that would undo an accept on a third device
    /// that came after.
    fn record_unfollow(&mut self, list: ListId) {
        if self.user_id().is_none() || self.lists.get(&list).and_then(ListState::creator).is_none()
        {
            return;
        }
        if !self.stopped_following(list) {
            // Best effort, like joining: this device has left either way.
            let _ = self.write_personal(ListField::Followed {
                list,
                creator: None,
            });
        }
    }

    /// Records the lists someone else created that this device follows and
    /// my personal lists don't name at all: joined before joining recorded
    /// them (61accd3), so a new device would miss them (#63).
    ///
    /// Only once a sync round has downloaded every list, my personal lists
    /// included: an entry another device wrote, a leave too, is then here,
    /// and a list named at all is left as it is. A list I'm no longer in,
    /// or am leaving, isn't recorded.
    pub(crate) fn record_missing_follows(&mut self) {
        let Some(me) = self.user_id() else { return };
        let personal = self.personal();
        let missing: Vec<(ListId, UserId)> = self
            .lists
            .iter()
            .filter(|(id, s)| !s.overlay().is_personal(**id))
            .filter_map(|(id, s)| Some((*id, s.creator().filter(|c| *c != me)?)))
            .filter(|(id, _)| {
                !personal.followed.contains_key(id)
                    && !personal.has_declined(id)
                    && !self.declining.contains(id)
                    && self.still_participant(*id) != Some(false)
            })
            .collect();
        for (list, creator) in missing {
            let _ = self.write_personal(ListField::Followed {
                list,
                creator: Some(creator),
            });
        }
    }

    /// Records that I no longer follow the lists an owner removed me from
    /// (#78), so a new device of mine doesn't bring them back. Like
    /// [`record_missing_follows`](Self::record_missing_follows), only once
    /// a round has downloaded every list, my personal lists included.
    ///
    /// Only a removal someone else wrote: one I wrote, on any device, is a
    /// leave (recorded with it) or a decline (recorded as declined), and
    /// recording it here could undo an accept on another device. Only a
    /// removal newer than my latest follow: joining again afterwards (an
    /// invitation link, before an owner adds me back) stays.
    pub(crate) fn record_removals(&mut self) {
        let Some(me) = self.user_id() else { return };
        let personal = self.personal();
        let removed: Vec<ListId> = self
            .lists
            .iter()
            .filter(|(id, s)| !s.overlay().is_personal(**id) && !self.declining.contains(id))
            .filter(|(_, s)| s.creator().is_some_and(|c| c != me))
            .filter(|(id, s)| {
                let Some(at) = s.admin().removed_by_another(&me) else {
                    return false;
                };
                matches!(personal.followed.get(id), Some((since, Some(_))) if *since < at)
                    && self.still_participant(**id) == Some(false)
            })
            .map(|(id, _)| *id)
            .collect();
        for list in removed {
            self.record_unfollow(list);
        }
    }

    /// Stops following the lists my personal lists say I no longer follow
    /// (I left, or an owner removed me: #78), on every device of mine, so
    /// they all show the same lists and, if I'm added back, the same
    /// invitation. A list with changes of mine still to upload (the leave
    /// itself) waits until they're sent. A list I created goes too, once I
    /// left it. Lists I'm declining are left to their own rules.
    pub(crate) fn unfollow_personal(&mut self) {
        if self.user_id().is_none() {
            return;
        }
        let personal = self.personal();
        let stopped: Vec<ListId> = self
            .lists
            .iter()
            .filter(|(id, s)| {
                matches!(personal.followed.get(id), Some((_, None)))
                    && !s.overlay().is_personal(**id)
                    && !self.declining.contains(id)
                    && s.pending.is_empty()
                    && !self.outbox.iter().any(|o| o.list == **id)
            })
            .map(|(id, _)| *id)
            .collect();
        for list in stopped {
            self.lists.remove(&list);
            self.invitations.remove(&list);
        }
    }

    /// Follows the lists my personal lists name that this device doesn't
    /// follow yet, with the creators they name.
    fn follow_personal(&mut self) {
        let personal = self.personal();
        let missing: Vec<(ListId, UserId)> = personal
            .following()
            .filter(|(l, _)| !self.lists.contains_key(l) && !personal.has_declined(l))
            .collect();
        for (list, creator) in missing {
            self.lists
                .insert(list, ListState::joined(list, Some(creator)));
        }
    }

    /// Renames list `id`.
    pub fn rename_list(&mut self, id: ListId, name: impl Into<String>) -> Result<(), CommandError> {
        self.update_list(id, vec![ListField::Name(name.into())])
    }

    /// Sets the list's icon and color (issue #52), for every member.
    ///
    /// Writes only what differs from the appearance the snapshot shows, in
    /// one op. So a change to the color leaves the icon to whoever changes
    /// it at the same time, and keeps a stored icon only a newer app knows
    /// (shown here as the default).
    pub fn set_list_appearance(
        &mut self,
        id: ListId,
        appearance: ListAppearance,
    ) -> Result<(), CommandError> {
        let snapshot = self.snapshot();
        let shown = &snapshot
            .list(id)
            .ok_or(CommandError::UnknownList)?
            .appearance;
        let mut fields = Vec::new();
        if appearance.icon != shown.icon {
            fields.push(ListField::Icon(appearance.icon));
        }
        if appearance.color != shown.color {
            fields.push(ListField::Color(appearance.color));
        }
        if fields.is_empty() {
            // Nothing to write; a guest is still refused, as for a change.
            let state = self.lists.get(&id).ok_or(CommandError::UnknownList)?;
            return match self.local_actor(state, &state.admin_view()) {
                Some(Actor::Owner | Actor::Editor) => Ok(()),
                Some(Actor::Viewer) => Err(CommandError::ReadOnly),
                _ => Err(CommandError::NotAllowed),
            };
        }
        self.commit(id, |_| OpKind::UpdateList { fields })?;
        Ok(())
    }

    /// Archives list `id`, or brings it back.
    pub fn set_list_archived(&mut self, id: ListId, archived: bool) -> Result<(), CommandError> {
        self.update_list(id, vec![ListField::Archived(archived)])
    }

    /// Deletes list `id`.
    pub fn delete_list(&mut self, id: ListId) -> Result<(), CommandError> {
        self.update_list(id, vec![ListField::Deleted(true)])
    }

    /// Adds (or changes the role of) a member. Owners only. An owner device
    /// then gives them the list's keys automatically.
    pub fn add_member(
        &mut self,
        list: ListId,
        member: PublicIdentity,
        role: Role,
    ) -> Result<(), CommandError> {
        let user = member.user_id();
        let keys = MemberKeys {
            sign: member.sign,
            agree: member.agree,
        };
        let m = Member {
            user,
            keys,
            role,
            display_name: None,
        };
        self.update_list(
            list,
            vec![ListField::Member {
                user,
                member: Some(m),
            }],
        )?;
        // Now someone else sees this list: show them who I am.
        self.publish_profile_in(list);
        Ok(())
    }

    /// Removes a member (or, with your own id, leaves the list). Links the
    /// member created stop working too, since they know those secrets. An
    /// owner device then rotates the list key.
    ///
    /// An owner can leave only once another owner holds every key epoch,
    /// so the list is never stranded without anyone able to manage keys.
    pub fn remove_member(&mut self, list: ListId, user: UserId) -> Result<(), CommandError> {
        let state = self.lists.get(&list).ok_or(CommandError::UnknownList)?;
        let admin = state.admin_view().into_owned();
        if self.user_id() == Some(user) {
            let i_own = admin
                .members()
                .any(|m| m.user == user && m.role == Role::Owner);
            if i_own && !state.another_owner_has_all_keys(&user) {
                return Err(CommandError::NotAllowed);
            }
        }
        let mut fields = vec![ListField::Member { user, member: None }];
        // Only an owner writes share links. Someone else leaving (an
        // owner made editor or viewer since) leaves them be: a link stops
        // working once its creator isn't a member anyway.
        let i_own = self.user_id().is_some_and(|me| {
            admin
                .members()
                .any(|m| m.user == me && m.role == Role::Owner)
        });
        fields.extend(
            admin
                .links()
                .filter(|l| i_own && l.created_by == user && !l.revoked)
                .map(|l| ListField::ShareLink {
                    id: l.id,
                    link: Some(ShareLink {
                        revoked: true,
                        ..l.clone()
                    }),
                }),
        );
        self.update_list(list, fields)?;
        if self.user_id() == Some(user) {
            self.record_unfollow(list);
        }
        Ok(())
    }

    /// Creates a share link for browser guests and returns its URL. The URL
    /// holds the link's secret, which is stored nowhere else: share it, don't
    /// log it.
    pub fn create_share_link(
        &mut self,
        list: ListId,
        label: Option<String>,
        base_url: &str,
    ) -> Result<(ShareLinkId, Zeroizing<String>), CommandError> {
        let creator = self.user_id().ok_or(CommandError::NotAllowed)?;
        let list_creator = self
            .lists
            .get(&list)
            .and_then(ListState::creator)
            .ok_or(CommandError::UnknownList)?;
        let id = ShareLinkId::from_random_bytes(self.random());
        let secret = ShareLinkSecret::generate()?;
        let public = crypto::LinkKeys::derive(&secret, &id).public();
        let link = ShareLink {
            id,
            created_by: creator,
            label,
            revoked: false,
            auth_key: public.auth.0,
            agree_key: public.agree,
        };
        self.update_list(
            list,
            vec![ListField::ShareLink {
                id,
                link: Some(link),
            }],
        )?;
        Ok((
            id,
            crypto::share_url(base_url, &id, &secret, &list, &list_creator),
        ))
    }

    /// Revokes a share link. An owner device then rotates the list key.
    pub fn revoke_share_link(
        &mut self,
        list: ListId,
        link: ShareLinkId,
    ) -> Result<(), CommandError> {
        let state = self.lists.get(&list).ok_or(CommandError::UnknownList)?;
        let existing = state
            .admin_view()
            .links()
            .find(|l| l.id == link)
            .cloned()
            .ok_or(CommandError::UnknownList)?;
        let revoked = ShareLink {
            revoked: true,
            ..existing
        };
        self.update_list(
            list,
            vec![ListField::ShareLink {
                id: link,
                link: Some(revoked),
            }],
        )
    }

    // ---- tasks ----

    /// Adds a task at the end of its siblings. With `parent`, adds a
    /// sub-task (one level only).
    pub fn add_task(
        &mut self,
        list: ListId,
        parent: Option<TaskId>,
        title: impl Into<String>,
    ) -> Result<TaskId, CommandError> {
        let snapshot = self.snapshot();
        let l = snapshot.list(list).ok_or(CommandError::UnknownList)?;
        if l.kind != ListKind::Tasks {
            return Err(CommandError::WrongKindOfList);
        }
        if let Some(pid) = parent {
            let p = snapshot.task(pid).ok_or(CommandError::UnknownTask)?;
            if p.is_subtask() {
                return Err(CommandError::ParentIsSubtask);
            }
            if p.list_id != list {
                return Err(CommandError::ParentInOtherList);
            }
        }
        let last = siblings(&snapshot, list, parent)
            .last()
            .map(|t| t.sort_key.clone());
        let id = TaskId::from_random_bytes(self.random());
        let entropy = u16::from_le_bytes(self.random());
        let sort_key = FractionalIndex::between_jittered(last.as_ref(), None, entropy)?;
        let fields = vec![TaskField::Title(title.into()), TaskField::SortKey(sort_key)];
        self.commit(list, |_| OpKind::CreateTask {
            task: id,
            parent,
            fields,
        })?;
        Ok(id)
    }

    /// Moves a task to `index` (clamped) among its siblings as the views
    /// show them: open tasks for a top-level task (the list view hides
    /// finished ones), every shown sub-task of its parent for a sub-task.
    pub fn move_task(&mut self, id: TaskId, index: usize) -> Result<(), CommandError> {
        let snapshot = self.snapshot();
        let task = snapshot.task(id).ok_or(CommandError::UnknownTask)?;
        let Some(parent) = task.parent else {
            let others: Vec<&Task> = siblings(&snapshot, task.list_id, None)
                .into_iter()
                .filter(|t| t.id != id && t.is_open())
                .collect();
            let index = index.min(others.len());
            let lower = index.checked_sub(1).map(|i| &others[i].sort_key);
            let upper = others.get(index).map(|t| &t.sort_key);
            let sort_key = self.key_between(lower, upper)?;
            return self.update_task(id, vec![TaskField::SortKey(sort_key)]);
        };
        let others: Vec<&Task> = snapshot
            .subtasks(parent)
            .into_iter()
            .filter(|t| t.id != id)
            .collect();
        let index = index.min(others.len());
        // A sub-task shown through another one sits where that one's key
        // puts it, so only the keys of the parent's own sub-tasks count.
        let own = |t: &&&Task| t.via.is_none();
        let lower = others[..index].iter().rfind(own).map(|t| &t.sort_key);
        let upper = others[index..].iter().find(own).map(|t| &t.sort_key);
        let sort_key = self.key_between(lower, upper)?;
        let mut fields = vec![TaskField::SortKey(sort_key)];
        if task.via.is_some() && !self.is_old_reader() {
            // Its key now orders it under the parent itself, so it has to
            // be linked there (docs/adr/0023). An old app only writes the
            // key.
            fields.insert(0, TaskField::Parent(Some(parent)));
        }
        self.update_task(id, fields)
    }

    /// A sort key between two neighbours. Equal neighbour keys (a
    /// concurrent-insert tie) leave no room between them; then just after
    /// the lower one.
    pub(crate) fn key_between(
        &mut self,
        lower: Option<&FractionalIndex>,
        upper: Option<&FractionalIndex>,
    ) -> Result<FractionalIndex, CommandError> {
        let entropy = u16::from_le_bytes(self.random());
        Ok(FractionalIndex::between_jittered(lower, upper, entropy)
            .or_else(|_| FractionalIndex::between_jittered(lower, None, entropy))?)
    }

    /// Retitles task `id`.
    pub fn set_title(&mut self, id: TaskId, title: impl Into<String>) -> Result<(), CommandError> {
        self.update_task(id, vec![TaskField::Title(title.into())])
    }

    /// Sets task `id`'s notes; `None` clears them.
    pub fn set_notes(&mut self, id: TaskId, notes: Option<String>) -> Result<(), CommandError> {
        self.update_task(id, vec![TaskField::Notes(notes)])
    }

    /// Plans a task, or moves just this occurrence of a recurring task (the
    /// series and its next dates are unaffected).
    pub fn set_planned_for(&mut self, id: TaskId, when: Option<When>) -> Result<(), CommandError> {
        self.update_task(id, vec![TaskField::PlannedFor(when)])
    }

    /// Sets task `id`'s deadline; `None` clears it.
    pub fn set_deadline(&mut self, id: TaskId, when: Option<When>) -> Result<(), CommandError> {
        self.update_task(id, vec![TaskField::Deadline(when)])
    }

    /// Flags or unflags a task (docs/adr/0039). The field is written alone:
    /// an app without it drops the whole op. Flagging also clears the
    /// task's place in my Today, so it comes first (docs/adr/0043).
    pub fn set_flagged(&mut self, id: TaskId, flagged: bool) -> Result<(), CommandError> {
        self.update_task(id, vec![TaskField::Flagged(flagged)])?;
        if flagged {
            self.clear_today_place(id)?;
        }
        Ok(())
    }

    /// Sets (`Some`, one CBOR item) or deletes (`None`) extension field
    /// `name` on a task (docs/adr/0046). Needs the list on `0x02`.
    pub fn set_task_extension(
        &mut self,
        id: TaskId,
        name: &str,
        value: Option<Vec<u8>>,
    ) -> Result<(), CommandError> {
        let task = self.task(id)?;
        let fields = [(name.to_string(), value.clone())];
        if !extension_ok(name, value.as_deref())
            || !extensions_fit(&self.task_extensions(id), &fields)
        {
            return Err(CommandError::InvalidExtension);
        }
        self.commit(task.list_id, |_| OpKind::UpdateTask {
            task: id,
            fields: vec![TaskField::Extension {
                name: name.to_string(),
                value,
            }],
        })?;
        Ok(())
    }

    /// Sets or deletes extension field `name` on a list, as
    /// [`set_task_extension`](Self::set_task_extension).
    pub fn set_list_extension(
        &mut self,
        id: ListId,
        name: &str,
        value: Option<Vec<u8>>,
    ) -> Result<(), CommandError> {
        let fields = [(name.to_string(), value.clone())];
        if !extension_ok(name, value.as_deref())
            || !extensions_fit(&self.list_extensions(id), &fields)
        {
            return Err(CommandError::InvalidExtension);
        }
        self.update_list(
            id,
            vec![ListField::Extension {
                name: name.to_string(),
                value,
            }],
        )
    }

    /// A task's extension fields (docs/adr/0046): name and value's CBOR,
    /// as this device sees them.
    pub fn task_extensions(&self, id: TaskId) -> BTreeMap<String, Vec<u8>> {
        let Some(list) = self.snapshot().task(id).map(|t| t.list_id) else {
            return BTreeMap::new();
        };
        self.lists
            .get(&list)
            .map(|s| s.overlay().task_extensions(list, id))
            .unwrap_or_default()
    }

    /// A list's extension fields (docs/adr/0046).
    pub fn list_extensions(&self, id: ListId) -> BTreeMap<String, Vec<u8>> {
        self.lists
            .get(&id)
            .map(|s| s.overlay().list_extensions(id))
            .unwrap_or_default()
    }

    /// Assigns a task to a member or a share link's guests of its list, or
    /// (with `None`) to nobody. Assigning someone who isn't in the list is
    /// refused.
    pub fn set_assignee(
        &mut self,
        id: TaskId,
        assignee: Option<Assignee>,
    ) -> Result<(), CommandError> {
        let task = self.task(id)?;
        let state = self
            .lists
            .get(&task.list_id)
            .ok_or(CommandError::UnknownList)?;
        let admin = state.admin_view();
        let known = match assignee {
            None => true,
            Some(Assignee::Member(u)) => admin.members().any(|m| m.user == u),
            Some(Assignee::Guest(l)) => admin.is_live(&l),
        };
        if !known {
            return Err(CommandError::NotInList);
        }
        self.update_task(id, vec![TaskField::Assignee(assignee)])
    }

    /// Replaces a task's reminders (at most [`todomu_model::MAX_REMINDERS`],
    /// each at most 31 days before). They're stored sorted, without
    /// duplicates.
    pub fn set_reminders(
        &mut self,
        id: TaskId,
        reminders: Vec<ReminderRule>,
    ) -> Result<(), CommandError> {
        let reminders = todomu_model::normalize_reminders(reminders)?;
        self.update_task(id, vec![TaskField::Reminders(reminders)])
    }

    /// Sets or replaces the series ("edit the series"). The task moves to
    /// the new series' first occurrence from `today`, keeping its time of
    /// day. `None` stops repeating and leaves the date as it is.
    pub fn set_recurrence(
        &mut self,
        id: TaskId,
        recurrence: Option<Recurrence>,
        today: NaiveDate,
    ) -> Result<(), CommandError> {
        let task = self.task(id)?;
        let mut fields = Vec::new();
        match &recurrence {
            Some(rec) => {
                rec.validate()?;
                if let Some((planned, occurrence)) = plan_series_edit(task.planned_for, rec, today)
                {
                    fields.push(TaskField::PlannedFor(Some(planned)));
                    fields.push(TaskField::Occurrence(Some(occurrence)));
                }
            }
            None => fields.push(TaskField::Occurrence(None)),
        }
        fields.insert(0, TaskField::Recurrence(recurrence));
        self.update_task(id, fields)
    }

    /// Marks a task done. A recurring task instead moves to its next
    /// occurrence in the same op. Its closed sub-tasks reopen and its
    /// sub-tasks' dates move along, one op per sub-task. Returns what the
    /// tick changed, for [`undo_complete`](Self::undo_complete) (#103).
    pub fn complete(
        &mut self,
        id: TaskId,
        now: chrono::DateTime<chrono::Utc>,
        tz: Tz,
    ) -> Result<TickUndo, CommandError> {
        let snapshot = self.snapshot();
        let task = snapshot.task(id).ok_or(CommandError::UnknownTask)?;
        let list = task.list_id;
        // Each write's fields as they were before it, in the same order.
        let mut undo = TickUndo { writes: Vec::new() };
        let was = |t: TaskId, field: &TaskField| -> TaskField {
            let task = snapshot.task(t).expect("written tasks are in the snapshot");
            match field {
                TaskField::State(_) => TaskField::State(task.state),
                TaskField::PlannedFor(_) => TaskField::PlannedFor(task.planned_for),
                TaskField::Deadline(_) => TaskField::Deadline(task.deadline),
                TaskField::Occurrence(_) => TaskField::Occurrence(task.occurrence),
                other => unreachable!("a tick doesn't write {other:?}"),
            }
        };
        let mut writes: Vec<(TaskId, Vec<TaskField>)> = Vec::new();
        let finish = match plan_completion(&snapshot, task, now, tz) {
            CompletionPlan::Finish => true,
            CompletionPlan::Advance {
                planned_for,
                occurrence,
                reset_subtasks,
                shift_subtasks,
            } => {
                writes.push((
                    id,
                    vec![
                        TaskField::State(TaskState::Open),
                        TaskField::PlannedFor(Some(planned_for)),
                        TaskField::Occurrence(Some(occurrence)),
                    ],
                ));
                let mut subs: Vec<(TaskId, Vec<TaskField>)> = reset_subtasks
                    .into_iter()
                    .map(|sub| (sub, vec![TaskField::State(TaskState::Open)]))
                    .collect();
                for shift in shift_subtasks {
                    let dates = [
                        shift.planned_for.map(|w| TaskField::PlannedFor(Some(w))),
                        shift.deadline.map(|w| TaskField::Deadline(Some(w))),
                    ];
                    match subs.iter_mut().find(|(sub, _)| *sub == shift.task) {
                        Some((_, fields)) => fields.extend(dates.into_iter().flatten()),
                        None => subs.push((shift.task, dates.into_iter().flatten().collect())),
                    }
                }
                writes.extend(subs.into_iter().filter(|(_, fields)| !fields.is_empty()));
                false
            }
        };
        if finish {
            undo.writes
                .push((id, vec![was(id, &TaskField::State(TaskState::Open))]));
            self.commit(list, |at| OpKind::UpdateTask {
                task: id,
                fields: vec![TaskField::State(TaskState::Done { at })],
            })?;
            return Ok(undo);
        }
        undo.writes = writes
            .iter()
            .map(|(t, fields)| (*t, fields.iter().map(|f| was(*t, f)).collect()))
            .collect();
        for (task, fields) in writes {
            self.commit(list, |_| OpKind::UpdateTask { task, fields })?;
        }
        Ok(undo)
    }

    /// Undoes a tick (#103): writes back the fields
    /// [`complete`](Self::complete) changed, as they were. A one-off task
    /// is open again; a repeating one is back on its old date and
    /// occurrence, its sub-tasks closed and dated as they were. Like any
    /// edit it syncs, and the newest write of a field wins.
    pub fn undo_complete(&mut self, undo: &TickUndo) -> Result<(), CommandError> {
        for (task, fields) in &undo.writes {
            self.update_task(*task, fields.clone())?;
        }
        Ok(())
    }

    /// "Let go": a first-class, guilt-free "not doing this".
    pub fn let_go(&mut self, id: TaskId) -> Result<(), CommandError> {
        let task = self.task(id)?;
        self.commit(task.list_id, |at| OpKind::UpdateTask {
            task: id,
            fields: vec![TaskField::State(TaskState::LetGo { at })],
        })?;
        Ok(())
    }

    /// Opens a ticked or let-go task again.
    pub fn reopen(&mut self, id: TaskId) -> Result<(), CommandError> {
        self.update_task(id, vec![TaskField::State(TaskState::Open)])
    }

    /// Deletes a task and the sub-tasks shown under it. Two writes on the
    /// deleted task, none on its sub-tasks: first the sub-tasks it takes
    /// along (also when there are none), then the delete mark. Cut off in
    /// between, nothing has happened (docs/adr/0023).
    pub fn delete_task(&mut self, id: TaskId) -> Result<(), CommandError> {
        let snapshot = self.snapshot();
        let task = snapshot.task(id).ok_or(CommandError::UnknownTask)?;
        if !self.is_old_reader() {
            let with = snapshot.goes_with(id);
            self.commit(task.list_id, |_| OpKind::UpdateTask {
                task: id,
                fields: vec![TaskField::DeletedWith(with)],
            })?;
        }
        self.commit(task.list_id, |_| OpKind::UpdateTask {
            task: id,
            fields: vec![TaskField::Deleted(true)],
        })?;
        Ok(())
    }

    /// Deletes the closed top-level tasks of `list` (done or let go), each
    /// with the sub-tasks shown under it, as [`delete_task`](Self::delete_task)
    /// does (docs/adr/0033). Done sub-tasks of an open task stay. Returns
    /// their ids, newest closed first, for [`restore_tasks`](Self::restore_tasks).
    pub fn delete_closed_tasks(&mut self, list: ListId) -> Result<Vec<TaskId>, CommandError> {
        let snapshot = self.snapshot();
        snapshot.list(list).ok_or(CommandError::UnknownList)?;
        let ids = snapshot.closed_view(list);
        for &id in &ids {
            self.delete_task(id)?;
        }
        Ok(ids)
    }

    /// Undoes deletes: brings `tasks` of `list` back with everything they
    /// had, the sub-tasks their delete took along included (docs/adr/0033).
    /// One write per task, `Deleted(false)`; the newest of a delete and a
    /// restore wins. A task that isn't deleted is written all the same.
    /// Refused before anything changes if one of them was never in `list`.
    pub fn restore_tasks(&mut self, list: ListId, tasks: &[TaskId]) -> Result<(), CommandError> {
        self.snapshot()
            .list(list)
            .ok_or(CommandError::UnknownList)?;
        let state = self.lists.get(&list).ok_or(CommandError::UnknownList)?;
        let replica = state.overlay();
        if !tasks.iter().all(|&t| replica.has_task(list, t)) {
            return Err(CommandError::UnknownTask);
        }
        drop(replica);
        for &task in tasks {
            self.commit(list, |_| OpKind::UpdateTask {
                task,
                fields: vec![TaskField::Deleted(false)],
            })?;
        }
        Ok(())
    }

    // ---- attachments (docs/adr/0026) ----

    /// Attaches a file to `task` of `list`: whoever may edit the task may.
    /// The name is trimmed first. An attachment that fails
    /// [`Attachment::validate`] is refused as [`CommandError::NotAllowed`]
    /// (`validate` says why). One write holding nothing else, so an app
    /// without the field loses no other edit.
    pub fn add_attachment(
        &mut self,
        list: ListId,
        task: TaskId,
        mut attachment: Attachment,
    ) -> Result<AttachmentId, CommandError> {
        self.task_in(list, task)?;
        attachment.name = attachment.name.trim().to_string();
        if attachment.validate().is_err() {
            return Err(CommandError::NotAllowed);
        }
        let id = AttachmentId::from_random_bytes(self.random());
        self.update_task(
            task,
            vec![TaskField::Attachment {
                id,
                attachment: Some(attachment),
            }],
        )?;
        Ok(id)
    }

    /// Removes attachment `id` from `task`: a tombstone, so a concurrent
    /// write to it wins only by being later.
    pub fn remove_attachment(
        &mut self,
        list: ListId,
        task: TaskId,
        id: AttachmentId,
    ) -> Result<(), CommandError> {
        self.task_in(list, task)?;
        self.update_task(
            task,
            vec![TaskField::Attachment {
                id,
                attachment: None,
            }],
        )
    }

    /// This device's file index.
    pub fn files(&self) -> &crate::files::FileIndex {
        &self.files
    }

    /// This device's file index, to change.
    pub fn files_mut(&mut self) -> &mut crate::files::FileIndex {
        &mut self.files
    }

    /// Every attachment on the tasks and documents this device shows, in
    /// every list it follows (docs/adr/0026, docs/adr/0047).
    pub fn file_catalog(&self) -> Vec<crate::files::FileEntry> {
        let snap = self.snapshot();
        let mut out = Vec::new();
        for t in &snap.tasks {
            for info in &t.attachments {
                if let Some(a) = self.attachment(t.list_id, t.id, info.id) {
                    out.push(crate::files::FileEntry {
                        list: t.list_id,
                        holder: crate::files::FileHolder::Task(t.id),
                        id: info.id,
                        attachment: a,
                        added_ms: info.added.wall_ms,
                    });
                }
            }
        }
        for d in &snap.documents {
            for info in &d.attachments {
                if let Some(a) = self.document_file(d.list_id, d.id, info.id) {
                    out.push(crate::files::FileEntry {
                        list: d.list_id,
                        holder: crate::files::FileHolder::Document(d.id),
                        id: info.id,
                        attachment: a,
                        added_ms: info.added.wall_ms,
                    });
                }
            }
        }
        out
    }

    /// The full record of an attachment, key and inline bytes included,
    /// as this device sees it (pending changes too). Also on a deleted
    /// task, so its copies can be dropped.
    pub fn attachment(&self, list: ListId, task: TaskId, id: AttachmentId) -> Option<Attachment> {
        if self.declining.contains(&list) {
            return None;
        }
        let state = self.lists.get(&list)?;
        state.overlay().attachment(list, task, id).cloned()
    }

    /// `task`, shown in `list`.
    fn task_in(&self, list: ListId, task: TaskId) -> Result<Task, CommandError> {
        let t = self.task(task)?;
        if t.list_id != list {
            return Err(CommandError::UnknownTask);
        }
        Ok(t)
    }

    /// Makes `id` the last sub-task of `parent` (docs/adr/0023). Its own
    /// sub-tasks stay linked to it and follow it. One write, with nothing
    /// but the parent and the position, so an app without the field loses
    /// no other edit.
    pub fn make_subtask_of(&mut self, id: TaskId, parent: TaskId) -> Result<(), CommandError> {
        let snapshot = self.snapshot();
        let task = snapshot.task(id).ok_or(CommandError::UnknownTask)?;
        if id == parent {
            return Err(CommandError::ParentIsItself);
        }
        let p = snapshot.task(parent).ok_or(CommandError::UnknownTask)?;
        if p.list_id != task.list_id {
            return Err(CommandError::ParentInOtherList);
        }
        if p.is_subtask() {
            return Err(CommandError::ParentIsSubtask);
        }
        if !p.is_open() {
            return Err(CommandError::ParentNotOpen);
        }
        let list = task.list_id;
        self.check_not_viewer(list)?;
        if task.parent == Some(parent) && task.via.is_none() {
            return Ok(());
        }
        let last = snapshot
            .subtasks(parent)
            .into_iter()
            .rfind(|t| t.via.is_none())
            .map(|t| &t.sort_key);
        let sort_key = self.key_between(last, None)?;
        self.clear_ignored_links(list)?;
        self.commit(list, |_| OpKind::UpdateTask {
            task: id,
            fields: vec![
                TaskField::Parent(Some(parent)),
                TaskField::SortKey(sort_key),
            ],
        })?;
        Ok(())
    }

    /// Makes the open sub-task `id` a task, right after its parent. A
    /// closed one is refused: it would leave the list as a closed task.
    pub fn promote_to_task(&mut self, id: TaskId) -> Result<(), CommandError> {
        let snapshot = self.snapshot();
        let task = snapshot.task(id).ok_or(CommandError::UnknownTask)?;
        let Some(parent) = task.parent else {
            return Err(CommandError::NotASubtask);
        };
        if !task.is_open() {
            return Err(CommandError::SubtaskNotOpen);
        }
        let list = task.list_id;
        let top = siblings(&snapshot, list, None);
        let at = top.iter().position(|t| t.id == parent);
        let lower = at.map(|i| &top[i].sort_key);
        let upper = at.and_then(|i| top.get(i + 1)).map(|t| &t.sort_key);
        let sort_key = self.key_between(lower, upper)?;
        self.clear_ignored_links(list)?;
        self.commit(list, |_| OpKind::UpdateTask {
            task: id,
            fields: vec![TaskField::Parent(None), TaskField::SortKey(sort_key)],
        })?;
        Ok(())
    }

    /// Writes "no parent" on each task of `list` whose link the reading
    /// rule ignores as the oldest of a loop. Nothing changes on screen.
    /// Without it, an ignored link would come back when the loop is later
    /// opened elsewhere (docs/adr/0023, "Loop cleanup").
    pub(crate) fn clear_ignored_links(&mut self, list: ListId) -> Result<(), CommandError> {
        let ignored = self
            .lists
            .get(&list)
            .map_or_else(Vec::new, |s| s.overlay().ignored_links(list));
        for task in ignored {
            self.commit(list, |_| OpKind::UpdateTask {
                task,
                fields: vec![TaskField::Parent(None)],
            })?;
        }
        Ok(())
    }

    /// Test only: makes this device read and write as an app from before
    /// docs/adr/0023 (`on`), or as this one again. Such an app drops every
    /// op that holds a parent field and keeps its log as received, so each
    /// list is read again from its log. Lists made later take the switch
    /// over. A restored workspace starts with it off.
    #[cfg(feature = "old-reader")]
    pub fn set_old_reader(&mut self, on: bool) {
        self.old_reader = on;
        for state in self.lists.values_mut() {
            state.set_old_reader(on);
        }
    }

    /// Whether this device writes as an app from before docs/adr/0023.
    fn is_old_reader(&self) -> bool {
        #[cfg(feature = "old-reader")]
        {
            self.old_reader
        }
        #[cfg(not(feature = "old-reader"))]
        {
            false
        }
    }
}

/// Siblings in display order.
/// How long a device that signed something as me counts as in use
/// (docs/adr/0030): 30 days. Until it says it reads hybrid wraps, or stops
/// for that long, my ML-KEM key isn't published.
pub const DEVICE_IN_USE_HOURS: u32 = 30 * 24;

/// Most key epochs in one grant entry. A hybrid wrap is 1193 bytes
/// (docs/adr/0030), so 32 of them stay well inside the relay's 64 KiB
/// per entry, which relays from before that ADR still enforce.
pub const GRANT_EPOCHS: usize = 32;

/// Signed grants of `wraps` to `to`, [`GRANT_EPOCHS`] epochs each. Nothing
/// if one can't be signed.
fn grants(me: &Identity, list: &ListId, to: Grantee, wraps: Vec<(u32, Vec<u8>)>) -> Vec<LogEntry> {
    wraps
        .chunks(GRANT_EPOCHS)
        .map(|chunk| {
            let signature = crypto::sign_key_grant(me, list, &to, chunk).ok()?;
            Some(LogEntry::KeyGrant {
                to,
                wraps: chunk.to_vec(),
                signer: *me.public(),
                signature,
            })
        })
        .collect::<Option<Vec<_>>>()
        .unwrap_or_default()
}

pub(crate) fn siblings(snapshot: &Snapshot, list: ListId, parent: Option<TaskId>) -> Vec<&Task> {
    let mut out: Vec<&Task> = snapshot
        .tasks
        .iter()
        .filter(|t| t.list_id == list && t.parent == parent)
        .collect();
    out.sort_by(|a, b| sibling_order(a, b));
    out
}

/// What a tick changed (#103): for each task it wrote, those fields as
/// they were before, for [`Workspace::undo_complete`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TickUndo {
    /// Each task the tick wrote, with its fields as they were.
    pub writes: Vec<(TaskId, Vec<TaskField>)>,
}

/// Whether `name` and `value` make a well-formed extension field write.
pub(crate) fn extension_ok(name: &str, value: Option<&[u8]>) -> bool {
    extension_name(name) && value.is_none_or(extension_value_ok)
}
