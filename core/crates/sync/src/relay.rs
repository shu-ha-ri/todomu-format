//! An in-memory stand-in for the server, for tests: one append-only,
//! ordered log per list. Like the real relay it stamps each entry with the
//! hour it arrived and never decrypts anything (the real one adds
//! authentication, access rules, quotas and watch).

use crate::log::{Grantee, LogEntry, Received};
use std::collections::BTreeMap;
use todomu_model::{ListId, ShareLinkId, UserId};

/// The stand-in relay: every list's log, in memory.
#[derive(Debug, Default, Clone)]
pub struct MemoryRelay {
    logs: BTreeMap<ListId, Vec<Received>>,
}

impl MemoryRelay {
    /// A relay with no logs.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends entries in order, received at `now_ms` by the relay's clock.
    /// The relay doesn't deduplicate: clients must tolerate an entry twice
    /// (e.g. re-uploaded after a lost acknowledgement).
    pub fn append(&mut self, list: ListId, entries: &[LogEntry], now_ms: u64) {
        let hour = Received::hour_of(now_ms);
        self.logs
            .entry(list)
            .or_default()
            .extend(entries.iter().map(|e| Received {
                hour,
                entry: e.clone(),
            }));
    }

    /// Up to `limit` entries after `cursor`, in log order.
    pub fn fetch(&self, list: ListId, cursor: usize, limit: usize) -> Vec<Received> {
        let Some(log) = self.logs.get(&list) else {
            return Vec::new();
        };
        let start = cursor.min(log.len());
        let end = start.saturating_add(limit).min(log.len());
        log[start..end].to_vec()
    }

    /// How many entries `list`'s log holds; 0 for a list it doesn't know.
    pub fn len(&self, list: ListId) -> usize {
        self.logs.get(&list).map_or(0, Vec::len)
    }

    /// `list`'s whole log, in order; empty for a list it doesn't know.
    pub fn log(&self, list: ListId) -> &[Received] {
        self.logs.get(&list).map_or(&[], Vec::as_slice)
    }

    /// Lists holding key material for `user`: how a user's new device finds
    /// its lists. (Recipients are server-visible metadata anyway.)
    pub fn lists_for_user(&self, user: UserId) -> Vec<ListId> {
        self.lists_where(|e| match e {
            LogEntry::KeyEpoch { member_wraps, .. } => member_wraps.iter().any(|(u, _)| *u == user),
            LogEntry::KeyGrant { to, .. } => *to == Grantee::Member(user),
            LogEntry::Op(_)
            | LogEntry::Owners(_)
            | LogEntry::Invite { .. }
            | LogEntry::Moved(_)
            | LogEntry::Snapshot(_) => false,
        })
    }

    /// Lists holding key material for share link `link`: how a guest
    /// finds its list.
    pub fn lists_for_link(&self, link: ShareLinkId) -> Vec<ListId> {
        self.lists_where(|e| match e {
            LogEntry::KeyEpoch { link_wraps, .. } => link_wraps.iter().any(|(l, _)| *l == link),
            LogEntry::KeyGrant { to, .. } => *to == Grantee::Link(link),
            LogEntry::Op(_)
            | LogEntry::Owners(_)
            | LogEntry::Invite { .. }
            | LogEntry::Moved(_)
            | LogEntry::Snapshot(_) => false,
        })
    }

    /// What the real relay's listing tells `user` (docs/adr/0022): the
    /// lists whose current key they hold, each with the position of the
    /// newest invite for them. Like the rest of this stand-in it checks no
    /// signatures.
    pub fn listing_for_user(&self, user: UserId) -> Vec<(ListId, Option<u64>)> {
        let mut out = Vec::new();
        for (id, log) in &self.logs {
            let mut holds_key = false;
            let mut invite = None;
            for (pos, r) in log.iter().enumerate() {
                match &r.entry {
                    LogEntry::KeyEpoch { member_wraps, .. } => {
                        holds_key = member_wraps.iter().any(|(u, _)| *u == user);
                        if !holds_key {
                            // An invite doesn't outlive the access it
                            // came with, as on the real relay.
                            invite = None;
                        }
                    }
                    LogEntry::KeyGrant { to, .. } if *to == Grantee::Member(user) => {
                        holds_key = true;
                    }
                    LogEntry::Invite { to, .. } if *to == user => invite = Some(pos as u64),
                    _ => {}
                }
            }
            if holds_key {
                out.push((*id, invite));
            }
        }
        out
    }

    /// Takes a move (docs/adr/0025) as the real relay does once it checked
    /// it: appends `LogEntry::Moved(statement)`, received at `now_ms`, to
    /// every list in the old identity's listing, and returns those lists.
    /// Checks no signatures (nor pins, nor whether it moved already); a
    /// statement that doesn't parse goes nowhere.
    pub fn moved(&mut self, statement: &[u8], now_ms: u64) -> Vec<ListId> {
        let Ok(mv) = todomu_crypto::Moved::from_bytes(statement) else {
            return Vec::new();
        };
        let lists: Vec<ListId> = self
            .listing_for_user(mv.old_id())
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        let entry = LogEntry::Moved(statement.to_vec());
        for list in &lists {
            self.append(*list, std::slice::from_ref(&entry), now_ms);
        }
        lists
    }

    fn lists_where(&self, f: impl Fn(&LogEntry) -> bool) -> Vec<ListId> {
        self.logs
            .iter()
            .filter(|(_, log)| log.iter().any(|r| f(&r.entry)))
            .map(|(id, _)| *id)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use todomu_crypto::{Identity, IdentitySeed, Moved, RecoverySecret};

    fn epoch(to: &[UserId]) -> LogEntry {
        LogEntry::KeyEpoch {
            announcement: vec![],
            member_wraps: to.iter().map(|u| (*u, vec![])).collect(),
            link_wraps: vec![],
        }
    }

    #[test]
    fn a_move_goes_to_every_list_the_old_identity_holds_the_key_of() {
        let (old_secret, new_secret) = (
            RecoverySecret::from_bytes([1; 32]),
            RecoverySecret::from_bytes([2; 32]),
        );
        let old = Identity::from_seed(old_secret.identity_seed());
        let new = Identity::from_seed(new_secret.identity_seed());
        let other = Identity::from_seed(IdentitySeed::from_bytes([3; 32])).user_id();
        let (mine, left, theirs) = (
            ListId::from_random_bytes([1; 16]),
            ListId::from_random_bytes([2; 16]),
            ListId::from_random_bytes([3; 16]),
        );
        let mut relay = MemoryRelay::new();
        relay.append(mine, &[epoch(&[old.user_id(), other])], 0);
        relay.append(left, &[epoch(&[old.user_id()]), epoch(&[other])], 0);
        relay.append(theirs, &[epoch(&[other])], 0);

        let statement = Moved::sign(old.public(), &old_secret, &new, &new_secret).to_bytes();
        assert_eq!(relay.moved(&statement, 7_200_000), [mine]);
        assert_eq!(relay.len(mine), 2);
        assert_eq!(relay.log(mine)[1].entry, LogEntry::Moved(statement));
        assert_eq!(relay.log(mine)[1].hour, Received::hour_of(7_200_000));
        assert_eq!((relay.len(left), relay.len(theirs)), (2, 1));
        assert!(relay.moved(b"not a move", 0).is_empty());
    }
}
