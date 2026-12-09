//! The per-list server log. This framing is all the server ever sees:
//! sealed op envelopes, signed key announcements, key wraps and owner
//! statements. The server stamps each entry with the hour it received it
//! ([`Received`]).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use todomu_crypto::PublicIdentity;
use todomu_model::{ListId, ShareLinkId, UserId};

/// Who a key grant is for.
pub use todomu_crypto::GrantTarget as Grantee;

/// One entry in a list's append-only, ordered log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogEntry {
    /// A signed, sealed op envelope (`todomu_crypto::seal_member_op` /
    /// `seal_guest_op`). The key epoch is readable from its header.
    Op(Vec<u8>),
    /// A new list-key epoch: the signed announcement, plus the new key
    /// wrapped for each member and each live share link.
    KeyEpoch {
        /// The signed key announcement (docs/spec/5-keys.md).
        announcement: Vec<u8>,
        /// The new key wrapped for each member.
        member_wraps: Vec<(UserId, Vec<u8>)>,
        /// The new key wrapped for each live share link.
        link_wraps: Vec<(ShareLinkId, Vec<u8>)>,
    },
    /// Keys of existing epochs for someone added later (a new member or
    /// link), so they can read the history. Signed by the owner who issued
    /// it; every key is also checked against its epoch's announcement.
    KeyGrant {
        /// The member or link the keys are for.
        to: Grantee,
        /// `(epoch, wrap)`: each older key, wrapped for `to`.
        wraps: Vec<(u32, Vec<u8>)>,
        /// The owner who issued the grant.
        signer: PublicIdentity,
        /// The signer's Ed25519 signature over the grant
        /// (`todomu/v1/key-grant\0`, docs/spec/5-keys.md).
        signature: [u8; 64],
    },
    /// Who may manage the list's keys from now on: a signed
    /// `todomu_crypto::SignedOwners` (docs/adr/0012).
    Owners(Vec<u8>),
    /// An invitation for `to`, sealed to them
    /// (`todomu_crypto::seal_invite`, docs/adr/0022). It changes nothing
    /// in the list: devices judging the log skip it.
    Invite {
        /// Who the invitation is for.
        to: UserId,
        /// The invitation, sealed to `to`.
        sealed: Vec<u8>,
    },
    /// A member's identity moved to a new one: a signed
    /// `todomu_crypto::Moved` (docs/adr/0025), appended by the relay to
    /// every list the old identity could still read. Devices check it
    /// against the recovery key pinned in this list's log.
    Moved(Vec<u8>),
    /// A key owner's snapshot of the list's state up to here
    /// (docs/adr/0029): a signed head the relay reads, the key history,
    /// the current key wrapped for whoever holds it and the state sealed
    /// under it. The relay may drop every entry before it.
    ///
    /// On the wire it is an `Op` whose blob starts with [`SNAPSHOT_MARK`],
    /// which no sealed op envelope does: an app from before snapshots
    /// reads it as an op it can't open, and skips it.
    Snapshot(Vec<u8>),
}

/// The first byte of an `Op` blob that is really a snapshot. Sealed op
/// envelopes start with their version, counted up from `0x01`.
pub const SNAPSHOT_MARK: u8 = 0xFE;

/// Version byte of the log-entry encoding. The body is postcard; variants
/// and fields may only ever be appended.
pub const ENTRY_ENCODING_V1: u8 = 0x01;

/// Why bytes from the server aren't a log entry.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EntryDecodeError {
    /// The leading version byte isn't one this app reads.
    #[error("unsupported log entry encoding version {0:#04x}")]
    UnsupportedVersion(u8),
    /// The bytes are empty, truncated, or not a valid entry body.
    #[error("malformed log entry")]
    Malformed,
}

#[derive(Serialize, Deserialize)]
enum WireGrantee {
    Member(UserId),
    Link(ShareLinkId),
}

#[derive(Serialize, Deserialize)]
enum Wire {
    Op(Vec<u8>),
    KeyEpoch {
        announcement: Vec<u8>,
        member_wraps: Vec<(UserId, Vec<u8>)>,
        link_wraps: Vec<(ShareLinkId, Vec<u8>)>,
    },
    KeyGrant {
        to: WireGrantee,
        wraps: Vec<(u32, Vec<u8>)>,
        signer_sign: [u8; 32],
        signer_agree: [u8; 32],
        // serde has no impl for [u8; 64]; the length is checked on decode.
        signature: Vec<u8>,
    },
    Owners(Vec<u8>),
    Invite {
        to: UserId,
        sealed: Vec<u8>,
    },
    Moved(Vec<u8>),
}

impl LogEntry {
    /// `0x01 ‖ postcard(entry)`: the bytes stored by the server.
    pub fn encode(&self) -> Vec<u8> {
        let wire = match self.clone() {
            LogEntry::Op(blob) => Wire::Op(blob),
            LogEntry::KeyEpoch {
                announcement,
                member_wraps,
                link_wraps,
            } => Wire::KeyEpoch {
                announcement,
                member_wraps,
                link_wraps,
            },
            LogEntry::KeyGrant {
                to,
                wraps,
                signer,
                signature,
            } => Wire::KeyGrant {
                to: match to {
                    Grantee::Member(u) => WireGrantee::Member(u),
                    Grantee::Link(l) => WireGrantee::Link(l),
                },
                wraps,
                signer_sign: signer.sign,
                signer_agree: signer.agree,
                signature: signature.to_vec(),
            },
            LogEntry::Owners(statement) => Wire::Owners(statement),
            LogEntry::Invite { to, sealed } => Wire::Invite { to, sealed },
            LogEntry::Moved(statement) => Wire::Moved(statement),
            LogEntry::Snapshot(bytes) => {
                let mut blob = Vec::with_capacity(1 + bytes.len());
                blob.push(SNAPSHOT_MARK);
                blob.extend(bytes);
                Wire::Op(blob)
            }
        };
        let mut out = vec![ENTRY_ENCODING_V1];
        out.extend(postcard::to_allocvec(&wire).expect("log entries always serialize"));
        out
    }

    /// Reads the bytes [`LogEntry::encode`] writes. An `Op` blob that
    /// starts with [`SNAPSHOT_MARK`] comes back as a `Snapshot`.
    pub fn decode(bytes: &[u8]) -> Result<LogEntry, EntryDecodeError> {
        match bytes.first() {
            Some(&ENTRY_ENCODING_V1) => {}
            Some(&v) => return Err(EntryDecodeError::UnsupportedVersion(v)),
            None => return Err(EntryDecodeError::Malformed),
        }
        let wire: Wire =
            postcard::from_bytes(&bytes[1..]).map_err(|_| EntryDecodeError::Malformed)?;
        Ok(match wire {
            Wire::Op(blob) if blob.first() == Some(&SNAPSHOT_MARK) => {
                LogEntry::Snapshot(blob[1..].to_vec())
            }
            Wire::Op(blob) => LogEntry::Op(blob),
            Wire::KeyEpoch {
                announcement,
                member_wraps,
                link_wraps,
            } => LogEntry::KeyEpoch {
                announcement,
                member_wraps,
                link_wraps,
            },
            Wire::KeyGrant {
                to,
                wraps,
                signer_sign,
                signer_agree,
                signature,
            } => LogEntry::KeyGrant {
                to: match to {
                    WireGrantee::Member(u) => Grantee::Member(u),
                    WireGrantee::Link(l) => Grantee::Link(l),
                },
                wraps,
                signer: PublicIdentity {
                    sign: signer_sign,
                    agree: signer_agree,
                },
                signature: signature
                    .try_into()
                    .map_err(|_| EntryDecodeError::Malformed)?,
            },
            Wire::Owners(statement) => LogEntry::Owners(statement),
            Wire::Invite { to, sealed } => LogEntry::Invite { to, sealed },
            Wire::Moved(statement) => LogEntry::Moved(statement),
        })
    }
}

/// Domain of a list's log chain (docs/adr/0028).
pub const DOMAIN_LOG_CHAIN: &[u8] = b"todomu/v1/log-chain\0";

/// How much of a list's log a device has read, and a hash that commits to
/// all of it (docs/adr/0028): `len` entries, and the chain over them.
///
/// ```text
/// chain before position 0 = SHA-256("todomu/v1/log-chain\0" ‖ list_id(16))
/// chain_n                 = SHA-256("todomu/v1/log-chain\0" ‖ chain_{n-1} ‖ u64be(n) ‖ bytes_n)
/// ```
///
/// `bytes_n` are the entry at position `n` exactly as the relay serves it
/// (stamped: `0x01 ‖ hour ‖ entry`). Positions are absolute and never
/// renumber, so a device that starts from a snapshot takes `(len, hash)`
/// from it ([`LogHead::seeded`]) and chains on from there. Two devices whose
/// heads at the same `len` differ were shown different logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LogHead {
    /// Entries read: the next position.
    pub len: u64,
    /// The chain over them: `chain_{len-1}`, or the list's start for none.
    pub hash: [u8; 32],
}

impl LogHead {
    /// An empty log of `list`.
    pub fn start(list: &ListId) -> Self {
        let mut h = Sha256::new();
        h.update(DOMAIN_LOG_CHAIN);
        h.update(list.as_bytes());
        Self {
            len: 0,
            hash: h.finalize().into(),
        }
    }

    /// The head after `len` entries whose chain is `hash`, as a signed
    /// snapshot states it.
    pub fn seeded(len: u64, hash: [u8; 32]) -> Self {
        Self { len, hash }
    }

    /// The head after the next entry, at position `self.len`.
    #[must_use]
    pub fn next(&self, bytes: &[u8]) -> Self {
        Self {
            len: self.len + 1,
            hash: log_chain_step(&self.hash, self.len, bytes),
        }
    }
}

/// Something wrong with how the relay serves one list's log
/// (docs/adr/0028). The other lists sync on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ListProblem {
    /// The relay's log is shorter (`len`) than what this device had
    /// already read (`had`): it lost entries, or withholds them. The
    /// device compares its copy with the relay's and rewinds where they
    /// part.
    RolledBack {
        /// Entries this device had read.
        had: u64,
        /// Entries the relay now serves.
        len: u64,
    },
    /// The op at `position` carries a head this device's log doesn't
    /// match: its author was shown another log, `len` entries of it (or
    /// had read entries that are no longer before the op).
    Forked {
        /// Where the op sits in this device's log.
        position: u64,
        /// The length of the log its author had read.
        len: u64,
    },
    /// The entry at `position` doesn't decode (a kind of entry this app
    /// doesn't know, or junk). Nothing after it is read.
    Malformed {
        /// Where the entry sits in the log.
        position: u64,
    },
    /// The relay refused a request for this list only.
    Refused(todomu_protocol::ApiError),
}

/// `chain_n` from `chain_{n-1}` (`prev`) and the entry at position `n`.
pub fn log_chain_step(prev: &[u8; 32], position: u64, bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_LOG_CHAIN);
    h.update(prev);
    h.update(position.to_be_bytes());
    h.update(bytes);
    h.finalize().into()
}

/// Version byte of a stored entry: `0x01 ‖ hour(4, big-endian) ‖ entry`.
pub const RECEIVED_V1: u8 = 0x01;

/// How far past the end of its receive hour an op's clock may run
/// (docs/adr/0012). Covers honest clocks that are a little fast.
pub const PIN_GRACE_MS: u64 = 10 * 60 * 1000;

const HOUR_MS: u64 = 60 * 60 * 1000;

/// A log entry as the server stores and serves it: the entry the client
/// uploaded, stamped with the hour the server received it.
///
/// The stamp bounds field pinning: an op counts as written no later than
/// the end of that hour plus [`PIN_GRACE_MS`], whatever its own clock says.
/// The hour is coarse on purpose (the brief allows the server coarse
/// timestamps), and the server can only make an op *older*, which it could
/// match by withholding it anyway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Received {
    /// Hours since the Unix epoch, by the server's clock.
    pub hour: u32,
    /// The entry the client uploaded.
    pub entry: LogEntry,
}

impl Received {
    /// The hour containing `now_ms`.
    pub fn hour_of(now_ms: u64) -> u32 {
        u32::try_from(now_ms / HOUR_MS).unwrap_or(u32::MAX)
    }

    /// What the server stores for `entry` (the bytes a client uploaded),
    /// received at `now_ms`.
    pub fn stamp(now_ms: u64, entry: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + entry.len());
        out.push(RECEIVED_V1);
        out.extend_from_slice(&Self::hour_of(now_ms).to_be_bytes());
        out.extend_from_slice(entry);
        out
    }

    /// `0x01 ‖ hour(4, big-endian) ‖ entry`: the bytes the relay serves.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![RECEIVED_V1];
        out.extend_from_slice(&self.hour.to_be_bytes());
        out.extend(self.entry.encode());
        out
    }

    /// Reads the bytes [`Received::encode`] (or [`Received::stamp`]) writes.
    pub fn decode(bytes: &[u8]) -> Result<Self, EntryDecodeError> {
        match bytes.first() {
            Some(&RECEIVED_V1) => {}
            Some(&v) => return Err(EntryDecodeError::UnsupportedVersion(v)),
            None => return Err(EntryDecodeError::Malformed),
        }
        let hour: [u8; 4] = bytes
            .get(1..5)
            .and_then(|b| b.try_into().ok())
            .ok_or(EntryDecodeError::Malformed)?;
        Ok(Self {
            hour: u32::from_be_bytes(hour),
            entry: LogEntry::decode(&bytes[5..])?,
        })
    }

    /// The latest wall-clock time an op in this entry can claim.
    pub fn latest_ms(&self) -> u64 {
        latest_ms(self.hour)
    }
}

/// The latest wall-clock time an op received in `hour` can claim: the end
/// of that hour plus [`PIN_GRACE_MS`].
pub fn latest_ms(hour: u32) -> u64 {
    (u64::from(hour) + 1) * HOUR_MS + PIN_GRACE_MS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_round_trip() {
        let user = UserId([3; 32]);
        let link = ShareLinkId::from_random_bytes([4; 16]);
        let entries = [
            LogEntry::Op(vec![1, 2, 3]),
            LogEntry::KeyEpoch {
                announcement: vec![9; 40],
                member_wraps: vec![(user, vec![5; 80])],
                link_wraps: vec![(link, vec![6; 80])],
            },
            LogEntry::KeyGrant {
                to: Grantee::Link(link),
                wraps: vec![(0, vec![7; 80]), (1, vec![8; 80])],
                signer: PublicIdentity {
                    sign: [1; 32],
                    agree: [2; 32],
                },
                signature: [0xAB; 64],
            },
            LogEntry::Owners(vec![1; 150]),
            LogEntry::Invite {
                to: user,
                sealed: vec![2; 345],
            },
            LogEntry::Moved(vec![3; 289]),
            LogEntry::Snapshot(vec![4; 500]),
        ];
        for e in entries {
            let bytes = e.encode();
            assert_eq!(bytes[0], ENTRY_ENCODING_V1);
            assert_eq!(LogEntry::decode(&bytes), Ok(e));
        }
    }

    #[test]
    fn variants_keep_their_tags() {
        // Postcard writes the variant's index first. New kinds of entry
        // go at the end, so these never move.
        assert_eq!(LogEntry::Op(vec![]).encode()[..2], [0x01, 0]);
        assert_eq!(LogEntry::Owners(vec![]).encode()[..2], [0x01, 3]);
        let invite = LogEntry::Invite {
            to: UserId([3; 32]),
            sealed: vec![],
        };
        assert_eq!(invite.encode()[..2], [0x01, 4]);
    }

    #[test]
    fn a_snapshot_is_an_op_to_older_apps() {
        // Tag 0 (an op), then the blob's length, then the mark: an app
        // from before snapshots decodes an op whose envelope version it
        // doesn't know, and rejects it on its own.
        let bytes = LogEntry::Snapshot(vec![7; 3]).encode();
        assert_eq!(bytes, [0x01, 0, 4, SNAPSHOT_MARK, 7, 7, 7]);
        assert_eq!(
            todomu_crypto::sealed_epoch(&[SNAPSHOT_MARK, 7, 7, 7]),
            Err(todomu_crypto::CryptoError::UnsupportedVersion(
                SNAPSHOT_MARK
            ))
        );
        // A real op blob starts with its envelope version.
        assert_eq!(
            LogEntry::decode(&LogEntry::Op(vec![1, 2]).encode()),
            Ok(LogEntry::Op(vec![1, 2]))
        );
    }

    #[test]
    fn stamped_entries_round_trip() {
        let entry = LogEntry::Op(vec![1, 2, 3]);
        let now = 1_793_782_800_000 + 59 * 60 * 1000; // 09:59 UTC
        let bytes = Received::stamp(now, &entry.encode());
        let r = Received::decode(&bytes).unwrap();
        assert_eq!(r.entry, entry);
        assert_eq!(r.hour, Received::hour_of(now));
        assert_eq!(r.encode(), bytes);
        // Up to 10:10.
        assert_eq!(r.latest_ms(), 1_793_782_800_000 + 70 * 60 * 1000);
        assert_eq!(
            Received::decode(&bytes[..4]),
            Err(EntryDecodeError::Malformed)
        );
        assert_eq!(
            Received::decode(&[2, 0, 0, 0, 0]),
            Err(EntryDecodeError::UnsupportedVersion(2))
        );
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    // Known-answer vector for "todomu/v1/log-chain\0", cross-checked with
    // Python's hashlib. If it changes, every device's heads change with it.
    #[test]
    fn kat_log_chain() {
        let list = ListId::from_random_bytes([0x11; 16]);
        let start = LogHead::start(&list);
        assert_eq!(start.len, 0);
        assert_eq!(
            hex(&start.hash),
            "4bf327e028f8a0847c7144b89f97cd3df61d07b4f54140b676587502e22623d3"
        );
        let first: &[u8] = &[1, 0, 0, 0, 0, 1, 0, 3, b'a', b'b', b'c'];
        let second: &[u8] = &[1, 0, 0, 0, 7, 1, 3, 2, 0x2a, 0x09];
        let one = start.next(first);
        assert_eq!(one.len, 1);
        assert_eq!(
            hex(&one.hash),
            "3430cdb431d84398e1fba1595e22441f44e7d9f72622f04818ab6dce838ec759"
        );
        let two = one.next(second);
        assert_eq!(two.len, 2);
        assert_eq!(
            hex(&two.hash),
            "17b6d0d78bd701a00121494a20560b5ae385bd7cf874a3f69129114a6be90943"
        );
        // A device that starts from a snapshot chains on the same way.
        assert_eq!(LogHead::seeded(1, one.hash).next(second), two);
        assert_eq!(two.hash, log_chain_step(&one.hash, 1, second));
        // Position and order count.
        assert_ne!(start.next(second).next(first), two);
    }

    #[test]
    fn junk_is_refused() {
        assert_eq!(LogEntry::decode(&[]), Err(EntryDecodeError::Malformed));
        assert_eq!(
            LogEntry::decode(&[0x02, 0]),
            Err(EntryDecodeError::UnsupportedVersion(2))
        );
        assert_eq!(
            LogEntry::decode(&[0x01, 0xFF, 0xFF]),
            Err(EntryDecodeError::Malformed)
        );
    }
}
