//! Signed snapshot heads: a key owner vouches for a list's state at a log
//! position, in a form the relay can read (docs/adr/0029).
//!
//! The head names the list, the position the snapshot sits at (it covers
//! every entry before it), the log's chain hash just before that position
//! and the SHA-256 of the snapshot's body. The body itself (key history,
//! wrapped keys and the sealed state) is the sync layer's; the signature
//! covers it through `body`.

use crate::CryptoError;
use crate::identity::{Identity, PublicIdentity};
use crate::sign::{self, DOMAIN_SNAPSHOT, Reader};
use todomu_model::{ListId, UserId};
use uuid::Uuid;

/// Version byte that starts an encoded snapshot head.
pub const SNAPSHOT_V1: u8 = 0x01;
/// A head with its signature: 153 + 64 bytes.
pub const SIGNED_SNAPSHOT_HEAD_LEN: usize = 1 + 16 + 8 + 32 + 32 + 32 + 32 + 64;

/// What a snapshot's writer signs. Visible to the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotHead {
    /// The list the snapshot is of.
    pub list_id: ListId,
    /// The snapshot's own log position: it covers entries `0..position`.
    pub position: u64,
    /// The log's chain hash after entry `position - 1`.
    pub chain: [u8; 32],
    /// SHA-256 of the snapshot's body.
    pub body: [u8; 32],
    /// The key owner who wrote the snapshot.
    pub signer: PublicIdentity,
}

/// A [`SnapshotHead`] with its signer's signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedSnapshotHead {
    /// The signed content.
    pub head: SnapshotHead,
    /// Ed25519 signature by `head.signer` over the snapshot domain followed by
    /// the canonical encoding.
    pub signature: [u8; 64],
}

impl SnapshotHead {
    /// Canonical encoding (the signed message is `DOMAIN ‖ this`):
    /// `0x01 ‖ list_id(16) ‖ position(8) ‖ chain(32) ‖ body(32) ‖
    /// signer.sign(32) ‖ signer.agree(32)`, integers big-endian.
    fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(SIGNED_SNAPSHOT_HEAD_LEN);
        b.push(SNAPSHOT_V1);
        b.extend_from_slice(self.list_id.as_bytes());
        b.extend_from_slice(&self.position.to_be_bytes());
        b.extend_from_slice(&self.chain);
        b.extend_from_slice(&self.body);
        b.extend_from_slice(&self.signer.sign);
        b.extend_from_slice(&self.signer.agree);
        b
    }

    fn signed_message(&self) -> Vec<u8> {
        let mut m = DOMAIN_SNAPSHOT.to_vec();
        m.extend(self.encode());
        m
    }
}

/// Signs a snapshot of `list_id` sitting at `position`.
pub fn sign_snapshot(
    signer: &Identity,
    list_id: &ListId,
    position: u64,
    chain: [u8; 32],
    body: [u8; 32],
) -> SignedSnapshotHead {
    let head = SnapshotHead {
        list_id: *list_id,
        position,
        chain,
        body,
        signer: *signer.public(),
    };
    let signature = sign::sign(signer.signing_key(), &head.signed_message());
    SignedSnapshotHead { head, signature }
}

impl SignedSnapshotHead {
    /// The head followed by its 64-byte signature:
    /// [`SIGNED_SNAPSHOT_HEAD_LEN`] bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = self.head.encode();
        b.extend_from_slice(&self.signature);
        b
    }

    /// Parses a head from the start of `bytes`, returning it and what
    /// follows (the body). Does **not** verify; call
    /// [`verify`](Self::verify).
    pub fn split(bytes: &[u8]) -> Result<(Self, &[u8]), CryptoError> {
        let mut r = Reader(bytes);
        match r.u8()? {
            SNAPSHOT_V1 => {}
            v => return Err(CryptoError::UnsupportedVersion(v)),
        }
        let list_id = ListId(Uuid::from_bytes(r.array()?));
        let position = u64::from_be_bytes(r.array()?);
        let chain = r.array()?;
        let body = r.array()?;
        let signer = PublicIdentity {
            sign: r.array()?,
            agree: r.array()?,
        };
        let signature = r.array()?;
        Ok((
            Self {
                head: SnapshotHead {
                    list_id,
                    position,
                    chain,
                    body,
                    signer,
                },
                signature,
            },
            r.rest(),
        ))
    }

    /// Checks the signature (not whether the signer may write a snapshot:
    /// that depends on the log).
    pub fn verify(&self) -> Result<(), CryptoError> {
        sign::verify(
            &self.head.signer.sign,
            &self.head.signed_message(),
            &self.signature,
        )
    }

    /// The signer's user ID.
    pub fn signer_id(&self) -> UserId {
        self.head.signer.user_id()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IdentitySeed;

    fn id(n: u8) -> Identity {
        Identity::from_seed(IdentitySeed::from_bytes([n; 32]))
    }

    #[test]
    fn heads_round_trip_and_verify() {
        let list = ListId::from_random_bytes([3; 16]);
        let s = sign_snapshot(&id(1), &list, 42, [7; 32], [9; 32]);
        let mut bytes = s.to_bytes();
        assert_eq!(bytes.len(), SIGNED_SNAPSHOT_HEAD_LEN);
        bytes.extend_from_slice(b"body");
        let (back, rest) = SignedSnapshotHead::split(&bytes).unwrap();
        assert_eq!(back, s);
        assert_eq!(rest, b"body");
        back.verify().unwrap();
        assert_eq!(back.signer_id(), id(1).user_id());

        // Any change to what's signed breaks it.
        let mut moved = back.clone();
        moved.head.position = 43;
        assert!(moved.verify().is_err());
        let mut other = back;
        other.head.signer = *id(2).public();
        assert!(other.verify().is_err());
        assert!(SignedSnapshotHead::split(&bytes[..100]).is_err());
        let mut v2 = bytes.clone();
        v2[0] = 2;
        assert_eq!(
            SignedSnapshotHead::split(&v2),
            Err(CryptoError::UnsupportedVersion(2))
        );
    }
}
