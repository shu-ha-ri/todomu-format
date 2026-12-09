//! Signed owner statements: who may manage a list's keys, in a form the
//! relay can read (docs/adr/0012).
//!
//! Roles live inside encrypted ops, which the relay can't see. So the set
//! of **key owners** (who may rotate keys, grant history and change this
//! set) is carried by framing the relay *can* read: it starts as the
//! list's creator, a key rotation drops owners it leaves out, and an owner
//! statement replaces it. The relay and every device apply the same rules
//! to the same log, so they always agree on who the key owners are.
//!
//! Statements are numbered (`version`): each must be exactly the next
//! number, so an old statement replayed later is refused.

use crate::CryptoError;
use crate::identity::{Identity, PublicIdentity};
use crate::sign::{self, DOMAIN_OWNERS, Reader};
use todomu_model::{ListId, UserId};
use uuid::Uuid;

/// Version byte that starts an encoded owner statement.
pub const OWNERS_V1: u8 = 0x01;

/// The signed content of an owner statement. Visible to the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnersStatement {
    /// The list whose key owners these are.
    pub list_id: ListId,
    /// 1 for the list's first statement, then one more each time.
    pub version: u32,
    /// The key owner who made the statement.
    pub signer: PublicIdentity,
    /// The new key owners, sorted, without duplicates, never empty.
    pub owners: Vec<UserId>,
}

/// An [`OwnersStatement`] with its signer's signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedOwners {
    /// The signed content.
    pub statement: OwnersStatement,
    /// Ed25519 signature by `statement.signer` over the owners domain followed
    /// by the canonical encoding.
    pub signature: [u8; 64],
}

impl OwnersStatement {
    /// Canonical encoding (the signed message is `DOMAIN ‖ this`):
    /// `0x01 ‖ list_id(16) ‖ version(4) ‖ signer.sign(32) ‖ signer.agree(32)
    /// ‖ n(4) ‖ owners(32·n)`, integers big-endian.
    fn encode(&self) -> Result<Vec<u8>, CryptoError> {
        let n = u32::try_from(self.owners.len())
            .map_err(|_| CryptoError::Malformed("too many owners"))?;
        let mut b = Vec::with_capacity(89 + 32 * self.owners.len());
        b.push(OWNERS_V1);
        b.extend_from_slice(self.list_id.as_bytes());
        b.extend_from_slice(&self.version.to_be_bytes());
        b.extend_from_slice(&self.signer.sign);
        b.extend_from_slice(&self.signer.agree);
        b.extend_from_slice(&n.to_be_bytes());
        self.owners
            .iter()
            .for_each(|o| b.extend_from_slice(o.as_bytes()));
        Ok(b)
    }

    fn signed_message(&self) -> Result<Vec<u8>, CryptoError> {
        let mut m = DOMAIN_OWNERS.to_vec();
        m.extend(self.encode()?);
        Ok(m)
    }
}

/// States that `owners` are `list_id`'s key owners from now on. Owners are
/// sorted and deduplicated.
pub fn sign_owners(
    signer: &Identity,
    list_id: &ListId,
    version: u32,
    owners: &[UserId],
) -> Result<SignedOwners, CryptoError> {
    let mut owners = owners.to_vec();
    owners.sort();
    owners.dedup();
    if owners.is_empty() {
        return Err(CryptoError::Malformed("a list needs an owner"));
    }
    let statement = OwnersStatement {
        list_id: *list_id,
        version,
        signer: *signer.public(),
        owners,
    };
    let signature = sign::sign(signer.signing_key(), &statement.signed_message()?);
    Ok(SignedOwners {
        statement,
        signature,
    })
}

impl SignedOwners {
    /// The statement followed by its 64-byte signature, for upload.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let mut b = self.statement.encode()?;
        b.extend_from_slice(&self.signature);
        Ok(b)
    }

    /// Parses [`to_bytes`](Self::to_bytes) output. Does **not** verify; call
    /// [`verify`](Self::verify).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut r = Reader(bytes);
        match r.u8()? {
            OWNERS_V1 => {}
            v => return Err(CryptoError::UnsupportedVersion(v)),
        }
        let list_id = ListId(Uuid::from_bytes(r.array()?));
        let version = r.u32()?;
        let signer = PublicIdentity {
            sign: r.array()?,
            agree: r.array()?,
        };
        let n = r.u32()? as usize;
        // Each owner takes 32 bytes: refuse a count the input can't hold
        // before allocating for it.
        if n > bytes.len() / 32 {
            return Err(CryptoError::Malformed("owner count"));
        }
        let owners = (0..n)
            .map(|_| r.array().map(UserId))
            .collect::<Result<Vec<_>, _>>()?;
        let signature = r.array()?;
        r.finish()?;
        Ok(Self {
            statement: OwnersStatement {
                list_id,
                version,
                signer,
                owners,
            },
            signature,
        })
    }

    /// Checks the signature and that the owners are canonical and not
    /// empty (not whether the signer may make the statement: that depends
    /// on the log).
    pub fn verify(&self) -> Result<(), CryptoError> {
        let s = &self.statement;
        if s.owners.is_empty() || !s.owners.windows(2).all(|w| w[0] < w[1]) {
            return Err(CryptoError::Malformed("owners not canonical"));
        }
        sign::verify(&s.signer.sign, &s.signed_message()?, &self.signature)
    }

    /// The signer's user ID.
    pub fn signer_id(&self) -> UserId {
        self.statement.signer.user_id()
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
    fn round_trips_and_verifies() {
        let list = ListId::from_random_bytes([5; 16]);
        let (a, b) = (id(1), id(2));
        let s = sign_owners(&a, &list, 3, &[b.user_id(), a.user_id(), b.user_id()]).unwrap();
        let mut want = vec![a.user_id(), b.user_id()];
        want.sort();
        assert_eq!(s.statement.owners, want);
        let parsed = SignedOwners::from_bytes(&s.to_bytes().unwrap()).unwrap();
        assert_eq!(parsed, s);
        parsed.verify().unwrap();
        assert_eq!(parsed.signer_id(), a.user_id());
    }

    #[test]
    fn tampering_and_junk_are_refused() {
        let list = ListId::from_random_bytes([5; 16]);
        let a = id(1);
        let s = sign_owners(&a, &list, 1, &[a.user_id()]).unwrap();
        let mut forged = s.clone();
        forged.statement.version = 2;
        assert!(forged.verify().is_err());
        let mut forged = s.clone();
        forged.statement.owners = vec![id(2).user_id()];
        assert!(forged.verify().is_err());
        assert!(sign_owners(&a, &list, 1, &[]).is_err());

        let bytes = s.to_bytes().unwrap();
        assert!(SignedOwners::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        let mut huge = bytes.clone();
        huge[85..89].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(SignedOwners::from_bytes(&huge).is_err());
        let mut v2 = bytes;
        v2[0] = 2;
        assert_eq!(
            SignedOwners::from_bytes(&v2),
            Err(CryptoError::UnsupportedVersion(2))
        );
    }
}
