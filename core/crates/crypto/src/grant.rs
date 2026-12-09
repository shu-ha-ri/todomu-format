//! Signed key grants: past epochs' keys for someone added later.
//!
//! Each wrapped key is checked against its epoch's announcement anyway, so a
//! forged grant can't deliver a usable key. The signature makes the *record*
//! trustworthy too: owners rely on "who has been given which epochs" to
//! decide when to rotate and whom to give history, and only an owner's
//! signed grant may change that.

use crate::CryptoError;
use crate::identity::{Identity, PublicIdentity};
use crate::sign;
use todomu_model::{ListId, ShareLinkId, UserId};

/// Domain for grant signatures.
pub const DOMAIN_KEY_GRANT: &[u8] = b"todomu/v1/key-grant\0";

/// Who a grant is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GrantTarget {
    /// A member, by user ID.
    Member(UserId),
    /// A share link.
    Link(ShareLinkId),
}

/// `"todomu/v1/key-grant\0" ‖ 0x01 ‖ list_id(16) ‖ target ‖ n(4) ‖
/// n × (epoch(4) ‖ wrap_len(4) ‖ wrap)`, where target is `0x01 ‖ user_id(32)`
/// or `0x02 ‖ link_id(16)`; integers big-endian.
fn message(
    list: &ListId,
    to: &GrantTarget,
    wraps: &[(u32, Vec<u8>)],
) -> Result<Vec<u8>, CryptoError> {
    let len = |n: usize| u32::try_from(n).map_err(|_| CryptoError::Malformed("grant too large"));
    let mut m = DOMAIN_KEY_GRANT.to_vec();
    m.push(0x01);
    m.extend_from_slice(list.as_bytes());
    match to {
        GrantTarget::Member(u) => {
            m.push(0x01);
            m.extend_from_slice(u.as_bytes());
        }
        GrantTarget::Link(l) => {
            m.push(0x02);
            m.extend_from_slice(l.as_bytes());
        }
    }
    m.extend_from_slice(&len(wraps.len())?.to_be_bytes());
    for (epoch, wrap) in wraps {
        m.extend_from_slice(&epoch.to_be_bytes());
        m.extend_from_slice(&len(wrap.len())?.to_be_bytes());
        m.extend_from_slice(wrap);
    }
    Ok(m)
}

/// Signs a grant of `wraps` (each an epoch and its wrapped key) to `to` in
/// `list`. Returns the Ed25519 signature.
pub fn sign_key_grant(
    signer: &Identity,
    list: &ListId,
    to: &GrantTarget,
    wraps: &[(u32, Vec<u8>)],
) -> Result<[u8; 64], CryptoError> {
    Ok(sign::sign(signer.signing_key(), &message(list, to, wraps)?))
}

/// Checks a grant's signature by `signer`. Whether the signer may grant keys
/// is the caller's call.
pub fn verify_key_grant(
    signer: &PublicIdentity,
    list: &ListId,
    to: &GrantTarget,
    wraps: &[(u32, Vec<u8>)],
    signature: &[u8; 64],
) -> Result<(), CryptoError> {
    sign::verify(&signer.sign, &message(list, to, wraps)?, signature)
}
