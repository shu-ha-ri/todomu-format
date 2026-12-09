//! Signed list-key announcements.
//!
//! A member wrap is anonymous (ephemeral X25519), so on its own anyone who
//! knows a member's public key, including the relay, could wrap a key of
//! their choosing. Every list key is therefore introduced by an
//! announcement signed by an authorised member, which commits to the key.
//! A recipient accepts an unwrapped key only if the announcement verifies,
//! its signer is authorised, and the key matches the commitment.

use crate::CryptoError;
use crate::identity::{Identity, PublicIdentity};
use crate::keys::ListKey;
use crate::member_wrap::unwrap_list_key_as_member;
use crate::sign::{self, DOMAIN_KEY_ANNOUNCEMENT, Reader};
use crate::util::{ct_eq, hkdf32};
use todomu_model::{ListId, ShareLinkId, UserId};
use uuid::Uuid;

/// Version byte that starts an encoded key announcement.
pub const ANNOUNCEMENT_V1: u8 = 0x01;
pub(crate) const LABEL_KEY_COMMITMENT: &[u8] = b"todomu/v1/key-commitment";

/// Why a list key was introduced.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KeyChangeReason {
    /// The list's first key, when the list is created.
    ListCreated = 1,
    /// A member was removed; the new key keeps them out of later changes.
    MemberRemoved = 2,
    /// A share link was revoked; the new key keeps the link out of later changes.
    LinkRevoked = 3,
    /// Periodic rotation (limits exposure if a key leaks).
    Scheduled = 4,
}

impl KeyChangeReason {
    fn from_u8(b: u8) -> Result<Self, CryptoError> {
        Ok(match b {
            1 => Self::ListCreated,
            2 => Self::MemberRemoved,
            3 => Self::LinkRevoked,
            4 => Self::Scheduled,
            _ => return Err(CryptoError::Malformed("unknown key change reason")),
        })
    }
}

/// `HKDF-SHA256(ikm = key, salt = list_id, info = "todomu/v1/key-commitment" ‖ epoch_be)`.
/// Binds a key to its list and epoch without revealing it.
pub fn key_commitment(list_id: &ListId, key: &ListKey) -> [u8; 32] {
    *hkdf32(
        Some(list_id.as_bytes()),
        key.expose_bytes(),
        &[LABEL_KEY_COMMITMENT, &key.epoch().to_be_bytes()],
    )
}

/// The signed content of an announcement. Visible to the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyAnnouncement {
    /// The list the key belongs to.
    pub list_id: ListId,
    /// The key's epoch.
    pub epoch: u32,
    /// [`key_commitment`] of the announced key.
    pub commitment: [u8; 32],
    /// Why the key was introduced.
    pub reason: KeyChangeReason,
    /// The member who announced the key.
    pub signer: PublicIdentity,
    /// Members who received a wrap at announcement time, sorted. Lets every
    /// member audit that a removed member got nothing.
    pub recipients: Vec<UserId>,
    /// Links that received a wrap, sorted.
    pub links: Vec<ShareLinkId>,
}

/// A [`KeyAnnouncement`] with its signer's signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedKeyAnnouncement {
    /// The signed content.
    pub announcement: KeyAnnouncement,
    /// Ed25519 signature by `announcement.signer` over the key-announcement
    /// domain followed by the canonical encoding.
    pub signature: [u8; 64],
}

impl KeyAnnouncement {
    /// Canonical encoding (the signed message is `DOMAIN ‖ this`):
    /// `0x01 ‖ list_id(16) ‖ epoch(4) ‖ commitment(32) ‖ reason(1) ‖
    /// signer.sign(32) ‖ signer.agree(32) ‖ n(4) ‖ recipients(32·n) ‖
    /// m(4) ‖ links(16·m)`, integers big-endian.
    fn encode(&self) -> Result<Vec<u8>, CryptoError> {
        let count =
            |n: usize| u32::try_from(n).map_err(|_| CryptoError::Malformed("too many entries"));
        let mut b = Vec::with_capacity(126 + 32 * self.recipients.len() + 16 * self.links.len());
        b.push(ANNOUNCEMENT_V1);
        b.extend_from_slice(self.list_id.as_bytes());
        b.extend_from_slice(&self.epoch.to_be_bytes());
        b.extend_from_slice(&self.commitment);
        b.push(self.reason as u8);
        b.extend_from_slice(&self.signer.sign);
        b.extend_from_slice(&self.signer.agree);
        b.extend_from_slice(&count(self.recipients.len())?.to_be_bytes());
        self.recipients
            .iter()
            .for_each(|r| b.extend_from_slice(r.as_bytes()));
        b.extend_from_slice(&count(self.links.len())?.to_be_bytes());
        self.links
            .iter()
            .for_each(|l| b.extend_from_slice(l.as_bytes()));
        Ok(b)
    }

    fn signed_message(&self) -> Result<Vec<u8>, CryptoError> {
        let mut m = DOMAIN_KEY_ANNOUNCEMENT.to_vec();
        m.extend(self.encode()?);
        Ok(m)
    }
}

/// Announces `key` for `list_id`, signed by `signer`. Recipients and links
/// are sorted and deduplicated.
pub fn announce_key(
    signer: &Identity,
    list_id: &ListId,
    key: &ListKey,
    reason: KeyChangeReason,
    recipients: &[UserId],
    links: &[ShareLinkId],
) -> Result<SignedKeyAnnouncement, CryptoError> {
    let mut recipients = recipients.to_vec();
    recipients.sort();
    recipients.dedup();
    let mut links = links.to_vec();
    links.sort();
    links.dedup();
    let announcement = KeyAnnouncement {
        list_id: *list_id,
        epoch: key.epoch(),
        commitment: key_commitment(list_id, key),
        reason,
        signer: *signer.public(),
        recipients,
        links,
    };
    let signature = sign::sign(signer.signing_key(), &announcement.signed_message()?);
    Ok(SignedKeyAnnouncement {
        announcement,
        signature,
    })
}

impl SignedKeyAnnouncement {
    /// The announcement followed by its 64-byte signature, for upload.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let mut b = self.announcement.encode()?;
        b.extend_from_slice(&self.signature);
        Ok(b)
    }

    /// Parses [`to_bytes`](Self::to_bytes) output. Does **not** verify; call
    /// [`verify`](Self::verify).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut r = Reader(bytes);
        match r.u8()? {
            ANNOUNCEMENT_V1 => {}
            v => return Err(CryptoError::UnsupportedVersion(v)),
        }
        let list_id = ListId(Uuid::from_bytes(r.array()?));
        let epoch = r.u32()?;
        let commitment = r.array()?;
        let reason = KeyChangeReason::from_u8(r.u8()?)?;
        let signer = PublicIdentity {
            sign: r.array()?,
            agree: r.array()?,
        };
        let n = r.u32()? as usize;
        let recipients = (0..n)
            .map(|_| r.array().map(UserId))
            .collect::<Result<Vec<_>, _>>()?;
        let m = r.u32()? as usize;
        let links = (0..m)
            .map(|_| r.array().map(|b| ShareLinkId(Uuid::from_bytes(b))))
            .collect::<Result<Vec<_>, _>>()?;
        let signature = r.array()?;
        r.finish()?;
        let announcement = KeyAnnouncement {
            list_id,
            epoch,
            commitment,
            reason,
            signer,
            recipients,
            links,
        };
        Ok(Self {
            announcement,
            signature,
        })
    }

    /// Checks the signature (not whether the signer is allowed to rotate;
    /// see [`verify_member_wrap`]).
    pub fn verify(&self) -> Result<(), CryptoError> {
        let a = &self.announcement;
        let canonical =
            a.recipients.windows(2).all(|w| w[0] < w[1]) && a.links.windows(2).all(|w| w[0] < w[1]);
        if !canonical {
            return Err(CryptoError::Malformed("announcement lists not canonical"));
        }
        sign::verify(&a.signer.sign, &a.signed_message()?, &self.signature)
    }

    /// The signer's user ID.
    pub fn signer_id(&self) -> UserId {
        self.announcement.signer.user_id()
    }

    /// Whether `key` is the key this announcement commits to.
    pub fn commits_to(&self, list_id: &ListId, key: &ListKey) -> bool {
        let a = &self.announcement;
        a.list_id == *list_id
            && a.epoch == key.epoch()
            && ct_eq(&a.commitment, &key_commitment(list_id, key))
    }
}

/// Unwraps a member wrap and accepts the key only if `announcement` is
/// validly signed, its signer passes `is_authorised` (the caller's view of
/// the list's membership and roles), and the key matches the commitment.
/// This is the only way a member should ever take a new list key.
pub fn verify_member_wrap(
    me: &Identity,
    list_id: &ListId,
    announcement: &SignedKeyAnnouncement,
    wrapped: &[u8],
    is_authorised: impl FnOnce(&UserId) -> bool,
) -> Result<ListKey, CryptoError> {
    announcement.verify()?;
    if announcement.announcement.list_id != *list_id {
        return Err(CryptoError::Malformed("announcement is for another list"));
    }
    if !is_authorised(&announcement.signer_id()) {
        return Err(CryptoError::UnauthorisedSigner);
    }
    let key = unwrap_list_key_as_member(me, list_id, announcement.announcement.epoch, wrapped)?;
    if !announcement.commits_to(list_id, &key) {
        return Err(CryptoError::KeyCommitmentMismatch);
    }
    Ok(key)
}
