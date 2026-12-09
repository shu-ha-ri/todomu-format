//! Key distribution: rotation on revocation, and giving new members and
//! links the history they're allowed to read.

use crate::CryptoError;
use crate::announce::{KeyChangeReason, SignedKeyAnnouncement, announce_key};
use crate::guest::LinkPublic;
use crate::identity::{Identity, PublicIdentity};
use crate::kem::KemPublicKey;
use crate::keys::{ListKey, ListKeyring};
use crate::link::wrap_list_key_for_link_public;
use crate::member_wrap::{wrap_list_key_for_member, wrap_list_key_for_member_hybrid};
use todomu_model::{ListId, ShareLinkId, UserId};

/// The output of [`rotate_list_key`]: the new epoch's signed announcement
/// and its wraps, ready to upload. Contains no secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotation {
    /// The new epoch.
    pub epoch: u32,
    /// The signed announcement of the new key.
    pub announcement: SignedKeyAnnouncement,
    /// One wrap per remaining member.
    pub member_wraps: Vec<MemberWrap>,
    /// One wrap per remaining link.
    pub link_wraps: Vec<LinkWrap>,
}

/// A list key wrapped for one member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberWrap {
    /// The member it is for.
    pub user_id: UserId,
    /// The epoch of the wrapped key.
    pub epoch: u32,
    /// The wrap: `0x01` (105 bytes) or hybrid `0x02` (1193 bytes),
    /// docs/spec/5-keys.md.
    pub wrapped: Vec<u8>,
}

/// A list key wrapped for one share link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkWrap {
    /// The link it is for.
    pub link_id: ShareLinkId,
    /// The epoch of the wrapped key.
    pub epoch: u32,
    /// The wrap, made to the link's public keys.
    pub wrapped: Vec<u8>,
}

/// A member to wrap a key to, with their ML-KEM-768 key if they published
/// one (docs/adr/0030): then the wrap is hybrid (`0x02`), else `0x01`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipient {
    /// The member's public identity.
    pub identity: PublicIdentity,
    /// The member's ML-KEM-768 public key, or `None` if they haven't published
    /// one.
    pub kem: Option<KemPublicKey>,
}

impl From<PublicIdentity> for Recipient {
    fn from(identity: PublicIdentity) -> Self {
        Self {
            identity,
            kem: None,
        }
    }
}

impl Recipient {
    /// `key` wrapped for this member: hybrid if they have an ML-KEM key.
    pub fn wrap(&self, key: &ListKey, list_id: &ListId) -> Result<Vec<u8>, CryptoError> {
        match &self.kem {
            Some(kem) => wrap_list_key_for_member_hybrid(key, list_id, &self.identity, kem),
            None => wrap_list_key_for_member(key, list_id, &self.identity),
        }
    }
}

/// Rotates `keyring` to a new random key at the next epoch, announces it
/// (signed by `me`) and wraps it for exactly the given remaining members
/// (include yourself, for your other devices) and remaining links. Anyone
/// not listed gets nothing for the new epoch. The keyring changes only if
/// everything succeeds.
///
/// Links are wrapped to their public keys; lists never hold link secrets,
/// so a removed member or guest can't use another link's access.
///
/// Every member gets a classic (`0x01`) wrap; see [`rotate_list_key_for`]
/// for hybrid wraps.
pub fn rotate_list_key(
    me: &Identity,
    keyring: &mut ListKeyring,
    list_id: &ListId,
    reason: KeyChangeReason,
    members: &[PublicIdentity],
    links: &[(ShareLinkId, LinkPublic)],
) -> Result<Rotation, CryptoError> {
    let members: Vec<Recipient> = members.iter().copied().map(Recipient::from).collect();
    rotate_list_key_for(me, keyring, list_id, reason, &members, links)
}

/// [`rotate_list_key`], wrapping to each member with a hybrid wrap where
/// they have an ML-KEM key (docs/adr/0030). Links get classic wraps.
pub fn rotate_list_key_for(
    me: &Identity,
    keyring: &mut ListKeyring,
    list_id: &ListId,
    reason: KeyChangeReason,
    members: &[Recipient],
    links: &[(ShareLinkId, LinkPublic)],
) -> Result<Rotation, CryptoError> {
    let key = keyring.next_key()?;
    let epoch = key.epoch();
    let member_wraps = members
        .iter()
        .map(|m| {
            Ok(MemberWrap {
                user_id: m.identity.user_id(),
                epoch,
                wrapped: m.wrap(&key, list_id)?,
            })
        })
        .collect::<Result<Vec<_>, CryptoError>>()?;
    let link_wraps = links
        .iter()
        .map(|(id, public)| {
            Ok(LinkWrap {
                link_id: *id,
                epoch,
                wrapped: wrap_list_key_for_link_public(public, id, &key, list_id)?,
            })
        })
        .collect::<Result<Vec<_>, CryptoError>>()?;
    let recipients: Vec<UserId> = members.iter().map(|m| m.identity.user_id()).collect();
    let link_ids: Vec<ShareLinkId> = links.iter().map(|(id, _)| *id).collect();
    let announcement = announce_key(me, list_id, &key, reason, &recipients, &link_ids)?;
    keyring.insert(key)?;
    Ok(Rotation {
        epoch,
        announcement,
        member_wraps,
        link_wraps,
    })
}

/// Wraps every epoch in `keyring` for a newly added member, so they can read
/// the list's history. Each epoch's key is checked by the new member against
/// that epoch's existing announcement.
pub fn wrap_history_for_member(
    keyring: &ListKeyring,
    list_id: &ListId,
    member: &PublicIdentity,
) -> Result<Vec<MemberWrap>, CryptoError> {
    wrap_history_for(keyring, list_id, &Recipient::from(*member))
}

/// [`wrap_history_for_member`] with a hybrid wrap where the member has an
/// ML-KEM key (docs/adr/0030).
pub fn wrap_history_for(
    keyring: &ListKeyring,
    list_id: &ListId,
    member: &Recipient,
) -> Result<Vec<MemberWrap>, CryptoError> {
    let user_id = member.identity.user_id();
    keyring
        .keys()
        .map(|k| {
            Ok(MemberWrap {
                user_id,
                epoch: k.epoch(),
                wrapped: member.wrap(k, list_id)?,
            })
        })
        .collect()
}

/// Wraps every epoch in `keyring` for a new share link.
pub fn wrap_history_for_link(
    keyring: &ListKeyring,
    list_id: &ListId,
    link_id: &ShareLinkId,
    link: &LinkPublic,
) -> Result<Vec<LinkWrap>, CryptoError> {
    keyring
        .keys()
        .map(|k| {
            Ok(LinkWrap {
                link_id: *link_id,
                epoch: k.epoch(),
                wrapped: wrap_list_key_for_link_public(link, link_id, k, list_id)?,
            })
        })
        .collect()
}
