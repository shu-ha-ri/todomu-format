//! My Inbox (docs/adr/0027): a list whose id and first key come from the
//! identity seed, so every device of mine, and a restore from the recovery
//! phrase, makes the very same list.

use crate::identity::IdentitySeed;
use crate::keys::ListKey;
use crate::util::hkdf32;
use todomu_model::ListId;

pub(crate) const LABEL_INBOX_ID: &[u8] = b"todomu/v1/inbox/id";
pub(crate) const LABEL_INBOX_KEY: &[u8] = b"todomu/v1/inbox/key";

/// My Inbox's list id and its epoch-0 key.
#[derive(Clone, Debug)]
pub struct InboxKeys {
    /// My Inbox's list ID.
    pub list: ListId,
    /// The list's key at epoch 0.
    pub key: ListKey,
}

/// Derives my Inbox from my identity seed:
///
/// ```text
/// id  = UUIDv4 from HKDF-SHA256(ikm = seed, salt = ∅, info = "todomu/v1/inbox/id")[..16]
/// key = HKDF-SHA256(ikm = seed, salt = ∅, info = "todomu/v1/inbox/key")   (epoch 0)
/// ```
///
/// Neither reveals anything about the seed. The key is the list's key at
/// epoch 0 only: a later rotation uses a fresh random key as usual.
pub fn derive_inbox(seed: &IdentitySeed) -> InboxKeys {
    let id = hkdf32(None, seed.expose_bytes(), &[LABEL_INBOX_ID]);
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&id[..16]);
    let key = hkdf32(None, seed.expose_bytes(), &[LABEL_INBOX_KEY]);
    InboxKeys {
        list: ListId::from_random_bytes(bytes),
        key: ListKey::from_bytes(0, *key),
    }
}
