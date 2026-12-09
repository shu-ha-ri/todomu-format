//! Symmetric list keys and the per-list keyring of all readable epochs.

use crate::util::{KEY_LEN, ct_eq, random_key};
use crate::{CryptoError, aead};
use std::collections::BTreeMap;
use std::fmt;
use todomu_model::ListId;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A list's symmetric key for one epoch.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ListKey {
    bytes: [u8; KEY_LEN],
    epoch: u32,
}

impl ListKey {
    /// A fresh random key for `epoch`.
    pub fn generate(epoch: u32) -> Result<Self, CryptoError> {
        let k = random_key()?;
        Ok(Self::from_bytes(epoch, *k))
    }

    /// Restores a key from local storage.
    pub fn from_bytes(epoch: u32, bytes: [u8; KEY_LEN]) -> Self {
        Self { bytes, epoch }
    }

    /// The key's epoch: 0 for a list's first key, one higher with each rotation.
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// The raw key, for local (encrypted-at-rest) storage only.
    pub fn expose_bytes(&self) -> &[u8; KEY_LEN] {
        &self.bytes
    }
}

impl fmt::Debug for ListKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListKey")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// Every epoch of one list's key that this member can read. Never empty.
#[derive(Clone)]
pub struct ListKeyring {
    keys: BTreeMap<u32, ListKey>,
}

impl ListKeyring {
    /// A keyring for a brand-new list, holding a random key at epoch 0.
    pub fn new() -> Result<Self, CryptoError> {
        Ok(Self::from_key(ListKey::generate(0)?))
    }

    /// A keyring holding a single (e.g. just unwrapped) key.
    pub fn from_key(key: ListKey) -> Self {
        let mut keys = BTreeMap::new();
        keys.insert(key.epoch, key);
        Self { keys }
    }

    /// Restores a keyring from storage. Fails if empty or if two different
    /// keys claim the same epoch.
    pub fn from_keys(keys: impl IntoIterator<Item = ListKey>) -> Result<Self, CryptoError> {
        let mut it = keys.into_iter();
        let first = it.next().ok_or(CryptoError::Malformed("empty keyring"))?;
        let mut ring = Self::from_key(first);
        for k in it {
            ring.insert(k)?;
        }
        Ok(ring)
    }

    /// Adds a key (e.g. one unwrapped from a newer epoch). Re-inserting the
    /// identical key is a no-op; a *different* key for a known epoch is
    /// rejected, so a malicious relay cannot swap out a key we already hold.
    pub fn insert(&mut self, key: ListKey) -> Result<(), CryptoError> {
        if let Some(existing) = self.keys.get(&key.epoch) {
            return if ct_eq(existing.expose_bytes(), key.expose_bytes()) {
                Ok(())
            } else {
                Err(CryptoError::Malformed("conflicting key for existing epoch"))
            };
        }
        self.keys.insert(key.epoch, key);
        Ok(())
    }

    /// The newest key; new content is always sealed with it.
    pub fn current(&self) -> &ListKey {
        self.keys
            .values()
            .next_back()
            .expect("keyring invariant: never empty")
    }

    /// The key for `epoch`, if held.
    pub fn get(&self, epoch: u32) -> Option<&ListKey> {
        self.keys.get(&epoch)
    }

    /// Epochs held, ascending.
    pub fn epochs(&self) -> impl Iterator<Item = u32> + '_ {
        self.keys.keys().copied()
    }

    /// Keys held, ascending by epoch.
    pub fn keys(&self) -> impl Iterator<Item = &ListKey> + '_ {
        self.keys.values()
    }

    /// Generates a new random key at `current().epoch() + 1`, adds it and
    /// returns it. Older epochs stay readable.
    pub fn rotate(&mut self) -> Result<&ListKey, CryptoError> {
        let next = self.next_key()?;
        let epoch = next.epoch;
        self.keys.insert(epoch, next);
        Ok(&self.keys[&epoch])
    }

    /// The key `rotate` would add, without adding it.
    pub(crate) fn next_key(&self) -> Result<ListKey, CryptoError> {
        let epoch = self
            .current()
            .epoch
            .checked_add(1)
            .ok_or(CryptoError::EpochExhausted)?;
        ListKey::generate(epoch)
    }

    /// Seals with the current key. See [`aead::seal`].
    pub fn seal(
        &self,
        list_id: &ListId,
        context: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        aead::seal(self.current(), list_id, context, plaintext)
    }

    /// Opens with whichever epoch the blob names. See [`aead::open`].
    pub fn open(
        &self,
        list_id: &ListId,
        context: &[u8],
        blob: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
        aead::open(self, list_id, context, blob)
    }
}

impl fmt::Debug for ListKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListKeyring")
            .field("epochs", &self.keys.keys().collect::<Vec<_>>())
            .finish()
    }
}
