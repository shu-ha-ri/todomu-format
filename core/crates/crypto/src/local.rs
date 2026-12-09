//! Sealing what a device stores locally.
//!
//! The device's database holds the lists' server logs plus a little local
//! state: unsent changes and the keys of lists it created but hasn't
//! uploaded yet. Every stored value is sealed with a key derived from the
//! identity seed, which lives in the platform keychain, so the database
//! file alone reveals no content and no keys (docs/adr/0004).

use crate::CryptoError;
use crate::identity::IdentitySeed;
use crate::util::{KEY_LEN, NONCE_LEN, TAG_LEN, hkdf32, random_nonce, xchacha_open, xchacha_seal};
use std::fmt;
use zeroize::Zeroizing;

pub(crate) const LABEL_LOCAL_STORE: &[u8] = b"todomu/v1/local-store";
const LABEL_GUEST_STORE: &[u8] = b"todomu/v1/guest-store";
const DOMAIN_LOCAL_RECORD: &[u8] = b"todomu/v1/local-record\0";

/// Version byte of a sealed local record.
pub const LOCAL_SEALED_V1: u8 = 0x01;
/// Bytes a sealed record adds: version, nonce and tag.
pub const LOCAL_SEALED_OVERHEAD: usize = 1 + NONCE_LEN + TAG_LEN;

/// The key that seals a device's local records:
/// `HKDF-SHA256(ikm = seed, salt = ∅, info = "todomu/v1/local-store")`.
pub struct LocalStoreKey(Zeroizing<[u8; KEY_LEN]>);

impl LocalStoreKey {
    /// The device's key, from the identity seed.
    pub fn derive(seed: &IdentitySeed) -> Self {
        Self(hkdf32(None, seed.expose_bytes(), &[LABEL_LOCAL_STORE]))
    }

    /// The key for a browser guest's records: a guest has no identity
    /// seed, so the browser keeps a random `secret` next to them
    /// (docs/adr/0020).
    /// `HKDF-SHA256(ikm = secret, salt = ∅, info = "todomu/v1/guest-store")`.
    pub fn for_guest(secret: &[u8; KEY_LEN]) -> Self {
        Self(hkdf32(None, secret, &[LABEL_GUEST_STORE]))
    }

    /// `0x01 ‖ nonce(24) ‖ XChaCha20-Poly1305(plaintext)`, with associated
    /// data `"todomu/v1/local-record\0" ‖ name`, so a sealed value can't
    /// be moved to another record.
    pub fn seal(&self, name: &str, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.seal_with_nonce(name, plaintext, &random_nonce()?)
    }

    /// [`seal`](Self::seal) with a given nonce, for the known-answer tests.
    pub(crate) fn seal_with_nonce(
        &self,
        name: &str,
        plaintext: &[u8],
        nonce: &[u8; NONCE_LEN],
    ) -> Result<Vec<u8>, CryptoError> {
        let ct = xchacha_seal(&self.0, nonce, &aad(name), plaintext)?;
        let mut out = Vec::with_capacity(LOCAL_SEALED_OVERHEAD + plaintext.len());
        out.push(LOCAL_SEALED_V1);
        out.extend_from_slice(nonce);
        out.extend(ct);
        Ok(out)
    }

    /// Opens a record [`seal`](Self::seal) made under the same `name`. The
    /// plaintext is wiped when dropped.
    pub fn open(&self, name: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        match sealed.first() {
            Some(&LOCAL_SEALED_V1) => {}
            Some(_) => return Err(CryptoError::Malformed("unknown local record version")),
            None => return Err(CryptoError::Malformed("empty local record")),
        }
        if sealed.len() < LOCAL_SEALED_OVERHEAD {
            return Err(CryptoError::Malformed("local record too short"));
        }
        let nonce: [u8; NONCE_LEN] = sealed[1..1 + NONCE_LEN].try_into().expect("checked length");
        xchacha_open(&self.0, &nonce, &aad(name), &sealed[1 + NONCE_LEN..]).map(Zeroizing::new)
    }
}

fn aad(name: &str) -> Vec<u8> {
    let mut a = DOMAIN_LOCAL_RECORD.to_vec();
    a.extend_from_slice(name.as_bytes());
    a
}

impl fmt::Debug for LocalStoreKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LocalStoreKey(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_guest_key_is_its_own() {
        let seed = IdentitySeed::from_bytes([1; 32]);
        let member = LocalStoreKey::derive(&seed);
        let guest = LocalStoreKey::for_guest(&[1; 32]);
        let s = guest.seal("meta", b"hello").unwrap();
        assert_eq!(&*guest.open("meta", &s).unwrap(), b"hello");
        assert!(member.open("meta", &s).is_err());
    }

    #[test]
    fn seals_bind_key_and_name() {
        let k = LocalStoreKey::derive(&IdentitySeed::from_bytes([1; 32]));
        let other = LocalStoreKey::derive(&IdentitySeed::from_bytes([2; 32]));
        let s = k.seal("list/a", b"hello").unwrap();
        assert_eq!(s.len(), LOCAL_SEALED_OVERHEAD + 5);
        assert_eq!(k.open("list/a", &s).unwrap().as_slice(), b"hello");
        assert!(k.open("list/b", &s).is_err());
        assert!(other.open("list/a", &s).is_err());
        let mut t = s.clone();
        let last = t.len() - 1;
        t[last] ^= 1;
        assert!(k.open("list/a", &t).is_err());
        assert!(k.open("list/a", &[0x02; 60]).is_err());
        assert!(k.open("list/a", &[]).is_err());
        // Fresh nonce every time.
        assert_ne!(k.seal("x", b"same").unwrap(), k.seal("x", b"same").unwrap());
    }
}
