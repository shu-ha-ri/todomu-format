//! Ed25519 signing helpers and the signature domains. Every kind of signed
//! message starts with its own NUL-terminated `todomu/v1/…\0` prefix, so a
//! signature made for one purpose can never verify as another.

use crate::CryptoError;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// Server-auth challenges (members and link guests).
pub const DOMAIN_AUTH: &[u8] = b"todomu/v1/auth\0";
/// Signed list-key announcements.
pub const DOMAIN_KEY_ANNOUNCEMENT: &[u8] = b"todomu/v1/key-announcement\0";
/// Op signatures inside sealed envelopes.
pub const DOMAIN_OP: &[u8] = b"todomu/v1/op\0";
/// A link-auth key certifying a browser guest's ephemeral key.
pub const DOMAIN_GUEST_CERT: &[u8] = b"todomu/v1/guest-cert\0";
/// Owner statements: who may manage a list's keys.
pub const DOMAIN_OWNERS: &[u8] = b"todomu/v1/owners\0";
/// Snapshot heads: a key owner vouching for a list's state at a log
/// position (docs/adr/0029).
pub const DOMAIN_SNAPSHOT: &[u8] = b"todomu/v1/snapshot\0";

pub(crate) fn sign(key: &SigningKey, message: &[u8]) -> [u8; 64] {
    key.sign(message).to_bytes()
}

/// Strict verification: rejects small-order keys and non-canonical
/// signatures.
pub(crate) fn verify(
    public: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), CryptoError> {
    let vk = VerifyingKey::from_bytes(public).map_err(|_| CryptoError::BadSignature)?;
    vk.verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| CryptoError::BadSignature)
}

/// A cursor for parsing fixed-layout byte strings.
pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], CryptoError> {
        if self.0.len() < n {
            return Err(CryptoError::Malformed("truncated"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], CryptoError> {
        Ok(self.take(N)?.try_into().expect("length taken"))
    }

    pub(crate) fn u8(&mut self) -> Result<u8, CryptoError> {
        Ok(self.array::<1>()?[0])
    }

    pub(crate) fn u32(&mut self) -> Result<u32, CryptoError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub(crate) fn rest(self) -> &'a [u8] {
        self.0
    }

    pub(crate) fn finish(self) -> Result<(), CryptoError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(CryptoError::Malformed("trailing bytes"))
        }
    }
}
