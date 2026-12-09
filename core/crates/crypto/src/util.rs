//! Small internal helpers composing the audited primitives. No primitive is
//! implemented here.

use crate::CryptoError;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

pub(crate) const KEY_LEN: usize = 32;
pub(crate) const NONCE_LEN: usize = 24;
pub(crate) const TAG_LEN: usize = 16;

/// Fills `buf` from the OS CSPRNG (`crypto.getRandomValues` on wasm).
pub(crate) fn fill_random(buf: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::getrandom(buf).map_err(|_| CryptoError::RandomUnavailable)
}

pub(crate) fn random_key() -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let mut k = Zeroizing::new([0u8; KEY_LEN]);
    fill_random(&mut *k)?;
    Ok(k)
}

pub(crate) fn random_nonce() -> Result<[u8; NONCE_LEN], CryptoError> {
    let mut n = [0u8; NONCE_LEN];
    fill_random(&mut n)?;
    Ok(n)
}

/// HKDF-SHA256 (RFC 5869) producing 32 bytes. `info` parts are concatenated.
pub(crate) fn hkdf32(salt: Option<&[u8]>, ikm: &[u8], info: &[&[u8]]) -> Zeroizing<[u8; KEY_LEN]> {
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    Hkdf::<Sha256>::new(salt, ikm)
        .expand_multi_info(info, &mut *out)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

/// XChaCha20-Poly1305 encryption; returns `ciphertext ‖ tag`.
pub(crate) fn xchacha_seal(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    XChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Malformed("plaintext too long"))
}

/// XChaCha20-Poly1305 decryption of `ciphertext ‖ tag`.
pub(crate) fn xchacha_open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    XChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

/// Decrypts a wrapped 32-byte key and returns it in zeroizing storage.
pub(crate) fn xchacha_open_key(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let pt = Zeroizing::new(xchacha_open(key, nonce, aad, ciphertext)?);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    if pt.len() != KEY_LEN {
        return Err(CryptoError::DecryptionFailed);
    }
    out.copy_from_slice(&pt);
    Ok(out)
}

/// Equality without early exit (keys are only compared locally, but there is
/// no reason to leak where they differ).
pub(crate) fn ct_eq(a: &[u8; KEY_LEN], b: &[u8; KEY_LEN]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// An Ed25519 public key that decodes and isn't small-order.
pub(crate) fn validate_ed25519(pk: &[u8; 32]) -> Result<(), CryptoError> {
    match ed25519_dalek::VerifyingKey::from_bytes(pk) {
        Ok(vk) if !vk.is_weak() => Ok(()),
        _ => Err(CryptoError::Malformed("invalid Ed25519 public key")),
    }
}

/// An X25519 public key that gives a contributory shared secret (not one of
/// the low-order points that would make every wrap to it fail).
pub(crate) fn validate_x25519(pk: &[u8; 32]) -> Result<(), CryptoError> {
    let probe = x25519_dalek::StaticSecret::from([0x42; 32]);
    if probe
        .diffie_hellman(&x25519_dalek::PublicKey::from(*pk))
        .was_contributory()
    {
        Ok(())
    } else {
        Err(CryptoError::Malformed("low-order X25519 public key"))
    }
}
