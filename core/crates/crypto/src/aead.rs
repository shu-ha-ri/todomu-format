//! Content encryption: XChaCha20-Poly1305 under a list key.

use crate::CryptoError;
use crate::keys::{ListKey, ListKeyring};
use crate::padding::{pad, unpad};
use crate::util::{NONCE_LEN, TAG_LEN, random_nonce, xchacha_open, xchacha_seal};
use todomu_model::ListId;
use zeroize::Zeroizing;

/// Version byte of the sealed-blob format.
pub const SEALED_V1: u8 = 0x01;
pub(crate) const LABEL_ITEM: &[u8] = b"todomu/v1/item";

const HEADER_LEN: usize = 1 + 4 + NONCE_LEN;
/// Bytes a sealed blob adds to its *padded* plaintext (version, epoch,
/// nonce, tag). A blob is `SEALED_OVERHEAD + padded_len(n + 1)` bytes.
pub const SEALED_OVERHEAD: usize = HEADER_LEN + TAG_LEN;

/// Pads and encrypts `plaintext` under `key` for `list_id`, with a fresh
/// random nonce.
///
/// `context` is caller-chosen associated data (e.g. the op's entity id) that
/// must be supplied again, byte for byte, to [`open`]. It is authenticated,
/// not encrypted, and not stored in the blob.
pub fn seal(
    key: &ListKey,
    list_id: &ListId,
    context: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    seal_with_nonce(key, list_id, context, plaintext, &random_nonce()?)
}

pub(crate) fn seal_with_nonce(
    key: &ListKey,
    list_id: &ListId,
    context: &[u8],
    plaintext: &[u8],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let epoch = key.epoch();
    let aad = aad(list_id, epoch, context);
    let ct = xchacha_seal(key.expose_bytes(), nonce, &aad, &pad(plaintext)?)?;
    let mut out = Vec::with_capacity(HEADER_LEN + ct.len());
    out.push(SEALED_V1);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypts a blob made by [`seal`], picking the key by the blob's epoch,
/// and strips the padding. The plaintext is wiped when dropped.
pub fn open(
    keyring: &ListKeyring,
    list_id: &ListId,
    context: &[u8],
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let epoch = sealed_epoch(blob)?;
    if blob.len() < SEALED_OVERHEAD {
        return Err(CryptoError::Malformed("sealed blob too short"));
    }
    let key = keyring.get(epoch).ok_or(CryptoError::UnknownEpoch(epoch))?;
    let nonce: &[u8; NONCE_LEN] = blob[5..HEADER_LEN].try_into().expect("length checked");
    let mut plaintext = Zeroizing::new(xchacha_open(
        key.expose_bytes(),
        nonce,
        &aad(list_id, epoch, context),
        &blob[HEADER_LEN..],
    )?);
    unpad(&mut plaintext)?;
    Ok(plaintext)
}

/// The key epoch a sealed blob claims (unauthenticated until opened). Lets a
/// client notice it is missing a key without trying to decrypt.
pub fn sealed_epoch(blob: &[u8]) -> Result<u32, CryptoError> {
    match blob.first() {
        None => Err(CryptoError::Malformed("empty sealed blob")),
        Some(&SEALED_V1) => {
            let e = blob
                .get(1..5)
                .ok_or(CryptoError::Malformed("sealed blob too short"))?;
            Ok(u32::from_be_bytes(e.try_into().expect("4 bytes")))
        }
        Some(&v) => Err(CryptoError::UnsupportedVersion(v)),
    }
}

/// `"todomu/v1/item" ‖ 0x01 ‖ list_id(16) ‖ epoch(u32 BE) ‖ context`.
/// Everything before `context` is fixed-length, so the encoding is unambiguous.
fn aad(list_id: &ListId, epoch: u32, context: &[u8]) -> Vec<u8> {
    let mut a = Vec::with_capacity(LABEL_ITEM.len() + 1 + 16 + 4 + context.len());
    a.extend_from_slice(LABEL_ITEM);
    a.push(SEALED_V1);
    a.extend_from_slice(list_id.as_bytes());
    a.extend_from_slice(&epoch.to_be_bytes());
    a.extend_from_slice(context);
    a
}
