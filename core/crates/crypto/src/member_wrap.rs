//! Wrapping a list key to a member: X25519 alone (version `0x01`), or
//! hybrid X25519 + ML-KEM-768 (version `0x02`, docs/adr/0030).

use crate::CryptoError;
use crate::identity::{Identity, PublicIdentity};
use crate::kem::{self, KemKeyPair, KemPublicKey, ML_KEM_768_CIPHERTEXT_LEN};
use crate::keys::ListKey;
use crate::util::{
    KEY_LEN, NONCE_LEN, TAG_LEN, hkdf32, random_key, random_nonce, xchacha_open_key, xchacha_seal,
};
use todomu_model::ListId;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};

/// Version byte: X25519 + HKDF-SHA256 + XChaCha20-Poly1305.
pub const MEMBER_WRAP_V1: u8 = 0x01;
/// Version byte: hybrid X25519 + ML-KEM-768, combined with HKDF-SHA256,
/// + XChaCha20-Poly1305 (docs/adr/0030).
pub const MEMBER_WRAP_V2: u8 = 0x02;
pub(crate) const LABEL_MEMBER_WRAP: &[u8] = b"todomu/v1/member-wrap";
pub(crate) const LABEL_MEMBER_WRAP_HYBRID: &[u8] = b"todomu/v1/member-wrap-hybrid";

/// Total length of a v1 member wrap.
pub const MEMBER_WRAP_V1_LEN: usize = 1 + 32 + NONCE_LEN + KEY_LEN + TAG_LEN;
/// Total length of a v2 (hybrid) member wrap: 1193 bytes.
pub const MEMBER_WRAP_V2_LEN: usize =
    1 + 32 + ML_KEM_768_CIPHERTEXT_LEN + NONCE_LEN + KEY_LEN + TAG_LEN;

/// Wraps `key` (for list `list_id`, at `key.epoch()`) to `recipient` with
/// X25519 alone (version `0x01`): for members who haven't published an
/// ML-KEM key, whose devices may not read `0x02`.
pub fn wrap_list_key_for_member(
    key: &ListKey,
    list_id: &ListId,
    recipient: &PublicIdentity,
) -> Result<Vec<u8>, CryptoError> {
    let eph = StaticSecret::from(*random_key()?);
    wrap_with(key, list_id, recipient, &eph, &random_nonce()?)
}

/// Wraps `key` to `recipient` with hybrid X25519 + ML-KEM-768 (version
/// `0x02`). `kem` must be the recipient's own key, from a verified
/// [`crate::SignedKemKey`] they published.
pub fn wrap_list_key_for_member_hybrid(
    key: &ListKey,
    list_id: &ListId,
    recipient: &PublicIdentity,
    kem: &KemPublicKey,
) -> Result<Vec<u8>, CryptoError> {
    let eph = StaticSecret::from(*random_key()?);
    wrap_hybrid_with(
        key,
        list_id,
        recipient,
        kem,
        &eph,
        &*kem::random_m()?,
        &random_nonce()?,
    )
}

pub(crate) fn wrap_with(
    key: &ListKey,
    list_id: &ListId,
    recipient: &PublicIdentity,
    eph: &StaticSecret,
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, CryptoError> {
    ecies_wrap(
        LABEL_MEMBER_WRAP,
        &[],
        &recipient.agree,
        key,
        list_id,
        eph,
        nonce,
    )
}

pub(crate) fn wrap_hybrid_with(
    key: &ListKey,
    list_id: &ListId,
    recipient: &PublicIdentity,
    kem: &KemPublicKey,
    eph: &StaticSecret,
    m: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, CryptoError> {
    hybrid_wrap(
        LABEL_MEMBER_WRAP_HYBRID,
        &[],
        &recipient.agree,
        kem,
        key,
        list_id,
        eph,
        m,
        nonce,
    )
}

/// Unwraps a key wrapped to `identity` for `list_id` at `epoch`, of either
/// version. The epoch is not stored in the wrap (it travels beside it as
/// server-visible metadata) but is bound into the key derivation, so a
/// wrong epoch fails.
pub fn unwrap_list_key_as_member(
    identity: &Identity,
    list_id: &ListId,
    epoch: u32,
    wrapped: &[u8],
) -> Result<ListKey, CryptoError> {
    if wrapped.first() == Some(&MEMBER_WRAP_V2) {
        return hybrid_unwrap(
            LABEL_MEMBER_WRAP_HYBRID,
            &[],
            identity.agree_secret(),
            &identity.public().agree,
            identity.kem_keys(),
            list_id,
            epoch,
            wrapped,
        );
    }
    ecies_unwrap(
        LABEL_MEMBER_WRAP,
        &[],
        identity.agree_secret(),
        &identity.public().agree,
        list_id,
        epoch,
        wrapped,
    )
}

/// ECIES-style wrap of a list key to an X25519 public key, shared by member
/// and link wraps (which differ only in `label` and `binding`).
///
/// ```text
/// kek = HKDF-SHA256(ikm  = X25519(eph, recipient),
///                   salt = eph_pk ‖ recipient_pk,
///                   info = label ‖ binding ‖ list_id ‖ epoch_be)
/// out = 0x01 ‖ eph_pk(32) ‖ nonce(24) ‖ XChaCha20-Poly1305(kek, nonce, aad = 0x01, key)
/// ```
pub(crate) fn ecies_wrap(
    label: &[u8],
    binding: &[u8],
    recipient_pk: &[u8; 32],
    key: &ListKey,
    list_id: &ListId,
    eph: &StaticSecret,
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let eph_pk = XPublicKey::from(eph).to_bytes();
    let shared = eph.diffie_hellman(&XPublicKey::from(*recipient_pk));
    if !shared.was_contributory() {
        return Err(CryptoError::Malformed(
            "recipient agreement key is low-order",
        ));
    }
    let kek = kek(
        label,
        binding,
        shared.as_bytes(),
        &eph_pk,
        recipient_pk,
        list_id,
        key.epoch(),
    );
    let ct = xchacha_seal(&kek, nonce, &[MEMBER_WRAP_V1], key.expose_bytes())?;
    let mut out = Vec::with_capacity(MEMBER_WRAP_V1_LEN);
    out.push(MEMBER_WRAP_V1);
    out.extend_from_slice(&eph_pk);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub(crate) fn ecies_unwrap(
    label: &[u8],
    binding: &[u8],
    recipient: &StaticSecret,
    recipient_pk: &[u8; 32],
    list_id: &ListId,
    epoch: u32,
    wrapped: &[u8],
) -> Result<ListKey, CryptoError> {
    match wrapped.first() {
        None => return Err(CryptoError::Malformed("empty key wrap")),
        Some(&MEMBER_WRAP_V1) => {}
        Some(&v) => return Err(CryptoError::UnsupportedVersion(v)),
    }
    if wrapped.len() != MEMBER_WRAP_V1_LEN {
        return Err(CryptoError::Malformed("key wrap has wrong length"));
    }
    let eph_pk: [u8; 32] = wrapped[1..33].try_into().expect("length checked");
    let nonce: &[u8; NONCE_LEN] = wrapped[33..33 + NONCE_LEN]
        .try_into()
        .expect("length checked");
    let shared = recipient.diffie_hellman(&XPublicKey::from(eph_pk));
    if !shared.was_contributory() {
        return Err(CryptoError::DecryptionFailed);
    }
    let kek = kek(
        label,
        binding,
        shared.as_bytes(),
        &eph_pk,
        recipient_pk,
        list_id,
        epoch,
    );
    let bytes = xchacha_open_key(&kek, nonce, &[MEMBER_WRAP_V1], &wrapped[33 + NONCE_LEN..])?;
    Ok(ListKey::from_bytes(epoch, *bytes))
}

fn kek(
    label: &[u8],
    binding: &[u8],
    shared: &[u8; 32],
    eph_pk: &[u8; 32],
    recipient_pk: &[u8; 32],
    list_id: &ListId,
    epoch: u32,
) -> zeroize::Zeroizing<[u8; KEY_LEN]> {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(eph_pk);
    salt[32..].copy_from_slice(recipient_pk);
    hkdf32(
        Some(&salt),
        shared,
        &[label, binding, list_id.as_bytes(), &epoch.to_be_bytes()],
    )
}

/// Hybrid wrap of a list key to an X25519 key and an ML-KEM-768 key,
/// shared by member and link wraps. The KEK is safe as long as either
/// X25519 or ML-KEM-768 holds (docs/adr/0030):
///
/// ```text
/// ss_x        = X25519(eph, recipient_pk)
/// (ct_m, ss_m) = ML-KEM-768.Encaps(recipient_kem, m)
/// kek = HKDF-SHA256(ikm  = ss_m(32) ‖ ss_x(32),
///                   salt = eph_pk(32) ‖ recipient_pk(32) ‖ ct_m(1088) ‖ recipient_kem(1184),
///                   info = label ‖ binding ‖ list_id ‖ epoch_be)
/// out = 0x02 ‖ eph_pk(32) ‖ ct_m(1088) ‖ nonce(24)
///       ‖ XChaCha20-Poly1305(kek, nonce, aad = 0x02, key)
/// ```
#[allow(clippy::too_many_arguments)]
pub(crate) fn hybrid_wrap(
    label: &[u8],
    binding: &[u8],
    recipient_pk: &[u8; 32],
    recipient_kem: &KemPublicKey,
    key: &ListKey,
    list_id: &ListId,
    eph: &StaticSecret,
    m: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let eph_pk = XPublicKey::from(eph).to_bytes();
    let shared = eph.diffie_hellman(&XPublicKey::from(*recipient_pk));
    if !shared.was_contributory() {
        return Err(CryptoError::Malformed(
            "recipient agreement key is low-order",
        ));
    }
    let (ct_m, ss_m) = kem::encapsulate(recipient_kem, m);
    let kek = hybrid_kek(
        label,
        binding,
        &ss_m,
        shared.as_bytes(),
        &eph_pk,
        recipient_pk,
        &ct_m,
        recipient_kem,
        list_id,
        key.epoch(),
    );
    let ct = xchacha_seal(&kek, nonce, &[MEMBER_WRAP_V2], key.expose_bytes())?;
    let mut out = Vec::with_capacity(MEMBER_WRAP_V2_LEN);
    out.push(MEMBER_WRAP_V2);
    out.extend_from_slice(&eph_pk);
    out.extend_from_slice(&ct_m);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn hybrid_unwrap(
    label: &[u8],
    binding: &[u8],
    recipient: &StaticSecret,
    recipient_pk: &[u8; 32],
    kem: &KemKeyPair,
    list_id: &ListId,
    epoch: u32,
    wrapped: &[u8],
) -> Result<ListKey, CryptoError> {
    match wrapped.first() {
        None => return Err(CryptoError::Malformed("empty key wrap")),
        Some(&MEMBER_WRAP_V2) => {}
        Some(&v) => return Err(CryptoError::UnsupportedVersion(v)),
    }
    if wrapped.len() != MEMBER_WRAP_V2_LEN {
        return Err(CryptoError::Malformed("key wrap has wrong length"));
    }
    const CT: usize = 33;
    const NONCE: usize = CT + ML_KEM_768_CIPHERTEXT_LEN;
    const SEALED: usize = NONCE + NONCE_LEN;
    let eph_pk: [u8; 32] = wrapped[1..CT].try_into().expect("length checked");
    let ct_m: &[u8; ML_KEM_768_CIPHERTEXT_LEN] =
        wrapped[CT..NONCE].try_into().expect("length checked");
    let nonce: &[u8; NONCE_LEN] = wrapped[NONCE..SEALED].try_into().expect("length checked");
    let shared = recipient.diffie_hellman(&XPublicKey::from(eph_pk));
    if !shared.was_contributory() {
        return Err(CryptoError::DecryptionFailed);
    }
    let ss_m = kem.decapsulate(ct_m);
    let kek = hybrid_kek(
        label,
        binding,
        &ss_m,
        shared.as_bytes(),
        &eph_pk,
        recipient_pk,
        ct_m,
        kem.public(),
        list_id,
        epoch,
    );
    let bytes = xchacha_open_key(&kek, nonce, &[MEMBER_WRAP_V2], &wrapped[SEALED..])?;
    Ok(ListKey::from_bytes(epoch, *bytes))
}

#[allow(clippy::too_many_arguments)]
fn hybrid_kek(
    label: &[u8],
    binding: &[u8],
    ss_m: &[u8; 32],
    ss_x: &[u8; 32],
    eph_pk: &[u8; 32],
    recipient_pk: &[u8; 32],
    ct_m: &[u8; ML_KEM_768_CIPHERTEXT_LEN],
    recipient_kem: &KemPublicKey,
    list_id: &ListId,
    epoch: u32,
) -> zeroize::Zeroizing<[u8; KEY_LEN]> {
    let mut ikm = zeroize::Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ss_m);
    ikm[32..].copy_from_slice(ss_x);
    let mut salt = Vec::with_capacity(64 + ML_KEM_768_CIPHERTEXT_LEN + kem::ML_KEM_768_PUBLIC_LEN);
    salt.extend_from_slice(eph_pk);
    salt.extend_from_slice(recipient_pk);
    salt.extend_from_slice(ct_m);
    salt.extend_from_slice(recipient_kem.as_bytes());
    hkdf32(
        Some(&salt),
        &*ikm,
        &[label, binding, list_id.as_bytes(), &epoch.to_be_bytes()],
    )
}
