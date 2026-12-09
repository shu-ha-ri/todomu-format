//! Recovery helpers (docs/adr/0053): the recovery secret (ADR 0018) split
//! among 2 to 5 people, any `k` of whom can give it back to a new device.
//!
//! **Parts.** Shamir's scheme over GF(2⁸) (the AES field,
//! `x⁸ + x⁴ + x³ + x + 1`), byte by byte: for each of the secret's 32 bytes
//! a random polynomial of degree `k - 1` whose constant term is that byte;
//! helper `x` (1..=n) gets its value at `x`. Fewer than `k` parts say
//! nothing about the secret. The arithmetic is constant-time: shifts and
//! masks, no tables, no branch or index on a secret value.
//!
//! ```text
//! k    = 2 for n ∈ {2, 3}, 3 for n ∈ {4, 5}
//! part = 0x01 ‖ split_id(16) ‖ owner(32) ‖ k(1) ‖ n(1) ‖ x(1) ‖ y(32)      (84 bytes)
//! ```
//!
//! Each split has a random 16-byte id; parts of different splits are never
//! combined. Combining checks that the secret makes the owner's identity.
//!
//! **Asking for help.** The new device makes a [`HelpRequest`]: a 16-byte
//! request id and a one-time X25519 key, shown as
//! `<base>/help#base64url(request_id ‖ public key)` (64 characters). A
//! helper seals their part to it as pairing does (ADR 0017), with its own
//! label and associated data:
//!
//! ```text
//! key  = HKDF-SHA256(ikm  = X25519(eph, request_pk),
//!                    salt = eph_pk ‖ request_pk,
//!                    info = "todomu/v1/help" ‖ request_id)
//! aad  = "todomu/v1/help\0" ‖ 0x01 ‖ request_id
//! blob = 0x01 ‖ eph_pk(32) ‖ nonce(24) ‖ XChaCha20-Poly1305(key, nonce, aad, part)   (157 bytes)
//! ```
//!
//! **The five words** both sides show, so a helper on the phone can tell
//! the link is mine:
//!
//! ```text
//! h     = SHA-256("todomu/v1/help-words" ‖ request_id ‖ public key)
//! words = the first 55 bits of h as five 11-bit indexes (most significant
//!         bit first) into the BIP39 English list
//! ```

use crate::CryptoError;
use crate::identity::{Identity, IdentitySeed};
use crate::recovery::RecoverySecret;
use crate::util::{
    NONCE_LEN, TAG_LEN, fill_random, hkdf32, random_key, random_nonce, validate_x25519,
    xchacha_open, xchacha_seal,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bip39::Language;
use sha2::{Digest, Sha256};
use std::fmt;
use todomu_model::UserId;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

/// A part's version byte.
pub const HELPER_PART_V1: u8 = 0x01;
/// A part's length on the wire.
pub const HELPER_PART_LEN: usize = 1 + SPLIT_ID_LEN + 32 + 3 + SECRET_LEN;
/// The split id's length.
pub const SPLIT_ID_LEN: usize = 16;
/// The fewest helpers a split has.
pub const MIN_HELPERS: u8 = 2;
/// The most helpers a split has.
pub const MAX_HELPERS: u8 = 5;
/// A sealed part's version byte.
pub const HELP_V1: u8 = 0x01;
/// A help request id's length.
pub const HELP_REQUEST_ID_LEN: usize = 16;
/// A help link's fragment: 48 bytes of unpadded base64url.
pub const HELP_FRAGMENT_LEN: usize = 64;
/// A sealed part's length.
pub const SEALED_HELPER_PART_LEN: usize = 1 + 32 + NONCE_LEN + HELPER_PART_LEN + TAG_LEN;
/// The words a request shows.
pub const HELP_WORDS: usize = 5;

const SECRET_LEN: usize = 32;
const LABEL_HELP: &[u8] = b"todomu/v1/help";
const DOMAIN_HELP_AAD: &[u8] = b"todomu/v1/help\0";
const LABEL_HELP_WORDS: &[u8] = b"todomu/v1/help-words";

// ---- GF(2⁸) ----

/// `a · b` in GF(2⁸) mod `x⁸ + x⁴ + x³ + x + 1`, in constant time.
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        p ^= a & (b & 1).wrapping_neg();
        let carry = (a >> 7).wrapping_neg();
        a = (a << 1) ^ (0x1B & carry);
        b >>= 1;
    }
    p
}

/// `a⁻¹` as `a²⁵⁴` (0 for 0), the same steps for every `a`.
fn gf_inv(a: u8) -> u8 {
    let mut sq = a;
    let mut r = 1u8;
    for _ in 0..7 {
        sq = gf_mul(sq, sq);
        r = gf_mul(r, sq);
    }
    r
}

/// How many parts of `n` rebuild the secret: 2 of 2 or 3, 3 of 4 or 5.
pub fn helper_threshold(n: u8) -> Result<u8, CryptoError> {
    match n {
        2 | 3 => Ok(2),
        4 | 5 => Ok(3),
        _ => Err(CryptoError::Malformed("2 to 5 helpers")),
    }
}

// ---- parts ----

/// One helper's part of a split. `y` is secret (with `k - 1` others it
/// gives the recovery secret) and is zeroized on drop.
#[derive(Clone)]
pub struct HelperPart {
    split_id: [u8; SPLIT_ID_LEN],
    owner: UserId,
    k: u8,
    n: u8,
    x: u8,
    y: Zeroizing<[u8; SECRET_LEN]>,
}

impl fmt::Debug for HelperPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "HelperPart({} of {}, {} needed, ..)",
            self.x, self.n, self.k
        )
    }
}

impl PartialEq for HelperPart {
    fn eq(&self, other: &Self) -> bool {
        let y = self
            .y
            .iter()
            .zip(other.y.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        self.split_id == other.split_id
            && self.owner == other.owner
            && (self.k, self.n, self.x) == (other.k, other.n, other.x)
            && y == 0
    }
}

impl Eq for HelperPart {}

impl HelperPart {
    /// The random ID of the split this part came from; parts of different splits
    /// never combine.
    pub fn split_id(&self) -> [u8; SPLIT_ID_LEN] {
        self.split_id
    }

    /// Whose recovery secret this is a part of.
    pub fn owner(&self) -> UserId {
        self.owner
    }

    /// How many parts rebuild the secret.
    pub fn k(&self) -> u8 {
        self.k
    }

    /// How many parts the split made.
    pub fn n(&self) -> u8 {
        self.n
    }

    /// This part's number, 1..=n.
    pub fn x(&self) -> u8 {
        self.x
    }

    /// `0x01 ‖ split_id ‖ owner ‖ k ‖ n ‖ x ‖ y`. Secret.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(HELPER_PART_LEN));
        out.push(HELPER_PART_V1);
        out.extend_from_slice(&self.split_id);
        out.extend_from_slice(self.owner.as_bytes());
        out.extend_from_slice(&[self.k, self.n, self.x]);
        out.extend_from_slice(&*self.y);
        out
    }

    /// Parses [`to_bytes`](Self::to_bytes) output, checking the version, the
    /// length, that `k` fits `n`, and that `x` is in 1..=n.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        match bytes.first() {
            None => return Err(CryptoError::Malformed("empty helper part")),
            Some(&HELPER_PART_V1) => {}
            Some(&v) => return Err(CryptoError::UnsupportedVersion(v)),
        }
        if bytes.len() != HELPER_PART_LEN {
            return Err(CryptoError::Malformed("helper part has wrong length"));
        }
        let split_id: [u8; SPLIT_ID_LEN] = bytes[1..17].try_into().expect("length checked");
        let owner = UserId(bytes[17..49].try_into().expect("length checked"));
        let (k, n, x) = (bytes[49], bytes[50], bytes[51]);
        if helper_threshold(n).ok() != Some(k) || x == 0 || x > n {
            return Err(CryptoError::Malformed("helper part has bad numbers"));
        }
        let mut y = Zeroizing::new([0u8; SECRET_LEN]);
        y.copy_from_slice(&bytes[52..]);
        Ok(Self {
            split_id,
            owner,
            k,
            n,
            x,
            y,
        })
    }

    /// Same split: id, owner and numbers.
    fn same_split(&self, other: &Self) -> bool {
        self.split_id == other.split_id
            && self.owner == other.owner
            && (self.k, self.n) == (other.k, other.n)
    }
}

/// Splits `secret` into `n` parts (2..=5), any `k` of which
/// ([`helper_threshold`]) rebuild it, under a new random split id. `owner`
/// must be the identity the secret makes.
pub fn split_secret(
    secret: &RecoverySecret,
    owner: UserId,
    n: u8,
) -> Result<Vec<HelperPart>, CryptoError> {
    let k = helper_threshold(n)?;
    if owner_of(secret) != owner {
        return Err(CryptoError::Malformed("the secret isn't this owner's"));
    }
    let mut split_id = [0u8; SPLIT_ID_LEN];
    fill_random(&mut split_id)?;
    let mut coefficients = Zeroizing::new(vec![0u8; SECRET_LEN * usize::from(k - 1)]);
    fill_random(&mut coefficients)?;
    split_with(secret.expose_bytes(), owner, n, split_id, &coefficients)
}

/// [`split_secret`] with given coefficients: `coefficients[(d - 1) · 32 + i]`
/// is byte `i`'s coefficient of degree `d`, for `d` in `1..k`.
fn split_with(
    secret: &[u8; SECRET_LEN],
    owner: UserId,
    n: u8,
    split_id: [u8; SPLIT_ID_LEN],
    coefficients: &[u8],
) -> Result<Vec<HelperPart>, CryptoError> {
    let k = helper_threshold(n)?;
    let degree = usize::from(k - 1);
    if coefficients.len() != SECRET_LEN * degree {
        return Err(CryptoError::Malformed("wrong number of coefficients"));
    }
    let mut parts = Vec::with_capacity(usize::from(n));
    for x in 1..=n {
        let mut y = Zeroizing::new([0u8; SECRET_LEN]);
        for (i, out) in y.iter_mut().enumerate() {
            // Horner: ((c_deg · x + c_{deg-1}) · x + …) · x + secret.
            let mut acc = 0u8;
            for d in (1..=degree).rev() {
                acc = gf_mul(acc, x) ^ coefficients[(d - 1) * SECRET_LEN + i];
            }
            *out = gf_mul(acc, x) ^ secret[i];
        }
        parts.push(HelperPart {
            split_id,
            owner,
            k,
            n,
            x,
            y,
        });
    }
    Ok(parts)
}

/// Rebuilds the secret from parts of one split: at least `k` of them, all
/// with the same split id, owner and numbers, no number twice. The secret
/// must make the owner's identity, so parts that were tampered with or made
/// up fail here rather than restore a stranger.
pub fn combine_parts(parts: &[HelperPart]) -> Result<(RecoverySecret, UserId), CryptoError> {
    let first = parts
        .first()
        .ok_or(CryptoError::Malformed("no helper parts"))?;
    if parts.iter().any(|p| !p.same_split(first)) {
        return Err(CryptoError::Malformed("helper parts of different splits"));
    }
    for (i, p) in parts.iter().enumerate() {
        if parts[..i].iter().any(|q| q.x == p.x) {
            return Err(CryptoError::Malformed("the same helper part twice"));
        }
    }
    if parts.len() < usize::from(first.k) {
        return Err(CryptoError::Malformed("not enough helper parts"));
    }
    let secret = RecoverySecret::from_bytes(*interpolate(&parts[..usize::from(first.k)]));
    if owner_of(&secret) != first.owner {
        return Err(CryptoError::Malformed(
            "the helper parts don't rebuild their owner's secret",
        ));
    }
    Ok((secret, first.owner))
}

/// Every identity a mixed bag of parts rebuilds (old and new splits,
/// duplicates, parts that don't fit): one entry per owner, in the order of
/// each split's first part in the bag. Exact duplicates count once; a
/// number with two different parts in one split counts for none. Empty
/// while no split has `k` good parts.
///
/// More than one entry means splits of different owners: after a move
/// (ADR 0025) the old identity's helpers rebuild the old one. The caller
/// picks (the relay refuses an identity that moved).
pub fn recover_from_parts(parts: &[HelperPart]) -> Vec<(RecoverySecret, UserId)> {
    let mut splits: Vec<Vec<&HelperPart>> = Vec::new();
    for p in parts {
        match splits.iter_mut().find(|s| s[0].same_split(p)) {
            Some(s) => s.push(p),
            None => splits.push(vec![p]),
        }
    }
    let mut out: Vec<(RecoverySecret, UserId)> = Vec::new();
    for split in splits {
        let mut usable: Vec<HelperPart> = Vec::new();
        for p in &split {
            let same_x: Vec<&&HelperPart> = split.iter().filter(|q| q.x == p.x).collect();
            let agreed = same_x.iter().all(|q| **q == *p);
            if agreed && !usable.iter().any(|q| q.x == p.x) {
                usable.push((*p).clone());
            }
        }
        if out.iter().any(|(_, owner)| *owner == split[0].owner) {
            continue;
        }
        if let Ok(found) = combine_parts(&usable) {
            out.push(found);
        }
    }
    out
}

/// Lagrange interpolation at 0 over exactly `k` parts with distinct `x`.
fn interpolate(parts: &[HelperPart]) -> Zeroizing<[u8; SECRET_LEN]> {
    let mut out = Zeroizing::new([0u8; SECRET_LEN]);
    for (j, pj) in parts.iter().enumerate() {
        // L_j(0) = Π_{m≠j} x_m / (x_m - x_j); minus is xor. Public.
        let mut num = 1u8;
        let mut den = 1u8;
        for (m, pm) in parts.iter().enumerate() {
            if m != j {
                num = gf_mul(num, pm.x);
                den = gf_mul(den, pm.x ^ pj.x);
            }
        }
        let l = gf_mul(num, gf_inv(den));
        for (o, y) in out.iter_mut().zip(pj.y.iter()) {
            *o ^= gf_mul(*y, l);
        }
    }
    out
}

fn owner_of(secret: &RecoverySecret) -> UserId {
    let seed: IdentitySeed = secret.identity_seed();
    Identity::from_seed(seed).user_id()
}

// ---- asking for help ----

/// The new device's half: kept until the secret is back or the user gives
/// up (the app persists it with [`HelpRequest::to_bytes`]).
pub struct HelpRequest {
    id: [u8; HELP_REQUEST_ID_LEN],
    secret: StaticSecret,
}

impl fmt::Debug for HelpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HelpRequest(..)")
    }
}

impl HelpRequest {
    /// A fresh request: a random request ID and a one-time X25519 key.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut id = [0u8; HELP_REQUEST_ID_LEN];
        fill_random(&mut id)?;
        Ok(Self {
            id,
            secret: StaticSecret::from(*random_key()?),
        })
    }

    /// The relay mailbox's name. Not secret, but not to be logged.
    pub fn request_id(&self) -> [u8; HELP_REQUEST_ID_LEN] {
        self.id
    }

    /// The one-time X25519 public key helpers seal their part to.
    pub fn public(&self) -> [u8; 32] {
        XPublicKey::from(&self.secret).to_bytes()
    }

    /// `request_id ‖ secret`, for the app to keep. Secret.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(HELP_REQUEST_ID_LEN + 32));
        out.extend_from_slice(&self.id);
        out.extend_from_slice(self.secret.as_bytes());
        out
    }

    /// Restores a request the app kept ([`to_bytes`](Self::to_bytes)).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != HELP_REQUEST_ID_LEN + 32 {
            return Err(CryptoError::Malformed("help request has wrong length"));
        }
        let mut id = [0u8; HELP_REQUEST_ID_LEN];
        id.copy_from_slice(&bytes[..HELP_REQUEST_ID_LEN]);
        let mut secret = Zeroizing::new([0u8; 32]);
        secret.copy_from_slice(&bytes[HELP_REQUEST_ID_LEN..]);
        Ok(Self {
            id,
            secret: StaticSecret::from(*secret),
        })
    }

    fn target(&self) -> HelpTarget {
        HelpTarget {
            request_id: self.id,
            public: self.public(),
        }
    }

    /// The link to send to helpers: `<base_url>/help#…`. Not secret.
    pub fn link(&self, base_url: &str) -> String {
        let mut body = Vec::with_capacity(HELP_REQUEST_ID_LEN + 32);
        body.extend_from_slice(&self.id);
        body.extend_from_slice(&self.public());
        format!(
            "{}/help#{}",
            base_url.trim_end_matches('/'),
            URL_SAFE_NO_PAD.encode(body)
        )
    }

    /// The five words to read out to a helper.
    pub fn words(&self) -> [&'static str; HELP_WORDS] {
        self.target().words()
    }

    /// Opens a part a helper sealed for this request.
    pub fn open(&self, blob: &[u8]) -> Result<HelperPart, CryptoError> {
        match blob.first() {
            None => return Err(CryptoError::Malformed("empty sealed part")),
            Some(&HELP_V1) => {}
            Some(&v) => return Err(CryptoError::UnsupportedVersion(v)),
        }
        if blob.len() != SEALED_HELPER_PART_LEN {
            return Err(CryptoError::Malformed("sealed part has wrong length"));
        }
        let eph_pk: [u8; 32] = blob[1..33].try_into().expect("length checked");
        let nonce: &[u8; NONCE_LEN] = blob[33..33 + NONCE_LEN].try_into().expect("length checked");
        let shared = self.secret.diffie_hellman(&XPublicKey::from(eph_pk));
        if !shared.was_contributory() {
            return Err(CryptoError::DecryptionFailed);
        }
        let key = derive(shared.as_bytes(), &eph_pk, &self.public(), &self.id);
        let mut pt = xchacha_open(&key, nonce, &aad(&self.id), &blob[33 + NONCE_LEN..])?;
        let part = HelperPart::from_bytes(&pt);
        pt.zeroize();
        part
    }
}

/// A help link, as a helper's device reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HelpTarget {
    /// The new device's request ID, the relay mailbox's name.
    pub request_id: [u8; HELP_REQUEST_ID_LEN],
    /// The new device's one-time X25519 public key.
    pub public: [u8; 32],
}

impl HelpTarget {
    /// The five words the new device shows, if the link is its own.
    pub fn words(&self) -> [&'static str; HELP_WORDS] {
        let mut h = Sha256::new();
        h.update(LABEL_HELP_WORDS);
        h.update(self.request_id);
        h.update(self.public);
        let digest = h.finalize();
        let list = Language::English.word_list();
        core::array::from_fn(|w| {
            let mut index = 0usize;
            for i in 0..11 {
                let bit = w * 11 + i;
                let set = digest[bit / 8] & (0x80 >> (bit % 8)) != 0;
                index = index << 1 | usize::from(set);
            }
            list[index]
        })
    }
}

/// Reads `…/help#<fragment>`, or the fragment alone.
pub fn parse_help_link(url: &str) -> Result<HelpTarget, CryptoError> {
    let url = url.trim();
    let fragment = match url.split_once('#') {
        Some((before, fragment)) => {
            if !before.is_empty() && !before.trim_end_matches('/').ends_with("/help") {
                return Err(CryptoError::Malformed("not a help link"));
            }
            fragment
        }
        None => url,
    };
    if fragment.len() != HELP_FRAGMENT_LEN {
        return Err(CryptoError::BadFragment);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(fragment)
        .map_err(|_| CryptoError::BadFragment)?;
    if bytes.len() != HELP_REQUEST_ID_LEN + 32 {
        return Err(CryptoError::BadFragment);
    }
    let request_id: [u8; HELP_REQUEST_ID_LEN] = bytes[..HELP_REQUEST_ID_LEN]
        .try_into()
        .expect("length checked");
    let public: [u8; 32] = bytes[HELP_REQUEST_ID_LEN..]
        .try_into()
        .expect("length checked");
    validate_x25519(&public)?;
    Ok(HelpTarget { request_id, public })
}

/// Seals `part` for the device that made `target`'s request.
pub fn seal_part(target: &HelpTarget, part: &HelperPart) -> Result<Vec<u8>, CryptoError> {
    let eph = StaticSecret::from(*random_key()?);
    seal_part_with(target, part, &eph, &random_nonce()?)
}

/// [`seal_part`] with a given ephemeral key and nonce (known-answer tests).
pub(crate) fn seal_part_with(
    target: &HelpTarget,
    part: &HelperPart,
    eph: &StaticSecret,
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let eph_pk = XPublicKey::from(eph).to_bytes();
    let shared = eph.diffie_hellman(&XPublicKey::from(target.public));
    if !shared.was_contributory() {
        return Err(CryptoError::Malformed("low-order X25519 public key"));
    }
    let key = derive(
        shared.as_bytes(),
        &eph_pk,
        &target.public,
        &target.request_id,
    );
    let ct = xchacha_seal(&key, nonce, &aad(&target.request_id), &part.to_bytes())?;
    let mut out = Vec::with_capacity(SEALED_HELPER_PART_LEN);
    out.push(HELP_V1);
    out.extend_from_slice(&eph_pk);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn derive(
    shared: &[u8],
    eph_pk: &[u8; 32],
    request_pk: &[u8; 32],
    request_id: &[u8; HELP_REQUEST_ID_LEN],
) -> Zeroizing<[u8; 32]> {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(eph_pk);
    salt[32..].copy_from_slice(request_pk);
    hkdf32(Some(&salt), shared, &[LABEL_HELP, request_id])
}

fn aad(request_id: &[u8; HELP_REQUEST_ID_LEN]) -> Vec<u8> {
    let mut a = Vec::with_capacity(DOMAIN_HELP_AAD.len() + 1 + HELP_REQUEST_ID_LEN);
    a.extend_from_slice(DOMAIN_HELP_AAD);
    a.push(HELP_V1);
    a.extend_from_slice(request_id);
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn secret_and_owner() -> (RecoverySecret, UserId) {
        let secret = RecoverySecret::generate().unwrap();
        let owner = owner_of(&secret);
        (secret, owner)
    }

    /// Every subset of `0..n` with `size` members.
    fn subsets(n: usize, size: usize) -> Vec<Vec<usize>> {
        (0u32..1 << n)
            .filter(|m| m.count_ones() as usize == size)
            .map(|m| (0..n).filter(|i| m & 1 << i != 0).collect())
            .collect()
    }

    fn pick(parts: &[HelperPart], which: &[usize]) -> Vec<HelperPart> {
        which.iter().map(|&i| parts[i].clone()).collect()
    }

    #[test]
    fn gf_known_answers() {
        // FIPS 197, section 4.2 and 4.2.1.
        assert_eq!(gf_mul(0x57, 0x83), 0xC1);
        assert_eq!(gf_mul(0x57, 0x13), 0xFE);
        assert_eq!(gf_mul(0x57, 0x02), 0xAE);
        assert_eq!(gf_mul(0x57, 0x10), 0x07);
        // The S-box's inverse step: 0x53⁻¹ = 0xCA.
        assert_eq!(gf_inv(0x53), 0xCA);
        assert_eq!(gf_inv(0), 0);
        assert_eq!(gf_inv(1), 1);
        for a in 1..=255u8 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1, "{a}");
            assert_eq!(gf_mul(a, 1), a);
            assert_eq!(gf_mul(a, 0), 0);
        }
        // Commutative, against the schoolbook product reduced bit by bit.
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                let mut wide = 0u16;
                for i in 0..8 {
                    if b >> i & 1 == 1 {
                        wide ^= u16::from(a) << i;
                    }
                }
                for bit in (8..16).rev() {
                    if wide >> bit & 1 == 1 {
                        wide ^= 0x11B << (bit - 8);
                    }
                }
                assert_eq!(gf_mul(a, b), wide as u8);
                assert_eq!(gf_mul(a, b), gf_mul(b, a));
            }
        }
    }

    #[test]
    fn thresholds() {
        assert!(helper_threshold(0).is_err());
        assert!(helper_threshold(1).is_err());
        assert_eq!(helper_threshold(2), Ok(2));
        assert_eq!(helper_threshold(3), Ok(2));
        assert_eq!(helper_threshold(4), Ok(3));
        assert_eq!(helper_threshold(5), Ok(3));
        assert!(helper_threshold(6).is_err());
        let (secret, owner) = secret_and_owner();
        for n in [0, 1, 6, 255] {
            assert!(split_secret(&secret, owner, n).is_err());
        }
        // Only for the secret's own identity.
        assert!(split_secret(&secret, UserId([7; 32]), 3).is_err());
    }

    #[test]
    fn split_known_answer() {
        // Independently computed (Python, AES field): secret byte i = i,
        // degree-1 coefficients 0x11·…, degree-2 0xA0 ^ i.
        let secret: [u8; 32] = core::array::from_fn(|i| i as u8);
        let mut coefficients = vec![0u8; 64];
        for i in 0..32 {
            coefficients[i] = 0x11u8.wrapping_mul(i as u8 + 1);
            coefficients[32 + i] = 0xA0 ^ i as u8;
        }
        let owner = UserId([0x42; 32]);
        let parts = split_with(&secret, owner, 5, [0x5A; 16], &coefficients).unwrap();
        assert_eq!(parts.len(), 5);
        let want = [
            "b18293e4f5c6d728390a1b6c7d4e5fb08192e3f4c5d62738091a6b7c4d5eaf80",
            "94f7da31086b46a6b7d4f9122b4865a5a4876a41381bedd687a449621b38ce95",
            "25744bd6f9a8978986d7e8755a0b341a35049ba6e9d8dcf996a738054a7b7f0a",
            "aa7700d6e5384f8f34e99e487ba6d151613cd09d2e73a9c4ffa24e03b0ed379a",
            "1bf4913114fb9ea005ea8f2f0ae580eef0bf217affb098ebeea13f64e1ae8605",
        ];
        for (p, w) in parts.iter().zip(want) {
            assert_eq!(hex(&*p.y), w, "x = {}", p.x);
        }
        let bytes = parts[0].to_bytes();
        assert_eq!(
            hex(&bytes[..52]),
            concat!(
                "01",                                                               // version
                "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",                                 // split id
                "4242424242424242424242424242424242424242424242424242424242424242", // owner
                "030501",                                                           // k n x
            )
        );
        // Any three give the secret back.
        for which in subsets(5, 3) {
            assert_eq!(*interpolate(&pick(&parts, &which)), secret, "{which:?}");
        }
        assert_eq!(HelperPart::from_bytes(&bytes).unwrap(), parts[0]);
    }

    #[test]
    fn every_k_of_n_rebuilds_the_secret_and_fewer_dont() {
        let (secret, owner) = secret_and_owner();
        for n in MIN_HELPERS..=MAX_HELPERS {
            let parts = split_secret(&secret, owner, n).unwrap();
            let k = usize::from(helper_threshold(n).unwrap());
            assert_eq!(parts.len(), usize::from(n));
            assert!(parts.iter().all(|p| p.owner() == owner && p.n() == n));
            assert_eq!(
                parts.iter().map(HelperPart::x).collect::<Vec<_>>(),
                (1..=n).collect::<Vec<_>>()
            );
            for size in k..=usize::from(n) {
                for which in subsets(usize::from(n), size) {
                    let (back, who) = combine_parts(&pick(&parts, &which)).unwrap();
                    assert_eq!(back.expose_bytes(), secret.expose_bytes());
                    assert_eq!(who, owner);
                }
            }
            for which in subsets(usize::from(n), k - 1) {
                let few = pick(&parts, &which);
                assert!(combine_parts(&few).is_err());
                // Even interpolated, k - 1 points miss the secret.
                if few.len() >= 2 {
                    assert_ne!(&*interpolate(&few), secret.expose_bytes());
                }
            }
        }
    }

    #[test]
    fn splits_dont_mix() {
        let (secret, owner) = secret_and_owner();
        let a = split_secret(&secret, owner, 3).unwrap();
        let b = split_secret(&secret, owner, 3).unwrap();
        assert_ne!(a[0].split_id(), b[0].split_id());
        assert!(combine_parts(&[a[0].clone(), b[1].clone()]).is_err());
        // Even forced together, they don't give the secret.
        assert_ne!(
            &*interpolate(&[a[0].clone(), b[1].clone()]),
            secret.expose_bytes()
        );
        // Parts of another person's split neither.
        let (other, other_owner) = secret_and_owner();
        let c = split_secret(&other, other_owner, 2).unwrap();
        assert!(combine_parts(&[a[0].clone(), c[1].clone()]).is_err());
    }

    #[test]
    fn duplicates_and_bad_numbers_are_refused() {
        let (secret, owner) = secret_and_owner();
        let parts = split_secret(&secret, owner, 4).unwrap();
        assert!(combine_parts(&[]).is_err());
        assert!(combine_parts(&[parts[0].clone(), parts[0].clone(), parts[1].clone()]).is_err());

        let good = parts[1].to_bytes();
        let with = |at: usize, v: u8| {
            let mut b = good.to_vec();
            b[at] = v;
            HelperPart::from_bytes(&b)
        };
        assert_eq!(HelperPart::from_bytes(&good).unwrap(), parts[1]);
        assert_eq!(with(0, 2), Err(CryptoError::UnsupportedVersion(2)));
        assert!(with(51, 0).is_err()); // x = 0
        assert!(with(51, 5).is_err()); // x > n
        assert!(with(49, 2).is_err()); // k ≠ threshold(4)
        assert!(with(49, 5).is_err()); // k > n
        assert!(with(50, 6).is_err()); // n > 5
        assert!(with(50, 1).is_err()); // n < 2
        assert!(HelperPart::from_bytes(&good[..83]).is_err());
        let mut long = good.to_vec();
        long.push(0);
        assert!(HelperPart::from_bytes(&long).is_err());
        assert!(HelperPart::from_bytes(&[]).is_err());

        // A part changed in y: the identity check catches it.
        let mut bad = parts[1].clone();
        bad.y[0] ^= 1;
        assert!(combine_parts(&[parts[0].clone(), bad, parts[2].clone()]).is_err());
    }

    #[test]
    fn debug_hides_y() {
        let (secret, owner) = secret_and_owner();
        let part = split_secret(&secret, owner, 2).unwrap().remove(0);
        let shown = format!("{part:?}");
        assert_eq!(shown, "HelperPart(1 of 2, 2 needed, ..)");
        assert!(!shown.contains(&hex(&part.y[..4])));
        assert_eq!(
            format!("{:?}", HelpRequest::generate().unwrap()),
            "HelpRequest(..)"
        );
    }

    #[test]
    fn a_mixed_bag_finds_the_split_that_is_whole() {
        let (secret, owner) = secret_and_owner();
        let old = split_secret(&secret, owner, 5).unwrap();
        let new = split_secret(&secret, owner, 3).unwrap();
        // One old part, a duplicate, then two new ones.
        let bag = [
            old[3].clone(),
            new[2].clone(),
            new[2].clone(),
            old[0].clone(),
        ];
        assert!(recover_from_parts(&bag).is_empty());
        let mut bag = bag.to_vec();
        bag.push(new[0].clone());
        let found = recover_from_parts(&bag);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0.expose_bytes(), secret.expose_bytes());
        assert_eq!(found[0].1, owner);

        // Two different parts under one number: that number counts for none.
        let mut clash = new[1].clone();
        clash.y[5] ^= 0x80;
        let found = recover_from_parts(&[new[0].clone(), clash.clone(), new[1].clone()]);
        assert!(found.is_empty());
        let found = recover_from_parts(&[new[0].clone(), clash, new[1].clone(), new[2].clone()]);
        assert_eq!(found.len(), 1);

        // After a move: the old identity's split and the new one's.
        let (moved, moved_owner) = secret_and_owner();
        let after = split_secret(&moved, moved_owner, 2).unwrap();
        let both = [
            old[0].clone(),
            after[0].clone(),
            old[1].clone(),
            old[2].clone(),
            after[1].clone(),
        ];
        let found = recover_from_parts(&both);
        assert_eq!(
            found.iter().map(|(_, o)| *o).collect::<Vec<_>>(),
            [owner, moved_owner]
        );
        assert_eq!(found[1].0.expose_bytes(), moved.expose_bytes());
    }

    #[test]
    fn a_part_travels_sealed_to_the_request() {
        let (secret, owner) = secret_and_owner();
        let parts = split_secret(&secret, owner, 2).unwrap();
        let request = HelpRequest::generate().unwrap();
        let link = request.link("https://todomu.app/");
        assert!(link.starts_with("https://todomu.app/help#"));
        assert_eq!(link.len() - link.find('#').unwrap() - 1, HELP_FRAGMENT_LEN);
        let target = parse_help_link(&link).unwrap();
        assert_eq!(target.request_id, request.request_id());
        assert_eq!(target.public, request.public());
        // The fragment alone works too.
        let fragment = link.split_once('#').unwrap().1;
        assert_eq!(parse_help_link(fragment).unwrap(), target);
        assert_eq!(parse_help_link(&format!("#{fragment}")).unwrap(), target);

        let blobs: Vec<Vec<u8>> = parts
            .iter()
            .map(|p| seal_part(&target, p).unwrap())
            .collect();
        assert!(blobs.iter().all(|b| b.len() == SEALED_HELPER_PART_LEN));
        const { assert!(SEALED_HELPER_PART_LEN <= 256) };
        let opened: Vec<HelperPart> = blobs.iter().map(|b| request.open(b).unwrap()).collect();
        assert_eq!(opened, parts);
        let (back, who) = combine_parts(&opened).unwrap();
        assert_eq!(back.expose_bytes(), secret.expose_bytes());
        assert_eq!(who, owner);

        // Kept across a restart.
        let again = HelpRequest::from_bytes(&request.to_bytes()).unwrap();
        assert_eq!(again.open(&blobs[0]).unwrap(), parts[0]);
        assert!(HelpRequest::from_bytes(&request.to_bytes()[..47]).is_err());

        // Another request can't open it; a flipped byte anywhere fails.
        let other = HelpRequest::generate().unwrap();
        assert_eq!(other.open(&blobs[0]), Err(CryptoError::DecryptionFailed));
        for i in 1..blobs[0].len() {
            let mut bad = blobs[0].clone();
            bad[i] ^= 1;
            assert!(request.open(&bad).is_err(), "byte {i}");
        }
        let mut bad = blobs[0].clone();
        bad[0] = 2;
        assert_eq!(request.open(&bad), Err(CryptoError::UnsupportedVersion(2)));
        assert!(request.open(&[]).is_err());
        assert!(request.open(&blobs[0][..100]).is_err());
        assert!(request.open(&[1; SEALED_HELPER_PART_LEN]).is_err());
        // Sealed for another request id with the same key: no.
        let moved = HelpTarget {
            request_id: [9; 16],
            ..target
        };
        let blob = seal_part(&moved, &parts[0]).unwrap();
        assert_eq!(request.open(&blob), Err(CryptoError::DecryptionFailed));
        // A pairing blob for the same key and id doesn't open as a part.
        let pairing = crate::seal_for_pairing(
            &crate::PairingTarget {
                channel: target.request_id,
                public: target.public,
            },
            &parts[0].to_bytes(),
        )
        .unwrap();
        assert!(request.open(&pairing).is_err());
    }

    #[test]
    fn links_that_arent() {
        let request = HelpRequest::generate().unwrap();
        let link = request.link("https://todomu.app");
        assert!(parse_help_link("https://todomu.app/help").is_err());
        assert!(parse_help_link(&link.replace("/help#", "/pair#")).is_err());
        assert!(parse_help_link(&link[..link.len() - 1]).is_err());
        assert!(parse_help_link(&format!("{link}A")).is_err());
        // Not base64url.
        let (before, fragment) = link.split_once('#').unwrap();
        let plus = format!("{before}#+{}", &fragment[1..]);
        assert_eq!(parse_help_link(&plus), Err(CryptoError::BadFragment));
        // A low-order key is refused.
        let mut body = request.request_id().to_vec();
        body.extend_from_slice(&[0; 32]);
        let zero = format!("https://todomu.app/help#{}", URL_SAFE_NO_PAD.encode(body));
        assert!(parse_help_link(&zero).is_err());
    }

    #[test]
    fn both_sides_show_the_same_words() {
        let request = HelpRequest::generate().unwrap();
        let target = parse_help_link(&request.link("https://todomu.app")).unwrap();
        assert_eq!(request.words(), target.words());
        assert!(
            request
                .words()
                .iter()
                .all(|w| Language::English.find_word(w).is_some())
        );
        let other = HelpTarget {
            public: HelpRequest::generate().unwrap().public(),
            ..target
        };
        assert_ne!(other.words(), target.words());
        let other_id = HelpTarget {
            request_id: [0xFF; 16],
            ..target
        };
        assert_ne!(other_id.words(), target.words());
    }

    #[test]
    fn words_known_answer() {
        // Independently computed (Python: hashlib and the BIP39 list).
        let target = HelpTarget {
            request_id: [0x12; 16],
            public: [0x34; 32],
        };
        assert_eq!(target.words().join(" "), KAT_WORDS);
    }

    const KAT_WORDS: &str = "baby perfect blind doll potato";

    #[test]
    fn sealed_known_answer() {
        let mut bytes = vec![0x12; HELP_REQUEST_ID_LEN];
        bytes.extend_from_slice(&[0x34; 32]);
        let request = HelpRequest::from_bytes(&bytes).unwrap();
        let secret: [u8; 32] = core::array::from_fn(|i| i as u8);
        let part = split_with(&secret, UserId([0x42; 32]), 2, [0x5A; 16], &[0x77; 32])
            .unwrap()
            .remove(0);
        let blob = seal_part_with(
            &request.target(),
            &part,
            &StaticSecret::from([0x56; 32]),
            &[0x78; 24],
        )
        .unwrap();
        assert_eq!(hex(&blob), KAT_SEALED);
        assert_eq!(request.open(&blob).unwrap(), part);
    }

    const KAT_SEALED: &str = concat!(
        "01",                                                               // version
        "dccf9fc001b345c77474e76e1021bde04f7ea0ed8ee61f7f6f1a4e47a5af2f54", // ephemeral public key (as in pairing's)
        "787878787878787878787878787878787878787878787878",                 // nonce
        "00aa7f7bbb44abe0553730dab2cfa74e08166c003e6791a13a617ad109bafa11",
        "6a5191a5ed5bd4647bbfd167bd923d573a4af7e6a8fc91db787effffacd324b3",
        "1b559ab9ddba3683b6c8980acbf31beac48ae3618766e8895ccb3a3734897124",
        "2b07a288",
    );
}
