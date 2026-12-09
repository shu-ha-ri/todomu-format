//! Browser guests: link key pairs derived from the share-link secret, and
//! an ephemeral per-browser key the link's auth key certifies.

use crate::CryptoError;
use crate::challenge::AuthChallenge;
use crate::kem::{KemKeyPair, KemPublicKey};
use crate::link::ShareLinkSecret;
use crate::sign::{self, DOMAIN_GUEST_CERT};
use crate::util::{hkdf32, random_key};
use ed25519_dalek::SigningKey;
use std::fmt;
use todomu_model::{ListId, ShareLinkId};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};

pub(crate) const LABEL_LINK_AUTH: &[u8] = b"todomu/v1/link-auth";
pub(crate) const LABEL_LINK_AGREE: &[u8] = b"todomu/v1/link-agree";
/// The link's ML-KEM-768 key seed (64 bytes, docs/adr/0030).
pub(crate) const LABEL_LINK_KEM: &[u8] = b"todomu/v1/link-kem";

/// The key pairs anyone holding a link's secret can derive:
///
/// | key | derivation |
/// |---|---|
/// | Ed25519 auth key | `HKDF-SHA256(ikm = secret, salt = link_id, info = "todomu/v1/link-auth")` |
/// | X25519 agreement key | `HKDF-SHA256(ikm = secret, salt = link_id, info = "todomu/v1/link-agree")` |
/// | ML-KEM-768 key | `KeyGen_internal(HKDF-SHA256(ikm = secret, salt = link_id, info = "todomu/v1/link-kem")[0..64])` ([`link_kem_public`]) |
///
/// Members store only the public halves ([`LinkPublic`]) in the list, so
/// guests, who can read the list, never learn other links' secrets. The
/// server gets the auth public key, so it can check a guest really holds
/// the link without ever learning the secret.
#[derive(Clone)]
pub struct LinkKeys {
    link_id: ShareLinkId,
    key: SigningKey,
    agree: StaticSecret,
}

/// The public half of a link's auth key. Safe to give the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LinkAuthPublic(pub [u8; 32]);

/// A link's public keys, as stored in the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LinkPublic {
    /// Ed25519 public key the server checks link-access logins against.
    pub auth: LinkAuthPublic,
    /// X25519 public key that link wraps are made to.
    pub agree: [u8; 32],
}

impl LinkPublic {
    /// Rejects keys that aren't usable points (e.g. low-order), so a bad
    /// link record can't break key rotation.
    pub fn validate(&self) -> Result<(), CryptoError> {
        crate::util::validate_ed25519(&self.auth.0)?;
        crate::util::validate_x25519(&self.agree)
    }
}

/// A share link's ML-KEM-768 public key, derived from its secret
/// (docs/adr/0030): what a link wrap of version `0x02` is made to.
pub fn link_kem_public(secret: &ShareLinkSecret, link_id: &ShareLinkId) -> KemPublicKey {
    link_kem_keys(secret, link_id).public().clone()
}

pub(crate) fn link_kem_keys(secret: &ShareLinkSecret, link_id: &ShareLinkId) -> KemKeyPair {
    KemKeyPair::derive(
        Some(&link_id.as_bytes()[..]),
        secret.expose_bytes(),
        LABEL_LINK_KEM,
    )
}

impl LinkKeys {
    /// Derives the link's key pairs from its secret and ID.
    pub fn derive(secret: &ShareLinkSecret, link_id: &ShareLinkId) -> Self {
        let salt = Some(&link_id.as_bytes()[..]);
        let seed = hkdf32(salt, secret.expose_bytes(), &[LABEL_LINK_AUTH]);
        let agree = hkdf32(salt, secret.expose_bytes(), &[LABEL_LINK_AGREE]);
        Self {
            link_id: *link_id,
            key: SigningKey::from_bytes(&seed),
            agree: StaticSecret::from(*agree),
        }
    }

    /// The public halves, to store in the list.
    pub fn public(&self) -> LinkPublic {
        LinkPublic {
            auth: self.auth_public(),
            agree: XPublicKey::from(&self.agree).to_bytes(),
        }
    }

    /// The auth public key alone, for the server.
    pub fn auth_public(&self) -> LinkAuthPublic {
        LinkAuthPublic(self.key.verifying_key().to_bytes())
    }

    pub(crate) fn agree_secret(&self) -> &StaticSecret {
        &self.agree
    }

    /// Answers a [`crate::AuthPurpose::LinkAccess`] challenge.
    pub fn sign_auth(&self, challenge: &AuthChallenge) -> Result<[u8; 64], CryptoError> {
        Ok(sign::sign(&self.key, &challenge.message()?))
    }

    /// Certifies a guest's ephemeral key for this link and list.
    pub fn certify(&self, list_id: &ListId, guest: &GuestKey) -> GuestCertificate {
        let guest_key = guest.public();
        let signature = sign::sign(&self.key, &cert_message(list_id, &self.link_id, &guest_key));
        GuestCertificate {
            link_id: self.link_id,
            guest_key,
            signature,
        }
    }
}

impl LinkAuthPublic {
    /// Checks a guest's answer to a [`crate::AuthPurpose::LinkAccess`] challenge.
    pub fn verify_auth(
        &self,
        challenge: &AuthChallenge,
        signature: &[u8; 64],
    ) -> Result<(), CryptoError> {
        sign::verify(&self.0, &challenge.message()?, signature)
    }
}

impl fmt::Debug for LinkKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkKeys")
            .field("link_id", &self.link_id)
            .finish_non_exhaustive()
    }
}

/// A browser guest's own signing key, created on first visit and kept in
/// the browser. Their ops are signed with it, so edits are attributable to
/// "this browser, via link X" and can be rejected after revocation.
#[derive(Clone)]
pub struct GuestKey(SigningKey);

impl GuestKey {
    /// A fresh random key.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self(SigningKey::from_bytes(&*random_key()?)))
    }

    /// Restores a key from browser storage.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SigningKey::from_bytes(&bytes))
    }

    /// The 32-byte Ed25519 seed, for browser storage. Keep it out of logs.
    pub fn expose_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// The Ed25519 public key, as certified and as named in the ops the guest signs.
    pub fn public(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    pub(crate) fn signing_key(&self) -> &SigningKey {
        &self.0
    }
}

impl fmt::Debug for GuestKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GuestKey(<redacted>)")
    }
}

/// "The holder of link `link_id` vouches for guest key `guest_key` in this
/// list." Signed by the link's auth key ([`LinkKeys`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestCertificate {
    /// The link that vouches for the guest.
    pub link_id: ShareLinkId,
    /// The guest's Ed25519 public key.
    pub guest_key: [u8; 32],
    /// Ed25519 signature by the link's auth key over
    /// `"todomu/v1/guest-cert\0" ‖ list_id(16) ‖ link_id(16) ‖ guest_key(32)`.
    pub signature: [u8; 64],
}

impl GuestCertificate {
    /// Checks the signature against the link's auth key, for this list.
    pub fn verify(&self, list_id: &ListId, link_auth: &LinkAuthPublic) -> Result<(), CryptoError> {
        sign::verify(
            &link_auth.0,
            &cert_message(list_id, &self.link_id, &self.guest_key),
            &self.signature,
        )
    }
}

/// `"todomu/v1/guest-cert\0" ‖ list_id(16) ‖ link_id(16) ‖ guest_key(32)`.
fn cert_message(list_id: &ListId, link_id: &ShareLinkId, guest_key: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN_GUEST_CERT.len() + 64);
    m.extend_from_slice(DOMAIN_GUEST_CERT);
    m.extend_from_slice(list_id.as_bytes());
    m.extend_from_slice(link_id.as_bytes());
    m.extend_from_slice(guest_key);
    m
}
