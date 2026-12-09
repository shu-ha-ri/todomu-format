//! Identity: one random seed, two derived key pairs, one `UserId`.

use crate::CryptoError;
use crate::challenge::AuthChallenge;
use crate::kem::{KemKeyPair, KemPublicKey, SignedKemKey};
use crate::sign;
use crate::util::{fill_random, hkdf32};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use todomu_model::UserId;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub(crate) const LABEL_SIGN: &[u8] = b"todomu/v1/identity/sign";
pub(crate) const LABEL_AGREE: &[u8] = b"todomu/v1/identity/agree";
pub(crate) const LABEL_USER_ID: &[u8] = b"todomu/v1/user-id";
/// The ML-KEM-768 key seed (64 bytes, docs/adr/0030).
pub(crate) const LABEL_KEM: &[u8] = b"todomu/v1/identity/kem";

/// The 32 random bytes from which a whole identity is derived. This is the
/// only thing that needs to be backed up (keychain / recovery phrase).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct IdentitySeed([u8; 32]);

impl IdentitySeed {
    /// A fresh seed from the OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut b = [0u8; 32];
        fill_random(&mut b)?;
        let seed = Self(b);
        b.zeroize();
        Ok(seed)
    }

    /// Restores a seed from backup.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw seed, for backup only. Handle with care.
    pub fn expose_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for IdentitySeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdentitySeed(<redacted>)")
    }
}

/// The public half of an identity. Visible to the server and to other members.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct PublicIdentity {
    /// Ed25519 verifying key (auth challenges, key announcements, ops).
    pub sign: [u8; 32],
    /// X25519 public key (list keys are wrapped to it).
    pub agree: [u8; 32],
}

impl PublicIdentity {
    /// `SHA-256("todomu/v1/user-id" ‖ sign ‖ agree)`: binds both keys.
    pub fn user_id(&self) -> UserId {
        let mut h = Sha256::new();
        h.update(LABEL_USER_ID);
        h.update(self.sign);
        h.update(self.agree);
        UserId(h.finalize().into())
    }

    /// Rejects keys that aren't usable points (e.g. low-order), so a bad
    /// member record can't break key rotation.
    pub fn validate(&self) -> Result<(), CryptoError> {
        crate::util::validate_ed25519(&self.sign)?;
        crate::util::validate_x25519(&self.agree)
    }

    /// Verifies a server-auth signature made by [`Identity::sign_auth`].
    pub fn verify_auth(
        &self,
        challenge: &AuthChallenge,
        signature: &[u8; 64],
    ) -> Result<(), CryptoError> {
        sign::verify(&self.sign, &challenge.message()?, signature)
    }
}

/// A user's full identity: the seed plus the key pairs derived from it.
/// All secret parts are zeroized on drop.
///
/// Besides the two keys of the [`PublicIdentity`], the seed gives an
/// ML-KEM-768 key pair for hybrid key wraps (docs/adr/0030). It is not part
/// of the `UserId`; it is published with [`Identity::kem_key_statement`].
#[derive(Clone)]
pub struct Identity {
    seed: IdentitySeed,
    signing: SigningKey,
    agree: StaticSecret,
    kem: KemKeyPair,
    public: PublicIdentity,
}

impl Identity {
    /// Creates a brand-new identity ("your key is your account").
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self::from_seed(IdentitySeed::generate()?))
    }

    /// Deterministically derives the identity from its seed:
    /// `HKDF-SHA256(ikm = seed, salt = none, info = label)` for each key
    /// (64 bytes for the ML-KEM seed).
    pub fn from_seed(seed: IdentitySeed) -> Self {
        let sign_bytes = hkdf32(None, seed.expose_bytes(), &[LABEL_SIGN]);
        let agree_bytes = hkdf32(None, seed.expose_bytes(), &[LABEL_AGREE]);
        let signing = SigningKey::from_bytes(&sign_bytes);
        let agree = StaticSecret::from(*agree_bytes);
        let kem = KemKeyPair::derive(None, seed.expose_bytes(), LABEL_KEM);
        let public = PublicIdentity {
            sign: signing.verifying_key().to_bytes(),
            agree: XPublicKey::from(&agree).to_bytes(),
        };
        Self {
            seed,
            signing,
            agree,
            kem,
            public,
        }
    }

    /// The seed, for backup.
    pub fn seed(&self) -> &IdentitySeed {
        &self.seed
    }

    /// My public keys.
    pub fn public(&self) -> &PublicIdentity {
        &self.public
    }

    /// My user ID ([`PublicIdentity::user_id`]).
    pub fn user_id(&self) -> UserId {
        self.public.user_id()
    }

    /// My ML-KEM-768 public key (docs/adr/0030).
    pub fn kem_public(&self) -> &KemPublicKey {
        self.kem.public()
    }

    /// My ML-KEM-768 public key, signed by my identity: what my devices
    /// publish in a list so owners can wrap its keys to me with a hybrid
    /// wrap. Ed25519 is deterministic, so this is always the same bytes.
    pub fn kem_key_statement(&self) -> SignedKemKey {
        SignedKemKey::sign(self)
    }

    /// Answers a server-auth challenge (no passwords, ever).
    pub fn sign_auth(&self, challenge: &AuthChallenge) -> Result<[u8; 64], CryptoError> {
        Ok(sign::sign(&self.signing, &challenge.message()?))
    }

    pub(crate) fn signing_key(&self) -> &SigningKey {
        &self.signing
    }

    pub(crate) fn agree_secret(&self) -> &StaticSecret {
        &self.agree
    }

    pub(crate) fn kem_keys(&self) -> &KemKeyPair {
        &self.kem
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("user_id", &self.user_id())
            .finish_non_exhaustive()
    }
}
