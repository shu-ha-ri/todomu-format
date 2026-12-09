//! Replacing an identity (docs/adr/0025): the recovery key, its pin, and
//! the signed statement that an identity moved to a new one.
//!
//! The recovery key is derived from the recovery secret, which only the
//! phrase spells (ADR 0018), so the identity's seed alone can't make it:
//!
//! ```text
//! recovery key = Ed25519 from HKDF-SHA256(ikm = recovery secret, info = "todomu/v1/recovery-authority")
//! ```
//!
//! A [`RecoveryPin`] binds an identity to its recovery key, signed by
//! both. A [`Moved`] statement says the identity is now another one,
//! signed by the old identity's recovery key and by the new identity.
//! Pins are kept first-come at the relay and in each list's log, so a
//! thief holding only the seed can't make a recovery key of their own
//! count.

use crate::CryptoError;
use crate::identity::{Identity, PublicIdentity};
use crate::recovery::RecoverySecret;
use crate::sign::{self, Reader};
use crate::util::hkdf32;
use ed25519_dalek::SigningKey;
use std::fmt;
use todomu_model::UserId;

const LABEL_RECOVERY_AUTHORITY: &[u8] = b"todomu/v1/recovery-authority";
/// A recovery pin, signed by the identity and by the recovery key.
pub const DOMAIN_RECOVERY_PIN: &[u8] = b"todomu/v1/recovery-pin\0";
/// A move, signed by the old recovery key and by the new identity.
pub const DOMAIN_MOVED: &[u8] = b"todomu/v1/moved\0";

/// Version byte of a [`RecoveryPin`].
pub const RECOVERY_PIN_V1: u8 = 0x01;
/// Version byte of a [`Moved`] statement.
pub const MOVED_V1: u8 = 0x01;

/// The signing key a recovery secret makes: the authority over its
/// identity.
pub struct RecoveryKey(SigningKey);

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKey(..)")
    }
}

impl RecoveryKey {
    /// Derives the key:
    /// `HKDF-SHA256(ikm = secret, salt = ∅, info = "todomu/v1/recovery-authority")`
    /// as an Ed25519 seed.
    pub fn from_secret(secret: &RecoverySecret) -> Self {
        let bytes = hkdf32(None, secret.expose_bytes(), &[LABEL_RECOVERY_AUTHORITY]);
        Self(SigningKey::from_bytes(&bytes))
    }

    /// The Ed25519 public key, as pinned.
    pub fn public(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }
}

impl RecoverySecret {
    /// The recovery key this secret makes (docs/adr/0025).
    pub fn recovery_key(&self) -> RecoveryKey {
        RecoveryKey::from_secret(self)
    }
}

/// `identity`'s recovery key is `recovery`: signed by both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryPin {
    /// The identity being pinned.
    pub identity: PublicIdentity,
    /// Its recovery key's Ed25519 public key.
    pub recovery: [u8; 32],
    /// Ed25519 signature by the identity over
    /// `"todomu/v1/recovery-pin\0" ‖ body`.
    pub by_identity: [u8; 64],
    /// Ed25519 signature by the recovery key over the same message.
    pub by_recovery: [u8; 64],
}

impl RecoveryPin {
    /// Pins the recovery key `secret` makes to `identity`, which `secret`
    /// should also make (not checked: an identity from before recovery
    /// phrases has no secret, and can't pin anything).
    pub fn sign(identity: &Identity, secret: &RecoverySecret) -> Self {
        let recovery = secret.recovery_key();
        let mut pin = Self {
            identity: *identity.public(),
            recovery: recovery.public(),
            by_identity: [0; 64],
            by_recovery: [0; 64],
        };
        let m = pin.message();
        pin.by_identity = sign::sign(identity.signing_key(), &m);
        pin.by_recovery = sign::sign(&recovery.0, &m);
        pin
    }

    /// `0x01 ‖ sign(32) ‖ agree(32) ‖ recovery(32)`.
    fn body(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(97);
        b.push(RECOVERY_PIN_V1);
        b.extend_from_slice(&self.identity.sign);
        b.extend_from_slice(&self.identity.agree);
        b.extend_from_slice(&self.recovery);
        b
    }

    fn message(&self) -> Vec<u8> {
        let mut m = DOMAIN_RECOVERY_PIN.to_vec();
        m.extend(self.body());
        m
    }

    /// The body followed by both signatures.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = self.body();
        b.extend_from_slice(&self.by_identity);
        b.extend_from_slice(&self.by_recovery);
        b
    }

    /// Parses [`to_bytes`](Self::to_bytes). Does **not** verify.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut r = Reader(bytes);
        match r.u8()? {
            RECOVERY_PIN_V1 => {}
            v => return Err(CryptoError::UnsupportedVersion(v)),
        }
        let pin = Self {
            identity: PublicIdentity {
                sign: r.array()?,
                agree: r.array()?,
            },
            recovery: r.array()?,
            by_identity: r.array()?,
            by_recovery: r.array()?,
        };
        r.finish()?;
        Ok(pin)
    }

    /// Checks both signatures and the identity's keys.
    pub fn verify(&self) -> Result<(), CryptoError> {
        self.identity.validate()?;
        let m = self.message();
        sign::verify(&self.identity.sign, &m, &self.by_identity)?;
        sign::verify(&self.recovery, &m, &self.by_recovery)
    }

    /// The pinned identity's user ID.
    pub fn user_id(&self) -> UserId {
        self.identity.user_id()
    }
}

/// `old` is now `new`, whose recovery key is `new_recovery`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Moved {
    /// The identity being replaced.
    pub old: PublicIdentity,
    /// The identity that replaces it.
    pub new: PublicIdentity,
    /// The new identity's recovery key (Ed25519 public key).
    pub new_recovery: [u8; 32],
    /// By the old identity's recovery key.
    pub by_recovery: [u8; 64],
    /// By the new identity, which holds the new keys.
    pub by_new: [u8; 64],
}

impl Moved {
    /// Moves `old` (whose recovery secret is `old_secret`) to `new`, whose
    /// recovery secret is `new_secret`.
    pub fn sign(
        old: &PublicIdentity,
        old_secret: &RecoverySecret,
        new: &Identity,
        new_secret: &RecoverySecret,
    ) -> Self {
        let mut m = Self {
            old: *old,
            new: *new.public(),
            new_recovery: new_secret.recovery_key().public(),
            by_recovery: [0; 64],
            by_new: [0; 64],
        };
        let msg = m.message();
        m.by_recovery = sign::sign(&old_secret.recovery_key().0, &msg);
        m.by_new = sign::sign(new.signing_key(), &msg);
        m
    }

    /// `0x01 ‖ old.sign ‖ old.agree ‖ new.sign ‖ new.agree ‖ new_recovery`.
    fn body(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(161);
        b.push(MOVED_V1);
        b.extend_from_slice(&self.old.sign);
        b.extend_from_slice(&self.old.agree);
        b.extend_from_slice(&self.new.sign);
        b.extend_from_slice(&self.new.agree);
        b.extend_from_slice(&self.new_recovery);
        b
    }

    fn message(&self) -> Vec<u8> {
        let mut m = DOMAIN_MOVED.to_vec();
        m.extend(self.body());
        m
    }

    /// The body followed by both signatures (289 bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = self.body();
        b.extend_from_slice(&self.by_recovery);
        b.extend_from_slice(&self.by_new);
        b
    }

    /// Parses [`to_bytes`](Self::to_bytes). Does **not** verify.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut r = Reader(bytes);
        match r.u8()? {
            MOVED_V1 => {}
            v => return Err(CryptoError::UnsupportedVersion(v)),
        }
        let m = Self {
            old: PublicIdentity {
                sign: r.array()?,
                agree: r.array()?,
            },
            new: PublicIdentity {
                sign: r.array()?,
                agree: r.array()?,
            },
            new_recovery: r.array()?,
            by_recovery: r.array()?,
            by_new: r.array()?,
        };
        r.finish()?;
        Ok(m)
    }

    /// Checks the move against the old identity's pinned recovery key: both
    /// signatures, valid keys, and a new identity that isn't the old one.
    pub fn verify(&self, old_recovery: &[u8; 32]) -> Result<(), CryptoError> {
        self.old.validate()?;
        self.new.validate()?;
        if self.old.user_id() == self.new.user_id() {
            return Err(CryptoError::Malformed("an identity can't move to itself"));
        }
        let msg = self.message();
        sign::verify(old_recovery, &msg, &self.by_recovery)?;
        sign::verify(&self.new.sign, &msg, &self.by_new)
    }

    /// Checks only the new identity's signature: enough for that
    /// identity's own devices to know it made this move, so the lists the
    /// old identity created are theirs. Everyone else checks the whole move
    /// with [`verify`](Self::verify).
    pub fn verify_by_new(&self) -> Result<(), CryptoError> {
        self.new.validate()?;
        if self.old.user_id() == self.new.user_id() {
            return Err(CryptoError::Malformed("an identity can't move to itself"));
        }
        sign::verify(&self.new.sign, &self.message(), &self.by_new)
    }

    /// The old identity's user ID.
    pub fn old_id(&self) -> UserId {
        self.old.user_id()
    }

    /// The new identity's user ID.
    pub fn new_id(&self) -> UserId {
        self.new.user_id()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn person() -> (RecoverySecret, Identity) {
        let s = RecoverySecret::generate().unwrap();
        let id = Identity::from_seed(s.identity_seed());
        (s, id)
    }

    #[test]
    fn a_pin_verifies_and_round_trips() {
        let (s, id) = person();
        let pin = RecoveryPin::sign(&id, &s);
        pin.verify().unwrap();
        assert_eq!(RecoveryPin::from_bytes(&pin.to_bytes()).unwrap(), pin);
        assert_eq!(pin.user_id(), id.user_id());
        assert_eq!(pin.recovery, s.recovery_key().public());
        // The recovery key isn't the identity's signing key.
        assert_ne!(pin.recovery, id.public().sign);
    }

    #[test]
    fn a_pin_needs_both_keys() {
        let (s, id) = person();
        let (other, _) = person();
        let mut pin = RecoveryPin::sign(&id, &s);
        pin.recovery = other.recovery_key().public();
        assert!(pin.verify().is_err());
        let mut pin = RecoveryPin::sign(&id, &s);
        pin.by_identity[0] ^= 1;
        assert!(pin.verify().is_err());
        assert!(RecoveryPin::from_bytes(&pin.to_bytes()[..100]).is_err());
    }

    #[test]
    fn a_move_verifies_only_against_the_old_recovery_key() {
        let (old_s, old) = person();
        let (new_s, new) = person();
        let m = Moved::sign(old.public(), &old_s, &new, &new_s);
        m.verify(&old_s.recovery_key().public()).unwrap();
        assert_eq!(Moved::from_bytes(&m.to_bytes()).unwrap(), m);
        assert_eq!((m.old_id(), m.new_id()), (old.user_id(), new.user_id()));
        assert_eq!(m.new_recovery, new_s.recovery_key().public());
        // A thief with only the old seed has no recovery key to sign with.
        assert!(m.verify(&new_s.recovery_key().public()).is_err());
        assert!(m.verify(&old.public().sign).is_err());
        let mut forged = m.clone();
        forged.new = *person().1.public();
        assert!(forged.verify(&old_s.recovery_key().public()).is_err());
    }

    #[test]
    fn an_identity_cant_move_to_itself() {
        let (s, id) = person();
        let m = Moved::sign(id.public(), &s, &id, &s);
        assert!(m.verify(&s.recovery_key().public()).is_err());
    }
}
