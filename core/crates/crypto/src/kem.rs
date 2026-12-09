//! ML-KEM-768 (FIPS 203) for hybrid key wraps, and the signed statement
//! that publishes a member's ML-KEM public key (docs/adr/0030).
//!
//! The primitive is `libcrux-ml-kem`'s **portable** implementation, the
//! one covered by its hax/F* proofs. The NEON and AVX2 variants are never
//! called (and `.cargo/config.toml` keeps them out of the build).

use crate::CryptoError;
use crate::sign::{self, Reader};
use crate::util::fill_random;
use hkdf::Hkdf;
use libcrux_ml_kem::mlkem768::{
    self, MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey, portable,
};
use sha2::{Digest, Sha256};
use std::fmt;
use todomu_model::UserId;
use zeroize::{Zeroize, Zeroizing};

/// Length of an ML-KEM-768 encapsulation (public) key.
pub const ML_KEM_768_PUBLIC_LEN: usize = 1184;
/// Length of an ML-KEM-768 ciphertext.
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = 1088;
const SECRET_LEN: usize = 2400;

/// Signs a member's ML-KEM public key ([`SignedKemKey`]).
pub const DOMAIN_KEM_KEY: &[u8] = b"todomu/v1/kem-key\0";
/// Version byte of a [`SignedKemKey`].
pub const KEM_KEY_V1: u8 = 0x01;
/// Length of a [`SignedKemKey`] on the wire.
pub const SIGNED_KEM_KEY_LEN: usize = 1 + 32 + 32 + ML_KEM_768_PUBLIC_LEN + 64;

/// An ML-KEM-768 encapsulation key that passed FIPS 203's input check
/// (every coefficient reduced mod q), so encapsulating to it is safe.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct KemPublicKey(Box<[u8; ML_KEM_768_PUBLIC_LEN]>);

impl KemPublicKey {
    /// Parses and checks an encapsulation key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let raw: [u8; ML_KEM_768_PUBLIC_LEN] = bytes
            .try_into()
            .map_err(|_| CryptoError::Malformed("ML-KEM public key has wrong length"))?;
        if !portable::validate_public_key(&MlKem768PublicKey::from(&raw)) {
            return Err(CryptoError::Malformed("invalid ML-KEM public key"));
        }
        Ok(Self(Box::new(raw)))
    }

    /// The 1184-byte key.
    pub fn as_bytes(&self) -> &[u8; ML_KEM_768_PUBLIC_LEN] {
        &self.0
    }

    /// `SHA-256` of the key, for logs and tests.
    pub fn fingerprint(&self) -> [u8; 32] {
        Sha256::digest(self.0.as_slice()).into()
    }
}

impl fmt::Debug for KemPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fp = self.fingerprint();
        write!(f, "KemPublicKey(")?;
        fp[..4].iter().try_for_each(|b| write!(f, "{b:02x}"))?;
        write!(f, "…)")
    }
}

/// An ML-KEM-768 key pair, made from a 64-byte seed `d ‖ z`
/// (FIPS 203 `ML-KEM.KeyGen_internal`). The secret half is zeroized on drop.
#[derive(Clone)]
pub(crate) struct KemKeyPair {
    public: KemPublicKey,
    secret: Zeroizing<Vec<u8>>,
}

impl KemKeyPair {
    /// `seed = HKDF-SHA256(ikm, salt, info = label)[0..64]`, then
    /// `KeyGen_internal(d = seed[0..32], z = seed[32..64])`.
    pub(crate) fn derive(salt: Option<&[u8]>, ikm: &[u8], label: &[u8]) -> Self {
        let mut seed = Zeroizing::new([0u8; 64]);
        Hkdf::<Sha256>::new(salt, ikm)
            .expand(label, &mut *seed)
            .expect("64 bytes is a valid HKDF-SHA256 output length");
        let (sk, pk) = portable::generate_key_pair(*seed).into_parts();
        let mut sk_bytes: [u8; SECRET_LEN] = sk.into();
        let secret = Zeroizing::new(sk_bytes.to_vec());
        sk_bytes.zeroize();
        let pk_bytes: [u8; ML_KEM_768_PUBLIC_LEN] = pk.into();
        Self {
            public: KemPublicKey(Box::new(pk_bytes)),
            secret,
        }
    }

    pub(crate) fn public(&self) -> &KemPublicKey {
        &self.public
    }

    /// Decapsulation never fails: a wrong or tampered ciphertext gives a
    /// pseudorandom secret (implicit rejection), which then fails the AEAD.
    pub(crate) fn decapsulate(&self, ct: &[u8; ML_KEM_768_CIPHERTEXT_LEN]) -> Zeroizing<[u8; 32]> {
        let mut sk_bytes = Zeroizing::new([0u8; SECRET_LEN]);
        sk_bytes.copy_from_slice(&self.secret);
        let sk = MlKem768PrivateKey::from(&*sk_bytes);
        let ss = Zeroizing::new(portable::decapsulate(&sk, &MlKem768Ciphertext::from(ct)));
        let mut spent: [u8; SECRET_LEN] = sk.into();
        spent.zeroize();
        ss
    }
}

/// Encapsulates to `pk` with the 32 random bytes `m`: `(ciphertext, secret)`.
pub(crate) fn encapsulate(
    pk: &KemPublicKey,
    m: &[u8; 32],
) -> ([u8; ML_KEM_768_CIPHERTEXT_LEN], Zeroizing<[u8; 32]>) {
    let (ct, ss) = portable::encapsulate(&MlKem768PublicKey::from(pk.as_bytes()), *m);
    (ct.into(), Zeroizing::new(ss))
}

/// 32 fresh random bytes for an encapsulation.
pub(crate) fn random_m() -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut m = Zeroizing::new([0u8; 32]);
    fill_random(&mut *m)?;
    Ok(m)
}

// The sizes above are libcrux's own; a mismatch would fail to compile.
const _: () = {
    assert!(mlkem768::MlKem768PublicKey::len() == ML_KEM_768_PUBLIC_LEN);
    assert!(mlkem768::MlKem768Ciphertext::len() == ML_KEM_768_CIPHERTEXT_LEN);
    assert!(mlkem768::MlKem768PrivateKey::len() == SECRET_LEN);
};

/// A member's ML-KEM-768 public key, signed by their identity
/// (docs/adr/0030). It leaves the `UserId` as it is, so it can be added to
/// an existing identity; whoever holds the identity key could sign another
/// one, but the key is derived from the seed, so an honest device only
/// ever signs this one.
///
/// ```text
/// body      = 0x01 ‖ sign(32) ‖ agree(32) ‖ kem(1184)
/// signature = Ed25519(sign, "todomu/v1/kem-key\0" ‖ body)
/// wire      = body ‖ signature(64)                       (1313 bytes)
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct SignedKemKey {
    /// The member's Ed25519 public key; it signs the statement.
    pub sign: [u8; 32],
    /// The member's X25519 public key.
    pub agree: [u8; 32],
    /// The member's ML-KEM-768 public key.
    pub kem: KemPublicKey,
    /// Ed25519 signature by `sign` over `"todomu/v1/kem-key\0" ‖ body`.
    pub signature: [u8; 64],
}

impl SignedKemKey {
    fn body(sign: &[u8; 32], agree: &[u8; 32], kem: &KemPublicKey) -> Vec<u8> {
        let mut b = Vec::with_capacity(SIGNED_KEM_KEY_LEN);
        b.push(KEM_KEY_V1);
        b.extend_from_slice(sign);
        b.extend_from_slice(agree);
        b.extend_from_slice(kem.as_bytes());
        b
    }

    fn message(&self) -> Vec<u8> {
        let mut m = DOMAIN_KEM_KEY.to_vec();
        m.extend(Self::body(&self.sign, &self.agree, &self.kem));
        m
    }

    pub(crate) fn sign(identity: &crate::Identity) -> Self {
        let public = identity.public();
        let kem = identity.kem_public().clone();
        let mut m = DOMAIN_KEM_KEY.to_vec();
        m.extend(Self::body(&public.sign, &public.agree, &kem));
        Self {
            sign: public.sign,
            agree: public.agree,
            kem,
            signature: sign::sign(identity.signing_key(), &m),
        }
    }

    /// The wire form: body then signature, [`SIGNED_KEM_KEY_LEN`] bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Self::body(&self.sign, &self.agree, &self.kem);
        b.extend_from_slice(&self.signature);
        b
    }

    /// Parses [`to_bytes`](Self::to_bytes) output, checking the ML-KEM key.
    /// Does **not** check the signature; call [`verify`](Self::verify).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut r = Reader(bytes);
        match r.u8()? {
            KEM_KEY_V1 => {}
            v => return Err(CryptoError::UnsupportedVersion(v)),
        }
        let sign = r.array()?;
        let agree = r.array()?;
        let kem = KemPublicKey::from_bytes(r.take(ML_KEM_768_PUBLIC_LEN)?)?;
        let signature = r.array()?;
        r.finish()?;
        Ok(Self {
            sign,
            agree,
            kem,
            signature,
        })
    }

    /// Checks the signature by `sign`.
    pub fn verify(&self) -> Result<(), CryptoError> {
        sign::verify(&self.sign, &self.message(), &self.signature)
    }

    /// The identity that signed it.
    pub fn public(&self) -> crate::PublicIdentity {
        crate::PublicIdentity {
            sign: self.sign,
            agree: self.agree,
        }
    }

    /// The signer's user ID.
    pub fn user_id(&self) -> UserId {
        self.public().user_id()
    }
}

impl fmt::Debug for SignedKemKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedKemKey")
            .field("user_id", &self.user_id())
            .field("kem", &self.kem)
            .finish_non_exhaustive()
    }
}
