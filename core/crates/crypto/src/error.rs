use thiserror::Error;

/// Every failure this crate can report.
///
/// Messages never contain key material or plaintext. [`CryptoError::DecryptionFailed`]
/// is deliberately uninformative: a wrong key, a wrong list id, a wrong context,
/// a wrong epoch binding and a tampered byte all look the same to the caller.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    /// Authentication failed while opening a blob or unwrapping a key.
    #[error("decryption failed")]
    DecryptionFailed,

    /// The leading version byte names a format this build does not implement
    /// (for example a key wrap version newer than `0x02`).
    #[error("unsupported format version {0:#04x}")]
    UnsupportedVersion(u8),

    /// The blob was sealed under a key epoch the keyring does not hold.
    #[error("no list key for epoch {0}")]
    UnknownEpoch(u32),

    /// The input is structurally invalid (wrong length, bad URL, bad key, …).
    #[error("malformed input: {0}")]
    Malformed(&'static str),

    /// A signature did not verify (or the signer's public key is invalid).
    #[error("bad signature")]
    BadSignature,

    /// A share-link fragment is missing or is not exactly 32 bytes of
    /// unpadded base64url.
    #[error("bad share-link fragment")]
    BadFragment,

    /// The list key epoch counter reached `u32::MAX` and cannot be rotated.
    #[error("list key epoch counter exhausted")]
    EpochExhausted,

    /// A signed op or announcement names a signer the caller's directory
    /// doesn't know: not a member (any more), or a revoked link.
    #[error("unknown signer")]
    UnknownSigner,

    /// A key announcement is validly signed, but by someone not allowed to
    /// introduce keys for this list.
    #[error("signer not authorised")]
    UnauthorisedSigner,

    /// An unwrapped key doesn't match the key its announcement committed to
    /// (e.g. a relay wrapped a key of its own choosing).
    #[error("key does not match its announcement")]
    KeyCommitmentMismatch,

    /// The platform's secure random source failed.
    #[error("secure random source unavailable")]
    RandomUnavailable,
}
