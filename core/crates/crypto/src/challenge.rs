//! Server authentication by signature challenge. There are no passwords.

use crate::CryptoError;
use crate::sign::DOMAIN_AUTH;
use crate::util::fill_random;

/// What a challenge authorises, so a login signature can't be replayed as a
/// registration (or as link access).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AuthPurpose {
    /// First sync or share: register an identity's public keys (lazy
    /// registration).
    RegisterIdentity = 1,
    /// A registered identity opening a session.
    Login = 2,
    /// A browser guest proving it holds a share link's secret.
    LinkAccess = 3,
}

/// A challenge issued by the server. The server must check `origin` is its
/// own, `issued_at_ms` is recent and `nonce` is used once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthChallenge {
    /// The server's origin, e.g. `https://sync.example.org`. Binding it stops
    /// a hostile service relaying our challenge to the real one.
    pub origin: String,
    /// What the signature will authorise.
    pub purpose: AuthPurpose,
    /// Random, single-use.
    pub nonce: [u8; 32],
    /// When the server issued the challenge, in Unix milliseconds.
    pub issued_at_ms: u64,
}

impl AuthChallenge {
    /// A fresh challenge with a random nonce (server side).
    pub fn new(
        origin: impl Into<String>,
        purpose: AuthPurpose,
        issued_at_ms: u64,
    ) -> Result<Self, CryptoError> {
        let mut nonce = [0u8; 32];
        fill_random(&mut nonce)?;
        Ok(Self {
            origin: origin.into(),
            purpose,
            nonce,
            issued_at_ms,
        })
    }

    /// The signed message:
    /// `"todomu/v1/auth\0" ‖ 0x01 ‖ purpose(1) ‖ issued_at_ms(8, BE) ‖
    /// nonce(32) ‖ origin_len(2, BE) ‖ origin(UTF-8)`.
    pub(crate) fn message(&self) -> Result<Vec<u8>, CryptoError> {
        let origin = self.origin.as_bytes();
        let len =
            u16::try_from(origin.len()).map_err(|_| CryptoError::Malformed("origin too long"))?;
        let mut m = Vec::with_capacity(DOMAIN_AUTH.len() + 44 + origin.len());
        m.extend_from_slice(DOMAIN_AUTH);
        m.push(0x01);
        m.push(self.purpose as u8);
        m.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        m.extend_from_slice(&self.nonce);
        m.extend_from_slice(&len.to_be_bytes());
        m.extend_from_slice(origin);
        Ok(m)
    }
}
