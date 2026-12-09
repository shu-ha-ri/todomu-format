//! Moving an identity to a new device (docs/adr/0017).
//!
//! The new device makes a one-time X25519 key and a random channel id and
//! shows them as a link, `<base>/pair#base64url(channel ‖ public key)`. An
//! existing device that opens the link seals the payload (the identity) to
//! that key and posts it to the relay under the channel id:
//!
//! ```text
//! key  = HKDF-SHA256(ikm  = X25519(eph, device_pk),
//!                    salt = eph_pk ‖ device_pk,
//!                    info = "todomu/v1/pairing" ‖ channel)
//! blob = 0x01 ‖ eph_pk(32) ‖ nonce(24) ‖ XChaCha20-Poly1305(key, nonce, aad = 0x01 ‖ channel, payload)
//! ```
//!
//! The link holds only a public key: seeing it gives nothing away.

use crate::CryptoError;
use crate::util::{
    NONCE_LEN, TAG_LEN, fill_random, hkdf32, random_key, random_nonce, xchacha_open, xchacha_seal,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use std::fmt;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Version byte of a sealed pairing blob.
pub const PAIRING_V1: u8 = 0x01;
const LABEL_PAIRING: &[u8] = b"todomu/v1/pairing";
/// Length of a pairing channel ID, in bytes.
pub const PAIRING_CHANNEL_LEN: usize = 16;
/// Encoded fragment: 48 bytes of unpadded base64url.
pub const PAIRING_FRAGMENT_LEN: usize = 64;
/// The largest payload a pairing carries.
pub const MAX_PAIRING_PAYLOAD: usize = 2048;

/// The new device's half: kept (in memory) until the identity arrives.
pub struct PairingRequest {
    channel: [u8; PAIRING_CHANNEL_LEN],
    secret: StaticSecret,
}

impl fmt::Debug for PairingRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairingRequest(..)")
    }
}

impl PairingRequest {
    /// A fresh request: a random channel ID and a one-time X25519 key.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut channel = [0u8; PAIRING_CHANNEL_LEN];
        fill_random(&mut channel)?;
        Ok(Self {
            channel,
            secret: StaticSecret::from(*random_key()?),
        })
    }

    /// The channel ID the relay posts the blob under.
    pub fn channel(&self) -> [u8; PAIRING_CHANNEL_LEN] {
        self.channel
    }

    /// The one-time X25519 public key the identity is sealed to.
    pub fn public(&self) -> [u8; 32] {
        XPublicKey::from(&self.secret).to_bytes()
    }

    /// `channel ‖ secret`, for the app to hold between calls. Secret.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(48));
        out.extend_from_slice(&self.channel);
        out.extend_from_slice(self.secret.as_bytes());
        out
    }

    /// Restores a request the app held ([`to_bytes`](Self::to_bytes)).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != PAIRING_CHANNEL_LEN + 32 {
            return Err(CryptoError::Malformed("pairing request has wrong length"));
        }
        let mut channel = [0u8; PAIRING_CHANNEL_LEN];
        channel.copy_from_slice(&bytes[..PAIRING_CHANNEL_LEN]);
        let mut secret = Zeroizing::new([0u8; 32]);
        secret.copy_from_slice(&bytes[PAIRING_CHANNEL_LEN..]);
        Ok(Self {
            channel,
            secret: StaticSecret::from(*secret),
        })
    }

    /// The link to show: `<base_url>/pair#…`. Not secret.
    pub fn link(&self, base_url: &str) -> String {
        let mut body = Vec::with_capacity(48);
        body.extend_from_slice(&self.channel);
        body.extend_from_slice(&self.public());
        format!(
            "{}/pair#{}",
            base_url.trim_end_matches('/'),
            URL_SAFE_NO_PAD.encode(body)
        )
    }

    /// Opens what an existing device sealed for this request.
    pub fn open(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        match blob.first() {
            None => return Err(CryptoError::Malformed("empty pairing blob")),
            Some(&PAIRING_V1) => {}
            Some(&v) => return Err(CryptoError::UnsupportedVersion(v)),
        }
        if blob.len() < 1 + 32 + NONCE_LEN + TAG_LEN {
            return Err(CryptoError::Malformed("pairing blob too short"));
        }
        let eph_pk: [u8; 32] = blob[1..33].try_into().expect("length checked");
        let nonce: &[u8; NONCE_LEN] = blob[33..33 + NONCE_LEN].try_into().expect("length checked");
        let shared = self.secret.diffie_hellman(&XPublicKey::from(eph_pk));
        if !shared.was_contributory() {
            return Err(CryptoError::DecryptionFailed);
        }
        let key = derive(shared.as_bytes(), &eph_pk, &self.public(), &self.channel);
        let pt = xchacha_open(&key, nonce, &aad(&self.channel), &blob[33 + NONCE_LEN..])?;
        Ok(Zeroizing::new(pt))
    }
}

/// A pairing link, as an existing device reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairingTarget {
    /// The channel ID the relay posts the blob under.
    pub channel: [u8; PAIRING_CHANNEL_LEN],
    /// The new device's one-time X25519 public key.
    pub public: [u8; 32],
}

/// Reads `…/pair#<fragment>`.
pub fn parse_pairing_link(url: &str) -> Result<PairingTarget, CryptoError> {
    let (before, fragment) = url.trim().split_once('#').ok_or(CryptoError::BadFragment)?;
    if !before.trim_end_matches('/').ends_with("/pair") || fragment.len() != PAIRING_FRAGMENT_LEN {
        return Err(CryptoError::Malformed("not a pairing link"));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(fragment)
        .map_err(|_| CryptoError::BadFragment)?;
    let mut channel = [0u8; PAIRING_CHANNEL_LEN];
    channel.copy_from_slice(&bytes[..PAIRING_CHANNEL_LEN]);
    let public: [u8; 32] = bytes[PAIRING_CHANNEL_LEN..]
        .try_into()
        .map_err(|_| CryptoError::BadFragment)?;
    crate::util::validate_x25519(&public)?;
    Ok(PairingTarget { channel, public })
}

/// Seals `payload` for the device that showed `target`.
pub fn seal_for_pairing(target: &PairingTarget, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if payload.len() > MAX_PAIRING_PAYLOAD {
        return Err(CryptoError::Malformed("pairing payload too long"));
    }
    let eph = StaticSecret::from(*random_key()?);
    seal_for_pairing_with(target, payload, &eph, &random_nonce()?)
}

/// [`seal_for_pairing`] with a given ephemeral key and nonce, for the
/// known-answer tests. The caller checks the payload's length.
pub(crate) fn seal_for_pairing_with(
    target: &PairingTarget,
    payload: &[u8],
    eph: &StaticSecret,
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let eph_pk = XPublicKey::from(eph).to_bytes();
    let shared = eph.diffie_hellman(&XPublicKey::from(target.public));
    if !shared.was_contributory() {
        return Err(CryptoError::Malformed("low-order X25519 public key"));
    }
    let key = derive(shared.as_bytes(), &eph_pk, &target.public, &target.channel);
    let ct = xchacha_seal(&key, nonce, &aad(&target.channel), payload)?;
    let mut out = Vec::with_capacity(1 + 32 + NONCE_LEN + ct.len());
    out.push(PAIRING_V1);
    out.extend_from_slice(&eph_pk);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn derive(
    shared: &[u8],
    eph_pk: &[u8; 32],
    device_pk: &[u8; 32],
    channel: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(eph_pk);
    salt[32..].copy_from_slice(device_pk);
    hkdf32(Some(&salt), shared, &[LABEL_PAIRING, channel])
}

fn aad(channel: &[u8; PAIRING_CHANNEL_LEN]) -> [u8; 1 + PAIRING_CHANNEL_LEN] {
    let mut a = [0u8; 1 + PAIRING_CHANNEL_LEN];
    a[0] = PAIRING_V1;
    a[1..].copy_from_slice(channel);
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tampering() {
        let req = PairingRequest::generate().unwrap();
        let link = req.link("https://todomu.app/");
        assert!(link.starts_with("https://todomu.app/pair#"));
        let target = parse_pairing_link(&link).unwrap();
        assert_eq!(target.channel, req.channel());
        let blob = seal_for_pairing(&target, b"the seed").unwrap();
        assert_eq!(&req.open(&blob).unwrap()[..], b"the seed");

        // Kept and restored by the app.
        let again = PairingRequest::from_bytes(&req.to_bytes()).unwrap();
        assert_eq!(&again.open(&blob).unwrap()[..], b"the seed");

        // Another device's request, a flipped byte, another channel: no.
        let other = PairingRequest::generate().unwrap();
        assert_eq!(other.open(&blob), Err(CryptoError::DecryptionFailed));
        let mut bad = blob.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(req.open(&bad), Err(CryptoError::DecryptionFailed));
        let moved = PairingTarget {
            channel: [9; 16],
            ..target
        };
        let blob2 = seal_for_pairing(&moved, b"x").unwrap();
        assert_eq!(req.open(&blob2), Err(CryptoError::DecryptionFailed));
    }

    #[test]
    fn links_that_arent() {
        assert!(parse_pairing_link("https://todomu.app/pair").is_err());
        assert!(parse_pairing_link("https://todomu.app/contact#AAAA").is_err());
        let req = PairingRequest::generate().unwrap();
        let link = req.link("https://todomu.app");
        assert!(parse_pairing_link(&link.replace("/pair#", "/l#")).is_err());
        assert!(parse_pairing_link(&link[..link.len() - 1]).is_err());
    }
}
