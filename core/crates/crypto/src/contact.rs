//! Contact links and the invite tag (docs/adr/0022).
//!
//! A contact link is made for one person and carries its own secret:
//!
//! ```text
//! <base>/contact#base64url(sign(32) ‖ agree(32) ‖ secret(16))
//! tag = HMAC-SHA256(secret, "todomu/v1/invite" ‖ list_id(16) ‖ creator(32)
//!                   ‖ inviter(32) ‖ invitee(32))
//! ```
//!
//! Whoever adds me through the link proves it with the tag. The relay and
//! my fellow members know my public keys but not the secret, so they can't
//! make one.

use crate::CryptoError;
use crate::identity::PublicIdentity;
use crate::util::fill_random;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fmt;
use todomu_model::{ListId, UserId};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Length of a contact link's secret, in bytes.
pub const CONTACT_SECRET_LEN: usize = 16;
/// Encoded fragment of a contact link: 80 bytes of unpadded base64url.
pub const CONTACT_FRAGMENT_LEN: usize = 107;
pub(crate) const LABEL_INVITE: &[u8] = b"todomu/v1/invite";
const LABEL_LINK_ID: &[u8] = b"todomu/v1/contact-link-id";

/// The random secret of one contact link. It travels only in the link's
/// fragment and between my own devices.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ContactSecret([u8; CONTACT_SECRET_LEN]);

impl ContactSecret {
    /// A fresh random secret.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut s = Self([0u8; CONTACT_SECRET_LEN]);
        fill_random(&mut s.0)?;
        Ok(s)
    }

    /// Restores a secret, e.g. one parsed from a link or synced from my other devices.
    pub fn from_bytes(bytes: [u8; CONTACT_SECRET_LEN]) -> Self {
        Self(bytes)
    }

    /// The raw secret. Keep it out of logs.
    pub fn expose_bytes(&self) -> &[u8; CONTACT_SECRET_LEN] {
        &self.0
    }

    /// A name for this link that isn't its secret, for the apps to point
    /// at one of my links (to stop it, say):
    /// `HMAC-SHA256(secret, "todomu/v1/contact-link-id")`, first 16 bytes.
    pub fn link_id(&self) -> [u8; 16] {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.0).expect("HMAC takes any key length");
        mac.update(LABEL_LINK_ID);
        let full = mac.finalize().into_bytes();
        full[..16].try_into().expect("16 bytes")
    }
}

impl fmt::Debug for ContactSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ContactSecret(<redacted>)")
    }
}

/// What a contact link holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactLink {
    /// The public keys of the person who made the link.
    pub identity: PublicIdentity,
    /// The link's own secret, for the invite tag.
    pub secret: ContactSecret,
}

/// Builds `<base_url>/contact#<fragment>`. The returned URL holds the
/// secret.
pub fn contact_url(
    base_url: &str,
    identity: &PublicIdentity,
    secret: &ContactSecret,
) -> Zeroizing<String> {
    let mut raw = Zeroizing::new(Vec::with_capacity(64 + CONTACT_SECRET_LEN));
    raw.extend_from_slice(&identity.sign);
    raw.extend_from_slice(&identity.agree);
    raw.extend_from_slice(secret.expose_bytes());
    let fragment = Zeroizing::new(URL_SAFE_NO_PAD.encode(raw.as_slice()));
    Zeroizing::new(format!(
        "{}/contact#{}",
        base_url.trim_end_matches('/'),
        fragment.as_str()
    ))
}

/// Reads a contact link: only what follows the last `#`, so the fragment
/// alone works too. The keys are checked to be usable.
pub fn parse_contact_url(url: &str) -> Result<ContactLink, CryptoError> {
    let fragment = url.rsplit_once('#').map_or(url, |(_, f)| f).trim();
    if fragment.len() != CONTACT_FRAGMENT_LEN {
        return Err(CryptoError::BadFragment);
    }
    let raw = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(fragment)
            .map_err(|_| CryptoError::BadFragment)?,
    );
    if raw.len() != 64 + CONTACT_SECRET_LEN {
        return Err(CryptoError::BadFragment);
    }
    let identity = PublicIdentity {
        sign: raw[..32].try_into().expect("32 bytes"),
        agree: raw[32..64].try_into().expect("32 bytes"),
    };
    identity.validate()?;
    let secret = ContactSecret::from_bytes(raw[64..].try_into().expect("16 bytes"));
    Ok(ContactLink { identity, secret })
}

fn tag_mac(
    secret: &ContactSecret,
    list: &ListId,
    creator: &UserId,
    inviter: &UserId,
    invitee: &UserId,
) -> Hmac<Sha256> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.expose_bytes()).expect("HMAC takes any key length");
    mac.update(LABEL_INVITE);
    mac.update(list.as_bytes());
    mac.update(creator.as_bytes());
    mac.update(inviter.as_bytes());
    mac.update(invitee.as_bytes());
    mac
}

/// The proof that `inviter` holds one of `invitee`'s contact links. It
/// names the list, its creator and both people, so it fits nowhere else.
pub fn invite_tag(
    secret: &ContactSecret,
    list: &ListId,
    creator: &UserId,
    inviter: &UserId,
    invitee: &UserId,
) -> [u8; 32] {
    tag_mac(secret, list, creator, inviter, invitee)
        .finalize()
        .into_bytes()
        .into()
}

/// Whether `tag` was made with `secret` for exactly these four. Compared
/// in constant time.
pub fn invite_tag_matches(
    secret: &ContactSecret,
    list: &ListId,
    creator: &UserId,
    inviter: &UserId,
    invitee: &UserId,
    tag: &[u8; 32],
) -> bool {
    tag_mac(secret, list, creator, inviter, invitee)
        .verify_slice(tag)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Identity;

    fn secret(b: u8) -> ContactSecret {
        ContactSecret::from_bytes([b; CONTACT_SECRET_LEN])
    }

    #[test]
    fn link_round_trip() {
        let me = Identity::generate().unwrap();
        let s = ContactSecret::generate().unwrap();
        let url = contact_url("https://todomu.app/", me.public(), &s);
        assert!(url.starts_with("https://todomu.app/contact#"));
        let fragment = url.split_once('#').unwrap().1;
        assert_eq!(fragment.len(), CONTACT_FRAGMENT_LEN);

        let link = parse_contact_url(&url).unwrap();
        assert_eq!(link.identity, *me.public());
        assert_eq!(link.secret, s);
        // The fragment alone, and with spaces around it.
        assert_eq!(parse_contact_url(fragment).unwrap(), link);
        assert_eq!(parse_contact_url(&format!("  {} \n", *url)).unwrap(), link);
    }

    #[test]
    fn links_that_arent() {
        let me = Identity::generate().unwrap();
        let url = contact_url("https://todomu.app", me.public(), &secret(1));
        assert_eq!(
            parse_contact_url("https://todomu.app/contact"),
            Err(CryptoError::BadFragment)
        );
        assert_eq!(parse_contact_url(""), Err(CryptoError::BadFragment));
        assert_eq!(
            parse_contact_url(&url[..url.len() - 1]),
            Err(CryptoError::BadFragment)
        );
        assert_eq!(
            parse_contact_url(&format!("{}A", *url)),
            Err(CryptoError::BadFragment)
        );
        // An invitation link's fragment (48 bytes) isn't one, nor are the
        // keys alone (64 bytes, a link from before contact secrets).
        for short in [&[7u8; 48][..], &[7u8; 64][..]] {
            assert_eq!(
                parse_contact_url(&format!("x#{}", URL_SAFE_NO_PAD.encode(short))),
                Err(CryptoError::BadFragment)
            );
        }
        // Right length, not base64url.
        assert_eq!(
            parse_contact_url(&"*".repeat(CONTACT_FRAGMENT_LEN)),
            Err(CryptoError::BadFragment)
        );
        // Keys that aren't usable points.
        let zeros = URL_SAFE_NO_PAD.encode([0u8; 80]);
        assert!(matches!(
            parse_contact_url(&zeros),
            Err(CryptoError::Malformed(_))
        ));
    }

    #[test]
    fn the_tag_names_everything() {
        let list = ListId::from_random_bytes([1; 16]);
        let (creator, inviter, invitee) = (UserId([2; 32]), UserId([3; 32]), UserId([4; 32]));
        let tag = invite_tag(&secret(9), &list, &creator, &inviter, &invitee);
        let matches =
            |s: u8, list: &ListId, creator: &UserId, inviter: &UserId, invitee: &UserId| {
                invite_tag_matches(&secret(s), list, creator, inviter, invitee, &tag)
            };
        assert!(matches(9, &list, &creator, &inviter, &invitee));

        let other_list = ListId::from_random_bytes([5; 16]);
        let other = UserId([6; 32]);
        assert!(!matches(8, &list, &creator, &inviter, &invitee));
        assert!(!matches(9, &other_list, &creator, &inviter, &invitee));
        assert!(!matches(9, &list, &other, &inviter, &invitee));
        assert!(!matches(9, &list, &creator, &other, &invitee));
        assert!(!matches(9, &list, &creator, &inviter, &other));
        // Swapping two people isn't the same invitation.
        assert!(!matches(9, &list, &creator, &invitee, &inviter));
    }

    #[test]
    fn secrets_dont_print() {
        assert_eq!(format!("{:?}", secret(7)), "ContactSecret(<redacted>)");
    }
}
