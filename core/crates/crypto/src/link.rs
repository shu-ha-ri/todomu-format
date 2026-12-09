//! Share-link secrets for browser guests.

use crate::CryptoError;
use crate::guest::{LinkKeys, LinkPublic, link_kem_keys};
use crate::kem::{self, KemPublicKey};
use crate::keys::ListKey;
use crate::member_wrap::{
    MEMBER_WRAP_V1_LEN, MEMBER_WRAP_V2, MEMBER_WRAP_V2_LEN, ecies_unwrap, ecies_wrap,
    hybrid_unwrap, hybrid_wrap,
};
use crate::util::{NONCE_LEN, fill_random, random_key, random_nonce};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use std::fmt;
use todomu_model::{ListId, ShareLinkId, UserId};
use x25519_dalek::StaticSecret;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Version byte: X25519 + HKDF-SHA256 + XChaCha20-Poly1305 to the link's
/// agreement key (same layout as a member wrap, different KDF label).
pub const LINK_WRAP_V1: u8 = 0x01;
pub(crate) const LABEL_LINK_WRAP: &[u8] = b"todomu/v1/link-wrap";
/// Total length of a v1 link wrap.
pub const LINK_WRAP_V1_LEN: usize = MEMBER_WRAP_V1_LEN;
/// Version byte: hybrid X25519 + ML-KEM-768 to the link's agreement and
/// ML-KEM keys (same construction and layout as a v2 member wrap, its own
/// KDF label; docs/adr/0030).
pub const LINK_WRAP_V2: u8 = MEMBER_WRAP_V2;
pub(crate) const LABEL_LINK_WRAP_HYBRID: &[u8] = b"todomu/v1/link-wrap-hybrid";
/// Total length of a v2 link wrap.
pub const LINK_WRAP_V2_LEN: usize = MEMBER_WRAP_V2_LEN;
/// Length of an encoded fragment (32 bytes, unpadded base64url).
pub const FRAGMENT_LEN: usize = 43;

/// The random secret of a share link. It only ever travels in the URL
/// fragment, which browsers do not send to servers.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ShareLinkSecret([u8; 32]);

impl ShareLinkSecret {
    /// A fresh random secret.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut s = Self([0u8; 32]);
        fill_random(&mut s.0)?;
        Ok(s)
    }

    /// Restores a secret from local storage.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw secret. Keep it out of logs.
    pub fn expose_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Unpadded base64url (43 chars). The returned string is secret.
    pub fn to_fragment(&self) -> Zeroizing<String> {
        Zeroizing::new(URL_SAFE_NO_PAD.encode(self.0))
    }

    /// Parses [`to_fragment`](Self::to_fragment) output. One leading `#` is
    /// accepted (as returned by `location.hash`). Anything other than exactly
    /// 32 canonically-encoded bytes is [`CryptoError::BadFragment`].
    pub fn from_fragment(fragment: &str) -> Result<Self, CryptoError> {
        let f = fragment.strip_prefix('#').unwrap_or(fragment);
        if f.len() != FRAGMENT_LEN {
            return Err(CryptoError::BadFragment);
        }
        let decoded = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(f)
                .map_err(|_| CryptoError::BadFragment)?,
        );
        let mut s = Self([0u8; 32]);
        if decoded.len() != 32 {
            return Err(CryptoError::BadFragment);
        }
        s.0.copy_from_slice(&decoded);
        Ok(s)
    }
}

impl fmt::Debug for ShareLinkSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ShareLinkSecret(<redacted>)")
    }
}

/// Wraps `key` for the share link `link_id` of list `list_id`, knowing the
/// link's secret (e.g. right after creating it).
pub fn wrap_list_key_for_link(
    secret: &ShareLinkSecret,
    link_id: &ShareLinkId,
    key: &ListKey,
    list_id: &ListId,
) -> Result<Vec<u8>, CryptoError> {
    wrap_list_key_for_link_public(
        &LinkKeys::derive(secret, link_id).public(),
        link_id,
        key,
        list_id,
    )
}

/// Wraps `key` for a share link knowing only its public keys: what members
/// do on rotation, since lists store no link secrets.
pub fn wrap_list_key_for_link_public(
    link: &LinkPublic,
    link_id: &ShareLinkId,
    key: &ListKey,
    list_id: &ListId,
) -> Result<Vec<u8>, CryptoError> {
    let eph = StaticSecret::from(*random_key()?);
    wrap_with(link, link_id, key, list_id, &eph, &random_nonce()?)
}

pub(crate) fn wrap_with(
    link: &LinkPublic,
    link_id: &ShareLinkId,
    key: &ListKey,
    list_id: &ListId,
    eph: &StaticSecret,
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, CryptoError> {
    ecies_wrap(
        LABEL_LINK_WRAP,
        link_id.as_bytes(),
        &link.agree,
        key,
        list_id,
        eph,
        nonce,
    )
}

/// Wraps `key` for a share link with hybrid X25519 + ML-KEM-768 (version
/// `0x02`), knowing its public keys and its [`crate::link_kem_public`].
pub fn wrap_list_key_for_link_hybrid(
    link: &LinkPublic,
    link_kem: &KemPublicKey,
    link_id: &ShareLinkId,
    key: &ListKey,
    list_id: &ListId,
) -> Result<Vec<u8>, CryptoError> {
    let eph = StaticSecret::from(*random_key()?);
    wrap_hybrid_with(
        link,
        link_kem,
        link_id,
        key,
        list_id,
        &eph,
        &*kem::random_m()?,
        &random_nonce()?,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn wrap_hybrid_with(
    link: &LinkPublic,
    link_kem: &KemPublicKey,
    link_id: &ShareLinkId,
    key: &ListKey,
    list_id: &ListId,
    eph: &StaticSecret,
    m: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, CryptoError> {
    hybrid_wrap(
        LABEL_LINK_WRAP_HYBRID,
        link_id.as_bytes(),
        &link.agree,
        link_kem,
        key,
        list_id,
        eph,
        m,
        nonce,
    )
}

/// Unwraps a link wrap of either version for `list_id` at `epoch` (epoch
/// travels beside the wrap; it is bound into the key derivation).
pub fn unwrap_list_key_from_link(
    secret: &ShareLinkSecret,
    link_id: &ShareLinkId,
    list_id: &ListId,
    epoch: u32,
    wrapped: &[u8],
) -> Result<ListKey, CryptoError> {
    let keys = LinkKeys::derive(secret, link_id);
    let public = keys.public();
    if wrapped.first() == Some(&LINK_WRAP_V2) {
        return hybrid_unwrap(
            LABEL_LINK_WRAP_HYBRID,
            link_id.as_bytes(),
            keys.agree_secret(),
            &public.agree,
            &link_kem_keys(secret, link_id),
            list_id,
            epoch,
            wrapped,
        );
    }
    ecies_unwrap(
        LABEL_LINK_WRAP,
        link_id.as_bytes(),
        keys.agree_secret(),
        &public.agree,
        list_id,
        epoch,
        wrapped,
    )
}

/// What a share URL carries: the link, its secret, and the list it opens
/// with that list's creator. Pinning list and creator in the URL means the
/// guest doesn't take either from the server, so neither the server nor
/// anyone who registered the link id first can open a different list.
#[derive(Debug)]
pub struct SharedLink {
    /// The share link, from the URL's path.
    pub link: ShareLinkId,
    /// The link's secret.
    pub secret: ShareLinkSecret,
    /// The list the link opens.
    pub list: ListId,
    /// The list's creator.
    pub creator: UserId,
}

/// Length of a share URL's fragment: secret, list id and creator (80 bytes,
/// unpadded base64url).
pub const SHARE_FRAGMENT_LEN: usize = 107;

/// Builds `<base_url>/l/<link-id as 32 lowercase hex>#<fragment>`, where the
/// fragment is unpadded base64url of `secret(32) ‖ list_id(16) ‖
/// creator(32)`. Browsers never send the fragment to a server. A trailing
/// `/` on `base_url` is ignored. The returned URL contains the secret.
pub fn share_url(
    base_url: &str,
    link_id: &ShareLinkId,
    secret: &ShareLinkSecret,
    list_id: &ListId,
    creator: &UserId,
) -> Zeroizing<String> {
    let base = base_url.trim_end_matches('/');
    let mut raw = Zeroizing::new(Vec::with_capacity(80));
    raw.extend_from_slice(secret.expose_bytes());
    raw.extend_from_slice(list_id.as_bytes());
    raw.extend_from_slice(creator.as_bytes());
    let fragment = Zeroizing::new(URL_SAFE_NO_PAD.encode(raw.as_slice()));
    Zeroizing::new(format!(
        "{base}/l/{}#{}",
        link_id.0.simple(),
        fragment.as_str()
    ))
}

/// Parses a URL built by [`share_url`]. The link id is the path segment
/// after the last `/l/` (simple or hyphenated UUID; query string and a
/// trailing `/` ignored). The fragment is required: a URL without a valid
/// one is [`CryptoError::BadFragment`]. The host is not checked.
pub fn parse_share_url(url: &str) -> Result<SharedLink, CryptoError> {
    let (before, fragment) = url.split_once('#').ok_or(CryptoError::BadFragment)?;
    if fragment.len() != SHARE_FRAGMENT_LEN {
        return Err(CryptoError::BadFragment);
    }
    let raw = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(fragment)
            .map_err(|_| CryptoError::BadFragment)?,
    );
    if raw.len() != 80 {
        return Err(CryptoError::BadFragment);
    }
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&raw[..32]);
    let secret = ShareLinkSecret::from_bytes(secret);
    let list = ListId(uuid::Uuid::from_bytes(
        raw[32..48].try_into().expect("16 bytes"),
    ));
    let creator = UserId(raw[48..80].try_into().expect("32 bytes"));

    let path = before.split_once('?').map_or(before, |(p, _)| p);
    let path = path.strip_suffix('/').unwrap_or(path);
    let (_, id) = path
        .rsplit_once("/l/")
        .ok_or(CryptoError::Malformed("share URL has no /l/<link-id> path"))?;
    if id.contains('/') {
        return Err(CryptoError::Malformed(
            "share URL has trailing path segments",
        ));
    }
    let uuid = uuid::Uuid::try_parse(id)
        .map_err(|_| CryptoError::Malformed("share URL link id is not a UUID"))?;
    Ok(SharedLink {
        link: ShareLinkId(uuid),
        secret,
        list,
        creator,
    })
}
