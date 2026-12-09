//! Signed op envelopes: who wrote an op, hidden from the server.
//!
//! The signature sits *inside* the encryption, so members can attribute
//! every op (and reject forgeries by other key holders) while the server
//! learns nothing beyond what authentication already tells it.

use crate::CryptoError;
use crate::aead;
use crate::guest::{GuestCertificate, GuestKey, LinkAuthPublic};
use crate::identity::{Identity, PublicIdentity};
use crate::keys::ListKeyring;
use crate::sign::{self, DOMAIN_OP, Reader};
use crate::util::{NONCE_LEN, random_nonce};
use todomu_model::{ListId, ShareLinkId, UserId};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Version byte that starts a decrypted op envelope.
pub const ENVELOPE_V1: u8 = 0x01;
const AUTHOR_MEMBER: u8 = 0x01;
const AUTHOR_GUEST: u8 = 0x02;

/// Who signed an op.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Author {
    /// A list member, by user ID.
    Member(UserId),
    /// A browser guest, known only by the link they used and their
    /// per-browser key.
    Guest {
        /// The share link the guest's key was certified for.
        link_id: ShareLinkId,
        /// The guest's Ed25519 public key ([`GuestKey::public`]).
        guest_key: [u8; 32],
    },
}

/// A verified, decrypted op.
#[derive(Debug)]
pub struct OpenedOp {
    /// Who signed the op.
    pub author: Author,
    /// The key epoch it was sealed under.
    pub epoch: u32,
    /// The op bytes, as passed to the seal function.
    pub payload: Zeroizing<Vec<u8>>,
}

/// The list's current view of who may sign, built by the sync layer from
/// decrypted membership state.
pub trait SignerDirectory {
    /// A current member's public identity, or `None` if not a member.
    fn member(&self, user: &UserId) -> Option<PublicIdentity>;
    /// A live (non-revoked) link's auth key, or `None`.
    fn link(&self, link: &ShareLinkId) -> Option<LinkAuthPublic>;
}

/// Signs and seals an op as a member, under the keyring's current epoch.
pub fn seal_member_op(
    me: &Identity,
    keyring: &ListKeyring,
    list_id: &ListId,
    context: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    seal_member_op_with(me, keyring, list_id, context, payload, &random_nonce()?)
}

/// [`seal_member_op`] with a given nonce, for the known-answer tests.
pub(crate) fn seal_member_op_with(
    me: &Identity,
    keyring: &ListKeyring,
    list_id: &ListId,
    context: &[u8],
    payload: &[u8],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let mut author = vec![AUTHOR_MEMBER];
    author.extend_from_slice(me.user_id().as_bytes());
    let epoch = keyring.current().epoch();
    let sig = sign::sign(
        me.signing_key(),
        &op_message(list_id, epoch, context, &author, payload)?,
    );
    seal_inner(keyring, list_id, context, &author, &sig, payload, nonce)
}

/// Signs and seals an op as a browser guest.
pub fn seal_guest_op(
    guest: &GuestKey,
    certificate: &GuestCertificate,
    keyring: &ListKeyring,
    list_id: &ListId,
    context: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    seal_guest_op_with(
        guest,
        certificate,
        keyring,
        list_id,
        context,
        payload,
        &random_nonce()?,
    )
}

/// [`seal_guest_op`] with a given nonce, for the known-answer tests.
pub(crate) fn seal_guest_op_with(
    guest: &GuestKey,
    certificate: &GuestCertificate,
    keyring: &ListKeyring,
    list_id: &ListId,
    context: &[u8],
    payload: &[u8],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, CryptoError> {
    if certificate.guest_key != guest.public() {
        return Err(CryptoError::Malformed(
            "certificate is for another guest key",
        ));
    }
    let mut author = vec![AUTHOR_GUEST];
    author.extend_from_slice(certificate.link_id.as_bytes());
    author.extend_from_slice(&certificate.guest_key);
    author.extend_from_slice(&certificate.signature);
    let epoch = keyring.current().epoch();
    let sig = sign::sign(
        guest.signing_key(),
        &op_message(list_id, epoch, context, &author, payload)?,
    );
    seal_inner(keyring, list_id, context, &author, &sig, payload, nonce)
}

fn seal_inner(
    keyring: &ListKeyring,
    list_id: &ListId,
    context: &[u8],
    author: &[u8],
    sig: &[u8; 64],
    payload: &[u8],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let mut inner = Zeroizing::new(Vec::with_capacity(1 + author.len() + 64 + payload.len()));
    inner.push(ENVELOPE_V1);
    inner.extend_from_slice(author);
    inner.extend_from_slice(sig);
    inner.extend_from_slice(payload);
    aead::seal_with_nonce(keyring.current(), list_id, context, &inner, nonce)
}

/// Opens an envelope and verifies its author against `directory`. An op
/// from someone who isn't (or is no longer) a member, or from a revoked
/// link, fails with [`CryptoError::UnknownSigner`].
pub fn open_op(
    keyring: &ListKeyring,
    list_id: &ListId,
    context: &[u8],
    blob: &[u8],
    directory: &impl SignerDirectory,
) -> Result<OpenedOp, CryptoError> {
    open(keyring, list_id, context, blob, directory, true)
}

/// [`open_op`] without checking the signatures again, for an envelope whose
/// signatures this device already verified: replaying its own stored log,
/// which is sealed with its local key. The author must still be in
/// `directory`. Never use this on bytes from the network.
pub fn open_op_verified_before(
    keyring: &ListKeyring,
    list_id: &ListId,
    context: &[u8],
    blob: &[u8],
    directory: &impl SignerDirectory,
) -> Result<OpenedOp, CryptoError> {
    open(keyring, list_id, context, blob, directory, false)
}

fn open(
    keyring: &ListKeyring,
    list_id: &ListId,
    context: &[u8],
    blob: &[u8],
    directory: &impl SignerDirectory,
    verify: bool,
) -> Result<OpenedOp, CryptoError> {
    let epoch = aead::sealed_epoch(blob)?;
    let inner = keyring.open(list_id, context, blob)?;
    let mut r = Reader(&inner);
    match r.u8()? {
        ENVELOPE_V1 => {}
        v => return Err(CryptoError::UnsupportedVersion(v)),
    }
    let (author, author_bytes_len, signer_key) = match r.u8()? {
        AUTHOR_MEMBER => {
            let user = UserId(r.array()?);
            let public = directory.member(&user).ok_or(CryptoError::UnknownSigner)?;
            if public.user_id() != user {
                return Err(CryptoError::BadSignature);
            }
            (Author::Member(user), 1 + 32, public.sign)
        }
        AUTHOR_GUEST => {
            let link_id = ShareLinkId(Uuid::from_bytes(r.array()?));
            let guest_key = r.array()?;
            let signature = r.array()?;
            let link_auth = directory.link(&link_id).ok_or(CryptoError::UnknownSigner)?;
            if verify {
                GuestCertificate {
                    link_id,
                    guest_key,
                    signature,
                }
                .verify(list_id, &link_auth)?;
            }
            (
                Author::Guest { link_id, guest_key },
                1 + 16 + 32 + 64,
                guest_key,
            )
        }
        _ => return Err(CryptoError::Malformed("unknown author kind")),
    };
    let sig: [u8; 64] = r.array()?;
    let payload = r.rest();
    let author_bytes = &inner[1..1 + author_bytes_len];
    if verify {
        sign::verify(
            &signer_key,
            &op_message(list_id, epoch, context, author_bytes, payload)?,
            &sig,
        )?;
    }
    Ok(OpenedOp {
        author,
        epoch,
        payload: Zeroizing::new(payload.to_vec()),
    })
}

/// `"todomu/v1/op\0" ‖ list_id(16) ‖ epoch(4) ‖ context_len(4) ‖ context ‖
/// author ‖ payload`. The author encoding is fixed-length per kind and the
/// payload comes last, so the message is unambiguous.
fn op_message(
    list_id: &ListId,
    epoch: u32,
    context: &[u8],
    author: &[u8],
    payload: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let len =
        u32::try_from(context.len()).map_err(|_| CryptoError::Malformed("context too long"))?;
    let mut m = Zeroizing::new(Vec::with_capacity(
        DOMAIN_OP.len() + 24 + context.len() + author.len() + payload.len(),
    ));
    m.extend_from_slice(DOMAIN_OP);
    m.extend_from_slice(list_id.as_bytes());
    m.extend_from_slice(&epoch.to_be_bytes());
    m.extend_from_slice(&len.to_be_bytes());
    m.extend_from_slice(context);
    m.extend_from_slice(author);
    m.extend_from_slice(payload);
    Ok(m)
}
