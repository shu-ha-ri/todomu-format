//! The sealed invitation in a list's log (docs/adr/0022).
//!
//! Whoever adds me through a contact link also writes an invite for me.
//! It is sealed to my X25519 key the way a pairing blob is, and signed
//! inside by the inviter:
//!
//! ```text
//! payload = list_id(16) ‖ creator(32) ‖ inviter.sign(32) ‖ inviter.agree(32)
//!           ‖ invitee(32) ‖ role(1) ‖ tag(32) ‖ len(2, BE) ‖ list_name ‖ profile
//! profile = 0x00
//!         | 0x01 ‖ len(1) ‖ name ‖ len(1) ‖ avatar ‖ len(1) ‖ color
//! payload ‖= kind(1)       (only for a list that isn't a list of tasks)
//! signed  = payload ‖ Ed25519(inviter, "todomu/v1/invite\0" ‖ payload)
//! key     = HKDF-SHA256(ikm  = X25519(eph, invitee.agree),
//!                       salt = eph_pk ‖ invitee.agree,
//!                       info = "todomu/v1/invite" ‖ list_id)
//! sealed  = 0x01 ‖ eph_pk(32) ‖ nonce(24)
//!           ‖ XChaCha20-Poly1305(key, nonce, aad = 0x01 ‖ list_id, pad(signed))
//! ```
//!
//! Roles: `1` owner, `2` editor, `3` viewer (docs/adr/0053). An avatar
//! length of 0 means none. `kind` is the list's [`ListKind`] number
//! (docs/adr/0047), so an app can say what it is asked to join before it
//! has the list (a recovery helper's list, docs/adr/0053); a list of tasks
//! leaves it out, as invites from before it did. `tag` is the invite tag of
//! [`crate::invite_tag`]. The relay sees who the invite is for (it sits
//! beside the blob in the log entry) and nothing inside.
//!
//! The list name is shown to someone who hasn't joined yet, so it is held
//! to a rule on both sides: at most [`MAX_INVITE_LIST_NAME`] bytes and no
//! control characters. The sealer cuts and cleans; an invite that breaks
//! the rule doesn't open.
//!
//! ```text
//! invite id = SHA-256("todomu/v1/invite-id\0" ‖ sealed)[..16]
//! ```
//!
//! names one sealed invite wherever it turns up ([`invite_id`]).

use crate::CryptoError;
use crate::contact::{ContactSecret, LABEL_INVITE, invite_tag, invite_tag_matches};
use crate::identity::{Identity, PublicIdentity};
use crate::padding::{pad, unpad};
use crate::sign::{self, Reader};
use crate::util::{
    NONCE_LEN, TAG_LEN, hkdf32, random_key, random_nonce, xchacha_open, xchacha_seal,
};
use sha2::{Digest, Sha256};
use todomu_model::{ListId, ListKind, Profile, Role, UserId};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Version byte that starts a sealed invite.
pub const INVITE_V1: u8 = 0x01;
/// The inviter's signature inside a sealed invite.
pub const DOMAIN_INVITE: &[u8] = b"todomu/v1/invite\0";
/// The largest sealed invite anyone accepts (the relay too).
pub const MAX_SEALED_INVITE: usize = 4096;
/// A longer list name is cut here (at a character), so sealing never fails
/// for size. An invite with a longer one doesn't open.
pub const MAX_INVITE_LIST_NAME: usize = 1024;
const DOMAIN_INVITE_ID: &[u8] = b"todomu/v1/invite-id\0";

const ROLE_OWNER: u8 = 1;
const ROLE_EDITOR: u8 = 2;
const ROLE_VIEWER: u8 = 3;

/// What the inviter says about the list and themselves.
#[derive(Clone, Copy, Debug)]
pub struct InviteDetails<'a> {
    /// The list the invite is for.
    pub list: &'a ListId,
    /// The list's creator, as the inviter knows it.
    pub creator: &'a UserId,
    /// The list's name. Sealing turns control characters into spaces and
    /// cuts it to [`MAX_INVITE_LIST_NAME`] bytes.
    pub list_name: &'a str,
    /// The inviter's own profile (docs/adr/0019).
    pub profile: Option<&'a Profile>,
    /// The invitee's role.
    pub role: Role,
    /// What the list holds.
    pub kind: ListKind,
}

/// An opened invite: the inviter's signature held, and it is for me and
/// for the list it came from. Whether the inviter had one of my contact
/// links is a separate check, [`Invitation::through`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invitation {
    /// The list the invite is for.
    pub list: ListId,
    /// From the inviter, not the relay.
    pub creator: UserId,
    /// The list's name: at most [`MAX_INVITE_LIST_NAME`] bytes, no control
    /// characters.
    pub list_name: String,
    /// The inviter's public keys; the invite's signature is theirs.
    pub inviter: PublicIdentity,
    /// The inviter's profile, or `None` if the invite carried none (the
    /// sealer leaves out one that isn't valid).
    pub profile: Option<Profile>,
    /// The role the invitee is given.
    pub role: Role,
    /// What the list holds, as the inviter says.
    pub kind: ListKind,
    invitee: UserId,
    tag: [u8; 32],
}

impl Invitation {
    /// Whether the inviter made this with the contact link holding `secret`.
    pub fn through(&self, secret: &ContactSecret) -> bool {
        invite_tag_matches(
            secret,
            &self.list,
            &self.creator,
            &self.inviter.user_id(),
            &self.invitee,
            &self.tag,
        )
    }
}

/// Seals an invite for `invitee`, whose contact link held `secret`.
///
/// It always fits [`MAX_SEALED_INVITE`]: an avatar that isn't a short id
/// (docs/adr/0019) is left out, a profile that still isn't valid is left
/// out whole, and a list name over [`MAX_INVITE_LIST_NAME`] bytes is cut.
/// Control characters in the list name become spaces.
pub fn seal_invite(
    inviter: &Identity,
    invitee: &PublicIdentity,
    secret: &ContactSecret,
    details: &InviteDetails<'_>,
) -> Result<Vec<u8>, CryptoError> {
    let eph = StaticSecret::from(*random_key()?);
    seal_invite_with(inviter, invitee, secret, details, &eph, &random_nonce()?)
}

pub(crate) fn seal_invite_with(
    inviter: &Identity,
    invitee: &PublicIdentity,
    secret: &ContactSecret,
    details: &InviteDetails<'_>,
    eph: &StaticSecret,
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, CryptoError> {
    invitee.validate()?;
    let me = inviter.public();
    let to = invitee.user_id();
    let tag = invite_tag(
        secret,
        details.list,
        details.creator,
        &inviter.user_id(),
        &to,
    );

    let mut signed = Zeroizing::new(Vec::with_capacity(512));
    signed.extend_from_slice(details.list.as_bytes());
    signed.extend_from_slice(details.creator.as_bytes());
    signed.extend_from_slice(&me.sign);
    signed.extend_from_slice(&me.agree);
    signed.extend_from_slice(to.as_bytes());
    signed.push(match details.role {
        Role::Owner => ROLE_OWNER,
        Role::Editor => ROLE_EDITOR,
        Role::Viewer => ROLE_VIEWER,
    });
    signed.extend_from_slice(&tag);
    let name = clean(details.list_name);
    let name = cut(&name, MAX_INVITE_LIST_NAME);
    signed.extend_from_slice(&(name.len() as u16).to_be_bytes());
    signed.extend_from_slice(name.as_bytes());
    match details.profile.and_then(fitting) {
        None => signed.push(0),
        Some(p) => {
            signed.push(1);
            for part in [&p.name, p.avatar.as_deref().unwrap_or(""), &p.color] {
                signed.push(part.len() as u8);
                signed.extend_from_slice(part.as_bytes());
            }
        }
    }
    if details.kind != ListKind::Tasks {
        signed.push(u8::try_from(details.kind.number()).expect("kinds are small"));
    }
    let signature = sign::sign(inviter.signing_key(), &to_sign(&signed));
    signed.extend_from_slice(&signature);

    let eph_pk = XPublicKey::from(eph).to_bytes();
    let shared = eph.diffie_hellman(&XPublicKey::from(invitee.agree));
    if !shared.was_contributory() {
        return Err(CryptoError::Malformed("low-order X25519 public key"));
    }
    let key = derive(shared.as_bytes(), &eph_pk, &invitee.agree, details.list);
    let ct = xchacha_seal(&key, nonce, &aad(details.list), &pad(&signed)?)?;
    let mut out = Vec::with_capacity(1 + 32 + NONCE_LEN + ct.len());
    out.push(INVITE_V1);
    out.extend_from_slice(&eph_pk);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    if out.len() > MAX_SEALED_INVITE {
        return Err(CryptoError::Malformed("invite too long"));
    }
    Ok(out)
}

/// Opens an invite found in `list`'s log. It must be sealed to me, signed
/// by the inviter it names, and name this list and me. Every other blob is
/// an error; none of them says more than that.
pub fn open_invite(me: &Identity, list: &ListId, sealed: &[u8]) -> Result<Invitation, CryptoError> {
    match sealed.first() {
        None => return Err(CryptoError::Malformed("empty invite")),
        Some(&INVITE_V1) => {}
        Some(&v) => return Err(CryptoError::UnsupportedVersion(v)),
    }
    if sealed.len() > MAX_SEALED_INVITE {
        return Err(CryptoError::Malformed("invite too long"));
    }
    if sealed.len() < 1 + 32 + NONCE_LEN + TAG_LEN {
        return Err(CryptoError::Malformed("invite too short"));
    }
    let eph_pk: [u8; 32] = sealed[1..33].try_into().expect("length checked");
    let nonce: &[u8; NONCE_LEN] = sealed[33..33 + NONCE_LEN]
        .try_into()
        .expect("length checked");
    let shared = me.agree_secret().diffie_hellman(&XPublicKey::from(eph_pk));
    if !shared.was_contributory() {
        return Err(CryptoError::DecryptionFailed);
    }
    let key = derive(shared.as_bytes(), &eph_pk, &me.public().agree, list);
    let mut signed = Zeroizing::new(xchacha_open(
        &key,
        nonce,
        &aad(list),
        &sealed[33 + NONCE_LEN..],
    )?);
    unpad(&mut signed)?;
    if signed.len() < 64 {
        return Err(CryptoError::Malformed("truncated"));
    }
    let (payload, signature) = signed.split_at(signed.len() - 64);
    let signature: &[u8; 64] = signature.try_into().expect("64 bytes");

    let mut r = Reader(payload);
    let sealed_list = ListId(uuid::Uuid::from_bytes(r.array()?));
    let creator = UserId(r.array()?);
    let inviter = PublicIdentity {
        sign: r.array()?,
        agree: r.array()?,
    };
    let invitee = UserId(r.array()?);
    let role = match r.u8()? {
        ROLE_OWNER => Role::Owner,
        ROLE_EDITOR => Role::Editor,
        ROLE_VIEWER => Role::Viewer,
        _ => return Err(CryptoError::Malformed("unknown role")),
    };
    let tag: [u8; 32] = r.array()?;
    let len = u16::from_be_bytes(r.array()?) as usize;
    let list_name = text(r.take(len)?)?;
    // Shown before I join: held to the sealer's rule.
    if list_name.len() > MAX_INVITE_LIST_NAME || list_name.chars().any(char::is_control) {
        return Err(CryptoError::Malformed("invalid list name"));
    }
    let profile = match r.u8()? {
        0 => None,
        1 => {
            let mut part = || -> Result<String, CryptoError> {
                let len = r.u8()? as usize;
                text(r.take(len)?)
            };
            let (name, avatar, color) = (part()?, part()?, part()?);
            let p = Profile {
                name,
                avatar: Some(avatar).filter(|a| !a.is_empty()),
                color,
            };
            if !p.is_valid() {
                return Err(CryptoError::Malformed("invalid profile"));
            }
            Some(p)
        }
        _ => return Err(CryptoError::Malformed("unknown profile form")),
    };
    let kind = if r.0.is_empty() {
        ListKind::Tasks
    } else {
        match ListKind::from_number(u32::from(r.u8()?)) {
            Some(k) if k != ListKind::Tasks => k,
            _ => return Err(CryptoError::Malformed("unknown list kind")),
        }
    };
    r.finish()?;

    inviter.validate().map_err(|_| CryptoError::BadSignature)?;
    sign::verify(&inviter.sign, &to_sign(payload), signature)?;
    if sealed_list != *list {
        return Err(CryptoError::Malformed("invite for another list"));
    }
    if invitee != me.user_id() {
        return Err(CryptoError::Malformed("invite for someone else"));
    }
    Ok(Invitation {
        list: sealed_list,
        creator,
        list_name,
        inviter,
        profile,
        role,
        kind,
        invitee,
        tag,
    })
}

/// The profile as it goes into an invite: whole, or without an avatar that
/// doesn't fit, or not at all.
fn fitting(profile: &Profile) -> Option<Profile> {
    if profile.is_valid() {
        return Some(profile.clone());
    }
    let plain = Profile {
        avatar: None,
        ..profile.clone()
    };
    plain.is_valid().then_some(plain)
}

/// A name for one sealed invite: the same wherever and whenever the blob
/// is seen, and another for every other invite. Not secret.
pub fn invite_id(sealed: &[u8]) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(DOMAIN_INVITE_ID);
    h.update(sealed);
    let mut id = [0u8; 16];
    id.copy_from_slice(&h.finalize()[..16]);
    id
}

/// `s` with each control character (a line break, say) made a space.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// `s`, or its longest start of at most `max` bytes that ends at a
/// character.
fn cut(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn text(bytes: &[u8]) -> Result<String, CryptoError> {
    String::from_utf8(bytes.to_vec()).map_err(|_| CryptoError::Malformed("not UTF-8"))
}

fn to_sign(payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN_INVITE.len() + payload.len());
    m.extend_from_slice(DOMAIN_INVITE);
    m.extend_from_slice(payload);
    m
}

fn derive(
    shared: &[u8],
    eph_pk: &[u8; 32],
    invitee_pk: &[u8; 32],
    list: &ListId,
) -> Zeroizing<[u8; 32]> {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(eph_pk);
    salt[32..].copy_from_slice(invitee_pk);
    hkdf32(Some(&salt), shared, &[LABEL_INVITE, list.as_bytes()])
}

fn aad(list: &ListId) -> [u8; 17] {
    let mut a = [0u8; 17];
    a[0] = INVITE_V1;
    a[1..].copy_from_slice(list.as_bytes());
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(b: u8) -> ContactSecret {
        ContactSecret::from_bytes([b; 16])
    }

    fn profile(name: &str) -> Profile {
        Profile {
            name: name.into(),
            avatar: Some("fox".into()),
            color: "green".into(),
        }
    }

    struct Scene {
        anna: Identity,
        ben: Identity,
        list: ListId,
        creator: UserId,
    }

    impl Scene {
        fn new() -> Self {
            Self {
                anna: Identity::generate().unwrap(),
                ben: Identity::generate().unwrap(),
                list: ListId::from_random_bytes([7; 16]),
                creator: UserId([9; 32]),
            }
        }

        fn seal(&self, name: &str, profile: Option<&Profile>, role: Role) -> Vec<u8> {
            seal_invite(
                &self.anna,
                self.ben.public(),
                &secret(1),
                &InviteDetails {
                    list: &self.list,
                    creator: &self.creator,
                    list_name: name,
                    profile,
                    role,
                    kind: ListKind::Tasks,
                },
            )
            .unwrap()
        }
    }

    #[test]
    fn round_trip() {
        let s = Scene::new();
        let sealed = s.seal("Groceries", Some(&profile("Anna")), Role::Editor);
        let inv = open_invite(&s.ben, &s.list, &sealed).unwrap();
        assert_eq!(inv.list, s.list);
        assert_eq!(inv.creator, s.creator);
        assert_eq!(inv.list_name, "Groceries");
        assert_eq!(inv.inviter, *s.anna.public());
        assert_eq!(inv.profile, Some(profile("Anna")));
        assert_eq!(inv.role, Role::Editor);
        assert!(inv.through(&secret(1)));

        // No profile, the other role.
        let sealed = s.seal("", None, Role::Owner);
        let inv = open_invite(&s.ben, &s.list, &sealed).unwrap();
        assert_eq!((inv.list_name.as_str(), inv.profile), ("", None));
        assert_eq!(inv.role, Role::Owner);

        let sealed = s.seal("Groceries", None, Role::Viewer);
        let inv = open_invite(&s.ben, &s.list, &sealed).unwrap();
        assert_eq!(inv.role, Role::Viewer);
    }

    #[test]
    fn the_kind_of_list_goes_along() {
        let s = Scene::new();
        let seal = |kind| {
            seal_invite(
                &s.anna,
                s.ben.public(),
                &secret(1),
                &InviteDetails {
                    list: &s.list,
                    creator: &s.creator,
                    list_name: "",
                    profile: None,
                    role: Role::Viewer,
                    kind,
                },
            )
            .unwrap()
        };
        for kind in [ListKind::Tasks, ListKind::Vault, ListKind::Helper] {
            let inv = open_invite(&s.ben, &s.list, &seal(kind)).unwrap();
            assert_eq!(inv.kind, kind);
        }
        // A list of tasks says nothing: the same bytes as before kinds.
        let me = s.ben.user_id();
        let old = signed_by(&s.anna, s.anna.public(), &me, &s.list);
        let inv = open_invite(&s.ben, &s.list, &seal_raw(s.ben.public(), &s.list, &old)).unwrap();
        assert_eq!(inv.kind, ListKind::Tasks);
        // A kind byte that names a list of tasks, or no known kind, doesn't
        // open.
        for bad in [0u8, 3, 200] {
            let mut p = old[..old.len() - 64].to_vec();
            p.push(bad);
            let sig = sign::sign(s.anna.signing_key(), &to_sign(&p));
            p.extend_from_slice(&sig);
            assert_eq!(
                open_invite(&s.ben, &s.list, &seal_raw(s.ben.public(), &s.list, &p)),
                Err(CryptoError::Malformed("unknown list kind")),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_wrong_secret_doesnt_match() {
        let s = Scene::new();
        let inv = open_invite(&s.ben, &s.list, &s.seal("Groceries", None, Role::Editor)).unwrap();
        assert!(inv.through(&secret(1)));
        assert!(!inv.through(&secret(2)));
    }

    #[test]
    fn a_tampered_blob_doesnt_open() {
        let s = Scene::new();
        let sealed = s.seal("Groceries", Some(&profile("Anna")), Role::Editor);
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(open_invite(&s.ben, &s.list, &bad).is_err(), "byte {i}");
        }
        assert!(open_invite(&s.ben, &s.list, &sealed[..sealed.len() - 1]).is_err());
        assert!(open_invite(&s.ben, &s.list, &[]).is_err());
        assert_eq!(
            open_invite(&s.ben, &s.list, &[2; 200]),
            Err(CryptoError::UnsupportedVersion(2))
        );
        let mut long = sealed.clone();
        long.resize(MAX_SEALED_INVITE + 1, 0);
        assert_eq!(
            open_invite(&s.ben, &s.list, &long),
            Err(CryptoError::Malformed("invite too long"))
        );
    }

    #[test]
    fn only_the_invitee_opens_it_and_only_for_its_list() {
        let s = Scene::new();
        let sealed = s.seal("Groceries", None, Role::Editor);
        let carl = Identity::generate().unwrap();
        assert_eq!(
            open_invite(&carl, &s.list, &sealed),
            Err(CryptoError::DecryptionFailed)
        );
        // Moved into another list's log.
        let other = ListId::from_random_bytes([8; 16]);
        assert_eq!(
            open_invite(&s.ben, &other, &sealed),
            Err(CryptoError::DecryptionFailed)
        );
    }

    /// Seals `signed` to `to` the way an invite is, with no checks: what
    /// someone who knows only public keys can do.
    fn seal_raw(to: &PublicIdentity, list: &ListId, signed: &[u8]) -> Vec<u8> {
        let eph = StaticSecret::from([0x55; 32]);
        let eph_pk = XPublicKey::from(&eph).to_bytes();
        let shared = eph.diffie_hellman(&XPublicKey::from(to.agree));
        let key = derive(shared.as_bytes(), &eph_pk, &to.agree, list);
        let nonce = [0x66; NONCE_LEN];
        let ct = xchacha_seal(&key, &nonce, &aad(list), &pad(signed).unwrap()).unwrap();
        let mut out = vec![INVITE_V1];
        out.extend_from_slice(&eph_pk);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out
    }

    /// The signed plaintext of an invite from `from`.
    fn signed_by(from: &Identity, named: &PublicIdentity, to: &UserId, list: &ListId) -> Vec<u8> {
        signed_naming(from, named, to, list, "x")
    }

    /// The same, with the list called `name`, as it is.
    fn signed_naming(
        from: &Identity,
        named: &PublicIdentity,
        to: &UserId,
        list: &ListId,
        name: &str,
    ) -> Vec<u8> {
        let mut p = list.as_bytes().to_vec();
        p.extend_from_slice(&[9; 32]);
        p.extend_from_slice(&named.sign);
        p.extend_from_slice(&named.agree);
        p.extend_from_slice(to.as_bytes());
        p.push(ROLE_EDITOR);
        p.extend_from_slice(&[0; 32]);
        p.extend_from_slice(&(name.len() as u16).to_be_bytes());
        p.extend_from_slice(name.as_bytes());
        p.push(0);
        let sig = sign::sign(from.signing_key(), &to_sign(&p));
        p.extend_from_slice(&sig);
        p
    }

    #[test]
    fn the_inside_must_be_signed_by_the_inviter_it_names() {
        let s = Scene::new();
        let me = s.ben.user_id();
        // Signed by Anna, naming Anna: opens (the tag is another matter).
        let ok = signed_by(&s.anna, s.anna.public(), &me, &s.list);
        let inv = open_invite(&s.ben, &s.list, &seal_raw(s.ben.public(), &s.list, &ok)).unwrap();
        assert!(!inv.through(&secret(1)));

        // Signed by someone else under Anna's name.
        let mallory = Identity::generate().unwrap();
        let forged = signed_by(&mallory, s.anna.public(), &me, &s.list);
        assert_eq!(
            open_invite(&s.ben, &s.list, &seal_raw(s.ben.public(), &s.list, &forged)),
            Err(CryptoError::BadSignature)
        );

        // Anna's genuine payload with one byte of the creator changed.
        let mut swapped = ok.clone();
        swapped[16] ^= 1;
        assert_eq!(
            open_invite(
                &s.ben,
                &s.list,
                &seal_raw(s.ben.public(), &s.list, &swapped)
            ),
            Err(CryptoError::BadSignature)
        );
    }

    #[test]
    fn an_invite_for_someone_else_or_another_list_is_refused() {
        let s = Scene::new();
        // Anna's invite for Carl, sealed again to Ben.
        let carl = Identity::generate().unwrap();
        let for_carl = signed_by(&s.anna, s.anna.public(), &carl.user_id(), &s.list);
        assert_eq!(
            open_invite(
                &s.ben,
                &s.list,
                &seal_raw(s.ben.public(), &s.list, &for_carl)
            ),
            Err(CryptoError::Malformed("invite for someone else"))
        );
        // Anna's invite to another list, sealed again under this one.
        let other = ListId::from_random_bytes([8; 16]);
        let elsewhere = signed_by(&s.anna, s.anna.public(), &s.ben.user_id(), &other);
        assert_eq!(
            open_invite(
                &s.ben,
                &s.list,
                &seal_raw(s.ben.public(), &s.list, &elsewhere)
            ),
            Err(CryptoError::Malformed("invite for another list"))
        );
    }

    #[test]
    fn what_doesnt_fit_is_left_out() {
        let s = Scene::new();
        // An avatar that isn't a short id: the invite goes without it.
        let big = Profile {
            avatar: Some("a".repeat(10_000)),
            ..profile("Anna")
        };
        let inv = open_invite(
            &s.ben,
            &s.list,
            &s.seal("Groceries", Some(&big), Role::Editor),
        )
        .unwrap();
        assert_eq!(
            inv.profile,
            Some(Profile {
                avatar: None,
                ..profile("Anna")
            })
        );

        // A profile that isn't valid even so: no profile.
        let long = profile(&"n".repeat(10_000));
        let inv = open_invite(
            &s.ben,
            &s.list,
            &s.seal("Groceries", Some(&long), Role::Editor),
        )
        .unwrap();
        assert_eq!(inv.profile, None);

        // A very long list name is cut at a character; the worst case
        // still fits.
        let name = "ü".repeat(5_000);
        let widest = profile(&"ü".repeat(Profile::MAX_NAME));
        let sealed = s.seal(&name, Some(&widest), Role::Editor);
        assert!(sealed.len() <= MAX_SEALED_INVITE);
        let inv = open_invite(&s.ben, &s.list, &sealed).unwrap();
        assert_eq!(inv.list_name, "ü".repeat(MAX_INVITE_LIST_NAME / 2));
        assert_eq!(inv.profile, Some(widest));
        assert!(inv.through(&secret(1)));
    }

    #[test]
    fn a_list_name_that_breaks_the_rule_doesnt_open() {
        let s = Scene::new();
        let me = s.ben.user_id();
        // Sealed by an inviter who skipped the sealer's cut and cleaning.
        let open = |name: &str| {
            let signed = signed_naming(&s.anna, s.anna.public(), &me, &s.list, name);
            open_invite(&s.ben, &s.list, &seal_raw(s.ben.public(), &s.list, &signed))
        };
        let longest = "n".repeat(MAX_INVITE_LIST_NAME);
        assert_eq!(open(&longest).unwrap().list_name, longest);
        let bad = Err(CryptoError::Malformed("invalid list name"));
        assert_eq!(open(&"n".repeat(MAX_INVITE_LIST_NAME + 1)), bad);
        // A line break, a bell, a next-line mark.
        for name in ["Groceries\nfrom Anna", "Gro\u{7}ceries", "Gro\u{85}ceries"] {
            assert_eq!(open(name), bad, "{name:?}");
        }
        assert_eq!(open("Einkäufe 🛒").unwrap().list_name, "Einkäufe 🛒");
    }

    #[test]
    fn the_sealer_cleans_the_list_name() {
        let s = Scene::new();
        let sealed = s.seal("Gro\nceries\u{7}", None, Role::Editor);
        let inv = open_invite(&s.ben, &s.list, &sealed).unwrap();
        assert_eq!(inv.list_name, "Gro ceries ");
    }

    #[test]
    fn an_invite_id_names_one_sealed_invite() {
        let s = Scene::new();
        let a = s.seal("Groceries", None, Role::Editor);
        let b = s.seal("Groceries", None, Role::Editor);
        assert_eq!(invite_id(&a), invite_id(&a.clone()));
        // The same words sealed again are another invite.
        assert_ne!(invite_id(&a), invite_id(&b));
    }

    #[test]
    fn short_invites_share_one_size() {
        let s = Scene::new();
        let a = s.seal("A", None, Role::Editor);
        let b = s.seal("Bananas", None, Role::Editor);
        assert_eq!(a.len(), b.len());
    }

    #[test]
    fn unusable_invitee_keys_are_refused() {
        let s = Scene::new();
        let bad = PublicIdentity {
            sign: s.ben.public().sign,
            agree: [0; 32],
        };
        let r = seal_invite(
            &s.anna,
            &bad,
            &secret(1),
            &InviteDetails {
                list: &s.list,
                creator: &s.creator,
                list_name: "x",
                profile: None,
                role: Role::Editor,
                kind: ListKind::Tasks,
            },
        );
        assert!(matches!(r, Err(CryptoError::Malformed(_))));
    }
}
