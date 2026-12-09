//! Signed key announcements, signed op envelopes, guests and link auth:
//! the attacks they exist to stop.

use std::collections::HashMap;
use todomu_crypto::*;
use todomu_model::{ListId, ShareLinkId, UserId};

#[derive(Default)]
struct Directory {
    members: HashMap<UserId, PublicIdentity>,
    links: HashMap<ShareLinkId, LinkAuthPublic>,
}

impl Directory {
    fn with_members(ids: &[&Identity]) -> Self {
        let mut d = Self::default();
        for id in ids {
            d.members.insert(id.user_id(), *id.public());
        }
        d
    }
}

impl SignerDirectory for Directory {
    fn member(&self, user: &UserId) -> Option<PublicIdentity> {
        self.members.get(user).copied()
    }
    fn link(&self, link: &ShareLinkId) -> Option<LinkAuthPublic> {
        self.links.get(link).copied()
    }
}

struct World {
    list: ListId,
    owner: Identity,
    bob: Identity,
    carol: Identity,
    owner_ring: ListKeyring,
    created: SignedKeyAnnouncement,
}

fn world() -> World {
    let list = ListId::random();
    let owner = Identity::generate().unwrap();
    let bob = Identity::generate().unwrap();
    let carol = Identity::generate().unwrap();
    let owner_ring = ListKeyring::new().unwrap();
    let created = announce_key(
        &owner,
        &list,
        owner_ring.current(),
        KeyChangeReason::ListCreated,
        &[owner.user_id()],
        &[],
    )
    .unwrap();
    World {
        list,
        owner,
        bob,
        carol,
        owner_ring,
        created,
    }
}

// ------------------------------------------------------ key announcements

#[test]
fn a_member_accepts_a_rotated_key_from_the_owner() {
    let mut w = world();
    let owner_id = w.owner.user_id();
    let rot = rotate_list_key(
        &w.owner,
        &mut w.owner_ring,
        &w.list,
        KeyChangeReason::MemberRemoved,
        &[*w.owner.public(), *w.bob.public()],
        &[],
    )
    .unwrap();
    assert_eq!(
        rot.announcement.announcement.reason,
        KeyChangeReason::MemberRemoved
    );
    assert!(
        !rot.announcement
            .announcement
            .recipients
            .contains(&w.carol.user_id()),
        "auditable removal"
    );

    let wrap = rot
        .member_wraps
        .iter()
        .find(|m| m.user_id == w.bob.user_id())
        .unwrap();
    let key = verify_member_wrap(&w.bob, &w.list, &rot.announcement, &wrap.wrapped, |s| {
        *s == owner_id
    })
    .unwrap();
    assert_eq!(key.epoch(), 1);
    assert_eq!(key.expose_bytes(), w.owner_ring.current().expose_bytes());
}

#[test]
fn a_relay_cannot_inject_a_key_of_its_choosing() {
    let mut w = world();
    let owner_id = w.owner.user_id();
    let rot = rotate_list_key(
        &w.owner,
        &mut w.owner_ring,
        &w.list,
        KeyChangeReason::Scheduled,
        &[*w.bob.public()],
        &[],
    )
    .unwrap();

    // 1. Swap in its own key under the genuine announcement.
    let relay_key = ListKey::generate(1).unwrap();
    let forged_wrap = wrap_list_key_for_member(&relay_key, &w.list, w.bob.public()).unwrap();
    assert_eq!(
        verify_member_wrap(&w.bob, &w.list, &rot.announcement, &forged_wrap, |s| *s
            == owner_id)
        .unwrap_err(),
        CryptoError::KeyCommitmentMismatch
    );

    // 2. Announce its own key, signed by its own identity.
    let relay = Identity::generate().unwrap();
    let fake = announce_key(
        &relay,
        &w.list,
        &relay_key,
        KeyChangeReason::Scheduled,
        &[w.bob.user_id()],
        &[],
    )
    .unwrap();
    assert_eq!(
        verify_member_wrap(&w.bob, &w.list, &fake, &forged_wrap, |s| *s == owner_id).unwrap_err(),
        CryptoError::UnauthorisedSigner
    );

    // 3. Edit the genuine announcement's commitment.
    let mut edited = rot.announcement.clone();
    edited.announcement.commitment = key_commitment(&w.list, &relay_key);
    assert_eq!(
        verify_member_wrap(&w.bob, &w.list, &edited, &forged_wrap, |s| *s == owner_id).unwrap_err(),
        CryptoError::BadSignature
    );

    // 4. Replay an announcement from another list.
    let other = ListId::random();
    assert!(verify_member_wrap(&w.bob, &other, &rot.announcement, &forged_wrap, |_| true).is_err());
}

#[test]
fn announcements_round_trip_and_reject_any_tampering() {
    let w = world();
    let bytes = w.created.to_bytes().unwrap();
    let parsed = SignedKeyAnnouncement::from_bytes(&bytes).unwrap();
    assert_eq!(parsed, w.created);
    assert_eq!(parsed.verify(), Ok(()));
    assert!(parsed.commits_to(&w.list, w.owner_ring.current()));
    for i in 0..bytes.len() {
        let mut t = bytes.clone();
        t[i] ^= 0x01;
        let ok = SignedKeyAnnouncement::from_bytes(&t)
            .and_then(|a| a.verify())
            .is_ok();
        assert!(!ok, "tampering byte {i} went unnoticed");
    }
    assert!(SignedKeyAnnouncement::from_bytes(&bytes[..bytes.len() - 1]).is_err());
}

#[test]
fn a_new_member_gets_the_history_and_checks_every_epoch() {
    let mut w = world();
    let rot = rotate_list_key(
        &w.owner,
        &mut w.owner_ring,
        &w.list,
        KeyChangeReason::LinkRevoked,
        &[*w.owner.public()],
        &[],
    )
    .unwrap();
    let announcements = [w.created.clone(), rot.announcement];
    let owner_id = w.owner.user_id();

    let dave = Identity::generate().unwrap();
    let wraps = wrap_history_for_member(&w.owner_ring, &w.list, dave.public()).unwrap();
    assert_eq!(
        wraps.iter().map(|m| m.epoch).collect::<Vec<_>>(),
        vec![0, 1]
    );
    let keys: Vec<ListKey> = wraps
        .iter()
        .map(|m| {
            let a = &announcements[m.epoch as usize];
            verify_member_wrap(&dave, &w.list, a, &m.wrapped, |s| *s == owner_id).unwrap()
        })
        .collect();
    let ring = ListKeyring::from_keys(keys).unwrap();
    let old = seal(
        w.owner_ring.get(0).unwrap(),
        &w.list,
        b"c",
        b"from before dave",
    )
    .unwrap();
    assert_eq!(
        ring.open(&w.list, b"c", &old).unwrap().as_slice(),
        b"from before dave"
    );

    let (link, secret) = (ShareLinkId::random(), ShareLinkSecret::generate().unwrap());
    let link_wraps = wrap_history_for_link(
        &w.owner_ring,
        &w.list,
        &link,
        &LinkKeys::derive(&secret, &link).public(),
    )
    .unwrap();
    assert_eq!(link_wraps.len(), 2);
    for lw in &link_wraps {
        let k = unwrap_list_key_from_link(&secret, &link, &w.list, lw.epoch, &lw.wrapped).unwrap();
        assert!(announcements[lw.epoch as usize].commits_to(&w.list, &k));
    }
}

// ------------------------------------------------------ signed op envelopes

#[test]
fn member_ops_are_attributed() {
    let w = world();
    let dir = Directory::with_members(&[&w.owner, &w.bob]);
    let blob = seal_member_op(&w.owner, &w.owner_ring, &w.list, b"task-1", b"set title").unwrap();
    let op = open_op(&w.owner_ring, &w.list, b"task-1", &blob, &dir).unwrap();
    assert_eq!(op.author, Author::Member(w.owner.user_id()));
    assert_eq!(op.payload.as_slice(), b"set title");
    assert_eq!(op.epoch, 0);
    assert_eq!(
        blob.len(),
        MIN_PADDED_LEN + SEALED_OVERHEAD,
        "the signature hides inside the padding"
    );

    // Wrong context, unknown signer, any tampered byte.
    assert_eq!(
        open_op(&w.owner_ring, &w.list, b"task-2", &blob, &dir).unwrap_err(),
        CryptoError::DecryptionFailed
    );
    let strangers = Directory::with_members(&[&w.bob]);
    assert_eq!(
        open_op(&w.owner_ring, &w.list, b"task-1", &blob, &strangers).unwrap_err(),
        CryptoError::UnknownSigner
    );
    for i in 0..blob.len() {
        let mut t = blob.clone();
        t[i] ^= 0x01;
        assert!(
            open_op(&w.owner_ring, &w.list, b"task-1", &t, &dir).is_err(),
            "byte {i}"
        );
    }
}

#[test]
fn opening_without_reverifying_still_checks_the_rest() {
    // For replaying a device's own sealed log: the signature was checked
    // when the entry arrived. Decryption, context and membership still are.
    let w = world();
    let dir = Directory::with_members(&[&w.owner, &w.bob]);
    let blob = seal_member_op(&w.owner, &w.owner_ring, &w.list, b"task-1", b"x").unwrap();
    let op = open_op_verified_before(&w.owner_ring, &w.list, b"task-1", &blob, &dir).unwrap();
    let checked = open_op(&w.owner_ring, &w.list, b"task-1", &blob, &dir).unwrap();
    assert_eq!(op.author, checked.author);
    assert_eq!(op.payload.as_slice(), checked.payload.as_slice());
    assert_eq!(
        open_op_verified_before(&w.owner_ring, &w.list, b"task-2", &blob, &dir).unwrap_err(),
        CryptoError::DecryptionFailed
    );
    let strangers = Directory::with_members(&[&w.bob]);
    assert_eq!(
        open_op_verified_before(&w.owner_ring, &w.list, b"task-1", &blob, &strangers).unwrap_err(),
        CryptoError::UnknownSigner
    );
}

#[test]
fn a_member_cannot_sign_as_another_member() {
    // Bob holds the list key, so he can seal anything. He writes an envelope
    // claiming to be the owner, built byte by byte from the documented format.
    let w = world();
    let dir = Directory::with_members(&[&w.owner, &w.bob]);
    let mut author = vec![0x01];
    author.extend_from_slice(w.owner.user_id().as_bytes());
    let payload = b"delete everything";
    // Bob can only sign with his own key: take a signature from an honest op
    // of his and splice in the owner's id.
    let honest = seal_member_op(&w.bob, &w.owner_ring, &w.list, b"task-1", payload).unwrap();
    let inner = w.owner_ring.open(&w.list, b"task-1", &honest).unwrap();
    let bob_sig = &inner[1 + 1 + 32..1 + 1 + 32 + 64];
    let mut forged = vec![ENVELOPE_V1];
    forged.extend_from_slice(&author);
    forged.extend_from_slice(bob_sig);
    forged.extend_from_slice(payload);
    let blob = w.owner_ring.seal(&w.list, b"task-1", &forged).unwrap();
    assert_eq!(
        open_op(&w.owner_ring, &w.list, b"task-1", &blob, &dir).unwrap_err(),
        CryptoError::BadSignature
    );
    // And the honest one verifies as Bob.
    assert_eq!(
        open_op(&w.owner_ring, &w.list, b"task-1", &honest, &dir)
            .unwrap()
            .author,
        Author::Member(w.bob.user_id())
    );
}

#[test]
fn guest_ops_are_attributed_to_their_link_and_rejected_after_revocation() {
    let w = world();
    let (link, secret) = (ShareLinkId::random(), ShareLinkSecret::generate().unwrap());
    let guest = GuestKey::generate().unwrap();
    let cert = LinkKeys::derive(&secret, &link).certify(&w.list, &guest);

    let mut dir = Directory::with_members(&[&w.owner]);
    dir.links
        .insert(link, LinkKeys::derive(&secret, &link).auth_public());

    let blob = seal_guest_op(&guest, &cert, &w.owner_ring, &w.list, b"t", b"tick milk").unwrap();
    let op = open_op(&w.owner_ring, &w.list, b"t", &blob, &dir).unwrap();
    assert_eq!(
        op.author,
        Author::Guest {
            link_id: link,
            guest_key: guest.public()
        }
    );

    // A certificate from another link doesn't verify against this one.
    let (other, other_secret) = (ShareLinkId::random(), ShareLinkSecret::generate().unwrap());
    let mut wrong = LinkKeys::derive(&other_secret, &other).certify(&w.list, &guest);
    wrong.link_id = link;
    let blob2 = seal_guest_op(&guest, &wrong, &w.owner_ring, &w.list, b"t", b"x").unwrap();
    assert_eq!(
        open_op(&w.owner_ring, &w.list, b"t", &blob2, &dir).unwrap_err(),
        CryptoError::BadSignature
    );

    // A certificate for another guest key is refused up front.
    let someone_else = GuestKey::generate().unwrap();
    assert!(seal_guest_op(&someone_else, &cert, &w.owner_ring, &w.list, b"t", b"x").is_err());

    // Revoked: the directory no longer lists the link.
    dir.links.remove(&link);
    assert_eq!(
        open_op(&w.owner_ring, &w.list, b"t", &blob, &dir).unwrap_err(),
        CryptoError::UnknownSigner
    );
}

// ------------------------------------------------------ link auth

#[test]
fn a_guest_proves_link_possession_without_revealing_the_secret() {
    let (link, secret) = (ShareLinkId::random(), ShareLinkSecret::generate().unwrap());
    // At link creation the member gives the server only the public half.
    let server_side = LinkKeys::derive(&secret, &link).auth_public();

    // The guest's browser parses the URL and answers the challenge.
    let url = share_url(
        "https://app.example.org",
        &link,
        &secret,
        &ListId::random(),
        &UserId([1; 32]),
    );
    let SharedLink {
        link: parsed_link,
        secret: parsed_secret,
        ..
    } = parse_share_url(&url).unwrap();
    let c = AuthChallenge::new("https://sync.example.org", AuthPurpose::LinkAccess, 5).unwrap();
    let sig = LinkKeys::derive(&parsed_secret, &parsed_link)
        .sign_auth(&c)
        .unwrap();
    assert_eq!(server_side.verify_auth(&c, &sig), Ok(()));

    // A different secret (or link id) gives a different key.
    let other = ShareLinkSecret::generate().unwrap();
    let sig2 = LinkKeys::derive(&other, &link).sign_auth(&c).unwrap();
    assert_eq!(
        server_side.verify_auth(&c, &sig2),
        Err(CryptoError::BadSignature)
    );
    assert_ne!(
        LinkKeys::derive(&secret, &ShareLinkId::random()).auth_public(),
        server_side
    );

    // Login and link-access signatures are not interchangeable.
    let login = AuthChallenge {
        purpose: AuthPurpose::Login,
        ..c
    };
    assert_eq!(
        server_side.verify_auth(&login, &sig),
        Err(CryptoError::BadSignature)
    );
}

#[test]
fn signature_domains_are_distinct() {
    let all = [
        DOMAIN_AUTH,
        DOMAIN_KEY_ANNOUNCEMENT,
        DOMAIN_KEY_GRANT,
        DOMAIN_OP,
        DOMAIN_GUEST_CERT,
        DOMAIN_OWNERS,
        DOMAIN_INVITE,
        DOMAIN_RECOVERY_PIN,
        DOMAIN_MOVED,
        DOMAIN_KEM_KEY,
        DOMAIN_SNAPSHOT,
    ];
    for (i, a) in all.iter().enumerate() {
        assert!(a.ends_with(b"\0"));
        for b in &all[i + 1..] {
            assert!(!a.starts_with(b) && !b.starts_with(a));
        }
    }
}

#[test]
fn bad_public_keys_are_rejected() {
    let good = *identity_public();
    assert_eq!(good.validate(), Ok(()));
    let low_order = PublicIdentity {
        agree: [0; 32],
        ..good
    };
    assert!(low_order.validate().is_err());
    let bad_sign = PublicIdentity {
        sign: [0; 32],
        ..good
    };
    assert!(bad_sign.validate().is_err());
    let link = LinkKeys::derive(
        &ShareLinkSecret::from_bytes([1; 32]),
        &ShareLinkId::random(),
    )
    .public();
    assert_eq!(link.validate(), Ok(()));
    assert!(
        LinkPublic {
            agree: [0; 32],
            ..link
        }
        .validate()
        .is_err()
    );
}

fn identity_public() -> &'static PublicIdentity {
    use std::sync::OnceLock;
    static ID: OnceLock<PublicIdentity> = OnceLock::new();
    ID.get_or_init(|| *Identity::generate().unwrap().public())
}

#[test]
fn key_grants_are_signed_by_their_issuer() {
    let w = world();
    let to = GrantTarget::Member(w.bob.user_id());
    let wraps = wrap_history_for_member(&w.owner_ring, &w.list, w.bob.public())
        .unwrap()
        .into_iter()
        .map(|m| (m.epoch, m.wrapped))
        .collect::<Vec<_>>();
    let sig = sign_key_grant(&w.owner, &w.list, &to, &wraps).unwrap();
    assert_eq!(
        verify_key_grant(w.owner.public(), &w.list, &to, &wraps, &sig),
        Ok(())
    );
    // Re-addressed, re-listed or re-signed grants don't verify.
    let other = GrantTarget::Member(w.carol.user_id());
    assert!(verify_key_grant(w.owner.public(), &w.list, &other, &wraps, &sig).is_err());
    assert!(verify_key_grant(w.owner.public(), &ListId::random(), &to, &wraps, &sig).is_err());
    assert!(verify_key_grant(w.bob.public(), &w.list, &to, &wraps, &sig).is_err());
    let mut fewer = wraps.clone();
    fewer.pop();
    assert!(verify_key_grant(w.owner.public(), &w.list, &to, &fewer, &sig).is_err());
}
