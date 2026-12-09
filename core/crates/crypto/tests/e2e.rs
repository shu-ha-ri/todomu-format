//! End-to-end behaviour of the public API.

use proptest::prelude::*;
use todomu_crypto::*;
use todomu_model::{ListId, ShareLinkId, UserId};

fn flip_every_byte(blob: &[u8], mut check: impl FnMut(&[u8]) -> bool) {
    for i in 0..blob.len() {
        for mask in [0x01u8, 0x80] {
            let mut t = blob.to_vec();
            t[i] ^= mask;
            assert!(
                check(&t),
                "tampering byte {i} (mask {mask:#04x}) was not detected"
            );
        }
    }
    // Truncation and extension are also rejected.
    assert!(check(&blob[..blob.len() - 1]));
    let mut longer = blob.to_vec();
    longer.push(0);
    assert!(check(&longer));
    assert!(check(&[]));
}

// ---------------------------------------------------------------- identity

#[test]
fn same_seed_same_identity() {
    let a = Identity::generate().unwrap();
    let b = Identity::from_seed(IdentitySeed::from_bytes(*a.seed().expose_bytes()));
    assert_eq!(a.public(), b.public());
    assert_eq!(a.user_id(), b.user_id());
    assert_ne!(a.user_id(), Identity::generate().unwrap().user_id());
}

#[test]
fn auth_challenge_round_trip_and_rejections() {
    let alice = Identity::generate().unwrap();
    let bob = Identity::generate().unwrap();
    let c = AuthChallenge::new("https://sync.example.org", AuthPurpose::Login, 1_000).unwrap();
    let sig = alice.sign_auth(&c).unwrap();
    assert_eq!(alice.public().verify_auth(&c, &sig), Ok(()));
    assert_eq!(
        bob.public().verify_auth(&c, &sig),
        Err(CryptoError::BadSignature)
    );

    // Every field is bound: origin, purpose, nonce, time.
    let variants = [
        AuthChallenge {
            origin: "https://evil.example".into(),
            ..c.clone()
        },
        AuthChallenge {
            purpose: AuthPurpose::RegisterIdentity,
            ..c.clone()
        },
        AuthChallenge {
            nonce: [0; 32],
            ..c.clone()
        },
        AuthChallenge {
            issued_at_ms: 1_001,
            ..c.clone()
        },
    ];
    for v in &variants {
        assert_eq!(
            alice.public().verify_auth(v, &sig),
            Err(CryptoError::BadSignature),
            "{v:?}"
        );
    }
    let mut bad = sig;
    bad[10] ^= 1;
    assert_eq!(
        alice.public().verify_auth(&c, &bad),
        Err(CryptoError::BadSignature)
    );
    let mut bogus = *alice.public();
    bogus.sign = [0xff; 32];
    assert_eq!(bogus.verify_auth(&c, &sig), Err(CryptoError::BadSignature));
    let long = AuthChallenge {
        origin: "x".repeat(70_000),
        ..c
    };
    assert!(alice.sign_auth(&long).is_err());
}

// ---------------------------------------------------------------- seal/open

#[test]
fn seal_open_round_trip() {
    let list = ListId::random();
    let ring = ListKeyring::new().unwrap();
    let blob = ring.seal(&list, b"task-1", b"buy milk").unwrap();
    assert_eq!(
        blob.len(),
        MIN_PADDED_LEN + SEALED_OVERHEAD,
        "short plaintexts all look alike"
    );
    assert_eq!(sealed_epoch(&blob), Ok(0));
    assert_eq!(
        ring.open(&list, b"task-1", &blob).unwrap().as_slice(),
        b"buy milk"
    );
    // Two seals of the same plaintext differ (random nonce).
    assert_ne!(blob, ring.seal(&list, b"task-1", b"buy milk").unwrap());
}

#[test]
fn seal_open_tamper_any_byte() {
    let list = ListId::random();
    let ring = ListKeyring::new().unwrap();
    let blob = ring.seal(&list, b"ctx", b"secret task title").unwrap();
    flip_every_byte(&blob, |t| ring.open(&list, b"ctx", t).is_err());
}

#[test]
fn seal_binds_list_context_and_epoch() {
    let list = ListId::random();
    let mut ring = ListKeyring::new().unwrap();
    let blob = ring.seal(&list, b"task-1", b"x").unwrap();
    assert_eq!(
        ring.open(&ListId::random(), b"task-1", &blob),
        Err(CryptoError::DecryptionFailed)
    );
    assert_eq!(
        ring.open(&list, b"task-2", &blob),
        Err(CryptoError::DecryptionFailed)
    );
    assert_eq!(
        ring.open(&list, b"", &blob),
        Err(CryptoError::DecryptionFailed)
    );

    // Relabel the blob's epoch to one we hold: still fails (epoch is in the AAD
    // and the key differs).
    ring.rotate().unwrap();
    let mut relabeled = blob.clone();
    relabeled[1..5].copy_from_slice(&1u32.to_be_bytes());
    assert_eq!(
        ring.open(&list, b"task-1", &relabeled),
        Err(CryptoError::DecryptionFailed)
    );

    // Same key bytes under a different epoch number: epoch is bound in the AAD.
    let k0 = ring.get(0).unwrap();
    let same_bytes_other_epoch = ListKeyring::from_key(ListKey::from_bytes(5, *k0.expose_bytes()));
    let mut relabeled5 = blob.clone();
    relabeled5[1..5].copy_from_slice(&5u32.to_be_bytes());
    assert_eq!(
        same_bytes_other_epoch.open(&list, b"task-1", &relabeled5),
        Err(CryptoError::DecryptionFailed)
    );

    // An epoch we don't hold.
    let mut unknown = blob.clone();
    unknown[1..5].copy_from_slice(&99u32.to_be_bytes());
    assert_eq!(
        ring.open(&list, b"task-1", &unknown),
        Err(CryptoError::UnknownEpoch(99))
    );

    // Unknown version.
    let mut v2 = blob;
    v2[0] = 0x02;
    assert_eq!(
        ring.open(&list, b"task-1", &v2),
        Err(CryptoError::UnsupportedVersion(0x02))
    );
}

#[test]
fn keyring_rotation_keeps_old_epochs() {
    let list = ListId::random();
    let mut ring = ListKeyring::new().unwrap();
    let old = ring.seal(&list, b"c", b"old").unwrap();
    let new_epoch = ring.rotate().unwrap().epoch();
    assert_eq!(new_epoch, 1);
    assert_eq!(ring.current().epoch(), 1);
    let new = ring.seal(&list, b"c", b"new").unwrap();
    assert_eq!(sealed_epoch(&new), Ok(1));
    assert_eq!(ring.open(&list, b"c", &old).unwrap().as_slice(), b"old");
    assert_eq!(ring.open(&list, b"c", &new).unwrap().as_slice(), b"new");
    assert_eq!(ring.epochs().collect::<Vec<_>>(), vec![0, 1]);
    assert_ne!(
        ring.get(0).unwrap().expose_bytes(),
        ring.get(1).unwrap().expose_bytes()
    );
}

#[test]
fn keyring_rejects_conflicting_epoch_and_exhaustion() {
    let mut ring = ListKeyring::new().unwrap();
    let k0 = ring.get(0).unwrap().clone();
    assert_eq!(ring.insert(k0), Ok(()));
    assert!(matches!(
        ring.insert(ListKey::from_bytes(0, [9; 32])),
        Err(CryptoError::Malformed(_))
    ));
    assert!(ListKeyring::from_keys([]).is_err());

    let mut maxed = ListKeyring::from_key(ListKey::generate(u32::MAX).unwrap());
    assert_eq!(maxed.rotate().unwrap_err(), CryptoError::EpochExhausted);
}

// ---------------------------------------------------------------- member wraps

#[test]
fn member_wrap_round_trip_and_tamper() {
    let list = ListId::random();
    let ring = ListKeyring::new().unwrap();
    let bob = Identity::generate().unwrap();
    let w = wrap_list_key_for_member(ring.current(), &list, bob.public()).unwrap();
    assert_eq!(w.len(), MEMBER_WRAP_V1_LEN);
    let k = unwrap_list_key_as_member(&bob, &list, 0, &w).unwrap();
    assert_eq!(k.expose_bytes(), ring.current().expose_bytes());
    assert_eq!(k.epoch(), 0);

    flip_every_byte(&w, |t| {
        unwrap_list_key_as_member(&bob, &list, 0, t).is_err()
    });

    // Wrong recipient, list, epoch.
    let eve = Identity::generate().unwrap();
    assert_eq!(
        unwrap_list_key_as_member(&eve, &list, 0, &w).unwrap_err(),
        CryptoError::DecryptionFailed
    );
    assert_eq!(
        unwrap_list_key_as_member(&bob, &ListId::random(), 0, &w).unwrap_err(),
        CryptoError::DecryptionFailed
    );
    assert_eq!(
        unwrap_list_key_as_member(&bob, &list, 1, &w).unwrap_err(),
        CryptoError::DecryptionFailed
    );
}

#[test]
fn member_wrap_unknown_versions() {
    let bob = Identity::generate().unwrap();
    let list = ListId::random();
    let key = ListKey::generate(0).unwrap();
    let v1 = wrap_list_key_for_member(&key, &list, bob.public()).unwrap();
    let v2 = wrap_list_key_for_member_hybrid(&key, &list, bob.public(), bob.kem_public()).unwrap();
    for wrap in [v1, v2] {
        for v in [0x00, 0x03, 0x7f, 0xff] {
            let mut w = wrap.clone();
            w[0] = v;
            assert_eq!(
                unwrap_list_key_as_member(&bob, &list, 0, &w).unwrap_err(),
                CryptoError::UnsupportedVersion(v)
            );
        }
    }
    assert!(matches!(
        unwrap_list_key_as_member(&bob, &list, 0, &[]),
        Err(CryptoError::Malformed(_))
    ));
}

#[test]
fn hybrid_member_wrap_round_trip_and_tamper() {
    let list = ListId::random();
    let ring = ListKeyring::new().unwrap();
    let bob = Identity::generate().unwrap();
    let w = wrap_list_key_for_member_hybrid(ring.current(), &list, bob.public(), bob.kem_public())
        .unwrap();
    assert_eq!(w.len(), MEMBER_WRAP_V2_LEN);
    assert_eq!(w[0], MEMBER_WRAP_V2);
    let k = unwrap_list_key_as_member(&bob, &list, 0, &w).unwrap();
    assert_eq!(k.expose_bytes(), ring.current().expose_bytes());

    // Every byte counts: the X25519 key, the ML-KEM ciphertext (implicit
    // rejection gives a wrong secret, so the AEAD fails), the nonce, the
    // wrapped key and the tag. A version byte of 0x01 makes it a v1 wrap
    // of the wrong length.
    flip_every_byte(&w, |t| {
        unwrap_list_key_as_member(&bob, &list, 0, t).is_err()
    });

    // Wrong recipient, list, epoch.
    let eve = Identity::generate().unwrap();
    for (who, l, e) in [
        (&eve, list, 0),
        (&bob, ListId::random(), 0),
        (&bob, list, 1),
    ] {
        assert_eq!(
            unwrap_list_key_as_member(who, &l, e, &w).unwrap_err(),
            CryptoError::DecryptionFailed
        );
    }
}

#[test]
fn hybrid_member_wrap_needs_both_halves() {
    // Wrapped to Bob's X25519 key but Eve's ML-KEM key: Bob can't open it
    // (his ML-KEM secret gives another secret), and neither can Eve (she
    // lacks Bob's X25519 secret). So one broken half isn't enough.
    let list = ListId::random();
    let key = ListKey::generate(0).unwrap();
    let bob = Identity::generate().unwrap();
    let eve = Identity::generate().unwrap();
    let w = wrap_list_key_for_member_hybrid(&key, &list, bob.public(), eve.kem_public()).unwrap();
    for who in [&bob, &eve] {
        assert_eq!(
            unwrap_list_key_as_member(who, &list, 0, &w).unwrap_err(),
            CryptoError::DecryptionFailed
        );
    }

    // Splicing: Bob's ML-KEM ciphertext from one wrap into another wrap of
    // the same key to him fails, since the KDF binds the whole transcript.
    let a = wrap_list_key_for_member_hybrid(&key, &list, bob.public(), bob.kem_public()).unwrap();
    let b = wrap_list_key_for_member_hybrid(&key, &list, bob.public(), bob.kem_public()).unwrap();
    let mut spliced = a.clone();
    spliced[33..33 + ML_KEM_768_CIPHERTEXT_LEN]
        .copy_from_slice(&b[33..33 + ML_KEM_768_CIPHERTEXT_LEN]);
    assert_eq!(
        unwrap_list_key_as_member(&bob, &list, 0, &spliced).unwrap_err(),
        CryptoError::DecryptionFailed
    );
    let mut spliced = a;
    spliced[1..33].copy_from_slice(&b[1..33]);
    assert_eq!(
        unwrap_list_key_as_member(&bob, &list, 0, &spliced).unwrap_err(),
        CryptoError::DecryptionFailed
    );
}

#[test]
fn kem_key_comes_from_the_seed() {
    let seed = IdentitySeed::generate().unwrap();
    let a = Identity::from_seed(seed.clone());
    let b = Identity::from_seed(seed);
    assert_eq!(a.kem_public(), b.kem_public());
    assert_eq!(
        a.kem_key_statement().to_bytes(),
        b.kem_key_statement().to_bytes()
    );
    assert_ne!(Identity::generate().unwrap().kem_public(), a.kem_public());
}

#[test]
fn signed_kem_key_checks() {
    let alice = Identity::generate().unwrap();
    let bytes = alice.kem_key_statement().to_bytes();
    let s = SignedKemKey::from_bytes(&bytes).unwrap();
    s.verify().unwrap();
    assert_eq!(s.user_id(), alice.user_id());
    assert_eq!(&s.kem, alice.kem_public());

    // Any changed byte: a bad signature, a bad key or a parse error.
    flip_every_byte(&bytes, |t| {
        SignedKemKey::from_bytes(t)
            .and_then(|s| s.verify())
            .is_err()
    });

    // Someone else's ML-KEM key under my name needs my signature.
    let eve = Identity::generate().unwrap();
    let mut forged = bytes.clone();
    forged[65..65 + ML_KEM_768_PUBLIC_LEN].copy_from_slice(eve.kem_public().as_bytes());
    assert_eq!(
        SignedKemKey::from_bytes(&forged).unwrap().verify(),
        Err(CryptoError::BadSignature)
    );

    // An encapsulation key with an unreduced coefficient fails FIPS 203's
    // check: 0xff 0xff 0xff decodes to 4095 > q.
    let mut bad = alice.kem_public().as_bytes().to_vec();
    bad[..3].copy_from_slice(&[0xff; 3]);
    assert!(KemPublicKey::from_bytes(&bad).is_err());
    assert!(KemPublicKey::from_bytes(&bad[..100]).is_err());

    let mut v2 = bytes;
    v2[0] = 0x02;
    assert_eq!(
        SignedKemKey::from_bytes(&v2).unwrap_err(),
        CryptoError::UnsupportedVersion(2)
    );
}

// ---------------------------------------------------------------- share links

#[test]
fn fragment_round_trip() {
    let s = ShareLinkSecret::generate().unwrap();
    let f = s.to_fragment();
    assert_eq!(f.len(), FRAGMENT_LEN);
    assert!(
        f.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    let back = ShareLinkSecret::from_fragment(&f).unwrap();
    assert_eq!(back.expose_bytes(), s.expose_bytes());
    let with_hash = format!("#{}", f.as_str());
    assert_eq!(
        ShareLinkSecret::from_fragment(&with_hash)
            .unwrap()
            .expose_bytes(),
        s.expose_bytes()
    );
}

#[test]
fn fragment_rejects_garbage() {
    let good = ShareLinkSecret::from_bytes([7; 32]).to_fragment();
    let padded = format!("{}=", good.as_str());
    let std_alphabet = good.replace('-', "+").replace('_', "/");
    let mut non_canonical = good.to_string();
    // Last char carries 4 data bits + 2 zero bits; setting a low bit is non-canonical.
    non_canonical.pop();
    non_canonical.push('B');
    let cases: Vec<&str> = vec![
        "",
        "#",
        "abc",
        &good[..42],
        &padded,
        "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        &non_canonical,
        "##AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ];
    for c in cases {
        assert_eq!(
            ShareLinkSecret::from_fragment(c).unwrap_err(),
            CryptoError::BadFragment,
            "{c:?}"
        );
    }
    if std_alphabet != *good {
        assert!(ShareLinkSecret::from_fragment(&std_alphabet).is_err());
    }
}

#[test]
fn share_url_round_trip_and_rejection() {
    let link = ShareLinkId::random();
    let secret = ShareLinkSecret::generate().unwrap();
    let list = ListId::random();
    let creator = UserId([9; 32]);
    let url = share_url("https://todomu.app/", &link, &secret, &list, &creator);
    assert!(url.starts_with("https://todomu.app/l/"));
    assert_eq!(url.matches('#').count(), 1);
    assert_eq!(url.split('#').nth(1).unwrap().len(), SHARE_FRAGMENT_LEN);
    let parsed = parse_share_url(&url).unwrap();
    assert_eq!(parsed.link, link);
    assert_eq!(parsed.secret.expose_bytes(), secret.expose_bytes());
    assert_eq!(parsed.list, list);
    assert_eq!(parsed.creator, creator);

    // Hyphenated id, query string and trailing slash are tolerated.
    let frag = url.split('#').nth(1).unwrap().to_string();
    let alt = format!("https://x.test/app/l/{link}/?utm=1#{frag}");
    assert_eq!(parse_share_url(&alt).unwrap().link, link);

    // No fragment, empty, short (a secret alone), or not base64url.
    let no_frag = url.split('#').next().unwrap().to_string();
    let secret_only = secret.to_fragment();
    for bad in [
        no_frag.clone(),
        format!("{no_frag}#"),
        format!("{no_frag}#nope"),
        format!("{no_frag}#{}", secret_only.as_str()),
        format!("{no_frag}#{}", "*".repeat(SHARE_FRAGMENT_LEN)),
    ] {
        assert_eq!(
            parse_share_url(&bad).unwrap_err(),
            CryptoError::BadFragment,
            "{bad}"
        );
    }

    // Bad paths.
    for bad in [
        format!("https://x.test/#{frag}"),
        format!("https://x.test/l/not-a-uuid#{frag}"),
        format!("https://x.test/l/{}/extra#{frag}", link.0.simple()),
    ] {
        assert!(
            matches!(parse_share_url(&bad), Err(CryptoError::Malformed(_))),
            "{bad}"
        );
    }
}

#[test]
fn link_wrap_round_trip_tamper_and_binding() {
    let list = ListId::random();
    let ring = ListKeyring::new().unwrap();
    let link = ShareLinkId::random();
    let secret = ShareLinkSecret::generate().unwrap();
    let w = wrap_list_key_for_link(&secret, &link, ring.current(), &list).unwrap();
    assert_eq!(w.len(), LINK_WRAP_V1_LEN);

    // A guest only has the URL.
    let shared = parse_share_url(&share_url(
        "https://todomu.app",
        &link,
        &secret,
        &list,
        &UserId([2; 32]),
    ))
    .unwrap();
    let (gid, gsecret) = (shared.link, shared.secret);
    let k = unwrap_list_key_from_link(&gsecret, &gid, &list, 0, &w).unwrap();
    assert_eq!(k.expose_bytes(), ring.current().expose_bytes());

    flip_every_byte(&w, |t| {
        unwrap_list_key_from_link(&secret, &link, &list, 0, t).is_err()
    });

    let other_secret = ShareLinkSecret::generate().unwrap();
    for res in [
        unwrap_list_key_from_link(&other_secret, &link, &list, 0, &w),
        unwrap_list_key_from_link(&secret, &ShareLinkId::random(), &list, 0, &w),
        unwrap_list_key_from_link(&secret, &link, &ListId::random(), 0, &w),
        unwrap_list_key_from_link(&secret, &link, &list, 1, &w),
    ] {
        assert_eq!(res.unwrap_err(), CryptoError::DecryptionFailed);
    }
    // A v1 wrap relabelled 0x02 has the wrong length for a hybrid one.
    let mut v2 = w.clone();
    v2[0] = 0x02;
    assert!(matches!(
        unwrap_list_key_from_link(&secret, &link, &list, 0, &v2),
        Err(CryptoError::Malformed(_))
    ));
    let mut v3 = w;
    v3[0] = 0x03;
    assert_eq!(
        unwrap_list_key_from_link(&secret, &link, &list, 0, &v3).unwrap_err(),
        CryptoError::UnsupportedVersion(0x03)
    );
}

#[test]
fn hybrid_link_wrap_round_trip_tamper_and_binding() {
    let list = ListId::random();
    let ring = ListKeyring::new().unwrap();
    let link = ShareLinkId::random();
    let secret = ShareLinkSecret::generate().unwrap();
    // Members know only the link's public keys.
    let public = LinkKeys::derive(&secret, &link).public();
    let kem = link_kem_public(&secret, &link);
    let w = wrap_list_key_for_link_hybrid(&public, &kem, &link, ring.current(), &list).unwrap();
    assert_eq!(w.len(), LINK_WRAP_V2_LEN);
    let k = unwrap_list_key_from_link(&secret, &link, &list, 0, &w).unwrap();
    assert_eq!(k.expose_bytes(), ring.current().expose_bytes());

    flip_every_byte(&w, |t| {
        unwrap_list_key_from_link(&secret, &link, &list, 0, t).is_err()
    });
    let other_secret = ShareLinkSecret::generate().unwrap();
    for res in [
        unwrap_list_key_from_link(&other_secret, &link, &list, 0, &w),
        unwrap_list_key_from_link(&secret, &ShareLinkId::random(), &list, 0, &w),
        unwrap_list_key_from_link(&secret, &link, &ListId::random(), 0, &w),
        unwrap_list_key_from_link(&secret, &link, &list, 1, &w),
    ] {
        assert_eq!(res.unwrap_err(), CryptoError::DecryptionFailed);
    }

    // A hybrid member wrap isn't a link wrap, even to the same keys: the
    // KDF labels differ.
    let bob = Identity::generate().unwrap();
    let mw = wrap_list_key_for_member_hybrid(ring.current(), &list, bob.public(), bob.kem_public())
        .unwrap();
    assert_eq!(
        unwrap_list_key_from_link(&secret, &link, &list, 0, &mw).unwrap_err(),
        CryptoError::DecryptionFailed
    );
}

// ---------------------------------------------------------------- revocation

struct Setup {
    list: ListId,
    owner: Identity,
    owner_ring: ListKeyring,
    bob: Identity,
    carol: Identity,
    kept_link: (ShareLinkId, ShareLinkSecret),
    revoked_link: (ShareLinkId, ShareLinkSecret),
    /// What each party got for epoch 0.
    bob_ring: ListKeyring,
    carol_ring: ListKeyring,
    kept_guest_ring: ListKeyring,
    revoked_guest_ring: ListKeyring,
    old_blob: Vec<u8>,
}

fn setup() -> Setup {
    let list = ListId::random();
    let owner = Identity::generate().unwrap();
    let owner_ring = ListKeyring::new().unwrap();
    let bob = Identity::generate().unwrap();
    let carol = Identity::generate().unwrap();
    let kept_link = (ShareLinkId::random(), ShareLinkSecret::generate().unwrap());
    let revoked_link = (ShareLinkId::random(), ShareLinkSecret::generate().unwrap());

    let k0 = owner_ring.current();
    let member = |who: &Identity| {
        let w = wrap_list_key_for_member(k0, &list, who.public()).unwrap();
        ListKeyring::from_key(unwrap_list_key_as_member(who, &list, 0, &w).unwrap())
    };
    let guest = |(id, s): &(ShareLinkId, ShareLinkSecret)| {
        let w = wrap_list_key_for_link(s, id, k0, &list).unwrap();
        ListKeyring::from_key(unwrap_list_key_from_link(s, id, &list, 0, &w).unwrap())
    };
    let bob_ring = member(&bob);
    let carol_ring = member(&carol);
    let kept_guest_ring = guest(&kept_link);
    let revoked_guest_ring = guest(&revoked_link);
    let old_blob = owner_ring.seal(&list, b"t1", b"before rotation").unwrap();
    Setup {
        list,
        owner,
        owner_ring,
        bob,
        carol,
        kept_link,
        revoked_link,
        bob_ring,
        carol_ring,
        kept_guest_ring,
        revoked_guest_ring,
        old_blob,
    }
}

#[test]
fn removed_member_and_revoked_link_lose_access_to_new_epoch() {
    let mut s = setup();
    // Everyone can read epoch 0.
    for ring in [
        &s.bob_ring,
        &s.carol_ring,
        &s.kept_guest_ring,
        &s.revoked_guest_ring,
    ] {
        assert_eq!(
            ring.open(&s.list, b"t1", &s.old_blob).unwrap().as_slice(),
            b"before rotation"
        );
    }

    // Owner removes Carol and revokes one link.
    let rot = rotate_list_key(
        &s.owner,
        &mut s.owner_ring,
        &s.list,
        KeyChangeReason::MemberRemoved,
        &[*s.owner.public(), *s.bob.public()],
        &[(
            s.kept_link.0,
            LinkKeys::derive(&s.kept_link.1, &s.kept_link.0).public(),
        )],
    )
    .unwrap();
    assert_eq!(rot.epoch, 1);
    assert_eq!(s.owner_ring.current().epoch(), 1);
    assert_eq!(rot.member_wraps.len(), 2);
    assert_eq!(rot.link_wraps.len(), 1);
    assert!(
        rot.member_wraps
            .iter()
            .all(|w| w.user_id != s.carol.user_id())
    );
    assert!(rot.link_wraps.iter().all(|w| w.link_id != s.revoked_link.0));

    let new_blob = s
        .owner_ring
        .seal(&s.list, b"t2", b"after rotation")
        .unwrap();
    assert_eq!(sealed_epoch(&new_blob), Ok(1));

    // Bob (remaining) unwraps epoch 1 and reads both.
    let bob_wrap = rot
        .member_wraps
        .iter()
        .find(|w| w.user_id == s.bob.user_id())
        .unwrap();
    s.bob_ring
        .insert(unwrap_list_key_as_member(&s.bob, &s.list, 1, &bob_wrap.wrapped).unwrap())
        .unwrap();
    assert_eq!(
        s.bob_ring
            .open(&s.list, b"t2", &new_blob)
            .unwrap()
            .as_slice(),
        b"after rotation"
    );
    assert_eq!(
        s.bob_ring
            .open(&s.list, b"t1", &s.old_blob)
            .unwrap()
            .as_slice(),
        b"before rotation"
    );

    // Owner's own other device.
    let own = rot
        .member_wraps
        .iter()
        .find(|w| w.user_id == s.owner.user_id())
        .unwrap();
    let own_k1 = unwrap_list_key_as_member(&s.owner, &s.list, 1, &own.wrapped).unwrap();
    assert_eq!(own_k1.expose_bytes(), s.owner_ring.current().expose_bytes());

    // Kept guest link unwraps epoch 1.
    let lw = &rot.link_wraps[0];
    s.kept_guest_ring
        .insert(
            unwrap_list_key_from_link(&s.kept_link.1, &s.kept_link.0, &s.list, 1, &lw.wrapped)
                .unwrap(),
        )
        .unwrap();
    assert_eq!(
        s.kept_guest_ring
            .open(&s.list, b"t2", &new_blob)
            .unwrap()
            .as_slice(),
        b"after rotation"
    );

    // Carol still reads the old epoch, but no wrap addressed to her exists and
    // none of the new wraps opens for her.
    assert_eq!(
        s.carol_ring
            .open(&s.list, b"t1", &s.old_blob)
            .unwrap()
            .as_slice(),
        b"before rotation"
    );
    for w in &rot.member_wraps {
        assert!(unwrap_list_key_as_member(&s.carol, &s.list, 1, &w.wrapped).is_err());
    }
    assert_eq!(
        s.carol_ring.open(&s.list, b"t2", &new_blob).unwrap_err(),
        CryptoError::UnknownEpoch(1)
    );

    // Revoked link: same story.
    assert_eq!(
        s.revoked_guest_ring
            .open(&s.list, b"t1", &s.old_blob)
            .unwrap()
            .as_slice(),
        b"before rotation"
    );
    for w in &rot.link_wraps {
        assert!(
            unwrap_list_key_from_link(&s.revoked_link.1, &s.revoked_link.0, &s.list, 1, &w.wrapped)
                .is_err()
        );
        // Even if the server re-labels the kept link's wrap as the revoked link's.
        assert!(
            unwrap_list_key_from_link(&s.revoked_link.1, &s.kept_link.0, &s.list, 1, &w.wrapped)
                .is_err()
        );
    }
    assert_eq!(
        s.revoked_guest_ring
            .open(&s.list, b"t2", &new_blob)
            .unwrap_err(),
        CryptoError::UnknownEpoch(1)
    );

    // And a guessed key for epoch 1 (Carol's old key relabelled) doesn't help.
    let forged = ListKeyring::from_key(ListKey::from_bytes(
        1,
        *s.carol_ring.get(0).unwrap().expose_bytes(),
    ));
    assert_eq!(
        forged.open(&s.list, b"t2", &new_blob).unwrap_err(),
        CryptoError::DecryptionFailed
    );
}

#[test]
fn failed_rotation_leaves_keyring_untouched() {
    let mut s = setup();
    let mut bad = *s.bob.public();
    bad.agree = [0; 32]; // low-order
    assert!(
        rotate_list_key(
            &s.owner,
            &mut s.owner_ring,
            &s.list,
            KeyChangeReason::MemberRemoved,
            &[bad],
            &[]
        )
        .is_err()
    );
    assert_eq!(s.owner_ring.current().epoch(), 0);
}

// ---------------------------------------------------------------- properties

proptest! {
    #[test]
    fn prop_seal_open_round_trip(
        plaintext in proptest::collection::vec(any::<u8>(), 0..2048),
        context in proptest::collection::vec(any::<u8>(), 0..128),
        other_context in proptest::collection::vec(any::<u8>(), 0..128),
        list_bytes in any::<[u8; 16]>(),
        epoch in 0u32..u32::MAX,
    ) {
        let list = ListId::from_random_bytes(list_bytes);
        let key = ListKey::generate(epoch).unwrap();
        let ring = ListKeyring::from_key(key.clone());
        let blob = seal(&key, &list, &context, &plaintext).unwrap();
        prop_assert_eq!(blob.len(), padded_len(plaintext.len() + 1).unwrap() + SEALED_OVERHEAD);
        prop_assert_eq!(sealed_epoch(&blob), Ok(epoch));
        let opened = open(&ring, &list, &context, &blob).unwrap();
        prop_assert_eq!(opened.as_slice(), &plaintext[..]);
        if other_context != context {
            prop_assert_eq!(
                open(&ring, &list, &other_context, &blob).unwrap_err(),
                CryptoError::DecryptionFailed
            );
        }
    }

    #[test]
    fn prop_open_never_panics_on_garbage(
        blob in proptest::collection::vec(any::<u8>(), 0..200),
        context in proptest::collection::vec(any::<u8>(), 0..16),
    ) {
        let ring = ListKeyring::new().unwrap();
        let id = Identity::generate().unwrap();
        let list = ListId::from_random_bytes([1; 16]);
        let link = ShareLinkId::from_random_bytes([2; 16]);
        let secret = ShareLinkSecret::from_bytes([3; 32]);
        prop_assert!(open(&ring, &list, &context, &blob).is_err());
        prop_assert!(unwrap_list_key_as_member(&id, &list, 0, &blob).is_err());
        prop_assert!(unwrap_list_key_from_link(&secret, &link, &list, 0, &blob).is_err());
        let s = String::from_utf8_lossy(&blob);
        let _ = ShareLinkSecret::from_fragment(&s);
        let _ = parse_share_url(&s);
    }
}
