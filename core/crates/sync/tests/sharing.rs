//! Members, guests and the server, end to end through encrypted logs: who
//! can read and change what, and the attacks the design must stop.

mod common;

use common::*;
use todomu_crypto as crypto;
use todomu_crypto::{CryptoError, Identity, KeyChangeReason, ListKeyring};
use todomu_model::*;
use todomu_sync::*;

const BASE: &str = "https://app.example.org";

/// Alice creates "Home" with one task and invites Bob as an editor.
fn household(net: &mut Net) -> (Dev, Dev, ListId) {
    let mut alice = device(1);
    let mut bob = device(2);
    let list = alice.create_list("Home").unwrap();
    alice.add_task(list, None, "Buy milk").unwrap();
    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.sync(&mut alice);
    // Out of band (QR code / link): the list id and who created it.
    bob.join_list(list, alice.user_id().unwrap());
    net.settle(&mut [&mut alice, &mut bob]);
    (alice, bob, list)
}

/// Everything `who` can unwrap from the log, as an attacker would.
fn keys_from_log(net: &Net, list: ListId, who: &Identity) -> ListKeyring {
    let mut keys = Vec::new();
    for r in net.relay.log(list) {
        match &r.entry {
            LogEntry::KeyEpoch {
                announcement,
                member_wraps,
                ..
            } => {
                let a = crypto::SignedKeyAnnouncement::from_bytes(announcement).unwrap();
                for (u, w) in member_wraps {
                    if *u == who.user_id() {
                        keys.push(
                            crypto::unwrap_list_key_as_member(who, &list, a.announcement.epoch, w)
                                .unwrap(),
                        );
                    }
                }
            }
            LogEntry::KeyGrant {
                to: Grantee::Member(u),
                wraps,
                ..
            } if *u == who.user_id() => {
                for (epoch, w) in wraps {
                    keys.push(crypto::unwrap_list_key_as_member(who, &list, *epoch, w).unwrap());
                }
            }
            _ => {}
        }
    }
    let mut ring = ListKeyring::from_key(keys.remove(0));
    for k in keys {
        let _ = ring.insert(k);
    }
    ring
}

/// Uploads a hand-made op signed by `who`, bypassing every local check.
fn forge(net: &mut Net, list: ListId, who: &Identity, kind: OpKind) {
    let ring = keys_from_log(net, list, who);
    let hlc = Hlc {
        wall_ms: NOW_MS + 99_999,
        counter: 0,
        device: DeviceId::from_random_bytes([66; 16]),
    };
    let op = Op { hlc, list, kind };
    let blob = crypto::seal_member_op(who, &ring, &list, OP_CONTEXT, &op.encode()).unwrap();
    net.relay.append(list, &[LogEntry::Op(blob)], NOW_MS);
}

#[test]
fn an_invited_member_reads_the_history_and_edits() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    assert_eq!(titles(&bob), vec!["Buy milk"]);
    bob.add_task(list, None, "Bread").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(titles(&alice), vec!["Bread", "Buy milk"]);
    assert_eq!(alice.confirmed(list), bob.confirmed(list));
    assert!(alice.rejections(list).is_empty() && bob.rejections(list).is_empty());
}

#[test]
fn the_server_never_sees_content() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    alice
        .add_task(list, None, "Surprise party for Bob")
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    let dump = format!("{:?}", net.relay.log(list));
    for needle in ["Surprise", "Buy milk", "Home"] {
        let hex: String = needle
            .bytes()
            .map(|b| format!("{b}"))
            .collect::<Vec<_>>()
            .join(", ");
        assert!(!dump.contains(&hex), "{needle:?} visible to the server");
    }
    // Task contents of any (normal) length look identical on the wire.
    alice.add_task(list, None, "x").unwrap();
    alice
        .add_task(
            list,
            None,
            "A much longer title, with notes-like detail about the party plans",
        )
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    let log = net.relay.log(list);
    let sizes: Vec<usize> = log[log.len() - 2..]
        .iter()
        .map(|r| match &r.entry {
            LogEntry::Op(b) => b.len(),
            other => panic!("expected ops, got {other:?}"),
        })
        .collect();
    assert_eq!(sizes[0], sizes[1], "title length leaks: {sizes:?}");
}

#[test]
fn an_editor_cannot_manage_members_even_by_forging() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    let mallory = identity(9);
    assert_eq!(
        bob.add_member(list, *mallory.public(), Role::Owner),
        Err(CommandError::NotAllowed)
    );

    // Bob bypasses his app and uploads a validly signed op anyway.
    let keys = MemberKeys {
        sign: mallory.public().sign,
        agree: mallory.public().agree,
    };
    let m = Member {
        user: mallory.user_id(),
        keys,
        role: Role::Owner,
        display_name: None,
    };
    forge(
        &mut net,
        list,
        &identity(2),
        OpKind::UpdateList {
            fields: vec![ListField::Member {
                user: mallory.user_id(),
                member: Some(m),
            }],
        },
    );
    net.settle(&mut [&mut alice, &mut bob]);
    assert!(
        alice
            .rejections(list)
            .iter()
            .any(|r| r.reason == RejectReason::NotPermitted)
    );
    assert_eq!(alice.snapshot().list(list).unwrap().members.len(), 2);
    assert_eq!(
        alice.confirmed(list),
        bob.confirmed(list),
        "everyone rejects it the same way"
    );
}

#[test]
fn a_member_cannot_impersonate_another() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    // Bob seals an op claiming a *different* author by signing with a key
    // he controls: only the claimed member's key verifies.
    let mallory = identity(9);
    let ring = keys_from_log(&net, list, &identity(2));
    let hlc = Hlc {
        wall_ms: NOW_MS + 5,
        counter: 0,
        device: DeviceId::from_random_bytes([5; 16]),
    };
    let op = Op {
        hlc,
        list,
        kind: OpKind::UpdateList {
            fields: vec![ListField::Name("Mallory's".into())],
        },
    };
    let blob = crypto::seal_member_op(&mallory, &ring, &list, OP_CONTEXT, &op.encode()).unwrap();
    net.relay.append(list, &[LogEntry::Op(blob)], NOW_MS);
    net.settle(&mut [&mut alice, &mut bob]);
    assert!(
        alice
            .rejections(list)
            .iter()
            .any(|r| r.reason == RejectReason::BadEnvelope(CryptoError::UnknownSigner))
    );
    assert_eq!(alice.snapshot().list(list).unwrap().name, "Home");
}

#[test]
fn a_removed_member_cannot_read_or_write_afterwards() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    alice.remove_member(list, bob.user_id().unwrap()).unwrap();
    net.settle(&mut [&mut alice]);
    // Bob, offline, doesn't know yet and keeps editing.
    bob.add_task(list, None, "Bob's offline edit").unwrap();
    alice.add_task(list, None, "After Bob left").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);

    assert_eq!(
        alice.snapshot().list(list).unwrap().key_epoch,
        1,
        "the key rotated"
    );
    assert_eq!(alice.key_epochs(list), vec![0, 1]);
    assert_eq!(
        bob.key_epochs(list),
        vec![0],
        "Bob got nothing for the new epoch"
    );
    assert!(!titles(&bob).contains(&"After Bob left".to_string()));
    assert!(!titles(&alice).contains(&"Bob's offline edit".to_string()));
    // Sealed under the old key after the rotation: refused, and Bob can't
    // re-seal it because he has no current key.
    assert!(
        alice
            .rejections(list)
            .iter()
            .any(|r| matches!(r.reason, RejectReason::StaleEpoch { .. }))
    );
    assert!(
        bob.pending_ops(list).is_empty(),
        "Bob's refused edit no longer shows as his"
    );
}

#[test]
fn the_server_cannot_inject_a_key() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    // The relay signs its own epoch-1 announcement and wraps its key to both.
    let relay = identity(77);
    let key = crypto::ListKey::generate(1).unwrap();
    let ann = crypto::announce_key(
        &relay,
        &list,
        &key,
        KeyChangeReason::Scheduled,
        &[alice.user_id().unwrap(), bob.user_id().unwrap()],
        &[],
    )
    .unwrap();
    let wrap = |d: &Dev| {
        crypto::wrap_list_key_for_member(&key, &list, &d.public_identity().unwrap()).unwrap()
    };
    net.relay.append(
        list,
        &[LogEntry::KeyEpoch {
            announcement: ann.to_bytes().unwrap(),
            member_wraps: vec![
                (alice.user_id().unwrap(), wrap(&alice)),
                (bob.user_id().unwrap(), wrap(&bob)),
            ],
            link_wraps: vec![],
        }],
        NOW_MS,
    );
    // A grant claiming to deliver it, signed by the relay's own identity,
    // is refused too.
    let to = Grantee::Member(bob.user_id().unwrap());
    let wraps = vec![(1, wrap(&bob))];
    let signature = crypto::sign_key_grant(&relay, &list, &to, &wraps).unwrap();
    net.relay.append(
        list,
        &[LogEntry::KeyGrant {
            to,
            wraps,
            signer: *relay.public(),
            signature,
        }],
        NOW_MS,
    );
    alice.add_task(list, None, "Still private").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);

    assert!(
        alice
            .rejections(list)
            .iter()
            .any(|r| r.reason == RejectReason::UnauthorisedAnnouncement)
    );
    assert_eq!(
        alice.key_epochs(list),
        vec![0],
        "the injected key is never used"
    );
    assert!(titles(&bob).contains(&"Still private".to_string()));
}

#[test]
fn the_server_cannot_substitute_a_list_for_an_invitee() {
    let mut net = Net::default();
    let mut mallory = device(9);
    let fake = mallory.create_list("Looks legit").unwrap();
    mallory
        .add_member(fake, identity(2).public().to_owned(), Role::Editor)
        .unwrap();
    net.settle(&mut [&mut mallory]);
    // Bob was invited by Alice, but the server serves Mallory's log under
    // that id.
    let mut bob = device(2);
    bob.join_list(fake, identity(1).user_id());
    net.settle(&mut [&mut bob]);
    assert!(bob.snapshot().lists.is_empty());
    assert!(
        bob.rejections(fake)
            .iter()
            .any(|r| r.reason == RejectReason::BadGenesis)
    );
}

#[test]
fn tampered_entries_are_dropped_and_everything_else_survives() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    alice.add_task(list, None, "Eggs").unwrap();
    net.sync(&mut alice);
    let mut log: Vec<LogEntry> = net
        .relay
        .log(list)
        .iter()
        .map(|r| r.entry.clone())
        .collect();
    if let Some(LogEntry::Op(b)) = log.last_mut() {
        b[100] ^= 1;
    }
    net.relay = MemoryRelay::new();
    net.relay.append(list, &log, NOW_MS);
    let mut carol = device_of(1, 7); // a fresh device reading the tampered log
    carol.join_list(list, alice.user_id().unwrap());
    net.settle(&mut [&mut carol, &mut bob]);
    assert!(
        carol
            .rejections(list)
            .iter()
            .any(|r| matches!(r.reason, RejectReason::BadEnvelope(_)))
    );
    assert_eq!(titles(&carol), vec!["Buy milk"]);
}

#[test]
fn guests_join_by_link_edit_tasks_and_lose_access_on_revocation() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    let (link, url) = alice
        .create_share_link(list, Some("Trip with Anna".into()), BASE)
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);

    // The guest opens the URL; the server routes the link id to the list.
    assert_eq!(net.relay.lists_for_link(link), vec![list]);
    let mut anna =
        Workspace::new_guest(DeviceId::from_random_bytes([50; 16]), test_env(50), &url).unwrap();
    net.settle(&mut [&mut anna, &mut alice, &mut bob]);
    assert_eq!(titles(&anna), vec!["Buy milk"]);

    // Guests can tick off and add tasks, not manage the list.
    let milk = anna.snapshot().tasks[0].id;
    anna.complete(
        milk,
        chrono::NaiveDate::from_ymd_opt(2026, 11, 4)
            .unwrap()
            .and_hms_opt(12, 0, 0)
            .unwrap()
            .and_utc(),
        Tz::UTC,
    )
    .unwrap();
    anna.add_task(list, None, "Sunscreen").unwrap();
    assert_eq!(
        anna.rename_list(list, "Anna's"),
        Err(CommandError::NotAllowed)
    );
    net.settle(&mut [&mut anna, &mut alice, &mut bob]);
    assert_eq!(alice.confirmed(list), anna.confirmed(list));
    assert!(titles(&alice).contains(&"Sunscreen".to_string()));

    // Revoked: the key rotates; the guest's later edits are refused and
    // new tasks are unreadable to them.
    alice.revoke_share_link(list, link).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    anna.add_task(list, None, "Too late").unwrap();
    alice.add_task(list, None, "Members only").unwrap();
    net.settle(&mut [&mut anna, &mut alice, &mut bob]);
    assert!(!titles(&alice).contains(&"Too late".to_string()));
    assert!(!titles(&anna).contains(&"Members only".to_string()));
    assert_eq!(anna.key_epochs(list), vec![0]);
    assert_eq!(alice.confirmed(list), bob.confirmed(list));
}

#[test]
fn links_die_with_their_creators_membership() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    // Bob becomes an owner and makes a link; Alice makes one too.
    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Owner)
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    let (bobs_link, bobs_url) = bob.create_share_link(list, None, BASE).unwrap();
    let (alices_link, _) = alice.create_share_link(list, None, BASE).unwrap();
    net.sync(&mut bob);
    // Alice removes Bob without having seen his link: her op can't revoke it.
    alice.remove_member(list, bob.user_id().unwrap()).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    alice.add_task(list, None, "After Bob left").unwrap();
    net.settle(&mut [&mut alice]);

    let l = alice.snapshot().list(list).cloned().unwrap();
    let live = |id| l.share_links.iter().any(|s| s.id == id && !s.revoked);
    assert!(!live(bobs_link), "a removed member's links stop working");
    assert!(live(alices_link), "other links keep working");
    // Bob, posing as a guest on his own link, gets nothing new.
    let mut bob_guest = Workspace::new_guest(
        DeviceId::from_random_bytes([61; 16]),
        test_env(61),
        &bobs_url,
    )
    .unwrap();
    net.settle(&mut [&mut bob_guest, &mut alice]);
    assert!(!titles(&bob_guest).contains(&"After Bob left".to_string()));
}

#[test]
fn lists_never_hold_link_secrets() {
    // Guests read the list, so a stored secret would let a revoked guest
    // switch to another live link. Only public keys are stored.
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    let (l1, url1) = alice
        .create_share_link(list, Some("Anna".into()), BASE)
        .unwrap();
    let (_l2, url2) = alice
        .create_share_link(list, Some("Other".into()), BASE)
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    let mut anna =
        Workspace::new_guest(DeviceId::from_random_bytes([50; 16]), test_env(50), &url1).unwrap();
    net.settle(&mut [&mut anna, &mut alice, &mut bob]);
    let secret2 = crypto::parse_share_url(&url2).unwrap().secret;
    let dump = format!("{:?}", anna.snapshot());
    let hex: String = secret2
        .expose_bytes()
        .iter()
        .map(|b| format!("{b}"))
        .collect::<Vec<_>>()
        .join(", ");
    assert!(
        !dump.contains(&hex),
        "another link's secret is visible to a guest"
    );

    alice.revoke_share_link(list, l1).unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut anna]);
    alice.add_task(list, None, "Members only").unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut anna]);
    assert_eq!(anna.key_epochs(list), vec![0]);
    assert!(!titles(&anna).contains(&"Members only".to_string()));
}

#[test]
fn offline_edits_made_before_a_rotation_are_resealed_not_leaked() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    let mut carol = device(3);
    alice
        .add_member(list, carol.public_identity().unwrap(), Role::Owner)
        .unwrap();
    net.sync(&mut alice);
    carol.join_list(list, alice.user_id().unwrap());
    net.settle(&mut [&mut alice, &mut bob, &mut carol]);

    alice.remove_member(list, bob.user_id().unwrap()).unwrap();
    net.settle(&mut [&mut alice]); // epoch 1 is in the log
    // Carol, offline, still seals under epoch 0.
    carol.add_task(list, None, "Carol's offline edit").unwrap();
    net.settle(&mut [&mut carol, &mut alice]);
    net.settle(&mut [&mut bob]);

    assert!(
        alice
            .rejections(list)
            .iter()
            .any(|r| matches!(r.reason, RejectReason::StaleEpoch { .. }))
    );
    assert!(
        titles(&alice).contains(&"Carol's offline edit".to_string()),
        "resealed and accepted"
    );
    assert!(carol.pending_ops(list).is_empty());
    assert!(
        !titles(&bob).contains(&"Carol's offline edit".to_string()),
        "never readable by Bob"
    );
}

#[test]
fn membership_follows_log_order_not_timestamps() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    let mut carol = device(3);
    alice
        .add_member(list, carol.public_identity().unwrap(), Role::Owner)
        .unwrap();
    net.sync(&mut alice);
    carol.join_list(list, alice.user_id().unwrap());
    net.settle(&mut [&mut alice, &mut bob, &mut carol]);
    // Carol's clock runs 20 hours fast (within the bound) when she
    // re-asserts her ownership; Alice then removes her.
    carol.env_mut().now_ms += 20 * 3_600_000;
    let me = carol.public_identity().unwrap();
    carol.add_member(list, me, Role::Owner).unwrap();
    net.settle(&mut [&mut carol, &mut alice]);
    alice.remove_member(list, carol.user_id().unwrap()).unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut carol]);
    let members: Vec<UserId> = alice
        .admin(list)
        .unwrap()
        .members()
        .map(|m| m.user)
        .collect();
    assert!(
        !members.contains(&carol.user_id().unwrap()),
        "the later log entry wins"
    );
    assert!(
        !carol
            .key_epochs(list)
            .contains(alice.key_epochs(list).last().unwrap())
    );
}

#[test]
fn bad_member_keys_are_refused() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    let bad = todomu_crypto::PublicIdentity {
        sign: identity(8).public().sign,
        agree: [0; 32],
    };
    assert_eq!(
        alice.add_member(list, bad, Role::Editor),
        Err(CommandError::NotAllowed)
    );
    // Forged anyway: refused in the log, and rotation still works.
    let keys = MemberKeys {
        sign: bad.sign,
        agree: bad.agree,
    };
    let m = Member {
        user: bad.user_id(),
        keys,
        role: Role::Editor,
        display_name: None,
    };
    forge(
        &mut net,
        list,
        &identity(1),
        OpKind::UpdateList {
            fields: vec![ListField::Member {
                user: bad.user_id(),
                member: Some(m),
            }],
        },
    );
    net.settle(&mut [&mut alice, &mut bob]);
    assert!(
        alice
            .rejections(list)
            .iter()
            .any(|r| r.reason == RejectReason::NotPermitted)
    );
    alice.remove_member(list, bob.user_id().unwrap()).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(alice.key_epochs(list), vec![0, 1]);
}

#[test]
fn an_owner_can_leave_only_once_another_owner_has_the_keys() {
    let mut net = Net::default();
    let mut alice = device(1);
    let list = alice.create_list("Solo").unwrap();
    alice.add_task(list, None, "x").unwrap();
    net.sync(&mut alice);
    let mut carol = device(3);
    alice
        .add_member(list, carol.public_identity().unwrap(), Role::Owner)
        .unwrap();
    let me = alice.user_id().unwrap();
    assert_eq!(
        alice.remove_member(list, me),
        Err(CommandError::NotAllowed),
        "Carol has no keys yet"
    );
    carol.join_list(list, me);
    net.settle(&mut [&mut alice, &mut carol]);
    assert!(carol.fully_readable(list));
    alice.remove_member(list, me).unwrap();
    net.settle(&mut [&mut alice, &mut carol]);
    carol.add_task(list, None, "after Alice left").unwrap();
    net.settle(&mut [&mut alice, &mut carol]);
    assert_eq!(
        carol.key_epochs(list),
        vec![0, 1],
        "Carol rotated Alice out"
    );
    assert!(!titles(&alice).contains(&"after Alice left".to_string()));
}

#[test]
fn editors_can_leave() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    bob.remove_member(list, bob.user_id().unwrap()).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(alice.admin(list).unwrap().members().count(), 1);
    assert_eq!(alice.key_epochs(list), vec![0, 1]);
}

#[test]
fn concurrent_rotations_settle_on_one_key() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    let mut carol = device(3);
    alice
        .add_member(list, carol.public_identity().unwrap(), Role::Owner)
        .unwrap();
    net.sync(&mut alice);
    carol.join_list(list, alice.user_id().unwrap());
    net.settle(&mut [&mut alice, &mut bob, &mut carol]);

    // Both owners remove Bob at the same time, offline.
    alice.remove_member(list, bob.user_id().unwrap()).unwrap();
    carol.remove_member(list, bob.user_id().unwrap()).unwrap();
    net.settle(&mut [&mut alice, &mut carol, &mut bob]);

    assert_eq!(alice.confirmed(list), carol.confirmed(list));
    assert_eq!(alice.key_epochs(list), carol.key_epochs(list));
    let last = *alice.key_epochs(list).last().unwrap();
    assert!(last >= 1 && !bob.key_epochs(list).contains(&last));
    alice.add_task(list, None, "x").unwrap();
    net.settle(&mut [&mut alice, &mut carol]);
    assert_eq!(alice.confirmed(list), carol.confirmed(list));
}

#[test]
fn the_last_owner_cannot_leave() {
    let mut net = Net::default();
    let (mut alice, _bob, list) = household(&mut net);
    let me = alice.user_id().unwrap();
    assert_eq!(alice.remove_member(list, me), Err(CommandError::NotAllowed));
}

#[test]
fn a_users_new_device_finds_its_lists() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    net.settle(&mut [&mut alice, &mut bob]);
    let mut bob_laptop = device_of(2, 1);
    // Alice's list, and Bob's personal list (docs/adr/0017).
    let found = net.relay.lists_for_user(bob_laptop.user_id().unwrap());
    assert!(found.contains(&list) && found.len() == 2, "{found:?}");
    bob_laptop.join_list(list, alice.user_id().unwrap());
    net.settle(&mut [&mut bob_laptop]);
    assert_eq!(bob_laptop.confirmed(list), bob.confirmed(list));
}

#[test]
fn a_far_future_clock_cant_pin_a_field() {
    let mut net = Net::default();
    let (mut alice, mut bob, _) = household(&mut net);
    let milk = alice.snapshot().tasks[0].id;

    // Bob's clock (or a modified app) claims to be a month ahead. The
    // server receives his edit now.
    bob.env_mut().now_ms += 30 * 24 * 3_600_000;
    bob.set_title(milk, "Bob's title").unwrap();
    let out = bob.outbox().to_vec();
    for o in &out {
        net.relay
            .append(o.list, std::slice::from_ref(&o.entry), NOW_MS);
    }
    bob.acknowledge(out.len());

    // Two hours later Alice renames it. Her edit is newer than the end of
    // the hour the server got Bob's, so it wins on every device.
    alice.env_mut().now_ms += 2 * 3_600_000;
    net.sync(&mut alice);
    alice.set_title(milk, "Alice's title").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    for d in [&alice, &bob] {
        assert_eq!(d.snapshot().task(milk).unwrap().title, "Alice's title");
    }
}

#[test]
fn key_owners_follow_roles_and_statements_cant_be_replayed() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    let owners = |d: &Dev| {
        let k = d.key_owners(list).unwrap();
        (k.owners.iter().copied().collect::<Vec<_>>(), k.version)
    };
    let (a, b) = (alice.user_id().unwrap(), bob.user_id().unwrap());
    assert_eq!(owners(&alice), (vec![a], 0));

    // Promoting Bob: Alice's device restates the key owners.
    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Owner)
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    let mut both = vec![a, b];
    both.sort();
    assert_eq!(owners(&alice), (both.clone(), 1));
    assert_eq!(owners(&bob), (both, 1));
    let statement = net
        .relay
        .log(list)
        .iter()
        .rev()
        .find(|r| matches!(r.entry, LogEntry::Owners(_)))
        .unwrap()
        .entry
        .clone();

    // Demoting him again.
    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(owners(&bob), (vec![a], 2));

    // Replaying the old statement (a server could) changes nothing.
    net.relay.append(list, &[statement], NOW_MS);
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(owners(&alice), (vec![a], 2));
    assert_eq!(owners(&bob), (vec![a], 2));
    assert!(bob.rejections(list).iter().any(|r| r.reason
        == RejectReason::OwnersOutOfOrder {
            expected: 3,
            got: 1
        }));
}
