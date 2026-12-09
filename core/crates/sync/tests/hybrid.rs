//! Hybrid X25519 + ML-KEM-768 key wraps (docs/adr/0030): who gets one,
//! when a list switches, and that nobody whose devices can't read one is
//! sent one.

mod common;

use common::*;
use todomu_crypto as crypto;
use todomu_crypto::{Identity, KeyChangeReason, ListKeyring};
use todomu_model::*;
use todomu_sync::*;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// A sync round's end, as `SyncEngine` runs it: this device reads hybrid
/// wraps, and once all mine do, my ML-KEM key goes into my lists. The
/// apps make my personal list when they pin my recovery key; here a
/// sidebar layout does.
fn sync_ready(net: &mut Net, d: &mut Dev) {
    net.sync(d);
    if !d.has_personal_list() {
        d.set_layout(vec![1]).unwrap();
    }
    d.publish_hybrid_key();
}

fn settle_ready(net: &mut Net, devices: &mut [&mut Dev]) {
    for _ in 0..4 {
        for d in devices.iter_mut() {
            sync_ready(net, d);
        }
        net.settle(devices);
    }
}

/// Alice creates "Home" and adds Bob as an editor.
fn household(net: &mut Net) -> (Dev, Dev, ListId) {
    let mut alice = device(1);
    let mut bob = device(2);
    let list = alice.create_list("Home").unwrap();
    alice.add_task(list, None, "Buy milk").unwrap();
    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.sync(&mut alice);
    bob.join_list(list, alice.user_id().unwrap());
    net.settle(&mut [&mut alice, &mut bob]);
    (alice, bob, list)
}

/// The key epochs in `list`'s log: reason and each member's wrap version.
fn epochs(net: &Net, list: ListId) -> Vec<(KeyChangeReason, Vec<(UserId, u8)>)> {
    net.relay
        .log(list)
        .iter()
        .filter_map(|r| match &r.entry {
            LogEntry::KeyEpoch {
                announcement,
                member_wraps,
                ..
            } => {
                let a = crypto::SignedKeyAnnouncement::from_bytes(announcement).unwrap();
                Some((
                    a.announcement.reason,
                    member_wraps.iter().map(|(u, w)| (*u, w[0])).collect(),
                ))
            }
            _ => None,
        })
        .collect()
}

fn kem_keys(d: &Dev, list: ListId, users: &[UserId]) -> Vec<bool> {
    let admin = d.admin(list).unwrap();
    users.iter().map(|u| admin.kem_key(u).is_some()).collect()
}

#[test]
fn a_list_switches_once_everyone_reads_hybrid_wraps() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    let (a, b) = (alice.user_id().unwrap(), bob.user_id().unwrap());
    assert_eq!(alice.list_hybrid(list), Some(false));

    // Alice's app is updated, Bob's isn't yet: Alice's key goes out, but
    // nothing changes for Bob, and the list's key stays as it is.
    settle_ready(&mut net, &mut [&mut alice]);
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(kem_keys(&alice, list, &[a, b]), [true, false]);
    assert_eq!(epochs(&net, list).len(), 1);

    // Bob updates: his key goes out, and Alice's device replaces the key
    // with one that only ever went out in hybrid wraps.
    settle_ready(&mut net, &mut [&mut alice, &mut bob]);
    assert_eq!(kem_keys(&bob, list, &[a, b]), [true, true]);
    let e = epochs(&net, list);
    assert_eq!(e.len(), 2, "one upgrade rotation, no more");
    assert_eq!(e[1].0, KeyChangeReason::Scheduled);
    assert!(e[1].1.iter().all(|(_, v)| *v == crypto::MEMBER_WRAP_V2));
    assert_eq!(alice.list_hybrid(list), Some(true));
    assert_eq!(bob.list_hybrid(list), Some(true));

    // Both read and write under the new key.
    bob.add_task(list, None, "Bread").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(titles(&alice), ["Bread", "Buy milk"]);
    assert!(alice.fully_readable(list) && bob.fully_readable(list));

    // A later rotation stays hybrid.
    let carol = device(3);
    alice
        .add_member(list, carol.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    alice.remove_member(list, carol.user_id().unwrap()).unwrap();
    settle_ready(&mut net, &mut [&mut alice, &mut bob]);
    let last = epochs(&net, list).pop().unwrap();
    assert_eq!(last.0, KeyChangeReason::MemberRemoved);
    assert!(last.1.iter().all(|(_, v)| *v == crypto::MEMBER_WRAP_V2));
}

#[test]
fn a_snapshot_of_a_hybrid_key_wraps_it_hybrid() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    let (a, b) = (alice.user_id().unwrap(), bob.user_id().unwrap());
    settle_ready(&mut net, &mut [&mut alice, &mut bob]);
    assert_eq!(alice.list_hybrid(list), Some(true));

    // The snapshot hands the current key to both members, each in a
    // hybrid wrap, as a grant would: a recording of the relay can't be
    // opened by breaking X25519 alone (docs/adr/0030).
    net.sync(&mut alice);
    let LogEntry::Snapshot(bytes) = alice.snapshot_entry(list).unwrap() else {
        panic!("a snapshot");
    };
    let wraps = snapshot_member_wraps(&bytes).unwrap();
    let mut users: Vec<UserId> = wraps.iter().map(|(u, _)| *u).collect();
    users.sort();
    let mut both = vec![a, b];
    both.sort();
    assert_eq!(users, both);
    assert!(wraps.iter().all(|(_, w)| w[0] == crypto::MEMBER_WRAP_V2));

    // And a new device of Bob's starts from it.
    net.relay.append(list, &[LogEntry::Snapshot(bytes)], NOW_MS);
    let mut fresh = device_of(2, 5);
    fresh.join_list(list, a);
    net.sync(&mut fresh);
    assert!(fresh.fully_readable(list));
    assert_eq!(titles(&fresh), ["Buy milk"]);
}

/// Snapshots wrapped every key classic until 2026-12. A device that
/// judges one counts its wraps, and the key is replaced once.
#[cfg(feature = "forge")]
#[test]
fn an_old_classic_snapshot_of_a_hybrid_key_gets_the_key_replaced() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    settle_ready(&mut net, &mut [&mut alice, &mut bob]);
    assert_eq!(alice.list_hybrid(list), Some(true));
    let before = epochs(&net, list).len();

    net.sync(&mut alice);
    let entry = alice.forge_classic_snapshot(list).unwrap();
    net.relay.append(list, &[entry], NOW_MS);
    settle_ready(&mut net, &mut [&mut alice, &mut bob]);

    let e = epochs(&net, list);
    assert_eq!(e.len(), before + 1, "one new key, no more");
    assert_eq!(e[before].0, KeyChangeReason::Scheduled);
    assert!(
        e[before]
            .1
            .iter()
            .all(|(_, v)| *v == crypto::MEMBER_WRAP_V2)
    );
    assert_eq!(alice.list_hybrid(list), Some(true));
    assert!(alice.fully_readable(list) && bob.fully_readable(list));
}

#[test]
fn no_personal_list_no_switch() {
    // My personal list is where my devices say what they read; none is
    // made just for that, so without one everything stays classic.
    let mut net = Net::default();
    let mut alice = device(1);
    let list = alice.create_list("Home").unwrap();
    net.sync(&mut alice);
    alice.publish_hybrid_key();
    assert!(!alice.has_personal_list());
    assert!(!alice.hybrid_ready());
    assert!(alice.outbox().is_empty());
    assert_eq!(alice.list_hybrid(list), Some(false));
}

#[test]
fn a_new_list_starts_hybrid_once_im_ready() {
    let mut net = Net::default();
    let mut alice = device(1);
    settle_ready(&mut net, &mut [&mut alice]);
    assert!(alice.hybrid_ready());
    let list = alice.create_list("Fresh").unwrap();
    settle_ready(&mut net, &mut [&mut alice]);
    let e = epochs(&net, list);
    assert_eq!(e.len(), 1, "no upgrade needed");
    assert_eq!(e[0].1[0].1, crypto::MEMBER_WRAP_V2);
    assert_eq!(alice.list_hybrid(list), Some(true));
}

#[test]
fn a_member_who_never_published_a_key_gets_classic_wraps() {
    // Bob's app is old: it never says it reads hybrid wraps. Every key
    // Alice sends him stays 0x01, rotations included, so his old app
    // keeps reading the list.
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    let (a, b) = (alice.user_id().unwrap(), bob.user_id().unwrap());
    settle_ready(&mut net, &mut [&mut alice]);

    let carol = device(3);
    alice
        .add_member(list, carol.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    alice.remove_member(list, carol.user_id().unwrap()).unwrap();
    settle_ready(&mut net, &mut [&mut alice]);
    net.settle(&mut [&mut alice, &mut bob]);

    let last = epochs(&net, list).pop().unwrap();
    assert_eq!(last.0, KeyChangeReason::MemberRemoved);
    let version = |u: UserId| last.1.iter().find(|(w, _)| *w == u).unwrap().1;
    assert_eq!(version(a), crypto::MEMBER_WRAP_V2);
    assert_eq!(version(b), crypto::MEMBER_WRAP_V1);
    assert_eq!(alice.list_hybrid(list), Some(false));
    // No upgrade rotation while Bob can't take one.
    assert_eq!(epochs(&net, list).len(), 2);

    alice.add_task(list, None, "After").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert!(titles(&bob).contains(&"After".to_string()));
    assert!(bob.fully_readable(list));
}

#[test]
fn my_old_device_holds_my_key_back_until_it_updates_or_goes_quiet() {
    let mut net = Net::default();
    let mut phone = device_of(1, 0);
    let mut laptop = device_of(1, 1);
    let me = phone.user_id().unwrap();
    let list = phone.create_list("Mine").unwrap();
    net.sync(&mut phone);
    laptop.join_list(list, me);
    net.sync(&mut laptop);
    // The laptop runs an old app: it writes, but says nothing about wraps.
    laptop.add_task(list, None, "From the laptop").unwrap();
    net.settle(&mut [&mut phone, &mut laptop]);

    // The phone updates: it says it reads hybrid wraps, but the laptop
    // signed something as me lately, so my key stays back.
    settle_ready(&mut net, &mut [&mut phone]);
    net.settle(&mut [&mut phone, &mut laptop]);
    assert!(!phone.hybrid_ready());
    assert_eq!(kem_keys(&phone, list, &[me]), [false]);
    assert!(
        epochs(&net, list)
            .iter()
            .all(|(_, w)| w.iter().all(|(_, v)| *v == crypto::MEMBER_WRAP_V1))
    );

    // The laptop updates too: now my key goes out. (The relay's index
    // would show it my personal list; here it follows it by hand.)
    laptop.env_mut().now_ms += DAY_MS;
    phone.env_mut().now_ms += DAY_MS;
    for l in phone.lists() {
        laptop.join_list(l, me);
    }
    settle_ready(&mut net, &mut [&mut phone, &mut laptop]);
    assert!(phone.hybrid_ready() && laptop.hybrid_ready());
    assert_eq!(kem_keys(&phone, list, &[me]), [true]);
    assert_eq!(phone.list_hybrid(list), Some(true));
    assert!(laptop.fully_readable(list));
}

#[test]
fn a_device_quiet_for_thirty_days_no_longer_holds_the_switch() {
    let mut net = Net::default();
    let mut phone = device_of(1, 0);
    let mut old = device_of(1, 1);
    let me = phone.user_id().unwrap();
    let list = phone.create_list("Mine").unwrap();
    net.sync(&mut phone);
    old.join_list(list, me);
    net.settle(&mut [&mut phone, &mut old]);
    old.add_task(list, None, "Old device").unwrap();
    net.settle(&mut [&mut phone, &mut old]);

    phone.env_mut().now_ms += 29 * DAY_MS;
    settle_ready(&mut net, &mut [&mut phone]);
    assert!(!phone.hybrid_ready());
    phone.env_mut().now_ms += 2 * DAY_MS;
    assert!(phone.hybrid_ready());
    settle_ready(&mut net, &mut [&mut phone]);
    assert_eq!(kem_keys(&phone, list, &[me]), [true]);
}

#[test]
fn nobody_publishes_a_key_for_someone_else() {
    // Alice, an owner, writes Bob's genuine signed key into the list. It
    // is refused: each member publishes their own, so a key in the log
    // means that member's devices read hybrid wraps.
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    let b = bob.user_id().unwrap();
    let statement = identity(2).kem_key_statement().to_bytes();
    forge(
        &mut net,
        list,
        &identity(1),
        OpKind::UpdateList {
            fields: vec![ListField::KemKey(statement.clone())],
        },
    );
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(kem_keys(&alice, list, &[b]), [false]);
    assert_eq!(
        alice.rejections(list).last().unwrap().reason,
        RejectReason::NotPermitted
    );

    // A statement with a broken signature is refused even from Bob.
    let mut bad = statement;
    let last = bad.len() - 1;
    bad[last] ^= 1;
    forge(
        &mut net,
        list,
        &identity(2),
        OpKind::UpdateList {
            fields: vec![ListField::KemKey(bad)],
        },
    );
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(kem_keys(&alice, list, &[b]), [false]);
}

#[test]
fn long_histories_are_granted_in_pieces() {
    // 35 epochs of hybrid wraps (~42 KB) and more would soon pass the
    // relay's old 64 KiB per entry; grants go out 32 epochs at a time.
    let mut net = Net::default();
    let mut alice = device(1);
    let list = alice.create_list("Busy").unwrap();
    settle_ready(&mut net, &mut [&mut alice]);
    let carol = device(3);
    for _ in 0..34 {
        alice
            .add_member(list, carol.public_identity().unwrap(), Role::Editor)
            .unwrap();
        net.settle(&mut [&mut alice]);
        alice.remove_member(list, carol.user_id().unwrap()).unwrap();
        net.settle(&mut [&mut alice]);
    }
    let held = alice.key_epochs(list).len();
    assert!(held > GRANT_EPOCHS, "{held} epochs");

    let mut bob = device(2);
    settle_ready(&mut net, &mut [&mut bob]);
    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.sync(&mut alice);
    bob.join_list(list, alice.user_id().unwrap());
    settle_ready(&mut net, &mut [&mut alice, &mut bob]);
    let grants: Vec<usize> = net
        .relay
        .log(list)
        .iter()
        .filter_map(|r| match &r.entry {
            LogEntry::KeyGrant {
                to: Grantee::Member(u),
                wraps,
                ..
            } if *u == bob.user_id().unwrap() => Some(wraps.len()),
            _ => None,
        })
        .collect();
    assert!(grants.len() >= 2, "{grants:?}");
    assert!(grants.iter().all(|n| *n <= GRANT_EPOCHS));
    assert!(bob.fully_readable(list));
    assert_eq!(bob.key_epochs(list), alice.key_epochs(list));
}

/// Uploads a hand-made op signed by `who`, bypassing every local check.
fn forge(net: &mut Net, list: ListId, who: &Identity, kind: OpKind) {
    let mut keys = Vec::new();
    for r in net.relay.log(list) {
        let wraps: Vec<(u32, Vec<u8>)> = match &r.entry {
            LogEntry::KeyEpoch {
                announcement,
                member_wraps,
                ..
            } => {
                let a = crypto::SignedKeyAnnouncement::from_bytes(announcement).unwrap();
                member_wraps
                    .iter()
                    .filter(|(u, _)| *u == who.user_id())
                    .map(|(_, w)| (a.announcement.epoch, w.clone()))
                    .collect()
            }
            LogEntry::KeyGrant {
                to: Grantee::Member(u),
                wraps,
                ..
            } if *u == who.user_id() => wraps.clone(),
            _ => Vec::new(),
        };
        for (epoch, w) in wraps {
            keys.push(crypto::unwrap_list_key_as_member(who, &list, epoch, &w).unwrap());
        }
    }
    let ring = ListKeyring::from_keys(keys).unwrap();
    let hlc = Hlc {
        wall_ms: NOW_MS + 99_999,
        counter: 0,
        device: DeviceId::from_random_bytes([66; 16]),
    };
    let op = Op { hlc, list, kind };
    let blob = crypto::seal_member_op(who, &ring, &list, OP_CONTEXT, &op.encode()).unwrap();
    net.relay.append(list, &[LogEntry::Op(blob)], NOW_MS);
}

/// Alice's device after a restart, from what its store would hold.
fn reopen(d: &Dev, person: u8, env_seed: u8) -> Dev {
    let lists = d
        .lists()
        .into_iter()
        .map(|l| StoredList {
            id: l,
            local: d.save_list(l).unwrap(),
            checkpoint: d.save_checkpoint(l),
            start: d.log_start(l),
            log: d.log(l).to_vec(),
        })
        .collect();
    Workspace::restore_stored(
        d.device(),
        test_env(env_seed),
        identity(person),
        &d.save_device(),
        lists,
    )
    .unwrap()
}

/// A checkpoint (docs/adr/0029) keeps what the switch hangs on: the
/// members' ML-KEM keys, that the current key only went out in hybrid
/// wraps, and which of my devices are about. Without them a device that
/// starts from its checkpoint would take the key for a classic one and
/// rotate again at every launch.
#[test]
fn a_checkpoint_keeps_the_switch() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    let (a, b) = (alice.user_id().unwrap(), bob.user_id().unwrap());
    settle_ready(&mut net, &mut [&mut alice, &mut bob]);
    assert_eq!(alice.list_hybrid(list), Some(true));
    let switched = epochs(&net, list).len();

    for d in [&mut alice, &mut bob] {
        d.set_compaction(CompactionPolicy {
            checkpoint_every: 5,
            ..CompactionPolicy::OFF
        });
    }
    for i in 0..20 {
        bob.add_task(list, None, format!("Task {i}")).unwrap();
        net.sync(&mut bob);
        net.sync(&mut alice);
    }
    settle_ready(&mut net, &mut [&mut alice, &mut bob]);
    assert!(alice.log_start(list) > 0, "a checkpoint was taken");

    let mut back = reopen(&alice, 1, 9);
    back.set_compaction(alice.compaction());
    assert_eq!(back.list_hybrid(list), Some(true));
    assert_eq!(kem_keys(&back, list, &[a, b]), [true, true]);
    settle_ready(&mut net, &mut [&mut back, &mut bob]);
    assert_eq!(
        epochs(&net, list).len(),
        switched,
        "no rotation after the restart"
    );
    assert_eq!(back.list_hybrid(list), Some(true));
    assert!(back.fully_readable(list));
}
