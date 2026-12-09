//! Checkpoints and snapshots (docs/adr/0029): a device that starts part-way
//! through a list's log judges everything after it exactly as one that
//! read the whole log.

mod common;

use common::*;
use todomu_crypto as crypto;
use todomu_model::*;
use todomu_sync::*;

const BASE: &str = "https://app.example.org";

/// Every judged thing two devices must agree on for `list`.
fn assert_same_list(a: &Dev, b: &Dev, list: ListId) {
    assert_eq!(a.confirmed(list), b.confirmed(list), "replica");
    assert_eq!(a.admin(list), b.admin(list), "membership");
    assert_eq!(a.key_owners(list), b.key_owners(list), "key owners");
    assert_eq!(a.key_epochs(list), b.key_epochs(list), "keys");
    assert_eq!(a.creator(list), b.creator(list), "creator");
    assert!(a.fully_readable(list) && b.fully_readable(list), "readable");
}

/// The device after a restart, from what its store would hold.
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

/// A shared list with history: two owners, an editor who was removed
/// (a rotation), a share link, tasks made, edited, completed and deleted.
fn busy_list(net: &mut Net) -> (Dev, Dev, ListId, String) {
    let mut alice = device(1);
    let mut bob = device(2);
    let mut carol = device(3);
    let list = alice.create_list("Home").unwrap();
    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Owner)
        .unwrap();
    alice
        .add_member(list, carol.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.sync(&mut alice);
    bob.join_list(list, alice.user_id().unwrap());
    carol.join_list(list, alice.user_id().unwrap());
    net.settle(&mut [&mut alice, &mut bob, &mut carol]);
    let mut tasks = Vec::new();
    for i in 0..12 {
        tasks.push(alice.add_task(list, None, format!("Task {i}")).unwrap());
    }
    net.sync(&mut alice);
    net.sync(&mut carol);
    carol.set_title(tasks[0], "Carol's").unwrap();
    let sub = carol.add_task(list, Some(tasks[1]), "Sub").unwrap();
    net.sync(&mut carol);
    net.sync(&mut bob);
    bob.set_notes(tasks[2], Some("note".into())).unwrap();
    bob.delete_task(tasks[3]).unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut carol]);
    let (_, url) = alice
        .create_share_link(list, Some("Trip".into()), BASE)
        .unwrap();
    alice.remove_member(list, carol.user_id().unwrap()).unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut carol]);
    bob.set_title(sub, "Sub, renamed").unwrap();
    alice.set_title(tasks[4], "Alice's").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert!(
        alice.key_epochs(list).len() > 1,
        "the removal rotated the key"
    );
    (alice, bob, list, url.to_string())
}

/// Writes alice's snapshot of `list` into the log; its position.
fn snapshot(net: &mut Net, alice: &mut Dev, list: ListId) -> usize {
    net.sync(alice);
    let at = alice.cursor(list);
    let entry = alice
        .snapshot_entry(list)
        .expect("an owner who read it all");
    net.relay.append(list, &[entry], NOW_MS);
    net.sync(alice);
    at
}

/// A new device of `person` that starts `list` at the snapshot at `at`.
fn from_snapshot(net: &Net, person: u8, n: u8, list: ListId, creator: UserId, at: usize) -> Dev {
    let mut d = device_of(person, n);
    d.join_list(list, creator);
    assert!(d.restart_from(list, at));
    d.receive(list, net.relay.fetch(list, at, usize::MAX));
    d
}

#[test]
fn a_device_starting_at_a_snapshot_judges_the_list_the_same() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, url) = busy_list(&mut net);
    let at = snapshot(&mut net, &mut alice, list);
    // Alice's own device checked it against the log it read.
    assert!(alice.rejections(list).iter().all(|r| r.position != at));

    let creator = alice.user_id().unwrap();
    let mut bob2 = from_snapshot(&net, 2, 1, list, creator, at);
    assert_eq!(bob2.log_start(list), at);
    assert_eq!(bob2.cursor(list), alice.cursor(list));
    assert_same_list(&alice, &bob2, list);
    assert_eq!(bob2.snapshot(), bob.snapshot());

    // And keeps judging alike: edits, a new member, a rotation.
    let task = bob2.add_task(list, None, "From the new device").unwrap();
    net.sync(&mut bob2);
    net.sync(&mut alice);
    alice.set_title(task, "Seen by Alice").unwrap();
    let dave = device(4);
    alice
        .add_member(list, dave.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut bob2]);
    assert_same_list(&alice, &bob2, list);
    assert_same_list(&alice, &bob, list);
    assert!(
        bob2.rejections(list).is_empty(),
        "{:?}",
        bob2.rejections(list)
    );

    // A guest on the link starts there too.
    let mut guest =
        Workspace::new_guest(DeviceId::from_random_bytes([50; 16]), test_env(50), &url).unwrap();
    assert!(guest.restart_from(list, at));
    guest.receive(list, net.relay.fetch(list, at, usize::MAX));
    assert_eq!(guest.confirmed(list), alice.confirmed(list));
    assert!(guest.fully_readable(list));

    // A restart starts at the snapshot again.
    let back = reopen(&bob2, 2, 9);
    assert_same_list(&bob2, &back, list);
    assert_eq!(back.snapshot(), bob2.snapshot());
}

#[test]
fn a_member_added_after_the_snapshot_reads_it_once_granted() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, _) = busy_list(&mut net);
    let at = snapshot(&mut net, &mut alice, list);
    let mut dave = device(4);
    alice
        .add_member(list, dave.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.sync(&mut alice);
    dave.join_list(list, alice.user_id().unwrap());
    assert!(dave.restart_from(list, at));
    // The snapshot holds no key for Dave: what follows waits for one.
    dave.receive(list, net.relay.fetch(list, at, at + 1));
    assert!(!dave.fully_readable(list));
    assert!(dave.snapshot().tasks.is_empty());
    // Alice's device grants him the history; then he reads it all.
    net.settle(&mut [&mut alice, &mut bob, &mut dave]);
    assert_same_list(&alice, &dave, list);
    assert!(
        dave.rejections(list).is_empty(),
        "{:?}",
        dave.rejections(list)
    );
}

#[test]
fn a_snapshot_by_anyone_but_a_key_owner_is_refused() {
    let mut net = Net::default();
    let (mut alice, _bob, list, _) = busy_list(&mut net);
    net.sync(&mut alice);
    let at = alice.cursor(list);
    let LogEntry::Snapshot(genuine) = alice.snapshot_entry(list).unwrap() else {
        panic!("a snapshot");
    };
    let (head, body) = crypto::SignedSnapshotHead::split(&genuine).unwrap();
    let h = head.head;

    // The same body, signed by someone else (the relay, say).
    let mallory = identity(9);
    let forged = crypto::sign_snapshot(&mallory, &list, h.position, h.chain, h.body);
    let mut bytes = forged.to_bytes();
    bytes.extend_from_slice(body);
    net.relay.append(list, &[LogEntry::Snapshot(bytes)], NOW_MS);
    let mut fresh = device_of(2, 5);
    fresh.join_list(list, alice.user_id().unwrap());
    fresh.restart_from(list, at);
    fresh.receive(list, net.relay.fetch(list, at, usize::MAX));
    assert_eq!(
        fresh.rejections(list)[0].reason,
        RejectReason::UnauthorisedSnapshot
    );
    assert!(fresh.snapshot().tasks.is_empty());
    // A device with the history refuses it as well.
    net.sync(&mut alice);
    assert!(
        alice
            .rejections(list)
            .iter()
            .any(|r| r.position == at && r.reason == RejectReason::UnauthorisedSnapshot)
    );

    // A list of the relay's own, claimed to be Alice's: its genesis isn't
    // hers.
    let mut stranger = device(9);
    let other = stranger.create_list("Not Home").unwrap();
    let mut net2 = Net::default();
    net2.sync(&mut stranger);
    stranger.add_task(other, None, "x").unwrap();
    net2.sync(&mut stranger);
    let pos = stranger.cursor(other);
    let entry = stranger.snapshot_entry(other).unwrap();
    net2.relay.append(other, &[entry], NOW_MS);
    let mut victim = device(2);
    victim.join_list(other, alice.user_id().unwrap());
    victim.restart_from(other, pos);
    victim.receive(other, net2.relay.fetch(other, pos, usize::MAX));
    assert_eq!(
        victim.rejections(other)[0].reason,
        RejectReason::BadSnapshot("bad genesis")
    );
}

#[test]
fn a_snapshot_of_another_log_is_refused_by_who_read_this_one() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, _) = busy_list(&mut net);
    net.sync(&mut alice);
    let at = alice.cursor(list);
    let LogEntry::Snapshot(genuine) = alice.snapshot_entry(list).unwrap() else {
        panic!("a snapshot");
    };
    let (head, body) = crypto::SignedSnapshotHead::split(&genuine).unwrap();
    // Alice signs a chain that isn't this log's (a forked relay's view).
    let wrong = crypto::sign_snapshot(&identity(1), &list, at as u64, [7; 32], head.head.body);
    let mut bytes = wrong.to_bytes();
    bytes.extend_from_slice(body);
    net.relay.append(list, &[LogEntry::Snapshot(bytes)], NOW_MS);
    net.sync(&mut bob);
    assert!(
        bob.rejections(list)
            .iter()
            .any(|r| r.position == at && r.reason == RejectReason::BadSnapshot("log differs"))
    );
}

#[test]
fn only_a_key_owner_who_read_it_all_snapshots_and_only_when_due() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, _) = busy_list(&mut net);
    let policy = CompactionPolicy {
        checkpoint_every: 0,
        snapshot_entries: 1_000,
        snapshot_bytes: u64::MAX,
    };
    alice.set_compaction(policy);
    bob.set_compaction(policy);
    assert!(!alice.snapshot_due(list), "not grown enough");
    alice.set_compaction(CompactionPolicy {
        snapshot_entries: 5,
        ..policy
    });
    assert!(alice.snapshot_due(list));
    // An editor never writes one.
    let mut carol = device(3);
    carol.set_compaction(CompactionPolicy {
        snapshot_entries: 1,
        ..policy
    });
    assert!(!carol.snapshot_due(list));
    // After one, not again until the log grows.
    snapshot(&mut net, &mut alice, list);
    assert!(!alice.snapshot_due(list));
    for i in 0..5 {
        alice.add_task(list, None, format!("More {i}")).unwrap();
    }
    net.sync(&mut alice);
    assert!(alice.snapshot_due(list));
    // Refused by the relay: held off for a while.
    alice.snapshot_refused(list);
    assert!(!alice.snapshot_due(list));
    net.sync(&mut bob);
}

#[test]
fn checkpoints_let_go_of_the_log_and_restore_the_same_device() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, _) = busy_list(&mut net);
    bob.set_compaction(CompactionPolicy {
        checkpoint_every: 7,
        ..CompactionPolicy::OFF
    });
    for i in 0..40 {
        let t = alice.add_task(list, None, format!("Batch {i}")).unwrap();
        if i % 2 == 0 {
            alice.set_title(t, format!("Batch {i}, renamed")).unwrap();
        }
        // In small steps, as the engine downloads them.
        if i % 3 == 0 {
            net.sync(&mut alice);
            net.sync(&mut bob);
        }
    }
    net.settle(&mut [&mut alice, &mut bob]);
    assert!(bob.log_start(list) > 0, "a checkpoint was taken");
    assert!(bob.log(list).len() < 7 + 4);
    assert!(bob.save_checkpoint(list).is_some());
    assert_same_list(&alice, &bob, list);

    let mut back = reopen(&bob, 2, 7);
    assert_same_list(&bob, &back, list);
    assert_eq!(back.snapshot(), bob.snapshot());
    assert_eq!(back.cursor(list), bob.cursor(list));
    assert_eq!(back.rejections(list), bob.rejections(list));
    // And goes on from there.
    back.set_compaction(bob.compaction());
    alice.add_task(list, None, "After the restart").unwrap();
    net.settle(&mut [&mut alice, &mut back]);
    assert_same_list(&alice, &back, list);
}

#[test]
fn a_restart_before_the_snapshot_comes_starts_at_the_base_again() {
    let mut net = Net::default();
    let (mut alice, _bob, list, _) = busy_list(&mut net);
    let at = snapshot(&mut net, &mut alice, list);
    let mut bob2 = device_of(2, 1);
    bob2.join_list(list, alice.user_id().unwrap());
    assert!(bob2.restart_from(list, at));
    assert!(bob2.awaits_snapshot(list));
    // Closed before the snapshot came down.
    let mut back = reopen(&bob2, 2, 3);
    assert_eq!(back.cursor(list), at);
    assert!(back.awaits_snapshot(list));
    net.sync(&mut back);
    assert_same_list(&alice, &back, list);
}

#[test]
fn a_device_restarted_at_the_base_sends_its_unseen_ops_again() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, _) = busy_list(&mut net);
    // Bob uploads an edit but goes away before he sees it in the log.
    let t = bob.add_task(list, None, "Bob's, unseen").unwrap();
    let out = bob.outbox().to_vec();
    net.relay.append(
        list,
        &out.iter().map(|o| o.entry.clone()).collect::<Vec<_>>(),
        NOW_MS,
    );
    bob.acknowledge(out.len());
    assert_eq!(bob.pending_ops(list).len(), 1);
    // Meanwhile Alice snapshots and the relay drops what came before.
    net.sync(&mut alice);
    let at = snapshot(&mut net, &mut alice, list);
    assert!(bob.restart_from(list, at));
    assert!(bob.pending_ops(list).is_empty());
    net.settle(&mut [&mut alice, &mut bob]);
    assert_same_list(&alice, &bob, list);
    assert!(alice.snapshot().task(t).is_some());
}
