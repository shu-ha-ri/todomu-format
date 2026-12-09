//! A device saved and restored is indistinguishable from one that never
//! stopped: same state, same outbox, same keys, and it carries on syncing.

mod common;

use common::*;
use todomu_model::*;
use todomu_sync::*;
use zeroize::Zeroizing;

fn assert_same(a: &Dev, b: &Dev) {
    assert_eq!(a.snapshot(), b.snapshot());
    assert_eq!(a.outbox(), b.outbox());
    assert_eq!(a.lists(), b.lists());
    for l in a.lists() {
        assert_eq!(a.cursor(l), b.cursor(l));
        assert_eq!(a.confirmed(l), b.confirmed(l));
        assert_eq!(a.admin(l), b.admin(l));
        assert_eq!(a.pending_ops(l), b.pending_ops(l));
        assert_eq!(a.key_epochs(l), b.key_epochs(l));
        assert_eq!(a.fully_readable(l), b.fully_readable(l));
        assert_eq!(a.rejections(l), b.rejections(l));
        assert_eq!(a.save_list(l), b.save_list(l));
    }
    assert_eq!(a.save_device(), b.save_device());
}

#[test]
fn an_unsynced_list_survives_a_restart() {
    let mut net = Net::default();
    let mut a = device(1);
    let list = a.create_list("Offline").unwrap();
    a.add_task(list, None, "Before").unwrap();

    let mut a = {
        let b = restart(&a, 1, 50);
        assert_same(&a, &b);
        b
    };
    // The list's key came back too: new work can still be sealed.
    a.add_task(list, None, "After").unwrap();
    net.sync(&mut a);
    assert!(a.pending_ops(list).is_empty());

    let mut a2 = device_of(1, 1);
    a2.join_list(list, a.user_id().unwrap());
    net.sync(&mut a2);
    assert_eq!(titles(&a2), ["After", "Before"]);
}

#[test]
fn a_restart_mid_sharing_changes_nothing() {
    let mut net = Net::default();
    let mut alice = device(1);
    let mut bob = device(2);
    let list = alice.create_list("Home").unwrap();
    alice.add_task(list, None, "Milk").unwrap();
    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.sync(&mut alice); // the grant for Bob is now in the outbox, in flight
    bob.join_list(list, alice.user_id().unwrap());
    let alice2 = restart(&alice, 1, 51);
    assert_same(&alice, &alice2);
    let bob2 = restart(&bob, 2, 52);
    assert_same(&bob, &bob2);
    let (mut alice, mut bob) = (alice2, bob2);
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(titles(&bob), ["Milk"]);

    // Removal: the rotation sits in Alice's outbox when she restarts.
    alice.remove_member(list, bob.user_id().unwrap()).unwrap();
    net.sync(&mut alice);
    assert!(!alice.outbox().is_empty());
    let mut alice = {
        let a = restart(&alice, 1, 53);
        assert_same(&alice, &a);
        a
    };
    bob.add_task(list, None, "Too late").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(alice.key_epochs(list), vec![0, 1]);
    assert_eq!(bob.key_epochs(list), vec![0]);
    assert_eq!(titles(&alice), ["Milk"]);

    // And after everything settles, a restart is still a no-op.
    let b = restart(&bob, 2, 54);
    assert_same(&bob, &b);
    let a = restart(&alice, 1, 55);
    assert_same(&alice, &a);
}

#[test]
fn bad_saved_state_is_refused() {
    let mut a = device(1);
    a.create_list("X").unwrap();
    let dev = a.save_device();
    let other = DeviceId::from_random_bytes([9; 16]);
    let r = Workspace::restore(other, test_env(1), identity(1), &dev, vec![]);
    assert!(matches!(r, Err(RestoreError::WrongDevice)));

    let mut v2 = dev.clone();
    v2[0] = 0x02;
    let r = Workspace::restore(a.device(), test_env(1), identity(1), &v2, vec![]);
    assert!(matches!(r, Err(RestoreError::UnsupportedVersion(2))));

    let list = a.lists()[0];
    let junk = vec![(list, Zeroizing::new(vec![0x01, 0xFF]), vec![])];
    let r = Workspace::restore(a.device(), test_env(1), identity(1), &dev, junk);
    assert!(matches!(r, Err(RestoreError::Malformed(_))));
}

#[test]
fn unsent_parent_changes_survive_a_restart() {
    let mut net = Net::default();
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let trip = a.add_task(list, None, "Trip").unwrap();
    let book = a.add_task(list, Some(trip), "Book").unwrap();
    let visa = a.add_task(list, None, "Visa").unwrap();
    a.add_task(list, Some(visa), "Form").unwrap();
    let old = a.add_task(list, None, "Old").unwrap();
    a.add_task(list, Some(old), "Step").unwrap();
    net.sync(&mut a);

    // Offline: one of each parent change, none of them sent.
    a.make_subtask_of(visa, trip).unwrap();
    a.promote_to_task(book).unwrap();
    a.delete_task(old).unwrap();
    assert!(!a.pending_ops(list).is_empty());

    let mut a = {
        let b = restart(&a, 1, 56);
        assert_same(&a, &b);
        b
    };
    let tree = |d: &Dev| -> Vec<(String, Option<TaskId>, Option<TaskId>)> {
        let mut rows: Vec<_> = d
            .snapshot()
            .tasks
            .iter()
            .map(|t| (t.title.clone(), t.parent, t.via))
            .collect();
        rows.sort();
        rows
    };
    let expected = vec![
        ("Book".to_string(), None, None),
        ("Form".to_string(), Some(trip), Some(visa)),
        ("Trip".to_string(), None, None),
        ("Visa".to_string(), Some(trip), None),
    ];
    assert_eq!(tree(&a), expected);

    // They still go out, and another device reads the same tree.
    net.sync(&mut a);
    assert!(a.pending_ops(list).is_empty());
    let mut a2 = device_of(1, 1);
    a2.join_list(list, a.user_id().unwrap());
    net.sync(&mut a2);
    assert_eq!(tree(&a2), expected);
}
