//! Ops in CBOR and extension fields (docs/adr/0046): when a list switches
//! to `0x02`, that extension fields need it, sync, keep within the limits,
//! and come back after a restart and from a snapshot.

mod common;

use common::*;
use todomu_model::*;
use todomu_sync::*;

/// A sync round's end, as `SyncEngine` runs it: this device reads `0x02`,
/// and once all mine do, every list I'm in hears so. The apps make my
/// personal list when they pin my recovery key; here a sidebar layout
/// does.
fn sync_ready(net: &mut Net, d: &mut Dev) {
    net.sync(d);
    if !d.has_personal_list() {
        d.set_layout(vec![1]).unwrap();
    }
    d.publish_ops_version();
}

fn settle_ready(net: &mut Net, devices: &mut [&mut Dev]) {
    for _ in 0..4 {
        for d in devices.iter_mut() {
            sync_ready(net, d);
        }
        net.settle(devices);
    }
}

/// Alice creates "Home" with a task and adds Bob as an editor.
fn household(net: &mut Net) -> (Dev, Dev, ListId, TaskId) {
    let mut alice = device(1);
    let mut bob = device(2);
    let list = alice.create_list("Home").unwrap();
    let task = alice.add_task(list, None, "Buy milk").unwrap();
    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.sync(&mut alice);
    bob.join_list(list, alice.user_id().unwrap());
    net.settle(&mut [&mut alice, &mut bob]);
    (alice, bob, list, task)
}

/// `"low"` as CBOR text.
fn low() -> Vec<u8> {
    vec![0x63, b'l', b'o', b'w']
}

const ENERGY: &str = "example.app/energy";

#[test]
fn a_list_switches_once_everyone_on_it_reads_0x02() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);
    assert_eq!(alice.list_ops_version(list), Some(1));

    // Only Alice's app is new: the list stays on 0x01, and an extension
    // field waits.
    settle_ready(&mut net, &mut [&mut alice]);
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(alice.list_ops_version(list), Some(1));
    assert_eq!(
        alice.set_task_extension(task, ENERGY, Some(low())),
        Err(CommandError::NeedsNewerApps)
    );
    // Everything else goes on as before.
    alice.set_title(task, "Buy oat milk").unwrap();

    // Bob's is too: the list switches, on both sides.
    settle_ready(&mut net, &mut [&mut alice, &mut bob]);
    assert_eq!(alice.list_ops_version(list), Some(2));
    assert_eq!(bob.list_ops_version(list), Some(2));

    alice.set_task_extension(task, ENERGY, Some(low())).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(bob.task_extensions(task).get(ENERGY), Some(&low()));

    // Bob edits the task; the field stays. Bob deletes it; it's gone.
    bob.set_title(task, "Buy milk, 2l").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(alice.task_extensions(task).get(ENERGY), Some(&low()));
    bob.set_task_extension(task, ENERGY, None).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert!(alice.task_extensions(task).is_empty());

    // On the list too.
    alice
        .set_list_extension(list, "example.app/color", Some(vec![0x01]))
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(
        bob.list_extensions(list).get("example.app/color"),
        Some(&vec![0x01])
    );
    assert!(alice.fully_readable(list) && bob.fully_readable(list));
}

#[test]
fn someone_added_later_on_an_old_app_puts_the_list_back_on_0x01() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);
    settle_ready(&mut net, &mut [&mut alice, &mut bob]);
    assert_eq!(alice.list_ops_version(list), Some(2));

    let mut carol = device(3);
    alice
        .add_member(list, carol.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.sync(&mut alice);
    carol.join_list(list, alice.user_id().unwrap());
    net.settle(&mut [&mut alice, &mut bob, &mut carol]);
    assert_eq!(alice.list_ops_version(list), Some(1));
    assert_eq!(
        bob.set_task_extension(task, ENERGY, Some(low())),
        Err(CommandError::NeedsNewerApps)
    );

    settle_ready(&mut net, &mut [&mut alice, &mut bob, &mut carol]);
    assert_eq!(alice.list_ops_version(list), Some(2));
    bob.set_task_extension(task, ENERGY, Some(low())).unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut carol]);
    assert_eq!(carol.task_extensions(task).get(ENERGY), Some(&low()));
}

#[test]
fn my_lists_wait_for_every_device_of_mine_in_use() {
    let mut net = Net::default();
    let mut phone = device_of(1, 0);
    let mut laptop = device_of(1, 1);
    let list = phone.create_list("Errands").unwrap();
    net.sync(&mut phone);
    laptop.join_list(list, phone.user_id().unwrap());
    net.settle(&mut [&mut phone, &mut laptop]);
    // The laptop writes something as me, then stays on an old app.
    laptop.add_task(list, None, "Stamps").unwrap();
    net.settle(&mut [&mut phone, &mut laptop]);

    settle_ready(&mut net, &mut [&mut phone]);
    assert!(!phone.ops_ready());
    assert_eq!(phone.list_ops_version(list), Some(1));

    // The laptop updates too. (The relay's index would show it my
    // personal list; here it follows it by hand.)
    let me = phone.user_id().unwrap();
    for l in phone.lists() {
        laptop.join_list(l, me);
    }
    settle_ready(&mut net, &mut [&mut phone, &mut laptop]);
    assert!(phone.ops_ready() && laptop.ops_ready());
    assert_eq!(phone.list_ops_version(list), Some(2));
}

#[test]
fn extension_fields_keep_within_the_limits() {
    let mut net = Net::default();
    let (mut alice, mut bob, _, task) = household(&mut net);
    settle_ready(&mut net, &mut [&mut alice, &mut bob]);

    let bad = |a: &mut Dev, name: &str, value: Vec<u8>| {
        assert_eq!(
            a.set_task_extension(task, name, Some(value)),
            Err(CommandError::InvalidExtension),
            "{name}"
        );
    };
    bad(&mut alice, "energy", low());
    bad(&mut alice, "Example.app/energy", low());
    // Not one item, or not in the deterministic form.
    bad(&mut alice, ENERGY, vec![0x01, 0x02]);
    bad(&mut alice, ENERGY, vec![0x18, 0x01]);
    bad(&mut alice, ENERGY, vec![0xf9, 0x3c, 0x00]);
    // A value past 4 KiB.
    let mut big = vec![0x59, 0x10, 0x01];
    big.extend(vec![0; 0x1001]);
    bad(&mut alice, ENERGY, big);

    // 32 names, not 33.
    for i in 0..32 {
        alice
            .set_task_extension(task, &format!("example.app/f{i}"), Some(vec![0x01]))
            .unwrap();
    }
    bad(&mut alice, "example.app/f32", vec![0x01]);
    // Changing or deleting one still works.
    alice
        .set_task_extension(task, "example.app/f0", Some(vec![0x02]))
        .unwrap();
    alice
        .set_task_extension(task, "example.app/f1", None)
        .unwrap();
    alice
        .set_task_extension(task, "example.app/f32", Some(vec![0x01]))
        .unwrap();

    // 16 KiB in all.
    let mut net2 = Net::default();
    let (mut a, mut b, _, t) = household(&mut net2);
    settle_ready(&mut net2, &mut [&mut a, &mut b]);
    let mut value = vec![0x59, 0x0f, 0x00];
    value.extend(vec![0; 0x0f00]);
    for i in 0..4 {
        a.set_task_extension(t, &format!("example.app/big{i}"), Some(value.clone()))
            .unwrap();
    }
    assert_eq!(
        a.set_task_extension(t, "example.app/big4", Some(value)),
        Err(CommandError::InvalidExtension)
    );
    net2.settle(&mut [&mut a, &mut b]);
    assert_eq!(b.task_extensions(t).len(), 4);
}

#[test]
fn extension_fields_come_back_after_a_restart_and_from_a_snapshot() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);
    settle_ready(&mut net, &mut [&mut alice, &mut bob]);
    alice.set_task_extension(task, ENERGY, Some(low())).unwrap();
    alice
        .set_list_extension(list, "example.app/color", Some(vec![0x01]))
        .unwrap();

    // Not uploaded yet: kept in the store.
    let back = restart(&alice, 1, 9);
    assert_eq!(back.task_extensions(task).get(ENERGY), Some(&low()));
    net.settle(&mut [&mut alice, &mut bob]);
    let back = restart(&bob, 2, 9);
    assert_eq!(back.task_extensions(task).get(ENERGY), Some(&low()));

    // A snapshot carries them to a device that starts at it.
    net.sync(&mut alice);
    let at = alice.cursor(list);
    let entry = alice
        .snapshot_entry(list)
        .expect("an owner who read it all");
    net.relay.append(list, &[entry], NOW_MS);
    net.sync(&mut alice);
    let mut tablet = device_of(2, 1);
    tablet.join_list(list, alice.user_id().unwrap());
    assert!(tablet.restart_from(list, at));
    tablet.receive(list, net.relay.fetch(list, at, usize::MAX));
    assert!(tablet.fully_readable(list));
    assert_eq!(tablet.task_extensions(task).get(ENERGY), Some(&low()));
    assert_eq!(
        tablet.list_extensions(list).get("example.app/color"),
        Some(&vec![0x01])
    );
    assert_eq!(tablet.list_ops_version(list), Some(2));
    assert_eq!(tablet.confirmed(list), alice.confirmed(list));
}

#[test]
fn a_guest_counts_as_ready() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);
    alice
        .create_share_link(list, Some("Guests".into()), "https://todomu.app")
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    settle_ready(&mut net, &mut [&mut alice, &mut bob]);
    assert_eq!(alice.list_ops_version(list), Some(2));
    alice.set_task_extension(task, ENERGY, Some(low())).unwrap();
}
