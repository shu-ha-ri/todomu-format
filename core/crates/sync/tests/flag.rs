//! Flagging a task (docs/adr/0039): the `Flagged` field, written alone,
//! synced to everyone in the list, last writer wins.

mod common;

use common::*;
use todomu_model::*;
use todomu_sync::*;

/// Alice creates "Home" with one task and invites Bob as an editor.
fn household(net: &mut Net) -> (Dev, Dev, ListId, TaskId) {
    let mut alice = device(1);
    let mut bob = device(2);
    let list = alice.create_list("Home").unwrap();
    let task = alice.add_task(list, None, "Receipts").unwrap();
    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.sync(&mut alice);
    bob.join_list(list, alice.user_id().unwrap());
    net.settle(&mut [&mut alice, &mut bob]);
    (alice, bob, list, task)
}

fn flagged(d: &Dev, task: TaskId) -> bool {
    d.snapshot().task(task).unwrap().flagged
}

/// The fields of the ops `d` wrote to `list` after the first `before`.
fn written(d: &Dev, list: ListId, before: usize) -> Vec<(TaskId, Vec<TaskField>)> {
    d.pending_ops(list)
        .into_iter()
        .skip(before)
        .filter_map(|o| match o.kind {
            OpKind::UpdateTask { task, fields } => Some((task, fields)),
            _ => None,
        })
        .collect()
}

#[test]
fn a_new_task_is_not_flagged() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let task = a.add_task(list, None, "Receipts").unwrap();
    assert!(!flagged(&a, task));
}

#[test]
fn a_flag_is_one_field_alone_in_its_op() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let task = a.add_task(list, None, "Receipts").unwrap();
    let before = a.pending_ops(list).len();
    a.set_flagged(task, true).unwrap();
    assert_eq!(
        written(&a, list, before),
        [(task, vec![TaskField::Flagged(true)])]
    );
    assert!(flagged(&a, task));
    a.set_flagged(task, false).unwrap();
    assert!(!flagged(&a, task));
    assert_eq!(
        a.set_flagged(TaskId::from_random_bytes([9; 16]), true),
        Err(CommandError::UnknownTask)
    );
}

#[test]
fn a_flag_syncs_to_everyone_in_the_list() {
    let mut net = Net::default();
    let (mut alice, mut bob, _, task) = household(&mut net);
    alice.set_flagged(task, true).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert!(flagged(&bob, task));

    bob.set_flagged(task, false).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert!(!flagged(&alice, task));
}

#[test]
fn the_later_of_two_flags_wins_everywhere() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);
    alice.set_flagged(task, true).unwrap();
    bob.env_mut().now_ms += 1_000;
    bob.set_flagged(task, false).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert!(!flagged(&alice, task));
    assert!(!flagged(&bob, task));
    assert_eq!(alice.confirmed(list), bob.confirmed(list));

    // And the other way round.
    alice.env_mut().now_ms += 5_000;
    alice.set_flagged(task, true).unwrap();
    bob.set_flagged(task, false).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert!(flagged(&alice, task));
    assert!(flagged(&bob, task));
}

#[test]
fn a_flag_and_other_edits_both_survive() {
    let mut net = Net::default();
    let (mut alice, mut bob, _, task) = household(&mut net);
    alice.set_flagged(task, true).unwrap();
    bob.set_title(task, "Receipts 2026").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    for d in [&alice, &bob] {
        let t = d.snapshot().task(task).cloned().unwrap();
        assert!(t.flagged);
        assert_eq!(t.title, "Receipts 2026");
    }
}

#[test]
fn a_subtask_can_be_flagged() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);
    let sub = alice.add_task(list, Some(task), "Scan").unwrap();
    alice.set_flagged(sub, true).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert!(flagged(&bob, sub));
    assert!(!flagged(&bob, task));
}

#[test]
fn the_flag_survives_a_restart() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let task = a.add_task(list, None, "Receipts").unwrap();
    a.set_flagged(task, true).unwrap();
    let back = restart(&a, 1, 7);
    assert!(flagged(&back, task));
}

#[test]
fn a_duplicate_and_a_move_keep_the_flag_in_a_write_of_its_own() {
    let mut a = device(1);
    let home = a.create_list("Home").unwrap();
    let work = a.create_list("Work").unwrap();
    let task = a.add_task(home, None, "Receipts").unwrap();
    let sub = a.add_task(home, Some(task), "Scan").unwrap();
    a.set_flagged(task, true).unwrap();
    a.set_flagged(sub, true).unwrap();
    let plain = a.add_task(home, None, "Plain").unwrap();

    let before = a.pending_ops(home).len();
    let copy = a.duplicate_task(task).unwrap();
    assert!(flagged(&a, copy));
    let copied_sub = a.snapshot().subtasks(copy)[0].id;
    assert!(flagged(&a, copied_sub));
    assert_eq!(
        written(&a, home, before),
        [
            (copy, vec![TaskField::Flagged(true)]),
            (copied_sub, vec![TaskField::Flagged(true)]),
        ]
    );
    // A task that isn't flagged writes no flag.
    let before = a.pending_ops(home).len();
    let plain_copy = a.duplicate_task(plain).unwrap();
    assert!(!flagged(&a, plain_copy));
    assert!(written(&a, home, before).is_empty());

    let before = a.pending_ops(work).len();
    let moved = a.move_task_to_list(task, work).unwrap();
    assert!(flagged(&a, moved));
    let moved_sub = a.snapshot().subtasks(moved)[0].id;
    assert!(flagged(&a, moved_sub));
    assert_eq!(
        written(&a, work, before),
        [
            (moved, vec![TaskField::Flagged(true)]),
            (moved_sub, vec![TaskField::Flagged(true)]),
        ]
    );
}

#[test]
fn a_flag_op_round_trips() {
    // Its number isn't pinned here: it is the next free one when it ships.
    let list = ListId::from_random_bytes([1; 16]);
    let op = Op {
        hlc: Hlc::zero(DeviceId::from_random_bytes([1; 16])),
        list,
        kind: OpKind::UpdateTask {
            task: TaskId::from_random_bytes([2; 16]),
            fields: vec![TaskField::Flagged(true)],
        },
    };
    assert_eq!(Op::decode(list, &op.encode()), Ok(op));
}
