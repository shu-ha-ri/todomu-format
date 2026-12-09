//! Conflict behaviour (docs/adr/0001-conflict-model.md), through the full
//! encrypted pipeline where devices are involved.

mod common;

use common::*;
use proptest::prelude::*;
use todomu_model::*;
use todomu_sync::*;

/// Two devices of one person, both following a fresh list.
fn pair(net: &mut Net) -> (Dev, Dev, ListId) {
    let mut a = device_of(1, 0);
    let mut b = device_of(1, 1);
    let list = a.create_list("Home").unwrap();
    net.sync(&mut a);
    b.join_list(list, a.user_id().unwrap());
    net.settle(&mut [&mut a, &mut b]);
    (a, b, list)
}

#[test]
fn concurrent_edits_to_different_fields_both_survive() {
    let mut net = Net::default();
    let (mut a, mut b, list) = pair(&mut net);
    let t = a.add_task(list, None, "Buy milk").unwrap();
    net.settle(&mut [&mut a, &mut b]);

    a.set_title(t, "Buy oat milk").unwrap();
    b.set_notes(t, Some("the barista one".into())).unwrap();
    net.settle(&mut [&mut a, &mut b]);

    assert_eq!(a.confirmed(list), b.confirmed(list));
    let task = a.snapshot().task(t).cloned().unwrap();
    assert_eq!(task.title, "Buy oat milk");
    assert_eq!(task.notes.as_deref(), Some("the barista one"));
}

#[test]
fn concurrent_edits_to_one_field_resolve_to_the_later_hlc() {
    let mut net = Net::default();
    let (mut a, mut b, list) = pair(&mut net);
    let t = a.add_task(list, None, "x").unwrap();
    net.settle(&mut [&mut a, &mut b]);

    a.env_mut().now_ms += 1_000;
    b.env_mut().now_ms += 2_000; // b edits later
    a.set_title(t, "from a").unwrap();
    b.set_title(t, "from b").unwrap();
    // a uploads last, but b's edit still wins.
    net.sync(&mut b);
    net.settle(&mut [&mut a, &mut b]);

    assert_eq!(a.confirmed(list), b.confirmed(list));
    assert_eq!(a.snapshot().task(t).unwrap().title, "from b");
}

#[test]
fn a_subtask_added_to_a_concurrently_deleted_task_is_hidden() {
    let mut net = Net::default();
    let (mut a, mut b, list) = pair(&mut net);
    let parent = a.add_task(list, None, "Trip").unwrap();
    net.settle(&mut [&mut a, &mut b]);

    a.delete_task(parent).unwrap();
    let sub = b.add_task(list, Some(parent), "Passport").unwrap();
    net.settle(&mut [&mut a, &mut b]);

    assert_eq!(a.confirmed(list), b.confirmed(list));
    let s = a.snapshot();
    assert!(s.task(sub).is_none());
    assert!(check_invariants(&s).is_empty());
}

#[test]
fn an_op_in_one_list_cannot_touch_a_task_in_another() {
    let dev = DeviceId::from_random_bytes([1; 16]);
    let at = |ms| Hlc {
        wall_ms: ms,
        counter: 0,
        device: dev,
    };
    let (home, work) = (
        ListId::from_random_bytes([1; 16]),
        ListId::from_random_bytes([2; 16]),
    );
    let t = TaskId::from_random_bytes([3; 16]);
    let mut r = Replica::new();
    for list in [home, work] {
        r.apply(&Op {
            hlc: at(1),
            list,
            kind: OpKind::CreateList {
                fields: vec![ListField::Name("l".into())],
            },
        });
    }
    r.apply(&Op {
        hlc: at(2),
        list: home,
        kind: OpKind::CreateTask {
            task: t,
            parent: None,
            fields: vec![TaskField::Title("mine".into())],
        },
    });
    // An op in Work's log (decrypted with Work's key) aimed at Home's task.
    r.apply(&Op {
        hlc: at(3),
        list: work,
        kind: OpKind::UpdateTask {
            task: t,
            fields: vec![TaskField::Title("hijacked".into())],
        },
    });
    let s = r.snapshot();
    assert_eq!(s.task(t).unwrap().title, "mine");
    assert!(check_invariants(&s).is_empty());
}

#[test]
fn deleting_a_list_hides_its_tasks() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    a.add_task(list, None, "x").unwrap();
    a.delete_list(list).unwrap();
    let s = a.snapshot();
    assert!(s.lists.is_empty() && s.tasks.is_empty());
}

#[test]
fn subtasks_are_one_level_only() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let p = a.add_task(list, None, "p").unwrap();
    let c = a.add_task(list, Some(p), "c").unwrap();
    assert_eq!(
        a.add_task(list, Some(c), "gc"),
        Err(CommandError::ParentIsSubtask)
    );
}

#[test]
fn reordering_never_conflicts() {
    let mut net = Net::default();
    let (mut a, mut b, list) = pair(&mut net);
    let ids: Vec<TaskId> = (0..5)
        .map(|i| a.add_task(list, None, format!("{i}")).unwrap())
        .collect();
    net.settle(&mut [&mut a, &mut b]);
    a.move_task(ids[4], 0).unwrap();
    b.move_task(ids[0], 4).unwrap();
    net.settle(&mut [&mut a, &mut b]);
    assert_eq!(a.confirmed(list), b.confirmed(list));
    let order: Vec<TaskId> = a
        .snapshot()
        .list_view(list)
        .iter()
        .map(|e| e.task)
        .collect();
    assert_eq!(order, vec![ids[4], ids[1], ids[2], ids[3], ids[0]]);
}

#[test]
fn membership_merges_by_hlc() {
    let dev = DeviceId::from_random_bytes([1; 16]);
    let at = |ms| Hlc {
        wall_ms: ms,
        counter: 0,
        device: dev,
    };
    let list = ListId::from_random_bytes([1; 16]);
    let user = UserId([5; 32]);
    let member = Member {
        user,
        keys: MemberKeys {
            sign: [1; 32],
            agree: [2; 32],
        },
        role: Role::Editor,
        display_name: Some("Anna".into()),
    };
    let ops = [
        Op {
            hlc: at(1),
            list,
            kind: OpKind::CreateList {
                fields: vec![ListField::Name("Shared".into())],
            },
        },
        Op {
            hlc: at(2),
            list,
            kind: OpKind::UpdateList {
                fields: vec![ListField::Member {
                    user,
                    member: Some(member),
                }],
            },
        },
        Op {
            hlc: at(3),
            list,
            kind: OpKind::UpdateList {
                fields: vec![ListField::Member { user, member: None }],
            },
        },
    ];
    let mut r1 = Replica::new();
    ops.iter().for_each(|o| r1.apply(o));
    let mut r2 = Replica::new();
    ops.iter().rev().for_each(|o| r2.apply(o));
    assert_eq!(r1, r2);
    assert!(
        r1.snapshot().lists[0].members.is_empty(),
        "removal at a later HLC wins"
    );
}

#[test]
fn ops_round_trip_through_the_encoding() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let t = a.add_task(list, None, "x").unwrap();
    a.set_planned_for(
        t,
        Some(When::Date(
            chrono::NaiveDate::from_ymd_opt(2026, 11, 4).unwrap(),
        )),
    )
    .unwrap();
    for op in a.pending_ops(list) {
        assert_eq!(Op::decode(list, &op.encode()).unwrap(), op);
        assert_eq!(Op::decode(list, &op.encode_v2(None)).unwrap(), op);
    }
    assert_eq!(Op::decode(list, &[0x02, 0]), Err(DecodeError::Malformed));
    assert_eq!(
        Op::decode(list, &[0x03, 0]),
        Err(DecodeError::UnsupportedVersion(3))
    );
    assert_eq!(
        Op::decode(list, &[0x01, 0xff, 0xff]),
        Err(DecodeError::Malformed)
    );
    assert_eq!(Op::decode(list, &[]), Err(DecodeError::Malformed));
}

#[test]
fn the_parent_fields_are_numbers_11_and_12() {
    // An app from before docs/adr/0023 knows fields 0 to 10 and drops an op
    // that holds another one, whole. So these two numbers never change.
    let s = TaskId::from_random_bytes([3; 16]);
    let parent = postcard::to_allocvec(&TaskField::Parent(None)).unwrap();
    let with = postcard::to_allocvec(&TaskField::DeletedWith(vec![s])).unwrap();
    assert_eq!((parent[0], with[0]), (11, 12));

    let list = ListId::from_random_bytes([1; 16]);
    let op = Op {
        hlc: Hlc::zero(DeviceId::from_random_bytes([1; 16])),
        list,
        kind: OpKind::UpdateTask {
            task: s,
            fields: vec![TaskField::Parent(Some(s)), TaskField::DeletedWith(vec![s])],
        },
    };
    assert_eq!(Op::decode(list, &op.encode()).unwrap(), op);
}

proptest! {
    /// Two devices make random edits offline; their ops merge to the same
    /// state in any order, with duplicates.
    #[test]
    fn merge_order_does_not_matter(script in prop::collection::vec((0u8..2, 0u8..6, any::<u16>()), 1..40),
                                   order in prop::collection::vec(any::<usize>(), 0..200)) {
        let mut net = Net::default();
        let (a, b, list) = pair(&mut net);
        let base = a.confirmed(list).unwrap().clone();
        let mut devs = [a, b];
        for (who, action, n) in script {
            let d = &mut devs[usize::from(who)];
            d.env_mut().now_ms += u64::from(n % 5_000);
            let tasks: Vec<TaskId> = d.snapshot().tasks.iter().map(|t| t.id).collect();
            let pick = |tasks: &[TaskId]| tasks.get(usize::from(n) % tasks.len().max(1)).copied();
            let _ = match (action, pick(&tasks)) {
                (0, _) | (_, None) => d.add_task(list, None, format!("t{n}")).map(drop),
                (1, Some(t)) => d.set_title(t, format!("title {n}")),
                (2, Some(t)) => d.move_task(t, usize::from(n % 7)),
                (3, Some(t)) => d.delete_task(t),
                (4, Some(t)) => d.add_task(list, Some(t), "sub").map(drop),
                (_, Some(t)) => d.let_go(t),
            };
        }
        let mut all: Vec<Op> = devs.iter().flat_map(|d| d.pending_ops(list)).collect();
        for (i, &j) in order.iter().enumerate() {
            let len = all.len();
            if i % 3 == 0 { all.push(all[j % len].clone()); } else { all.swap(i % len, j % len); }
        }
        let mut r1 = base.clone();
        let mut r2 = base;
        all.iter().for_each(|o| r1.apply(o));
        all.iter().rev().for_each(|o| r2.apply(o));
        prop_assert_eq!(&r1, &r2);
        prop_assert!(check_invariants(&r1.snapshot()).is_empty());
    }
}
