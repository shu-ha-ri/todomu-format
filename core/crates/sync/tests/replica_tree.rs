//! The reading rule of docs/adr/0023: the tree `Replica::snapshot` works out
//! from each task's link. Ops go straight into a replica, so every case can
//! be written with the clocks it needs.

use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use todomu_model::*;
use todomu_sync::*;

fn device(n: u8) -> DeviceId {
    DeviceId::from_random_bytes([n; 16])
}

fn at(ms: u64) -> Hlc {
    Hlc {
        wall_ms: ms,
        counter: 0,
        device: device(1),
    }
}

/// Task `n`. A smaller `n` is a smaller id.
fn task(n: u8) -> TaskId {
    TaskId::from_random_bytes([n; 16])
}

fn list(n: u8) -> ListId {
    ListId::from_random_bytes([n; 16])
}

const HOME: u8 = 1;

/// A replica that holds the list `HOME`. The helpers below write to it.
fn home() -> Replica {
    let mut r = Replica::new();
    create_list(&mut r, HOME);
    r
}

fn create_list(r: &mut Replica, n: u8) {
    r.apply(&Op {
        hlc: at(0),
        list: list(n),
        kind: OpKind::CreateList {
            fields: vec![ListField::Name("l".into())],
        },
    });
}

fn create_in(l: u8, hlc: Hlc, t: u8, parent: Option<u8>) -> Op {
    Op {
        hlc,
        list: list(l),
        kind: OpKind::CreateTask {
            task: task(t),
            parent: parent.map(task),
            fields: vec![TaskField::Title(format!("t{t}"))],
        },
    }
}

fn update(hlc: Hlc, t: u8, fields: Vec<TaskField>) -> Op {
    Op {
        hlc,
        list: list(HOME),
        kind: OpKind::UpdateTask {
            task: task(t),
            fields,
        },
    }
}

/// Creates task `t` in `HOME`, born under `parent`.
fn create(r: &mut Replica, ms: u64, t: u8, parent: Option<u8>) {
    r.apply(&create_in(HOME, at(ms), t, parent));
}

/// Writes `Parent` on `t`: moved under `parent`, or made a task.
fn link(r: &mut Replica, hlc: Hlc, t: u8, parent: Option<u8>) {
    r.apply(&update(hlc, t, vec![TaskField::Parent(parent.map(task))]));
}

/// Deletes `t` the way the command does: what goes along, then the mark.
fn delete(r: &mut Replica, ms: u64, t: u8, with: &[u8]) {
    let with = with.iter().copied().map(task).collect();
    r.apply(&update(at(ms), t, vec![TaskField::DeletedWith(with)]));
    r.apply(&update(at(ms + 1), t, vec![TaskField::Deleted(true)]));
}

/// A shown task's parent and the task it is shown through.
type Shown = (Option<TaskId>, Option<TaskId>);

/// Each shown task with its place.
fn tree(r: &Replica) -> BTreeMap<TaskId, Shown> {
    let s = r.snapshot();
    assert_eq!(check_invariants(&s), vec![]);
    s.tasks.iter().map(|t| (t.id, (t.parent, t.via))).collect()
}

const TOP: Shown = (None, None);

fn under(parent: u8) -> Shown {
    (Some(task(parent)), None)
}

fn through(parent: u8, via: u8) -> Shown {
    (Some(task(parent)), Some(task(via)))
}

fn shown<const N: usize>(rows: [(u8, Shown); N]) -> BTreeMap<TaskId, Shown> {
    rows.into_iter()
        .map(|(t, place)| (task(t), place))
        .collect()
}

#[test]
fn a_self_link_is_no_link() {
    let mut r = home();
    create(&mut r, 1, 1, None);
    link(&mut r, at(2), 1, Some(1));
    // Born under itself: only a broken client writes this.
    create(&mut r, 3, 2, Some(2));
    // A task linked to one that links to itself hangs on a top-level task.
    create(&mut r, 4, 3, Some(1));

    assert_eq!(tree(&r), shown([(1, TOP), (2, TOP), (3, under(1))]));
    assert_eq!(r.ignored_links(list(HOME)), vec![]);
}

#[test]
fn the_oldest_link_of_a_loop_is_ignored() {
    // 1 is put under 2, then 2 under 1: the newer change stands.
    let mut r = home();
    create(&mut r, 1, 1, None);
    create(&mut r, 2, 2, None);
    link(&mut r, at(10), 1, Some(2));
    link(&mut r, at(20), 2, Some(1));
    assert_eq!(tree(&r), shown([(1, TOP), (2, under(1))]));
    assert_eq!(r.ignored_links(list(HOME)), vec![task(1)]);

    // Nothing was stored about it: once 2 is a task again, 1's link counts.
    link(&mut r, at(30), 2, None);
    assert_eq!(tree(&r), shown([(1, under(2)), (2, TOP)]));
    assert_eq!(r.ignored_links(list(HOME)), vec![]);

    // A loop of three, with a fourth task hanging on it.
    let mut r = home();
    for t in 1..=4 {
        create(&mut r, u64::from(t), t, None);
    }
    link(&mut r, at(30), 1, Some(2));
    link(&mut r, at(10), 2, Some(3));
    link(&mut r, at(20), 3, Some(1));
    link(&mut r, at(5), 4, Some(1));
    assert_eq!(
        tree(&r),
        shown([
            (1, under(2)),
            (2, TOP),
            (3, through(2, 1)),
            (4, through(2, 1))
        ])
    );
    assert_eq!(r.ignored_links(list(HOME)), vec![task(2)]);

    // A born link is as old as its task.
    let mut r = home();
    create(&mut r, 1, 1, None);
    create(&mut r, 2, 2, Some(1));
    link(&mut r, at(10), 1, Some(2));
    assert_eq!(tree(&r), shown([(1, under(2)), (2, TOP)]));
    assert_eq!(r.ignored_links(list(HOME)), vec![task(2)]);

    // And no older: 1 was put under 2 before 2 was born under 1.
    let mut r = home();
    create(&mut r, 1, 1, None);
    link(&mut r, at(5), 1, Some(2));
    create(&mut r, 9, 2, Some(1));
    assert_eq!(tree(&r), shown([(1, TOP), (2, under(1))]));
    assert_eq!(r.ignored_links(list(HOME)), vec![task(1)]);

    // A deleted task's link counts in a loop too.
    let mut r = home();
    create(&mut r, 1, 1, None);
    create(&mut r, 2, 2, None);
    link(&mut r, at(10), 1, Some(2));
    link(&mut r, at(20), 2, Some(1));
    delete(&mut r, 30, 2, &[]);
    assert_eq!(tree(&r), shown([(1, TOP)]));
    assert_eq!(r.ignored_links(list(HOME)), vec![task(1)]);
}

#[test]
fn equal_clocks_ignore_the_smaller_id() {
    for first in [1, 2] {
        let mut r = home();
        create(&mut r, 1, 1, None);
        create(&mut r, 2, 2, None);
        // Whichever is applied first.
        link(&mut r, at(10), first, Some(3 - first));
        link(&mut r, at(10), 3 - first, Some(first));
        assert_eq!(tree(&r), shown([(1, TOP), (2, under(1))]));
        assert_eq!(r.ignored_links(list(HOME)), vec![task(1)]);
    }

    // The id decides only when the whole clock is equal: the counter and
    // the device come first.
    let earlier = [
        (
            Hlc {
                counter: 1,
                ..at(10)
            },
            at(10),
        ),
        (
            Hlc {
                device: device(2),
                ..at(10)
            },
            at(10),
        ),
    ];
    for (later, sooner) in earlier {
        let mut r = home();
        create(&mut r, 1, 1, None);
        create(&mut r, 2, 2, None);
        link(&mut r, later, 1, Some(2));
        link(&mut r, sooner, 2, Some(1));
        assert_eq!(tree(&r), shown([(1, under(2)), (2, TOP)]));
        assert_eq!(r.ignored_links(list(HOME)), vec![task(2)]);
    }
}

#[test]
fn a_link_into_another_list_reads_as_unknown() {
    const WORK: u8 = 2;
    let mut r = home();
    create_list(&mut r, WORK);
    r.apply(&create_in(WORK, at(1), 9, None));
    // Moved under a task of Work, and under one nobody created.
    create(&mut r, 2, 1, None);
    link(&mut r, at(3), 1, Some(9));
    create(&mut r, 4, 2, None);
    link(&mut r, at(5), 2, Some(8));
    // Born under a task of Work: as born under an unknown task.
    create(&mut r, 6, 3, Some(9));

    assert_eq!(tree(&r), shown([(1, TOP), (2, TOP), (9, TOP)]));
    let s = r.snapshot();
    assert!(s.subtasks(task(9)).is_empty());
    assert_eq!(s.task(task(1)).unwrap().list_id, list(HOME));
}

#[test]
fn born_under_a_gone_parent_goes_with_it() {
    let mut r = home();
    create(&mut r, 1, 1, None);
    create(&mut r, 2, 2, Some(1));
    // Born under a sub-task: shown flat while its parent is there.
    create(&mut r, 3, 3, Some(2));
    // Born under a task that was never created.
    create(&mut r, 4, 4, Some(8));
    create(&mut r, 5, 5, Some(4));
    assert_eq!(
        tree(&r),
        shown([(1, TOP), (2, under(1)), (3, through(1, 2))])
    );

    // An older app's delete names nothing; a born sub-task needs no name.
    r.apply(&update(at(10), 1, vec![TaskField::Deleted(true)]));
    assert_eq!(tree(&r), shown([]));
}

#[test]
fn moved_under_a_deleted_parent_is_top_level_unless_named() {
    // 1 is moved under 2. 3 is moved under 1, so it is shown through it.
    let moved = || {
        let mut r = home();
        for t in 1..=3 {
            create(&mut r, u64::from(t), t, None);
        }
        link(&mut r, at(10), 1, Some(2));
        link(&mut r, at(11), 3, Some(1));
        r
    };

    // The deleting device had not seen the moves.
    let mut r = moved();
    delete(&mut r, 20, 2, &[]);
    assert_eq!(tree(&r), shown([(1, TOP), (3, under(1))]));

    // It had seen both.
    let mut r = moved();
    delete(&mut r, 20, 2, &[1, 3]);
    assert_eq!(tree(&r), shown([]));

    // It had seen only the first: the other one stays.
    let mut r = moved();
    delete(&mut r, 20, 2, &[1]);
    assert_eq!(tree(&r), shown([(3, TOP)]));

    // Cut off between the two writes, nothing has happened.
    let mut r = moved();
    r.apply(&update(
        at(20),
        2,
        vec![TaskField::DeletedWith(vec![task(1), task(3)])],
    ));
    assert_eq!(
        tree(&r),
        shown([(1, under(2)), (2, TOP), (3, through(2, 1))])
    );
}

#[test]
fn the_deleted_task_it_hangs_on_decides() {
    // 2 is a sub-task of 1. 3 is moved under 2, so it is shown through it.
    let moved = || {
        let mut r = home();
        create(&mut r, 1, 1, None);
        create(&mut r, 2, 2, Some(1));
        create(&mut r, 3, 3, None);
        link(&mut r, at(10), 3, Some(2));
        r
    };

    // 2 is deleted and takes 3 along. When 1 is deleted later, 3 is not on
    // screen and that delete can't name it: 3 must not come back.
    let mut r = moved();
    delete(&mut r, 20, 2, &[3]);
    assert_eq!(tree(&r), shown([(1, TOP)]));
    delete(&mut r, 30, 1, &[]);
    assert_eq!(tree(&r), shown([]));

    // At the same time: 2's delete had not seen the move, 1's had. 3 hangs
    // on 2, so 2's delete decides and 3 stays.
    let mut r = moved();
    delete(&mut r, 20, 2, &[]);
    delete(&mut r, 30, 1, &[2, 3]);
    assert_eq!(tree(&r), shown([(3, TOP)]));
}

#[test]
fn a_chain_shows_under_the_top_task_with_its_via() {
    let mut r = home();
    create(&mut r, 1, 1, None);
    create(&mut r, 2, 2, None);
    create(&mut r, 3, 3, Some(2));
    create(&mut r, 4, 4, None);
    // 2, which has the sub-task 3, goes under 1. Then 4 goes under 3.
    link(&mut r, at(10), 2, Some(1));
    link(&mut r, at(11), 4, Some(3));
    assert_eq!(
        tree(&r),
        shown([
            (1, TOP),
            (2, under(1)),
            (3, through(1, 2)),
            (4, through(1, 3))
        ])
    );

    // 3 was not rewritten, so it follows 2 out again.
    link(&mut r, at(20), 2, None);
    assert_eq!(
        tree(&r),
        shown([(1, TOP), (2, TOP), (3, under(2)), (4, through(2, 3))])
    );
}

#[test]
fn a_task_pulled_out_survives_its_old_parents_delete() {
    // 2 is born under 1, 3 is moved under 1. Both are pulled out: 2 is made
    // a task, 3 goes under 4. The delete of 1 still names both, whether its
    // clock is the older or the newer one.
    for delete_at in [5, 30] {
        let mut r = home();
        create(&mut r, 1, 1, None);
        create(&mut r, 2, 2, Some(1));
        create(&mut r, 3, 3, None);
        create(&mut r, 4, 4, None);
        link(&mut r, at(4), 3, Some(1));
        link(&mut r, at(10), 2, None);
        link(&mut r, at(11), 3, Some(4));
        delete(&mut r, delete_at, 1, &[2, 3]);
        assert_eq!(tree(&r), shown([(2, TOP), (3, under(4)), (4, TOP)]));
    }
}

#[test]
fn of_two_deletes_one_list_wins() {
    // 2 and 3 were moved under 1, 4 was born there. One device deletes 1
    // and names 2, the other names 3.
    let ops = |first: &[u8], second: &[u8]| {
        let mut r = home();
        for t in 1..=3 {
            create(&mut r, u64::from(t), t, None);
        }
        create(&mut r, 4, 4, Some(1));
        link(&mut r, at(10), 2, Some(1));
        link(&mut r, at(11), 3, Some(1));
        delete(&mut r, 20, 1, first);
        delete(&mut r, 30, 1, second);
        r
    };
    assert_eq!(tree(&ops(&[2, 4], &[3, 4])), shown([(2, TOP)]));
    assert_eq!(tree(&ops(&[3, 4], &[2, 4])), shown([(3, TOP)]));
}

#[test]
fn the_newest_parent_write_wins_with_its_position() {
    let first = FractionalIndex::first();
    let second = FractionalIndex::between(Some(&first), None).unwrap();
    let third = FractionalIndex::between(Some(&second), None).unwrap();
    let change = |ms, parent: u8, key: &FractionalIndex| {
        update(
            at(ms),
            1,
            vec![
                TaskField::Parent(Some(task(parent))),
                TaskField::SortKey(key.clone()),
            ],
        )
    };
    let read = |ops: &[Op]| {
        let both_ways = [ops.to_vec(), ops.iter().rev().cloned().collect()].map(|ops| {
            let mut r = home();
            for t in 1..=3 {
                create(&mut r, u64::from(t), t, None);
            }
            ops.iter().for_each(|op| r.apply(op));
            let t = r.snapshot().task(task(1)).cloned().unwrap();
            (t.parent, t.sort_key, t.title)
        });
        assert_eq!(both_ways[0], both_ways[1]);
        both_ways[0].clone()
    };

    // Put under 2 and under 3 at the same time.
    assert_eq!(
        read(&[change(10, 2, &second), change(20, 3, &third)]),
        (Some(task(3)), third.clone(), "t1".to_string())
    );
    // A parent change and a reorder: the new parent, the newer position.
    let reorder = |ms| update(at(ms), 1, vec![TaskField::SortKey(third.clone())]);
    assert_eq!(
        read(&[change(10, 2, &second), reorder(20)]).0,
        Some(task(2))
    );
    assert_eq!(read(&[change(10, 2, &second), reorder(20)]).1, third);
    assert_eq!(read(&[reorder(10), change(20, 2, &second)]).1, second);
    // A parent change and another edit of the same task: both apply.
    let rename = update(at(5), 1, vec![TaskField::Title("renamed".into())]);
    assert_eq!(
        read(&[rename, change(10, 2, &second)]),
        (Some(task(2)), second.clone(), "renamed".to_string())
    );
}

#[test]
fn a_parent_change_counts_as_a_touch() {
    let mut r = home();
    create(&mut r, 1, 1, None);
    create(&mut r, 2, 2, None);
    link(&mut r, at(50), 2, Some(1));
    let s = r.snapshot();
    assert_eq!(s.task(task(2)).unwrap().last_touched, at(50));
    // Only the moved task was written.
    assert_eq!(s.task(task(1)).unwrap().last_touched, at(1));

    link(&mut r, at(60), 2, None);
    assert_eq!(r.snapshot().task(task(2)).unwrap().last_touched, at(60));
}

/// What one random op writes on its task.
#[derive(Clone, Debug)]
enum Write {
    Parent(Option<u8>),
    DeletedWith(Vec<u8>),
    Deleted,
}

/// Task 0 is never created, so a link can lead to an unknown task.
fn any_parent() -> impl Strategy<Value = Option<u8>> {
    prop::option::weighted(0.75, 0u8..7)
}

fn any_write() -> impl Strategy<Value = Write> {
    prop_oneof![
        12 => any_parent().prop_map(Write::Parent),
        2 => prop::collection::vec(1u8..7, 0..4).prop_map(Write::DeletedWith),
        1 => Just(Write::Deleted),
    ]
}

proptest! {
    /// Tasks 1 to 6, most of them created, each born anywhere. Then random
    /// parent changes and deletes. Applied in any order, with duplicates,
    /// they give the same tree, and the tree keeps the one shown level.
    #[test]
    fn apply_order_does_not_change_the_tree(
        born in prop::collection::vec(prop::option::weighted(0.9, any_parent()), 6),
        script in prop::collection::vec((1u8..7, any_write(), 1u64..12, 1u8..3), 1..30),
        order in prop::collection::vec(any::<usize>(), 0..120),
    ) {
        // The creates share one clock, and the writes have few to pick from,
        // so two tasks often have equal clocks. Two writes on one task never
        // do: with one clock, the one applied later would win.
        let mut used = BTreeSet::new();
        let creates = (1u8..).zip(born).filter_map(|(t, parent)| {
            Some(create_in(HOME, at(0), t, parent?))
        });
        let writes = script
            .into_iter()
            .filter(|(t, _, ms, dev)| used.insert((*t, *ms, *dev)))
            .map(|(t, write, ms, dev)| {
                let hlc = Hlc { device: device(dev), ..at(ms) };
                let field = match write {
                    Write::Parent(parent) => TaskField::Parent(parent.map(task)),
                    Write::DeletedWith(with) => {
                        TaskField::DeletedWith(with.into_iter().map(task).collect())
                    }
                    Write::Deleted => TaskField::Deleted(true),
                };
                update(hlc, t, vec![field])
            });
        let ops: Vec<Op> = creates.chain(writes).collect();
        let mut mixed = ops.clone();
        for (i, &j) in order.iter().enumerate() {
            let len = mixed.len();
            if i % 3 == 0 {
                mixed.push(mixed[j % len].clone());
            } else {
                mixed.swap(i % len, j % len);
            }
        }

        let mut r1 = home();
        let mut r2 = home();
        ops.iter().for_each(|o| r1.apply(o));
        mixed.iter().rev().for_each(|o| r2.apply(o));
        prop_assert_eq!(&r1, &r2);
        let s = r1.snapshot();
        prop_assert_eq!(&s, &r2.snapshot());
        prop_assert_eq!(r1.ignored_links(list(HOME)), r2.ignored_links(list(HOME)));

        prop_assert_eq!(check_invariants(&s), vec![]);
        for t in &s.tasks {
            let Some(parent) = t.parent else {
                prop_assert_eq!(t.via, None);
                continue;
            };
            // Its parent is a shown top-level task.
            prop_assert_eq!(s.task(parent).map(|p| p.parent), Some(None));
            // It is shown through a sub-task of that parent.
            if let Some(via) = t.via {
                prop_assert_eq!(s.task(via).and_then(|v| v.parent), Some(parent));
            }
        }
    }
}
