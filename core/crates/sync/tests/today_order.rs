//! My own order of Today (docs/adr/0043): `TodayPlace` fields in my
//! personal list, last writer wins per task, in ops of their own.

mod common;

use chrono::{DateTime, NaiveDate, Utc};
use common::*;
use std::collections::BTreeMap;
use todomu_model::*;
use todomu_sync::*;

fn now(d: &Dev) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(i64::try_from(d.env().now_ms).unwrap()).unwrap()
}

fn today() -> Option<When> {
    Some(When::Date(NaiveDate::from_ymd_opt(2026, 11, 4).unwrap()))
}

/// Today's tasks on `d`, by title: priority, then the rest.
fn shown(d: &Dev) -> Vec<String> {
    let view = d.today(now(d), Tz::UTC, &ViewSettings::default());
    let s = d.snapshot();
    view.all()
        .map(|i| s.task(i.task).unwrap().title.clone())
        .collect()
}

fn drag(d: &mut Dev, task: TaskId, index: usize) {
    let at = now(d);
    d.move_today_task(task, index, at, Tz::UTC, &ViewSettings::default())
        .unwrap();
}

/// A list "Home" with tasks a, b, c, d planned for today; returns them.
fn home(d: &mut Dev) -> (ListId, Vec<TaskId>) {
    let list = d.create_list("Home").unwrap();
    let tasks = ["a", "b", "c", "d"]
        .into_iter()
        .map(|t| {
            let id = d.add_task(list, None, t).unwrap();
            d.set_planned_for(id, today()).unwrap();
            id
        })
        .collect();
    (list, tasks)
}

/// My personal list: the one list I made that the snapshot doesn't show.
fn personal_list(d: &Dev) -> ListId {
    let shown: Vec<ListId> = d.snapshot().lists.iter().map(|l| l.id).collect();
    let mine: Vec<ListId> = d
        .lists()
        .into_iter()
        .filter(|l| !shown.contains(l) && d.creator(*l) == d.user_id())
        .collect();
    assert_eq!(mine.len(), 1, "one personal list");
    mine[0]
}

/// The list ops `d` hasn't uploaded to `list` yet, their fields.
fn unsent(d: &Dev, list: ListId) -> Vec<Vec<ListField>> {
    d.pending_ops(list)
        .into_iter()
        .filter_map(|op| match op.kind {
            OpKind::UpdateList { fields } => Some(fields),
            _ => None,
        })
        .collect()
}

/// Another device of person `person`, following the lists `first` made.
fn second_device(net: &mut Net, first: &mut Dev, person: u8) -> Dev {
    net.settle(&mut [first]);
    let me = first.user_id().unwrap();
    let mut d = device_of(person, 1);
    for list in first.lists() {
        if first.creator(list) == Some(me) {
            d.join_list(list, me);
        }
    }
    net.settle(&mut [&mut d]);
    d
}

#[test]
fn a_drag_is_one_op_of_places_in_my_personal_list() {
    let mut d = device(1);
    let (list, t) = home(&mut d);
    assert_eq!(shown(&d), ["a", "b", "c", "d"]);
    let ops_in_home = d.pending_ops(list).len();

    // c to the top: only c needs a place.
    drag(&mut d, t[2], 0);
    assert_eq!(shown(&d), ["c", "a", "b", "d"]);
    let personal = personal_list(&d);
    let writes = unsent(&d, personal);
    let last = writes.last().unwrap();
    assert!(matches!(
        last.as_slice(),
        [ListField::TodayPlace { task, place: Some(_) }] if *task == t[2]
    ));
    // Nothing in the list's own log.
    assert_eq!(d.pending_ops(list).len(), ops_in_home);

    // a below b: the run down to it, c, b and a, all placed; c keeps its
    // place, b and a get theirs, in one op.
    drag(&mut d, t[0], 2);
    assert_eq!(shown(&d), ["c", "b", "a", "d"]);
    let writes = unsent(&d, personal);
    let tasks: Vec<TaskId> = writes
        .last()
        .unwrap()
        .iter()
        .map(|f| match f {
            ListField::TodayPlace {
                task,
                place: Some(_),
            } => *task,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(tasks, [t[1], t[0]]);

    // a between c and b: both neighbours placed, one place.
    drag(&mut d, t[0], 1);
    assert_eq!(shown(&d), ["c", "a", "b", "d"]);
    assert_eq!(unsent(&d, personal).last().unwrap().len(), 1);
    assert_eq!(d.today_places().len(), 3);
}

#[test]
fn a_task_not_in_today_is_refused() {
    let mut d = device(1);
    let (list, _) = home(&mut d);
    let later = d.add_task(list, None, "later").unwrap();
    let at = now(&d);
    assert_eq!(
        d.move_today_task(later, 0, at, Tz::UTC, &ViewSettings::default()),
        Err(CommandError::NotInToday)
    );
    assert_eq!(
        d.move_today_task(
            TaskId::from_random_bytes([9; 16]),
            0,
            at,
            Tz::UTC,
            &ViewSettings::default()
        ),
        Err(CommandError::UnknownTask)
    );
    assert!(d.today_places().is_empty());
}

#[test]
fn flagging_clears_the_place_and_unflagging_keeps_it() {
    let mut d = device(1);
    let (_, t) = home(&mut d);
    drag(&mut d, t[3], 0);
    drag(&mut d, t[2], 1);
    assert_eq!(shown(&d), ["d", "c", "a", "b"]);
    let personal = personal_list(&d);
    let before = unsent(&d, personal).len();

    // A flagged task I haven't placed comes first, under "Priority".
    d.set_flagged(t[1], true).unwrap();
    assert_eq!(shown(&d), ["b", "d", "c", "a"]);
    // b had no place: nothing written to the personal list.
    assert_eq!(unsent(&d, personal).len(), before);

    // Flagging a placed task clears its place, alone in an op.
    d.set_flagged(t[2], true).unwrap();
    assert_eq!(
        unsent(&d, personal).last().unwrap(),
        &[ListField::TodayPlace {
            task: t[2],
            place: None
        }]
    );
    assert_eq!(shown(&d)[..2], ["b", "c"]);

    // Unflagging changes no place; b goes after the placed d.
    d.set_flagged(t[1], false).unwrap();
    let places = d.today_places();
    assert_eq!(shown(&d), ["c", "d", "a", "b"]);
    // A flagged task dragged down stays in Priority (docs/adr/0044), and
    // is placed there.
    drag(&mut d, t[2], 3);
    assert_eq!(shown(&d), ["c", "d", "a", "b"]);
    assert!(d.today_places().contains_key(&t[2]));
    assert!(places.keys().all(|k| d.today_places().contains_key(k)));
}

#[test]
fn a_drag_stays_in_its_section() {
    let mut d = device(1);
    let (_, t) = home(&mut d);
    d.set_flagged(t[1], true).unwrap();
    assert_eq!(shown(&d), ["b", "a", "c", "d"]);
    // d to the very top: the top of the rest, just under Priority.
    drag(&mut d, t[3], 0);
    assert_eq!(shown(&d), ["b", "d", "a", "c"]);
    // Placing it there places nothing in Priority.
    assert!(!d.today_places().contains_key(&t[1]));
    // b to the very bottom: the bottom of Priority, still first.
    drag(&mut d, t[1], 3);
    assert_eq!(shown(&d), ["b", "d", "a", "c"]);
}

#[test]
fn dragging_above_an_unplaced_flagged_task_places_it_too() {
    let mut d = device(1);
    let (_, t) = home(&mut d);
    d.set_flagged(t[1], true).unwrap();
    d.set_flagged(t[2], true).unwrap();
    assert_eq!(shown(&d), ["b", "c", "a", "d"]);
    drag(&mut d, t[2], 0);
    assert_eq!(shown(&d), ["c", "b", "a", "d"]);
    let places = d.today_places();
    assert!(places[&t[2]] < places[&t[1]]);
}

#[test]
fn places_of_tasks_that_are_gone_are_cleared_with_the_next_drag() {
    let mut d = device(1);
    let (_, t) = home(&mut d);
    drag(&mut d, t[3], 0);
    drag(&mut d, t[2], 0);
    d.delete_task(t[3]).unwrap();
    // A task that is gone keeps its place until the next drag.
    assert!(d.today_places().contains_key(&t[3]));
    drag(&mut d, t[1], 0);
    let personal = personal_list(&d);
    let last = unsent(&d, personal).pop().unwrap();
    assert!(last.contains(&ListField::TodayPlace {
        task: t[3],
        place: None
    }));
    assert!(!d.today_places().contains_key(&t[3]));
    assert_eq!(shown(&d), ["b", "c", "a"]);
}

#[test]
fn a_drag_keeps_the_places_of_tasks_in_lists_this_device_hasnt_read() {
    let mut net = Net::default();
    let mut phone = device_of(1, 0);
    let (home_list, t) = home(&mut phone);
    let work = phone.create_list("Work").unwrap();
    let w = phone.add_task(work, None, "w").unwrap();
    phone.set_planned_for(w, today()).unwrap();
    drag(&mut phone, w, 0);
    assert_eq!(shown(&phone), ["w", "a", "b", "c", "d"]);
    net.settle(&mut [&mut phone]);

    // A new device of mine that has read my personal list and Home, not
    // Work yet.
    let me = phone.user_id().unwrap();
    let mut laptop = device_of(1, 1);
    laptop.join_list(personal_list(&phone), me);
    laptop.join_list(home_list, me);
    net.settle(&mut [&mut laptop]);
    assert!(laptop.today_places().contains_key(&w));
    drag(&mut laptop, t[3], 0);
    assert!(laptop.today_places().contains_key(&w));

    net.settle(&mut [&mut phone, &mut laptop]);
    assert!(phone.today_places().contains_key(&w));
    assert_eq!(shown(&phone), ["d", "w", "a", "b", "c"]);
}

#[test]
fn a_task_moved_to_another_list_keeps_its_place() {
    let mut d = device(1);
    let (_, t) = home(&mut d);
    let work = d.create_list("Work").unwrap();
    drag(&mut d, t[3], 0);
    assert_eq!(shown(&d), ["d", "a", "b", "c"]);
    let place = d.today_places()[&t[3]].clone();
    let moved = d.move_task_to_list(t[3], work).unwrap();
    assert_eq!(shown(&d), ["d", "a", "b", "c"]);
    let places = d.today_places();
    assert_eq!(places.get(&moved), Some(&place));
    assert!(!places.contains_key(&t[3]));
}

#[test]
fn places_follow_me_to_my_other_device_and_the_later_one_wins() {
    let mut net = Net::default();
    let mut phone = device_of(1, 0);
    let (_, t) = home(&mut phone);
    drag(&mut phone, t[3], 0);
    let mut laptop = second_device(&mut net, &mut phone, 1);
    assert_eq!(shown(&laptop), ["d", "a", "b", "c"]);

    // Both drag b, offline; the laptop later.
    drag(&mut phone, t[1], 0);
    laptop.env_mut().now_ms += 1_000;
    drag(&mut laptop, t[1], 4);
    assert_eq!(shown(&phone), ["b", "d", "a", "c"]);
    assert_eq!(shown(&laptop), ["d", "a", "c", "b"]);
    net.settle(&mut [&mut phone, &mut laptop]);
    assert_eq!(phone.today_places(), laptop.today_places());
    assert_eq!(shown(&phone), shown(&laptop));
    assert_eq!(*shown(&phone).last().unwrap(), "b");
    let personal = personal_list(&phone);
    assert_eq!(phone.confirmed(personal), laptop.confirmed(personal));
}

#[test]
fn people_i_share_a_list_with_keep_their_own_order() {
    let mut net = Net::default();
    let mut alice = device(1);
    let mut bob = device(2);
    let (list, t) = home(&mut alice);
    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.sync(&mut alice);
    bob.join_list(list, alice.user_id().unwrap());
    net.settle(&mut [&mut alice, &mut bob]);
    let shared_log = net.relay.fetch(list, 0, usize::MAX).len();

    drag(&mut alice, t[3], 0);
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(shown(&alice), ["d", "a", "b", "c"]);
    assert_eq!(shown(&bob), ["a", "b", "c", "d"]);
    assert!(bob.today_places().is_empty());
    // Not a byte in the shared list's log.
    assert_eq!(net.relay.fetch(list, 0, usize::MAX).len(), shared_log);

    drag(&mut bob, t[0], 3);
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(shown(&alice), ["d", "a", "b", "c"]);
    assert_eq!(shown(&bob), ["b", "c", "d", "a"]);
}

#[test]
fn places_merge_per_task_in_any_order() {
    let list = ListId::from_random_bytes([1; 16]);
    let at = |ms, dev: u8| Hlc {
        wall_ms: ms,
        counter: 0,
        device: DeviceId::from_random_bytes([dev; 16]),
    };
    let (x, y) = (
        TaskId::from_random_bytes([2; 16]),
        TaskId::from_random_bytes([3; 16]),
    );
    let place = |s: &str| Some(FractionalIndex::parse(s).unwrap());
    let ops = [
        Op {
            hlc: at(1, 1),
            list,
            kind: OpKind::CreateList {
                fields: vec![ListField::Personal(true)],
            },
        },
        Op {
            hlc: at(2, 1),
            list,
            kind: OpKind::UpdateList {
                fields: vec![
                    ListField::TodayPlace {
                        task: x,
                        place: place("a"),
                    },
                    ListField::TodayPlace {
                        task: y,
                        place: place("b"),
                    },
                ],
            },
        },
        Op {
            hlc: at(3, 2),
            list,
            kind: OpKind::UpdateList {
                fields: vec![ListField::TodayPlace {
                    task: x,
                    place: place("c"),
                }],
            },
        },
        Op {
            hlc: at(4, 1),
            list,
            kind: OpKind::UpdateList {
                fields: vec![ListField::TodayPlace {
                    task: y,
                    place: None,
                }],
            },
        },
    ];
    let mut forward = Replica::new();
    ops.iter().for_each(|o| forward.apply(o));
    let mut backward = Replica::new();
    ops.iter().rev().for_each(|o| backward.apply(o));
    ops.iter().for_each(|o| backward.apply(o));
    assert_eq!(forward, backward);
    let expected = BTreeMap::from([(x, FractionalIndex::parse("c").unwrap())]);
    assert_eq!(forward.personal().today_places(), expected);

    // Two personal lists (made on two devices before they synced) merge
    // per task too.
    let other = ListId::from_random_bytes([5; 16]);
    let mut two = forward.clone();
    for op in [
        Op {
            hlc: at(1, 3),
            list: other,
            kind: OpKind::CreateList {
                fields: vec![ListField::Personal(true)],
            },
        },
        Op {
            hlc: at(5, 3),
            list: other,
            kind: OpKind::UpdateList {
                fields: vec![ListField::TodayPlace {
                    task: y,
                    place: place("d"),
                }],
            },
        },
        Op {
            hlc: at(2, 3),
            list: other,
            kind: OpKind::UpdateList {
                fields: vec![ListField::TodayPlace {
                    task: x,
                    place: place("e"),
                }],
            },
        },
    ] {
        two.apply(&op);
    }
    let places = two.personal().today_places();
    assert_eq!(places[&x], FractionalIndex::parse("c").unwrap());
    assert_eq!(places[&y], FractionalIndex::parse("d").unwrap());

    // A shared list's places are no one's.
    let shared = ListId::from_random_bytes([6; 16]);
    let mut r = Replica::new();
    r.apply(&Op {
        hlc: at(1, 1),
        list: shared,
        kind: OpKind::UpdateList {
            fields: vec![ListField::TodayPlace {
                task: x,
                place: place("a"),
            }],
        },
    });
    assert!(r.personal().today_places().is_empty());
}

#[test]
fn a_snapshot_of_my_personal_list_keeps_the_places() {
    let mut net = Net::default();
    let mut phone = device_of(1, 0);
    let (_, t) = home(&mut phone);
    drag(&mut phone, t[3], 0);
    drag(&mut phone, t[1], 1);
    phone.set_flagged(t[1], true).unwrap();
    net.settle(&mut [&mut phone]);
    let personal = personal_list(&phone);
    let at = phone.cursor(personal);
    let entry = phone.snapshot_entry(personal).expect("mine, read it all");
    net.relay.append(personal, &[entry], NOW_MS);
    net.sync(&mut phone);

    // A new device starts my personal list at the snapshot.
    let me = phone.user_id().unwrap();
    let mut laptop = device_of(1, 1);
    for list in phone.lists() {
        laptop.join_list(list, me);
    }
    assert!(laptop.restart_from(personal, at));
    net.settle(&mut [&mut laptop]);
    assert_eq!(laptop.log_start(personal), at);
    assert_eq!(laptop.confirmed(personal), phone.confirmed(personal));
    assert_eq!(laptop.today_places(), phone.today_places());
    assert_eq!(shown(&laptop), shown(&phone));
    assert!(laptop.rejections(personal).is_empty());

    // And merges later places as the phone does: a to the top of the
    // rest, under the flagged b.
    drag(&mut laptop, t[0], 0);
    net.settle(&mut [&mut phone, &mut laptop]);
    assert_eq!(laptop.confirmed(personal), phone.confirmed(personal));
    assert_eq!(shown(&phone)[..2], ["b", "a"]);
}

#[test]
fn the_today_place_field_decodes_after_every_older_list_field() {
    // Older apps know the fields before it and drop an op that holds it,
    // whole; so it comes after the last of them.
    let number = |f: &ListField| postcard::to_allocvec(f).unwrap()[0];
    let field = ListField::TodayPlace {
        task: TaskId::from_random_bytes([2; 16]),
        place: Some(FractionalIndex::first()),
    };
    let forgotten = ListField::Forgotten {
        user: UserId([3; 32]),
        forgotten: true,
    };
    assert_eq!(number(&field), number(&forgotten) + 1);
    let list = ListId::from_random_bytes([1; 16]);
    let op = Op {
        hlc: Hlc::zero(DeviceId::from_random_bytes([1; 16])),
        list,
        kind: OpKind::UpdateList {
            fields: vec![field],
        },
    };
    assert_eq!(Op::decode(list, &op.encode()), Ok(op));
}

/// An app from before docs/adr/0043 drops the op with my places, and only
/// that: it shows Today in the automatic order and keeps my other
/// settings.
#[cfg(feature = "old-reader")]
#[test]
fn an_old_app_drops_the_places_and_keeps_every_other_setting() {
    let mut net = Net::default();
    let mut phone = device_of(1, 0);
    let (_, t) = home(&mut phone);
    phone.set_all_day_reminder_time(Some(8 * 60)).unwrap();
    drag(&mut phone, t[3], 0);
    phone.set_layout(vec![1, 2, 3]).unwrap();
    net.settle(&mut [&mut phone]);

    let me = phone.user_id().unwrap();
    let mut old = device_of(1, 1);
    old.set_old_reader(true);
    for list in phone.lists() {
        old.join_list(list, me);
    }
    net.settle(&mut [&mut old]);
    assert!(old.today_places().is_empty());
    assert_eq!(shown(&old), ["a", "b", "c", "d"]);
    assert_eq!(old.all_day_reminder_time(), Some(8 * 60));
    assert_eq!(old.layout(), Some(vec![1, 2, 3]));
    assert_eq!(shown(&phone), ["d", "a", "b", "c"]);
}
