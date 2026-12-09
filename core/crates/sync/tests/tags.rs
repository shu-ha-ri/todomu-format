//! Tags on tasks (docs/adr/0038): the `Tag` field, what the commands
//! write, its merge (newest write per tag, ignoring case, wins) and the
//! one spelling a tag has across lists.

mod common;

use common::*;
use todomu_model::*;
use todomu_sync::*;

/// Alice creates "Home" with one task and invites Bob as an editor.
fn household(net: &mut Net) -> (Dev, Dev, ListId, TaskId) {
    let mut alice = device(1);
    let mut bob = device(2);
    let list = alice.create_list("Home").unwrap();
    let task = alice.add_task(list, None, "Bins").unwrap();
    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.sync(&mut alice);
    bob.join_list(list, alice.user_id().unwrap());
    net.settle(&mut [&mut alice, &mut bob]);
    (alice, bob, list, task)
}

fn tags(d: &Dev, task: TaskId) -> Vec<String> {
    let s = d.snapshot();
    s.task(task)
        .unwrap()
        .tags
        .iter()
        .map(|t| t.name.clone())
        .collect()
}

fn written(d: &mut Dev, list: ListId, f: impl FnOnce(&mut Dev)) -> Vec<OpKind> {
    let before = d.pending_ops(list).len();
    f(d);
    d.pending_ops(list)
        .into_iter()
        .skip(before)
        .map(|op| op.kind)
        .collect()
}

#[test]
fn tag_names_are_trimmed_and_checked() {
    assert_eq!(tag_name("  errands "), Some("errands".into()));
    assert_eq!(tag_name("#errands"), Some("errands".into()));
    assert_eq!(tag_name("## big   shop\t"), Some("big shop".into()));
    assert_eq!(tag_name("# #x"), Some("x".into()));
    assert_eq!(tag_name(" #\t# x"), Some("x".into()));
    assert_eq!(tag_name("@calls"), Some("@calls".into()));
    assert_eq!(tag_name(""), None);
    assert_eq!(tag_name(" # "), None);
    assert_eq!(
        tag_name(&"a".repeat(MAX_TAG_CHARS)),
        Some("a".repeat(MAX_TAG_CHARS))
    );
    assert_eq!(tag_name(&"a".repeat(MAX_TAG_CHARS + 1)), None);
    assert_eq!(
        tag_name(&"ü".repeat(MAX_TAG_CHARS)).map(|n| n.chars().count()),
        Some(50)
    );
    assert_eq!(tag_name("a\u{7}b"), None);
    assert_eq!(tag_key("Errands"), tag_key("ERRANDS"));
}

#[test]
fn a_tag_is_its_own_write_and_reaches_everyone_in_the_list() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);
    let mut bobs_phone = device_of(2, 1);
    bobs_phone.join_list(list, alice.user_id().unwrap());

    let ops = written(&mut alice, list, |a| {
        assert_eq!(a.add_tag(task, " #Errands ").unwrap(), "Errands");
    });
    assert_eq!(
        ops,
        [OpKind::UpdateTask {
            task,
            fields: vec![TaskField::Tag {
                name: "Errands".into(),
                on: true,
            }],
        }]
    );
    // Shown at once where it was added; already there: nothing written.
    assert_eq!(tags(&alice, task), ["Errands"]);
    assert!(
        written(&mut alice, list, |a| {
            assert_eq!(a.add_tag(task, "errands").unwrap(), "Errands");
        })
        .is_empty()
    );

    net.settle(&mut [&mut alice, &mut bob, &mut bobs_phone]);
    assert_eq!(tags(&bob, task), ["Errands"]);
    assert_eq!(tags(&bobs_phone, task), ["Errands"]);

    // Bob takes it off, in another case: gone for everyone.
    bob.remove_tag(task, "ERRANDS").unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut bobs_phone]);
    for d in [&alice, &bob, &bobs_phone] {
        assert!(tags(d, task).is_empty());
    }
    // Off already: nothing written.
    assert!(written(&mut alice, list, |a| a.remove_tag(task, "errands").unwrap()).is_empty());
}

#[test]
fn bad_names_are_refused_before_anything_is_written() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let task = a.add_task(list, None, "Bins").unwrap();
    let before = a.outbox().len();
    assert_eq!(a.add_tag(task, "  "), Err(CommandError::InvalidTag));
    assert_eq!(
        a.add_tag(task, &"x".repeat(51)),
        Err(CommandError::InvalidTag)
    );
    assert_eq!(
        a.set_tags(task, &["ok".into(), "#".into()]),
        Err(CommandError::InvalidTag)
    );
    assert_eq!(a.outbox().len(), before);
    let unknown = TaskId::from_random_bytes([9; 16]);
    assert_eq!(a.add_tag(unknown, "x"), Err(CommandError::UnknownTask));
}

#[test]
fn set_tags_writes_only_what_changes_in_one_op() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let task = a.add_task(list, None, "Bins").unwrap();
    a.add_tag(task, "home").unwrap();
    a.add_tag(task, "weekly").unwrap();

    let ops = written(&mut a, list, |a| {
        let now = a
            .set_tags(task, &["Weekly".into(), "outside".into(), "weekly".into()])
            .unwrap();
        assert_eq!(now, ["outside", "weekly"]);
    });
    assert_eq!(
        ops,
        [OpKind::UpdateTask {
            task,
            fields: vec![
                TaskField::Tag {
                    name: "home".into(),
                    on: false,
                },
                TaskField::Tag {
                    name: "outside".into(),
                    on: true,
                },
            ],
        }]
    );
    assert_eq!(tags(&a, task), ["outside", "weekly"]);
    assert!(
        written(&mut a, list, |a| {
            a.set_tags(task, &["outside".into(), "weekly".into()])
                .unwrap();
        })
        .is_empty()
    );
}

#[test]
fn a_tag_is_spelled_as_first_written_across_lists() {
    let mut a = device(1);
    let home = a.create_list("Home").unwrap();
    let work = a.create_list("Work").unwrap();
    let bins = a.add_task(home, None, "Bins").unwrap();
    let report = a.add_task(work, None, "Report").unwrap();
    a.add_tag(bins, "Errands").unwrap();
    // A new tag of a name I have takes its spelling.
    assert_eq!(a.add_tag(report, "errands").unwrap(), "Errands");
    assert_eq!(tags(&a, report), ["Errands"]);
}

#[test]
fn a_tag_other_people_spelled_otherwise_shows_one_way() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);
    let other = alice.add_task(list, None, "Post").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    // Offline from each other, both tag a task: Alice first.
    alice.add_tag(task, "Errands").unwrap();
    bob.env_mut().now_ms += 60_000;
    bob.add_tag(other, "ERRANDS").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    for d in [&alice, &bob] {
        assert_eq!(tags(d, task), ["Errands"]);
        assert_eq!(tags(d, other), ["Errands"]);
        assert_eq!(d.snapshot().all_tags(), ["Errands"]);
    }
    // Once Alice's write is gone, Bob's spelling is the one left.
    alice.remove_tag(task, "errands").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(tags(&bob, other), ["ERRANDS"]);
}

#[test]
fn two_people_tagging_one_task_at_once_keep_both_tags() {
    let mut net = Net::default();
    let (mut alice, mut bob, _, task) = household(&mut net);
    alice.add_tag(task, "outside").unwrap();
    bob.add_tag(task, "weekly").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(tags(&alice, task), ["outside", "weekly"]);
    assert_eq!(tags(&bob, task), ["outside", "weekly"]);
}

#[test]
fn copies_and_moves_take_the_tags_along() {
    let mut a = device(1);
    let home = a.create_list("Home").unwrap();
    let work = a.create_list("Work").unwrap();
    let trip = a.add_task(home, None, "Trip").unwrap();
    let visa = a.add_task(home, Some(trip), "Visa").unwrap();
    a.add_tag(trip, "travel").unwrap();
    a.add_tag(visa, "papers").unwrap();

    let copy = a.duplicate_task(trip).unwrap();
    assert_eq!(tags(&a, copy), ["travel"]);
    let s = a.snapshot();
    let copied_visa = s.subtasks(copy)[0].id;
    assert_eq!(tags(&a, copied_visa), ["papers"]);

    let moved = a.move_task_to_list(trip, work).unwrap();
    assert_eq!(tags(&a, moved), ["travel"]);
    let s = a.snapshot();
    assert_eq!(s.subtasks(moved)[0].tags[0].name, "papers");
}

// ---- the tag view, from the snapshot ----

#[test]
fn a_tags_view_has_its_open_tasks_from_every_list() {
    let mut a = device(1);
    let home = a.create_list("Home").unwrap();
    let work = a.create_list("Work").unwrap();
    let old = a.create_list("Old").unwrap();
    let bins = a.add_task(home, None, "Bins").unwrap();
    let post = a.add_task(home, None, "Post").unwrap();
    let stamps = a.add_task(home, Some(post), "Stamps").unwrap();
    let report = a.add_task(work, None, "Report").unwrap();
    let done = a.add_task(work, None, "Done one").unwrap();
    let archived = a.add_task(old, None, "In an archived list").unwrap();
    for t in [bins, stamps, report, done, archived] {
        a.add_tag(t, "errands").unwrap();
    }
    a.add_tag(post, "Calls").unwrap();
    a.complete(
        done,
        chrono::NaiveDate::from_ymd_opt(2026, 11, 4)
            .unwrap()
            .and_hms_opt(12, 0, 0)
            .unwrap()
            .and_utc(),
        Tz::UTC,
    )
    .unwrap();
    a.set_list_archived(old, true).unwrap();

    let s = a.snapshot();
    // List order, then each list's own: a sub-task after its parent's place.
    assert_eq!(s.tag_view("ERRANDS"), [bins, stamps, report]);
    assert_eq!(s.tag_view("calls"), [post]);
    assert!(s.tag_view("nothing").is_empty());
    assert_eq!(
        s.tags(),
        [
            TagCount {
                name: "Calls".into(),
                open: 1
            },
            TagCount {
                name: "errands".into(),
                open: 3
            },
        ]
    );
    // The picker knows the tags of closed tasks and archived lists too.
    assert_eq!(s.all_tags(), ["Calls", "errands"]);
}

// ---- the merge itself, at the replica ----

fn hlc(wall_ms: u64, device: u8) -> Hlc {
    Hlc {
        wall_ms,
        counter: 0,
        device: DeviceId::from_random_bytes([device; 16]),
    }
}

fn tag(list: ListId, task: TaskId, at: Hlc, name: &str, on: bool) -> Op {
    Op {
        hlc: at,
        list,
        kind: OpKind::UpdateTask {
            task,
            fields: vec![TaskField::Tag {
                name: name.into(),
                on,
            }],
        },
    }
}

fn created(list: ListId, task: TaskId) -> Vec<Op> {
    vec![
        Op {
            hlc: hlc(1, 1),
            list,
            kind: OpKind::CreateList { fields: vec![] },
        },
        Op {
            hlc: hlc(2, 1),
            list,
            kind: OpKind::CreateTask {
                task,
                parent: None,
                fields: vec![TaskField::Title("t".into())],
            },
        },
    ]
}

/// Every order of `ops`, with the first one applied twice.
fn every_order(ops: &[Op]) -> Vec<Replica> {
    fn permute(idx: &mut Vec<usize>, k: usize, f: &mut impl FnMut(&[usize])) {
        if k == idx.len() {
            f(idx);
            return;
        }
        for i in k..idx.len() {
            idx.swap(k, i);
            permute(idx, k + 1, f);
            idx.swap(k, i);
        }
    }
    let mut out = Vec::new();
    let mut idx: Vec<usize> = (0..ops.len()).collect();
    permute(&mut idx, 0, &mut |order| {
        let mut r = Replica::new();
        for &i in order {
            r.apply(&ops[i]);
        }
        r.apply(&ops[order[0]]);
        out.push(r);
    });
    out
}

fn shown(r: &Replica) -> Vec<(String, Hlc)> {
    r.snapshot().tasks[0]
        .tags
        .iter()
        .map(|t| (t.name.clone(), t.at))
        .collect()
}

#[test]
fn per_tag_the_newest_write_wins_ignoring_case_in_any_order() {
    let list = ListId::from_random_bytes([1; 16]);
    let task = TaskId::from_random_bytes([2; 16]);
    let mut ops = created(list, task);
    ops.extend([
        tag(list, task, hlc(10, 1), "Errands", true),
        tag(list, task, hlc(20, 2), "errands", false),
        tag(list, task, hlc(30, 3), "ERRANDS", true),
        tag(list, task, hlc(15, 2), "weekly", true),
        tag(list, task, hlc(25, 1), "weekly", false),
    ]);
    let all = every_order(&ops);
    assert!(all.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(shown(&all[0]), [("ERRANDS".to_string(), hlc(30, 3))]);
    // The tag counts as an edit of the task.
    assert_eq!(all[0].snapshot().tasks[0].last_touched, hlc(30, 3));
}

#[test]
fn tag_writes_with_names_not_as_written_are_ignored() {
    let list = ListId::from_random_bytes([1; 16]);
    let task = TaskId::from_random_bytes([2; 16]);
    let mut r = Replica::new();
    for o in created(list, task) {
        r.apply(&o);
    }
    r.apply(&tag(list, task, hlc(10, 1), "ok", true));
    for (n, bad) in [" ok", "#ok", "", "a  b", "x\ny"].into_iter().enumerate() {
        let n = u64::try_from(n).unwrap();
        r.apply(&tag(list, task, hlc(20 + n, 2), bad, false));
        r.apply(&tag(list, task, hlc(30 + n, 2), bad, true));
    }
    r.apply(&tag(
        list,
        task,
        hlc(40, 2),
        &"x".repeat(MAX_TAG_CHARS + 1),
        true,
    ));
    assert_eq!(shown(&r), [("ok".to_string(), hlc(10, 1))]);
}

#[test]
fn a_snapshot_of_the_log_keeps_tags_and_removals() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);
    alice.add_tag(task, "outside").unwrap();
    alice.add_tag(task, "Weekly").unwrap();
    alice.remove_tag(task, "outside").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);

    // A device that starts at a snapshot of the log (docs/adr/0029) holds
    // the same registers, removals included,
    net.sync(&mut alice);
    let at = alice.cursor(list);
    let entry = alice
        .snapshot_entry(list)
        .expect("an owner who read it all");
    net.relay.append(list, &[entry], NOW_MS);
    net.sync(&mut alice);
    let mut bobs_phone = device_of(2, 1);
    bobs_phone.join_list(list, alice.user_id().unwrap());
    assert!(bobs_phone.restart_from(list, at));
    bobs_phone.receive(list, net.relay.fetch(list, at, usize::MAX));
    assert_eq!(bobs_phone.confirmed(list), alice.confirmed(list));
    assert_eq!(tags(&bobs_phone, task), ["Weekly"]);

    // so an older write that comes late loses there too.
    let late = tag(list, task, hlc(1, 9), "outside", true);
    let mut x = alice.confirmed(list).unwrap().clone();
    let mut y = bobs_phone.confirmed(list).unwrap().clone();
    x.apply(&late);
    y.apply(&late);
    assert_eq!(x, y);
    assert_eq!(shown(&y), [("Weekly".to_string(), shown(&y)[0].1)]);
}

#[test]
fn the_tag_field_decodes_after_every_older_field() {
    // Older apps know the fields before it and drop an op that holds it,
    // whole; so it comes after the attachment field. Its number isn't
    // pinned: the fields appended after it are other issues'.
    let list = ListId::from_random_bytes([1; 16]);
    let task = TaskId::from_random_bytes([2; 16]);
    let field = TaskField::Tag {
        name: "x".into(),
        on: true,
    };
    let attachment = TaskField::Attachment {
        id: AttachmentId::from_random_bytes([3; 16]),
        attachment: None,
    };
    let number = |f: &TaskField| postcard::to_allocvec(f).unwrap()[0];
    assert!(number(&field) > number(&attachment));
    let op = tag(list, task, hlc(5, 1), "Errands", true);
    assert_eq!(Op::decode(list, &op.encode()), Ok(op));
}

/// An app from before docs/adr/0038 drops a tag write, and only that.
#[cfg(feature = "old-reader")]
#[test]
fn an_old_app_drops_the_tags_and_keeps_every_other_edit() {
    let mut net = Net::default();
    let mut phone = device_of(1, 0);
    let mut old = device_of(1, 1);
    old.set_old_reader(true);
    let list = phone.create_list("Home").unwrap();
    let task = phone.add_task(list, None, "Bins").unwrap();
    phone.add_tag(task, "weekly").unwrap();
    phone.set_title(task, "Bins out").unwrap();
    old.join_list(list, phone.user_id().unwrap());
    net.settle(&mut [&mut phone, &mut old]);
    assert_eq!(old.snapshot().task(task).unwrap().title, "Bins out");
    assert!(tags(&old, task).is_empty());
    assert_eq!(tags(&phone, task), ["weekly"]);
}
