//! My Inbox made on two devices apart (docs/adr/0027), and the writes a
//! duplicate or a move to another list makes.

mod common;

use common::*;
use todomu_model::*;
use todomu_sync::*;

fn titles_in(d: &Dev, list: ListId) -> Vec<String> {
    let s = d.snapshot();
    let mut top: Vec<&Task> = s
        .tasks
        .iter()
        .filter(|t| t.list_id == list && t.parent.is_none())
        .collect();
    top.sort_by(|a, b| sibling_order(a, b));
    top.iter().map(|t| t.title.clone()).collect()
}

#[test]
fn an_inbox_made_on_two_devices_is_one_list() {
    let mut net = Net::default();
    let mut a = device_of(1, 0);
    let mut b = device_of(1, 1);
    let inbox = a.ensure_inbox("Inbox").unwrap();
    assert_eq!(b.ensure_inbox("Inbox").unwrap(), inbox);
    assert_eq!(a.inbox_id(), Some(inbox));
    assert!(a.is_inbox(inbox));
    a.add_task(inbox, None, "A").unwrap();
    b.add_task(inbox, None, "B").unwrap();
    net.settle(&mut [&mut a, &mut b]);

    for d in [&a, &b] {
        let mut t = titles_in(d, inbox);
        t.sort();
        assert_eq!(t, ["A", "B"]);
        assert_eq!(d.snapshot().lists.len(), 1);
        assert_eq!(d.snapshot().list(inbox).unwrap().name, "Inbox");
        assert!(d.fully_readable(inbox));
        // The later start was refused, and nothing else: its genesis is
        // out of order, its create op came after the list existed.
        let reasons: Vec<RejectReason> = d
            .rejections(inbox)
            .iter()
            .map(|r| r.reason.clone())
            .collect();
        assert_eq!(
            reasons,
            [
                RejectReason::EpochOutOfOrder {
                    expected: 1,
                    got: 0
                },
                RejectReason::NotPermitted
            ]
        );
    }

    // Making it again is a no-op.
    let before = a.outbox().len();
    assert_eq!(a.ensure_inbox("Inbox").unwrap(), inbox);
    assert_eq!(a.outbox().len(), before);
    // A guest has none; another person's is another list.
    assert_ne!(device(2).inbox_id(), Some(inbox));
}

fn small(name: &str) -> Attachment {
    Attachment {
        name: name.into(),
        media_type: "text/plain".into(),
        size: 5,
        file_id: [8; 16],
        key: [9; 32],
        chunks: vec![],
        thumbnail: None,
        places: vec![Place::Inline(b"hello".to_vec())],
    }
}

#[test]
fn a_duplicate_writes_its_fields_then_each_file_alone() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let task = a.add_task(list, None, "Receipts").unwrap();
    a.set_notes(task, Some("all of 2026".into())).unwrap();
    a.add_attachment(list, task, small("a.txt")).unwrap();
    a.add_attachment(list, task, small("b.txt")).unwrap();
    let after = a.add_task(list, None, "After").unwrap();

    let before = a.pending_ops(list).len();
    let copy = a.duplicate_task(task).unwrap();
    let ops: Vec<OpKind> = a
        .pending_ops(list)
        .into_iter()
        .skip(before)
        .map(|o| o.kind)
        .collect();
    assert_eq!(ops.len(), 3);
    assert!(matches!(&ops[0], OpKind::CreateTask { task, parent: None, .. } if *task == copy));
    for op in &ops[1..] {
        assert!(matches!(
            op,
            OpKind::UpdateTask { task, fields } if *task == copy
                && matches!(fields.as_slice(), [TaskField::Attachment { .. }])
        ));
    }
    assert_eq!(titles_in(&a, list), ["Receipts", "Receipts", "After"]);
    let s = a.snapshot();
    let c = s.task(copy).unwrap();
    assert_eq!(c.notes.as_deref(), Some("all of 2026"));
    let names: Vec<&str> = c.attachments.iter().map(|x| x.name.as_str()).collect();
    assert_eq!(names, ["a.txt", "b.txt"]);
    // New attachment ids: the two tasks' files are separate records.
    let ids = |t: TaskId| -> Vec<AttachmentId> {
        s.task(t)
            .unwrap()
            .attachments
            .iter()
            .map(|x| x.id)
            .collect()
    };
    assert!(ids(copy).iter().all(|i| !ids(task).contains(i)));
    assert_ne!(copy, after);
}

#[test]
fn a_move_copies_then_deletes_and_keeps_the_files_ids() {
    let mut a = device(1);
    let home = a.create_list("Home").unwrap();
    let work = a.create_list("Work").unwrap();
    let task = a.add_task(home, None, "Receipts").unwrap();
    let file = a.add_attachment(home, task, small("a.txt")).unwrap();
    a.add_task(home, Some(task), "Scan").unwrap();

    let moved = a.move_task_to_list(task, work).unwrap();
    assert_ne!(moved, task);
    let s = a.snapshot();
    assert!(s.task(task).is_none());
    let m = s.task(moved).unwrap();
    assert_eq!(m.list_id, work);
    assert_eq!(
        m.attachments.iter().map(|x| x.id).collect::<Vec<_>>(),
        [file]
    );
    assert!(a.attachment(work, moved, file).is_some());
    let subs: Vec<&str> = s.subtasks(moved).iter().map(|t| t.title.as_str()).collect();
    assert_eq!(subs, ["Scan"]);
    assert!(titles_in(&a, home).is_empty());

    // The source's delete comes last: the copy is written first.
    let home_ops = a.pending_ops(home);
    assert!(matches!(
        &home_ops.last().unwrap().kind,
        OpKind::UpdateTask { task: t, fields } if *t == task
            && matches!(fields.as_slice(), [TaskField::Deleted(true)])
    ));
}
