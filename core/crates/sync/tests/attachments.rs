//! Files on tasks (docs/adr/0026): the `Attachment` field, end to end
//! through encrypted logs, and its merge (newest write per id wins).

mod common;

use common::*;
use todomu_model::*;
use todomu_sync::*;

const BASE: &str = "https://app.example.org";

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

fn photo(name: &str) -> Attachment {
    Attachment {
        name: name.into(),
        media_type: "image/jpeg".into(),
        size: 3 * 1024 * 1024 + 5,
        file_id: [1; 16],
        key: [2; 32],
        chunks: vec![[3; 32], [4; 32], [5; 32], [6; 32]],
        thumbnail: Some(vec![7; 300]),
        places: vec![Place::Relay],
    }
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

fn shown(d: &Dev, task: TaskId) -> Vec<AttachmentInfo> {
    d.snapshot().task(task).unwrap().attachments.clone()
}

fn names(d: &Dev, task: TaskId) -> Vec<String> {
    shown(d, task).into_iter().map(|a| a.name).collect()
}

#[test]
fn an_attachment_reaches_the_other_members_devices_with_its_key() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);
    let mut bobs_phone = device_of(2, 1);
    bobs_phone.join_list(list, alice.user_id().unwrap());

    let id = alice
        .add_attachment(list, task, photo("  receipt.jpg "))
        .unwrap();
    // Shown at once on the device that added it, the name trimmed.
    assert_eq!(names(&alice, task), ["receipt.jpg"]);
    net.settle(&mut [&mut alice, &mut bob, &mut bobs_phone]);

    let expected = Attachment {
        name: "receipt.jpg".into(),
        ..photo("x")
    };
    for d in [&alice, &bob, &bobs_phone] {
        assert_eq!(shown(d, task), shown(&alice, task));
        assert_eq!(d.attachment(list, task, id), Some(expected.clone()));
    }
    let info = &shown(&bob, task)[0];
    assert_eq!(
        (info.id, info.size, info.inline),
        (id, expected.size, false)
    );
    assert!(info.has_thumbnail);
    assert_eq!(alice.confirmed(list), bob.confirmed(list));

    // Removed on Bob's phone: gone everywhere, the record too.
    bobs_phone.remove_attachment(list, task, id).unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut bobs_phone]);
    for d in [&alice, &bob, &bobs_phone] {
        assert!(shown(d, task).is_empty());
        assert_eq!(d.attachment(list, task, id), None);
    }
}

#[test]
fn concurrent_attachments_on_two_devices_both_survive_in_order() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);

    alice.env_mut().now_ms += 2_000;
    bob.env_mut().now_ms += 1_000;
    let a = alice.add_attachment(list, task, small("a.txt")).unwrap();
    let b = bob.add_attachment(list, task, photo("b.jpg")).unwrap();
    // Alice's upload comes first in the log; the order is by when added.
    net.sync(&mut alice);
    net.settle(&mut [&mut alice, &mut bob]);

    for d in [&alice, &bob] {
        assert_eq!(names(d, task), ["b.jpg", "a.txt"]);
        let ids: Vec<AttachmentId> = shown(d, task).iter().map(|x| x.id).collect();
        assert_eq!(ids, [b, a]);
    }
    assert_eq!(alice.snapshot(), bob.snapshot());
    assert_eq!(
        alice.attachment(list, task, a).unwrap().inline(),
        Some(&b"hello"[..])
    );
}

#[test]
fn a_deleted_task_hides_its_attachments_and_keeps_the_records() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);
    let id = alice.add_attachment(list, task, photo("p.jpg")).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);

    bob.delete_task(task).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert!(alice.snapshot().task(task).is_none());
    // So a device can drop its copy, and the uploader the stored one.
    assert_eq!(alice.attachment(list, task, id), Some(photo("p.jpg")));
    // Nothing more can be added to it.
    assert_eq!(
        alice.add_attachment(list, task, photo("q.jpg")),
        Err(CommandError::UnknownTask)
    );
}

#[test]
fn only_those_who_may_edit_the_task_can_attach() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);

    // A guest on a live link edits tasks, so attaches too.
    let (_, url) = alice.create_share_link(list, None, BASE).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    let mut anna =
        Workspace::new_guest(DeviceId::from_random_bytes([50; 16]), test_env(50), &url).unwrap();
    net.settle(&mut [&mut anna, &mut alice, &mut bob]);
    anna.add_attachment(list, task, small("anna.txt")).unwrap();
    net.settle(&mut [&mut anna, &mut alice, &mut bob]);
    assert_eq!(names(&alice, task), ["anna.txt"]);

    // Bob, removed while offline, attaches before he hears of it: the log
    // refuses it, on every device.
    alice.remove_member(list, bob.user_id().unwrap()).unwrap();
    net.settle(&mut [&mut alice, &mut anna]);
    bob.add_attachment(list, task, photo("late.jpg")).unwrap();
    net.settle(&mut [&mut alice, &mut anna, &mut bob]);
    assert_eq!(names(&alice, task), ["anna.txt"]);
    assert_eq!(names(&anna, task), ["anna.txt"]);
    assert_eq!(names(&bob, task), ["anna.txt"]);
    assert_eq!(alice.rejections(list).len(), 1);
    // And now that he knows, his app refuses at once.
    assert!(bob.add_attachment(list, task, photo("later.jpg")).is_err());
}

#[test]
fn invalid_attachments_are_refused_by_the_command() {
    let mut net = Net::default();
    let (mut alice, _bob, list, task) = household(&mut net);
    let too_big = Attachment {
        size: Attachment::MAX_SIZE + 1,
        chunks: vec![[0; 32]; 11],
        ..photo("big.mov")
    };
    for bad in [
        too_big,
        Attachment {
            chunks: vec![],
            ..photo("p.jpg")
        },
    ] {
        assert_eq!(
            alice.add_attachment(list, task, bad),
            Err(CommandError::NotAllowed)
        );
    }
    assert!(alice.outbox().is_empty());
}

// ---- the merge itself, at the replica ----

fn hlc(wall_ms: u64, device: u8) -> Hlc {
    Hlc {
        wall_ms,
        counter: 0,
        device: DeviceId::from_random_bytes([device; 16]),
    }
}

fn op(list: ListId, hlc: Hlc, kind: OpKind) -> Op {
    Op { hlc, list, kind }
}

fn write(list: ListId, task: TaskId, at: Hlc, id: AttachmentId, a: Option<Attachment>) -> Op {
    op(
        list,
        at,
        OpKind::UpdateTask {
            task,
            fields: vec![TaskField::Attachment { id, attachment: a }],
        },
    )
}

fn created(list: ListId, task: TaskId) -> Vec<Op> {
    vec![
        op(list, hlc(1, 1), OpKind::CreateList { fields: vec![] }),
        op(
            list,
            hlc(2, 1),
            OpKind::CreateTask {
                task,
                parent: None,
                fields: vec![TaskField::Title("t".into())],
            },
        ),
    ]
}

/// Every order of `ops`, with each one applied twice somewhere.
fn every_order(ops: &[Op]) -> Vec<Replica> {
    let mut out = Vec::new();
    let n = ops.len();
    let mut idx: Vec<usize> = (0..n).collect();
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

#[test]
fn a_remove_and_a_re_add_of_one_attachment_resolve_by_clock_everywhere() {
    let list = ListId::from_random_bytes([1; 16]);
    let task = TaskId::from_random_bytes([2; 16]);
    let id = AttachmentId::from_random_bytes([3; 16]);
    let add = write(list, task, hlc(10, 1), id, Some(photo("p.jpg")));

    // The re-add is later: it stays.
    let mut ops = created(list, task);
    ops.extend([
        add.clone(),
        write(list, task, hlc(20, 2), id, None),
        write(list, task, hlc(30, 3), id, Some(photo("again.jpg"))),
    ]);
    let all = every_order(&ops);
    assert!(all.windows(2).all(|w| w[0] == w[1]));
    let s = all[0].snapshot();
    assert_eq!(s.tasks[0].attachments.len(), 1);
    assert_eq!(s.tasks[0].attachments[0].name, "again.jpg");
    assert_eq!(s.tasks[0].attachments[0].added, hlc(30, 3));

    // The remove is later: it stays removed.
    let mut ops = created(list, task);
    ops.extend([
        add,
        write(list, task, hlc(30, 2), id, None),
        write(list, task, hlc(20, 3), id, Some(photo("again.jpg"))),
    ]);
    let all = every_order(&ops);
    assert!(all.windows(2).all(|w| w[0] == w[1]));
    assert!(all[0].snapshot().tasks[0].attachments.is_empty());
    assert_eq!(all[0].attachment(list, task, id), None);
}

#[test]
fn invalid_attachment_writes_are_ignored() {
    let list = ListId::from_random_bytes([1; 16]);
    let task = TaskId::from_random_bytes([2; 16]);
    let good = AttachmentId::from_random_bytes([3; 16]);
    let mut r = Replica::new();
    for o in created(list, task) {
        r.apply(&o);
    }
    r.apply(&write(list, task, hlc(10, 1), good, Some(photo("ok.jpg"))));

    let bad = [
        // Too big for the mailbox.
        Attachment {
            size: Attachment::MAX_SIZE + 1,
            chunks: vec![[0; 32]; 11],
            ..photo("big.mov")
        },
        // Wrong chunk count.
        Attachment {
            chunks: vec![[0; 32]; 3],
            ..photo("p.jpg")
        },
        // Not https.
        Attachment {
            places: vec![Place::Link {
                url: "http://drive.example.com/f".into(),
            }],
            ..photo("p.jpg")
        },
        // Inline too big.
        Attachment {
            size: Attachment::MAX_INLINE as u64 + 1,
            places: vec![Place::Inline(vec![0; Attachment::MAX_INLINE + 1])],
            ..small("big.txt")
        },
    ];
    for (n, a) in bad.into_iter().enumerate() {
        let n = u8::try_from(n).unwrap();
        // On a new id: nothing is added.
        let fresh = AttachmentId::from_random_bytes([40 + n; 16]);
        r.apply(&write(list, task, hlc(20, 2 + n), fresh, Some(a.clone())));
        // Over a good one, later: it neither replaces nor removes it.
        r.apply(&write(list, task, hlc(30, 2 + n), good, Some(a)));
    }
    let s = r.snapshot();
    let names: Vec<&str> = s.tasks[0]
        .attachments
        .iter()
        .map(|a| a.name.as_str())
        .collect();
    assert_eq!(names, ["ok.jpg"]);
    assert_eq!(s.tasks[0].attachments[0].added, hlc(10, 1));
}

// ---- encoding ----

#[test]
fn the_attachment_field_is_number_13_and_old_ops_still_decode() {
    let list = ListId::from_random_bytes([1; 16]);
    let task = TaskId::from_random_bytes([2; 16]);
    let id = AttachmentId::from_random_bytes([3; 16]);
    let field = TaskField::Attachment {
        id,
        attachment: None,
    };
    assert_eq!(postcard::to_allocvec(&field).unwrap()[0], 13);

    // An op from before the field, as bytes: `UpdateTask` with a title.
    let old = op(
        list,
        Hlc {
            wall_ms: 1,
            counter: 2,
            device: DeviceId::from_random_bytes([4; 16]),
        },
        OpKind::UpdateTask {
            task,
            fields: vec![TaskField::Title("x".into())],
        },
    );
    let bytes: Vec<u8> = [
        &[0x01, 1, 2][..],
        // device id (v4 uuid of [4; 16])
        &[16, 4, 4, 4, 4, 4, 4, 0x44, 4, 0x84, 4, 4, 4, 4, 4, 4, 4],
        &[3], // UpdateTask
        &[16, 2, 2, 2, 2, 2, 2, 0x42, 2, 0x82, 2, 2, 2, 2, 2, 2, 2],
        &[1, 0, 1, b'x'], // one field: Title("x")
    ]
    .concat();
    assert_eq!(Op::decode(list, &bytes), Ok(old.clone()));
    assert_eq!(old.encode(), bytes);

    let new = write(list, task, hlc(5, 1), id, Some(small("a.txt")));
    assert_eq!(Op::decode(list, &new.encode()), Ok(new));
}

// ---- size ----

/// The largest attachment op must fit one log entry (docs/adr/0009):
/// 64 KiB, sealed, signed, padded and framed, written by a guest (whose
/// author block is the largest).
#[test]
fn the_largest_attachment_fits_one_log_entry() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);
    let (_, url) = alice.create_share_link(list, None, BASE).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    let mut anna =
        Workspace::new_guest(DeviceId::from_random_bytes([50; 16]), test_env(50), &url).unwrap();
    net.settle(&mut [&mut anna, &mut alice, &mut bob]);

    let longest = |prefix: &str| {
        let mut s = prefix.to_string();
        s.push_str(&"a".repeat(Attachment::MAX_URL - prefix.len()));
        s
    };
    let base = Attachment {
        // 4 bytes a character.
        name: "😀".repeat(Attachment::MAX_NAME),
        media_type: "x".repeat(Attachment::MAX_MEDIA_TYPE),
        thumbnail: Some(vec![0xFF; Attachment::MAX_THUMBNAIL]),
        ..small("x")
    };
    let largest_inline = Attachment {
        size: Attachment::MAX_INLINE as u64,
        places: vec![Place::Inline(vec![0xFF; Attachment::MAX_INLINE])],
        ..base.clone()
    };
    let largest_linked = Attachment {
        size: Attachment::MAX_LINKED_SIZE,
        chunks: vec![[0xFF; 32]; 1024],
        places: (0..Attachment::MAX_PLACES)
            .map(|i| Place::Link {
                url: longest(&format!("https://{i}.example/")),
            })
            .collect(),
        ..base
    };
    let mut sizes = Vec::new();
    for a in [largest_inline, largest_linked] {
        a.validate().unwrap();
        for d in [&mut anna, &mut alice] {
            let before = d.outbox().len();
            d.add_attachment(list, task, a.clone()).unwrap();
            let entry = d.outbox()[before].entry.encode();
            sizes.push(entry.len());
            assert!(entry.len() <= 64 * 1024, "{} bytes", entry.len());
        }
    }
    eprintln!("largest attachment entries: {sizes:?} bytes");
    // And the relay takes them.
    net.settle(&mut [&mut anna, &mut alice, &mut bob]);
    assert_eq!(shown(&bob, task).len(), 4);
}
