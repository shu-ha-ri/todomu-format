//! Comments on tasks (docs/adr/0040), end to end through encrypted logs:
//! who may write, edit and delete them, judged in log order on every
//! device, and their merge.

mod common;

use common::*;
use todomu_crypto as crypto;
use todomu_crypto::{Identity, ListKeyring};
use todomu_model::*;
use todomu_sync::*;

const BASE: &str = "https://app.example.org";

/// Alice creates "Home" with one task and invites Bob as an editor.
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

fn shown(d: &Dev, task: TaskId) -> Vec<CommentInfo> {
    d.snapshot().task(task).unwrap().comments.clone()
}

fn texts(d: &Dev, task: TaskId) -> Vec<String> {
    shown(d, task).into_iter().map(|c| c.text).collect()
}

fn member(d: &Dev) -> CommentAuthor {
    CommentAuthor::Member(d.user_id().unwrap())
}

/// Everything `who` can unwrap from the log.
fn keys_from_log(net: &Net, list: ListId, who: &Identity) -> ListKeyring {
    let mut keys = Vec::new();
    for r in net.relay.log(list) {
        match &r.entry {
            LogEntry::KeyEpoch {
                announcement,
                member_wraps,
                ..
            } => {
                let a = crypto::SignedKeyAnnouncement::from_bytes(announcement).unwrap();
                for (u, w) in member_wraps {
                    if *u == who.user_id() {
                        keys.push(
                            crypto::unwrap_list_key_as_member(who, &list, a.announcement.epoch, w)
                                .unwrap(),
                        );
                    }
                }
            }
            LogEntry::KeyGrant {
                to: Grantee::Member(u),
                wraps,
                ..
            } if *u == who.user_id() => {
                for (epoch, w) in wraps {
                    keys.push(crypto::unwrap_list_key_as_member(who, &list, *epoch, w).unwrap());
                }
            }
            _ => {}
        }
    }
    let mut ring = ListKeyring::from_key(keys.remove(0));
    for k in keys {
        let _ = ring.insert(k);
    }
    ring
}

/// Uploads a hand-made task write signed by `who`, past every local check,
/// with a clock later than anything else in the tests.
fn forge(net: &mut Net, list: ListId, who: &Identity, task: TaskId, fields: Vec<TaskField>) {
    let ring = keys_from_log(net, list, who);
    let hlc = Hlc {
        wall_ms: NOW_MS + 99_999,
        counter: 0,
        device: DeviceId::from_random_bytes([66; 16]),
    };
    let op = Op {
        hlc,
        list,
        kind: OpKind::UpdateTask { task, fields },
    };
    let blob = crypto::seal_member_op(who, &ring, &list, OP_CONTEXT, &op.encode()).unwrap();
    net.relay.append(list, &[LogEntry::Op(blob)], NOW_MS);
}

fn not_permitted(d: &Dev, list: ListId) -> usize {
    d.rejections(list)
        .iter()
        .filter(|r| r.reason == RejectReason::NotPermitted)
        .count()
}

#[test]
fn a_comment_reaches_everyone_with_its_author_and_time() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);
    let mut bobs_phone = device_of(2, 1);
    bobs_phone.join_list(list, alice.user_id().unwrap());

    bob.env_mut().now_ms += 60_000;
    let id = bob.add_comment(list, task, "  Oat milk?\n").unwrap();
    // Shown at once on the device that wrote it, trimmed.
    assert_eq!(texts(&bob, task), ["Oat milk?"]);
    net.settle(&mut [&mut alice, &mut bob, &mut bobs_phone]);

    for d in [&alice, &bob, &bobs_phone] {
        let c = &shown(d, task)[0];
        assert_eq!(c.id, id);
        assert_eq!(c.author, member(&bob));
        assert_eq!(c.text, "Oat milk?");
        assert_eq!(c.written.wall_ms, NOW_MS + 60_000);
        assert_eq!(c.edited, None);
    }
    assert_eq!(alice.confirmed(list), bob.confirmed(list));
    // A comment is activity on the task.
    assert_eq!(
        alice.snapshot().task(task).unwrap().last_touched,
        shown(&alice, task)[0].written
    );
    // Replies come in order of writing.
    alice.env_mut().now_ms += 120_000;
    alice.add_comment(list, task, "Yes please").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(texts(&bob, task), ["Oat milk?", "Yes please"]);
}

#[test]
fn empty_or_long_comments_are_refused() {
    let mut net = Net::default();
    let (mut alice, _bob, list, task) = household(&mut net);
    assert_eq!(
        alice.add_comment(list, task, "  \n "),
        Err(CommandError::NotAllowed)
    );
    let long = "x".repeat(Comment::MAX_TEXT + 1);
    assert_eq!(
        alice.add_comment(list, task, &long),
        Err(CommandError::NotAllowed)
    );
    assert!(
        alice
            .add_comment(list, task, &"x".repeat(Comment::MAX_TEXT))
            .is_ok()
    );
    let other = alice.create_list("Other").unwrap();
    assert_eq!(
        alice.add_comment(other, task, "Wrong list"),
        Err(CommandError::UnknownTask)
    );
}

#[test]
fn only_the_author_edits_and_the_first_write_stays_the_time() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);
    let id = bob.add_comment(list, task, "Oat milk?").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    let written = shown(&alice, task)[0].written;

    // Alice owns the list but didn't write it.
    assert_eq!(
        alice.edit_comment(list, task, id, "Cow milk"),
        Err(CommandError::NotAllowed)
    );
    let rights = alice.comment_rights(list).unwrap();
    assert!(!rights.may_edit(&shown(&alice, task)[0]));
    assert!(rights.may_delete(&shown(&alice, task)[0]));
    let rights = bob.comment_rights(list).unwrap();
    assert!(rights.may_edit(&shown(&bob, task)[0]));

    bob.env_mut().now_ms += 5_000;
    bob.edit_comment(list, task, id, "Oat milk, 2 l").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    for d in [&alice, &bob] {
        let c = &shown(d, task)[0];
        assert_eq!(c.text, "Oat milk, 2 l");
        assert_eq!(c.written, written);
        assert_eq!(c.edited.map(|h| h.wall_ms), Some(NOW_MS + 5_000));
    }
}

#[test]
fn the_log_refuses_an_edit_by_anyone_but_the_author() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);
    let id = alice.add_comment(list, task, "Two bottles").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);

    // Bob's app skips its own checks: as Bob, and as if Alice wrote it.
    for author in [member(&bob), member(&alice)] {
        forge(
            &mut net,
            list,
            &identity(2),
            task,
            vec![TaskField::Comment {
                id,
                comment: Some(Comment {
                    author,
                    text: "Ten bottles".into(),
                }),
            }],
        );
    }
    net.settle(&mut [&mut alice, &mut bob]);
    for d in [&alice, &bob] {
        assert_eq!(texts(d, task), ["Two bottles"]);
        assert_eq!(shown(d, task)[0].author, member(&alice));
        assert_eq!(not_permitted(d, list), 2);
    }
}

#[test]
fn a_new_comment_names_its_signer_and_goes_on_a_task_that_exists() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);
    let comment = |author| {
        Some(Comment {
            author,
            text: "Said Alice".into(),
        })
    };
    // Bob writes one in Alice's name.
    forge(
        &mut net,
        list,
        &identity(2),
        task,
        vec![TaskField::Comment {
            id: CommentId::from_random_bytes([1; 16]),
            comment: comment(member(&alice)),
        }],
    );
    // And one on a task the list never had.
    forge(
        &mut net,
        list,
        &identity(2),
        TaskId::from_random_bytes([9; 16]),
        vec![TaskField::Comment {
            id: CommentId::from_random_bytes([2; 16]),
            comment: comment(member(&bob)),
        }],
    );
    net.settle(&mut [&mut alice, &mut bob]);
    assert!(shown(&alice, task).is_empty());
    assert_eq!(not_permitted(&alice, list), 2);
    assert_eq!(alice.confirmed(list), bob.confirmed(list));
}

#[test]
fn authors_delete_their_own_and_owners_anyones() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);
    let a = alice.add_comment(list, task, "From Alice").unwrap();
    let b1 = bob.add_comment(list, task, "From Bob").unwrap();
    let b2 = bob.add_comment(list, task, "Also from Bob").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);

    // Bob is an editor: his own, not Alice's.
    assert_eq!(
        bob.delete_comment(list, task, a),
        Err(CommandError::NotAllowed)
    );
    assert!(
        !bob.comment_rights(list)
            .unwrap()
            .may_delete(&shown(&bob, task)[0])
    );
    bob.delete_comment(list, task, b1).unwrap();
    // Alice owns the list: anyone's.
    alice.delete_comment(list, task, b2).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    for d in [&alice, &bob] {
        assert_eq!(texts(d, task), ["From Alice"]);
    }

    // Bob's app tries anyway: refused in the log.
    forge(
        &mut net,
        list,
        &identity(2),
        task,
        vec![TaskField::Comment {
            id: a,
            comment: None,
        }],
    );
    net.settle(&mut [&mut alice, &mut bob]);
    for d in [&alice, &bob] {
        assert_eq!(texts(d, task), ["From Alice"]);
        assert_eq!(not_permitted(d, list), 1);
    }

    // Deleted is deleted: no edit, delete or new write brings it back.
    assert_eq!(
        bob.edit_comment(list, task, b1, "Back"),
        Err(CommandError::NotAllowed)
    );
    forge(
        &mut net,
        list,
        &identity(2),
        task,
        vec![TaskField::Comment {
            id: b1,
            comment: Some(Comment {
                author: member(&bob),
                text: "Back".into(),
            }),
        }],
    );
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(texts(&alice, task), ["From Alice"]);
    assert_eq!(not_permitted(&alice, list), 2);
}

#[test]
fn a_delete_wins_over_an_edit_made_at_the_same_time() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);
    let id = bob.add_comment(list, task, "Oat milk?").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);

    // Both orders: the edit later by its clock but first in the log, and
    // the other way round.
    for edit_first in [true, false] {
        let id = if edit_first {
            id
        } else {
            let id = bob.add_comment(list, task, "Bread?").unwrap();
            net.settle(&mut [&mut alice, &mut bob]);
            id
        };
        alice.env_mut().now_ms += 1_000;
        bob.env_mut().now_ms += 5_000;
        alice.delete_comment(list, task, id).unwrap();
        bob.edit_comment(list, task, id, "Soy milk?").unwrap();
        if edit_first {
            net.sync(&mut bob);
        }
        net.settle(&mut [&mut alice, &mut bob]);
        for d in [&alice, &bob] {
            assert!(shown(d, task).iter().all(|c| c.id != id));
        }
        assert_eq!(alice.confirmed(list), bob.confirmed(list));
    }
    assert!(shown(&alice, task).is_empty());
}

#[test]
fn guests_comment_as_their_link() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);
    let (link, url) = alice
        .create_share_link(list, Some("Babysitter".into()), BASE)
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    let mut guest =
        Workspace::new_guest(DeviceId::from_random_bytes([50; 16]), test_env(50), &url).unwrap();
    net.settle(&mut [&mut guest, &mut alice, &mut bob]);

    let id = guest
        .add_comment(list, task, "Milk is in the fridge")
        .unwrap();
    net.settle(&mut [&mut guest, &mut alice, &mut bob]);
    assert_eq!(shown(&bob, task)[0].author, CommentAuthor::Guest(link));
    // Another guest on the same link is the same author.
    let mut other =
        Workspace::new_guest(DeviceId::from_random_bytes([51; 16]), test_env(51), &url).unwrap();
    net.settle(&mut [&mut other, &mut alice]);
    other.edit_comment(list, task, id, "Milk is gone").unwrap();
    net.settle(&mut [&mut other, &mut guest, &mut alice, &mut bob]);
    assert_eq!(texts(&bob, task), ["Milk is gone"]);
    // Bob, an editor, may not touch it; Alice, the owner, deletes it.
    assert_eq!(
        bob.delete_comment(list, task, id),
        Err(CommandError::NotAllowed)
    );
    alice.delete_comment(list, task, id).unwrap();
    net.settle(&mut [&mut guest, &mut alice, &mut bob]);
    assert!(shown(&guest, task).is_empty());
}

#[test]
fn comments_survive_a_restart_and_a_snapshot() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);
    let kept = bob.add_comment(list, task, "Oat milk?").unwrap();
    let gone = bob.add_comment(list, task, "Never mind").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    bob.env_mut().now_ms += 5_000;
    bob.edit_comment(list, task, kept, "Oat milk, 2 l").unwrap();
    bob.delete_comment(list, task, gone).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);

    let back = restart(&bob, 2, 9);
    assert_eq!(back.snapshot(), bob.snapshot());
    assert_eq!(back.confirmed(list), bob.confirmed(list));

    // A device that starts at a snapshot judges what follows the same:
    // the deleted comment stays deleted, the edit keeps its time.
    net.sync(&mut alice);
    let at = alice.cursor(list);
    let entry = alice
        .snapshot_entry(list)
        .expect("an owner who read it all");
    net.relay.append(list, &[entry], NOW_MS);
    net.sync(&mut alice);
    let mut bob2 = device_of(2, 1);
    bob2.join_list(list, alice.user_id().unwrap());
    assert!(bob2.restart_from(list, at));
    bob2.receive(list, net.relay.fetch(list, at, usize::MAX));
    assert_eq!(bob2.confirmed(list), alice.confirmed(list));
    assert_eq!(shown(&bob2, task), shown(&alice, task));
    assert_eq!(
        bob2.edit_comment(list, task, gone, "Back"),
        Err(CommandError::NotAllowed)
    );
    bob2.edit_comment(list, task, kept, "Oat milk, 3 l")
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut bob2]);
    assert_eq!(texts(&alice, task), ["Oat milk, 3 l"]);
    assert!(bob2.rejections(list).is_empty());
}

#[test]
fn the_relay_never_sees_a_comment() {
    let mut net = Net::default();
    let (mut alice, mut bob, list, task) = household(&mut net);
    alice
        .add_comment(list, task, "Surprise party for Bob")
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    let needle = b"Surprise party";
    for r in net.relay.log(list) {
        let bytes = format!("{:?}", r.entry);
        assert!(!bytes.contains("Surprise"));
        if let LogEntry::Op(blob) = &r.entry {
            assert!(!blob.windows(needle.len()).any(|w| w == needle));
        }
    }
}

#[test]
fn a_comment_stays_out_of_debug_output() {
    let c = Comment {
        author: CommentAuthor::Guest(ShareLinkId::from_random_bytes([1; 16])),
        text: "secret plans".into(),
    };
    assert!(!format!("{c:?}").contains("secret"));
    let f = TaskField::Comment {
        id: CommentId::from_random_bytes([1; 16]),
        comment: Some(c),
    };
    assert!(!format!("{f:?}").contains("secret"));
}
