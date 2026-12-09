//! Recovery helpers' lists (docs/adr/0053): each holds one helper's part
//! of my recovery secret, written by me, its owner; the helper, a viewer,
//! writes only that they sent it. The lists show nowhere, and hold no
//! tasks, documents, records or share links, whatever app writes them.

mod common;

use common::*;
use todomu_crypto as crypto;
use todomu_crypto::{Identity, ListKeyring, RecoverySecret};
use todomu_model::*;
use todomu_sync::*;

const BASE: &str = "https://app.example.org";

fn secret() -> RecoverySecret {
    RecoverySecret::from_bytes([0xa1; 32])
}

fn alices_identity() -> Identity {
    Identity::from_seed(secret().identity_seed())
}

/// Alice, whose identity comes from a recovery secret, on her phone.
fn alice() -> Dev {
    Workspace::new(
        DeviceId::from_random_bytes([0xa1; 16]),
        test_env(0xa1),
        alices_identity(),
    )
}

/// Alice shares "Home" with Bob, Carol and Dave, so she knows them.
fn household(net: &mut Net) -> (Dev, Vec<Dev>, ListId) {
    let mut alice = alice();
    let mut others: Vec<Dev> = (2..=4).map(device).collect();
    let home = alice.create_list("Home").unwrap();
    for o in &others {
        alice
            .add_member(home, o.public_identity().unwrap(), Role::Editor)
            .unwrap();
    }
    net.sync(&mut alice);
    let creator = alice.user_id().unwrap();
    for o in &mut others {
        o.join_list(home, creator);
    }
    settle(net, &mut alice, &mut others);
    (alice, others, home)
}

fn settle(net: &mut Net, alice: &mut Dev, others: &mut [Dev]) {
    let mut all: Vec<&mut Dev> = vec![alice];
    all.extend(others.iter_mut());
    net.settle(&mut all);
}

/// Each helper follows the list Alice made for them, as accepting the
/// invitation does.
fn accept_all(net: &mut Net, alice: &mut Dev, others: &mut [Dev]) {
    let creator = alice.user_id().unwrap();
    for l in alice.helper_lists() {
        for o in others.iter_mut() {
            if o.user_id() == Some(l.helper) {
                o.join_list(l.list, creator);
            }
        }
    }
    settle(net, alice, others);
}

fn ids(others: &[Dev], which: &[usize]) -> Vec<UserId> {
    which
        .iter()
        .map(|&i| others[i].user_id().unwrap())
        .collect()
}

fn not_permitted(d: &Dev, list: ListId) -> usize {
    d.rejections(list)
        .iter()
        .filter(|r| r.reason == RejectReason::NotPermitted)
        .count()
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

/// Uploads a hand-made op signed by `who`, past every local check.
fn forge(net: &mut Net, list: ListId, who: &Identity, n: u32, kind: OpKind) {
    let ring = keys_from_log(net, list, who);
    let hlc = Hlc {
        wall_ms: NOW_MS + 99_999,
        counter: n,
        device: DeviceId::from_random_bytes([66; 16]),
    };
    let op = Op { hlc, list, kind };
    let blob = crypto::seal_member_op(who, &ring, &list, OP_CONTEXT, &op.encode_v2(None)).unwrap();
    net.relay.append(list, &[LogEntry::Op(blob)], NOW_MS);
}

fn update(field: ListField) -> OpKind {
    OpKind::UpdateList {
        fields: vec![field],
    }
}

#[test]
fn each_helper_list_holds_one_part_and_shows_nowhere() {
    let mut net = Net::default();
    let (mut alice, mut others, home) = household(&mut net);
    let a = alice.user_id().unwrap();
    alice
        .set_helpers(&secret(), &ids(&others, &[0, 1, 2]))
        .unwrap();
    settle(&mut net, &mut alice, &mut others);

    // Asked: in the list, not yet joined.
    let lists = alice.helper_lists();
    assert_eq!(lists.len(), 3);
    assert_eq!(
        lists.iter().map(|l| l.helper).collect::<Vec<_>>(),
        ids(&others, &[0, 1, 2])
    );
    assert!(lists.iter().all(|l| l.member && !l.joined));
    let parts: Vec<crypto::HelperPart> = lists.iter().map(|l| l.part.clone().unwrap().1).collect();
    assert!(
        parts
            .iter()
            .all(|p| p.owner() == a && (p.k(), p.n()) == (2, 3))
    );
    assert!(parts.iter().all(|p| p.split_id() == parts[0].split_id()));

    accept_all(&mut net, &mut alice, &mut others);
    assert!(alice.helper_lists().iter().all(|l| l.member && l.joined));
    // Each helper holds their own part, and sees Alice.
    for (o, part) in others.iter().zip(&parts) {
        let helped = o.helped_lists();
        assert_eq!(helped.len(), 1);
        assert_eq!(&helped[0].part, part);
        assert_eq!(helped[0].owner, Some(a));
        assert!(o.helper_lists().is_empty());
        assert!(!o.can_edit(helped[0].list));
    }
    assert!(alice.helped_lists().is_empty());
    // Two of them give the secret back.
    let (back, owner) = crypto::combine_parts(&[
        others[2].helped_lists()[0].part.clone(),
        others[0].helped_lists()[0].part.clone(),
    ])
    .unwrap();
    assert_eq!(owner, a);
    assert_eq!(back.expose_bytes(), secret().expose_bytes());

    // No snapshot shows a helper's list: only Home.
    for d in std::iter::once(&alice).chain(&others) {
        let shown: Vec<ListId> = d.snapshot().lists.iter().map(|l| l.id).collect();
        assert_eq!(shown, vec![home]);
    }
    // And every device agrees on what each holds.
    for l in alice.helper_lists() {
        let helper = others
            .iter()
            .find(|o| o.user_id() == Some(l.helper))
            .unwrap();
        assert_eq!(alice.confirmed(l.list), helper.confirmed(l.list));
        assert!(alice.rejections(l.list).is_empty());
    }
}

#[test]
fn a_helper_writes_only_that_they_sent_their_part() {
    let mut net = Net::default();
    let (mut alice, mut others, home) = household(&mut net);
    alice
        .set_helpers(&secret(), &ids(&others, &[0, 1]))
        .unwrap();
    accept_all(&mut net, &mut alice, &mut others);
    let bob = &mut others[0];
    let b = bob.user_id().unwrap();
    let list = bob.helped_lists()[0].list;

    // Bob's app refuses everything else at once.
    assert!(bob.add_task(list, None, "x").is_err());
    assert_eq!(bob.rename_list(list, "x"), Err(CommandError::ReadOnly));
    assert!(bob.outbox().is_empty());
    // Sending his part, he says so.
    bob.note_help_sent(list, NOW_MS + 5).unwrap();
    // Not in a list he doesn't help with.
    assert_eq!(
        bob.note_help_sent(home, NOW_MS),
        Err(CommandError::NotAHelper)
    );
    settle(&mut net, &mut alice, &mut others);
    let notices = alice.help_sent_notices();
    assert_eq!(notices.len(), 1);
    assert_eq!((notices[0].helper, notices[0].at), (b, NOW_MS + 5));
    assert_eq!(notices[0].list, list);

    // Written past his app's checks, the log refuses the rest: Alice's
    // part, someone else's "sent", a task, and "sent" in Home.
    let bobs = identity(2);
    let carol = others[1].user_id().unwrap();
    let his_part = others[0].helped_lists()[0].part.to_bytes().to_vec();
    forge(
        &mut net,
        list,
        &bobs,
        1,
        update(ListField::HelperPart(his_part)),
    );
    forge(
        &mut net,
        list,
        &bobs,
        2,
        update(ListField::HelpSent {
            user: carol,
            at: NOW_MS,
        }),
    );
    forge(
        &mut net,
        list,
        &bobs,
        3,
        OpKind::CreateTask {
            task: TaskId::from_random_bytes([5; 16]),
            parent: None,
            fields: vec![TaskField::Title("x".into())],
        },
    );
    forge(
        &mut net,
        home,
        &bobs,
        4,
        update(ListField::HelpSent {
            user: b,
            at: NOW_MS,
        }),
    );
    settle(&mut net, &mut alice, &mut others);
    assert_eq!(not_permitted(&alice, list), 3);
    assert_eq!(not_permitted(&alice, home), 1);
    assert_eq!(not_permitted(&others[1], home), 1);
    assert_eq!(alice.help_sent_notices().len(), 1);
    assert_eq!(alice.confirmed(list), others[0].confirmed(list));
    assert!(
        alice
            .helper_lists()
            .iter()
            .all(|l| l.part.as_ref().unwrap().1.owner() == alice.user_id().unwrap())
    );
}

#[test]
fn a_helper_list_holds_its_part_and_nothing_else() {
    let mut net = Net::default();
    let (mut alice, mut others, home) = household(&mut net);
    alice
        .set_helpers(&secret(), &ids(&others, &[0, 1]))
        .unwrap();
    accept_all(&mut net, &mut alice, &mut others);
    let list = alice.helper_lists()[0].list;
    let before = alice.helper_lists()[0].part.clone();

    // Alice's own app refuses tasks and share links there.
    assert!(alice.add_task(list, None, "x").is_err());
    assert!(alice.create_share_link(list, None, BASE).is_err());
    assert!(alice.outbox().is_empty());

    // Past her app's checks: a task, a share link, a document, a record of
    // a kind no app knows, a part that doesn't read, someone else's part,
    // and a part in Home.
    let me = alices_identity();
    let link_id = ShareLinkId::from_random_bytes([4; 16]);
    let keys =
        crypto::LinkKeys::derive(&crypto::ShareLinkSecret::from_bytes([3; 32]), &link_id).public();
    let others_part = crypto::split_secret(
        &RecoverySecret::from_bytes([0xb2; 32]),
        Identity::from_seed(RecoverySecret::from_bytes([0xb2; 32]).identity_seed()).user_id(),
        2,
    )
    .unwrap()
    .remove(0);
    let my_part = before.as_ref().unwrap().1.to_bytes().to_vec();
    let forged = [
        OpKind::CreateTask {
            task: TaskId::from_random_bytes([5; 16]),
            parent: None,
            fields: vec![TaskField::Title("x".into())],
        },
        update(ListField::ShareLink {
            id: link_id,
            link: Some(ShareLink {
                id: link_id,
                created_by: me.user_id(),
                label: None,
                revoked: false,
                auth_key: keys.auth.0,
                agree_key: keys.agree,
            }),
        }),
        OpKind::CreateDocument {
            document: DocumentId::from_random_bytes([6; 16]),
            fields: vec![DocumentField::Title("x".into())],
        },
        OpKind::Record {
            kind: 40,
            id: vec![0x01],
            fields: vec![],
        },
        update(ListField::HelperPart(vec![1, 2, 3])),
        update(ListField::HelperPart(others_part.to_bytes().to_vec())),
    ];
    let n = forged.len();
    for (i, kind) in forged.into_iter().enumerate() {
        forge(&mut net, list, &me, i as u32, kind);
    }
    forge(
        &mut net,
        home,
        &me,
        99,
        update(ListField::HelperPart(my_part)),
    );
    settle(&mut net, &mut alice, &mut others);
    assert_eq!(not_permitted(&alice, list), n);
    assert_eq!(not_permitted(&alice, home), 1);
    assert_eq!(alice.helper_lists()[0].part, before);
    let helper = others
        .iter()
        .find(|o| o.user_id() == Some(alice.helper_lists()[0].helper))
        .unwrap();
    assert_eq!(not_permitted(helper, list), n);
    assert_eq!(alice.confirmed(list), helper.confirmed(list));
    assert!(alice.snapshot().documents.is_empty());
}

#[test]
fn dropping_a_helper_deletes_their_list_and_splits_again() {
    let mut net = Net::default();
    let (mut alice, mut others, _) = household(&mut net);
    alice
        .set_helpers(&secret(), &ids(&others, &[0, 1, 2]))
        .unwrap();
    accept_all(&mut net, &mut alice, &mut others);
    let old: Vec<crypto::HelperPart> = others
        .iter()
        .map(|o| o.helped_lists()[0].part.clone())
        .collect();

    // Without Dave.
    alice
        .set_helpers(&secret(), &ids(&others, &[0, 1]))
        .unwrap();
    settle(&mut net, &mut alice, &mut others);
    let lists = alice.helper_lists();
    assert_eq!(
        lists.iter().map(|l| l.helper).collect::<Vec<_>>(),
        ids(&others, &[0, 1])
    );
    assert!(others[2].helped_lists().is_empty());
    let new: Vec<crypto::HelperPart> = others[..2]
        .iter()
        .map(|o| o.helped_lists()[0].part.clone())
        .collect();
    assert!(new.iter().all(|p| (p.k(), p.n()) == (2, 2)));
    assert_ne!(new[0].split_id(), old[0].split_id());
    // A new part and an old one don't combine; two old ones still give
    // the secret as it was (docs/adr/0053: a move makes that worthless).
    assert!(crypto::combine_parts(&[new[0].clone(), old[2].clone()]).is_err());
    assert!(crypto::recover_from_parts(&[new[0].clone(), old[2].clone()]).is_empty());
    assert!(crypto::combine_parts(&[new[0].clone(), new[1].clone()]).is_ok());

    // Same people again: a new split in the same lists.
    alice
        .set_helpers(&secret(), &ids(&others, &[0, 1]))
        .unwrap();
    settle(&mut net, &mut alice, &mut others);
    let again = alice.helper_lists();
    assert_eq!(
        again.iter().map(|l| l.list).collect::<Vec<_>>(),
        lists.iter().map(|l| l.list).collect::<Vec<_>>()
    );
    assert_ne!(
        others[0].helped_lists()[0].part.split_id(),
        new[0].split_id()
    );

    // Carol leaves: her list says so, and setting the helpers again makes
    // her a fresh one.
    let carols = others[1].helped_lists()[0].list;
    let c = others[1].user_id().unwrap();
    others[1].remove_member(carols, c).unwrap();
    settle(&mut net, &mut alice, &mut others);
    let left: Vec<bool> = alice.helper_lists().iter().map(|l| l.member).collect();
    assert_eq!(left, vec![true, false]);
    alice
        .set_helpers(&secret(), &ids(&others, &[0, 1]))
        .unwrap();
    settle(&mut net, &mut alice, &mut others);
    let now = alice.helper_lists();
    assert_eq!(now.len(), 2);
    assert!(now.iter().all(|l| l.member));
    assert!(!now.iter().any(|l| l.list == carols));
}

#[test]
fn helpers_are_two_to_five_people_i_know_and_need_my_secret() {
    let mut net = Net::default();
    let (mut alice, others, _) = household(&mut net);
    let people = ids(&others, &[0, 1, 2]);
    let me = alice.user_id().unwrap();
    let wrong = RecoverySecret::from_bytes([0xb2; 32]);
    assert_eq!(
        alice.set_helpers(&wrong, &people),
        Err(CommandError::NotMySecret)
    );
    for bad in [
        vec![people[0]],
        vec![people[0], people[0]],
        vec![people[0], me],
        vec![people[0]; 6],
    ] {
        assert_eq!(
            alice.set_helpers(&secret(), &bad),
            Err(CommandError::InvalidHelpers)
        );
    }
    let stranger = identity(9).user_id();
    assert_eq!(
        alice.set_helpers(&secret(), &[people[0], stranger]),
        Err(CommandError::UnknownPerson)
    );
    assert!(alice.helper_lists().is_empty());
    assert!(alice.outbox().is_empty());

    // An identity from a seed alone (before recovery phrases) has no
    // secret that makes it.
    let mut bob = device(2);
    assert_eq!(
        bob.set_helpers(&secret(), &[me, people[1]]),
        Err(CommandError::NotMySecret)
    );
}
