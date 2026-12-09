//! Viewers (docs/adr/0053): a member who reads everything the list holds,
//! leaves, and writes only their own profile and keys. Every other change
//! of theirs is refused on their own device before it shows, and at its
//! log position on every device, whatever app sent it.

mod common;

use chrono::NaiveDate;
use chrono_tz::Tz;
use common::*;
use todomu_crypto as crypto;
use todomu_crypto::{Identity, ListKeyring};
use todomu_model::*;
use todomu_sync::*;

const BASE: &str = "https://app.example.org";
const ENERGY: &str = "example.app/energy";

fn today() -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 11, 4).unwrap()
}

fn low() -> Vec<u8> {
    vec![0x63, b'l', b'o', b'w']
}

fn file() -> Attachment {
    Attachment {
        name: "receipt.pdf".into(),
        media_type: "application/pdf".into(),
        size: 2 * 1024 * 1024,
        file_id: [1; 16],
        key: [2; 32],
        chunks: vec![[3; 32], [4; 32]],
        thumbnail: None,
        places: vec![Place::Relay],
    }
}

fn key(n: u16) -> FractionalIndex {
    FractionalIndex::between_jittered(None, None, n).unwrap()
}

/// Alice makes "Home" with a task, adds Bob as `role`, and Bob follows it
/// on his phone and his tablet.
fn household_as(net: &mut Net, role: Role) -> (Dev, Dev, Dev, ListId) {
    let mut alice = device(1);
    let mut bob = device(2);
    let mut tablet = device_of(2, 1);
    let list = alice.create_list("Home").unwrap();
    alice.add_task(list, None, "Buy milk").unwrap();
    alice
        .add_member(list, bob.public_identity().unwrap(), role)
        .unwrap();
    net.sync(&mut alice);
    let creator = alice.user_id().unwrap();
    bob.join_list(list, creator);
    tablet.join_list(list, creator);
    net.settle(&mut [&mut alice, &mut bob, &mut tablet]);
    (alice, bob, tablet, list)
}

fn household(net: &mut Net) -> (Dev, Dev, Dev, ListId) {
    household_as(net, Role::Viewer)
}

fn task(d: &Dev, title: &str) -> TaskId {
    d.snapshot()
        .tasks
        .iter()
        .find(|t| t.title == title)
        .unwrap()
        .id
}

fn role_of(d: &Dev, list: ListId, user: UserId) -> Option<Role> {
    d.admin(list)?
        .members()
        .find(|m| m.user == user)
        .map(|m| m.role)
}

fn not_permitted(d: &Dev, list: ListId) -> usize {
    d.rejections(list)
        .iter()
        .filter(|r| r.reason == RejectReason::NotPermitted)
        .count()
}

/// Everything `who` can unwrap from the log, as an attacker would.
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

/// Uploads a hand-made op signed by `who`, past every local check, as an
/// app that skips them would.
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

#[test]
fn a_viewer_reads_the_history_and_holds_every_key() {
    let mut net = Net::default();
    let (mut alice, mut bob, mut tablet, list) = household(&mut net);
    let b = bob.user_id().unwrap();
    // The task from before he was added.
    assert_eq!(titles(&bob), vec!["Buy milk"]);
    assert_eq!(titles(&tablet), vec!["Buy milk"]);
    assert_eq!(role_of(&alice, list, b), Some(Role::Viewer));
    assert_eq!(role_of(&bob, list, b), Some(Role::Viewer));
    assert!(alice.can_edit(list));
    assert!(!bob.can_edit(list) && !tablet.can_edit(list));
    assert_eq!(bob.comment_rights(list), None);

    // Carol comes and goes: the key changes, and Bob gets the new one as
    // an editor would.
    let carol = device(3);
    alice
        .add_member(list, carol.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut tablet]);
    alice.remove_member(list, carol.user_id().unwrap()).unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut tablet]);
    alice.add_task(list, None, "Bread").unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut tablet]);
    let epochs = net
        .relay
        .log(list)
        .iter()
        .filter(|r| matches!(r.entry, LogEntry::KeyEpoch { .. }))
        .count();
    assert!(epochs > 1, "removing Carol rotated the key");
    let bobs = keys_from_log(&net, list, &identity(2));
    assert_eq!(usize::try_from(bobs.current().epoch()).unwrap() + 1, epochs);
    assert_eq!(titles(&bob), vec!["Bread", "Buy milk"]);
    assert_eq!(alice.confirmed(list), bob.confirmed(list));
    assert_eq!(alice.confirmed(list), tablet.confirmed(list));
    assert!(bob.rejections(list).is_empty());
}

#[test]
fn a_viewers_app_refuses_every_change_before_it_shows() {
    let mut net = Net::default();
    let (mut alice, mut bob, mut tablet, list) = household(&mut net);
    alice.add_task(list, None, "Bread").unwrap();
    let old = alice.add_task(list, None, "Old").unwrap();
    alice.complete(old, noon(today()), Tz::UTC).unwrap();
    alice.add_comment(list, old, "Done last week").unwrap();
    alice.create_share_link(list, None, BASE).unwrap();
    // Bob's own list, to move tasks out of and into Home.
    let mine = bob.create_list("Mine").unwrap();
    let own = bob.add_task(mine, None, "Own").unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut tablet]);
    let milk = task(&bob, "Buy milk");
    let bread = task(&bob, "Bread");
    let carol = device(3).public_identity().unwrap();
    let before = bob.snapshot();
    assert!(bob.outbox().is_empty());

    let icon = ListAppearance::ICONS
        .iter()
        .find(|i| **i != before.list(list).unwrap().appearance.icon)
        .unwrap()
        .to_string();
    let tries: Vec<(&str, Result<(), CommandError>)> = vec![
        ("add a task", bob.add_task(list, None, "x").map(drop)),
        (
            "add a sub-task",
            bob.add_task(list, Some(milk), "x").map(drop),
        ),
        ("rename a task", bob.set_title(milk, "x")),
        ("write notes", bob.set_notes(milk, Some("x".into()))),
        ("plan", bob.set_planned_for(milk, Some(When::Date(today())))),
        (
            "set a deadline",
            bob.set_deadline(milk, Some(When::Date(today()))),
        ),
        ("tick", bob.complete(milk, noon(today()), Tz::UTC).map(drop)),
        ("let go", bob.let_go(milk)),
        ("reopen", bob.reopen(old)),
        ("delete", bob.delete_task(milk)),
        (
            "delete the done ones",
            bob.delete_closed_tasks(list).map(drop),
        ),
        ("restore", bob.restore_tasks(list, &[milk])),
        ("drag", bob.move_task(milk, 1)),
        ("flag", bob.set_flagged(milk, true)),
        ("tag", bob.add_tag(milk, "errands").map(drop)),
        ("set tags", bob.set_tags(milk, &[]).map(drop)),
        (
            "set a task extension",
            bob.set_task_extension(milk, ENERGY, Some(low())),
        ),
        ("comment", bob.add_comment(list, milk, "x").map(drop)),
        (
            "attach a file",
            bob.add_attachment(list, milk, file()).map(drop),
        ),
        ("duplicate", bob.duplicate_task(milk).map(drop)),
        ("make a sub-task", bob.make_subtask_of(bread, milk)),
        ("move out", bob.move_task_to_list(milk, mine).map(drop)),
        ("move in", bob.move_task_to_list(own, list).map(drop)),
        ("rename the list", bob.rename_list(list, "x")),
        (
            "change its look",
            bob.set_list_appearance(list, ListAppearance { icon, color: None }),
        ),
        (
            "keep its look",
            bob.set_list_appearance(list, before.list(list).unwrap().appearance.clone()),
        ),
        ("archive it", bob.set_list_archived(list, true)),
        ("delete it", bob.delete_list(list)),
        (
            "set a list extension",
            bob.set_list_extension(list, ENERGY, Some(low())),
        ),
        ("add someone", bob.add_member(list, carol, Role::Editor)),
        ("make myself an owner", {
            let me = bob.public_identity().unwrap();
            bob.add_member(list, me, Role::Owner)
        }),
        ("remove the owner", {
            let a = alice.user_id().unwrap();
            bob.remove_member(list, a)
        }),
        (
            "share a link",
            bob.create_share_link(list, None, BASE).map(drop),
        ),
    ];
    for (what, r) in tries {
        assert_eq!(r, Err(CommandError::ReadOnly), "{what}");
        assert!(bob.outbox().is_empty(), "{what}: nothing queued");
    }
    // Nothing showed, here or in his own list.
    assert_eq!(bob.snapshot(), before);
    // His own list is still his to change.
    assert!(bob.can_edit(mine));
    bob.add_task(mine, None, "Mine too").unwrap();
}

#[test]
fn a_viewers_forged_changes_are_refused_at_their_log_position_on_every_device() {
    let mut net = Net::default();
    let (mut alice, mut bob, mut tablet, list) = household(&mut net);
    let (link, _) = alice.create_share_link(list, None, BASE).unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut tablet]);
    let milk = task(&alice, "Buy milk");
    let (a, b) = (alice.user_id().unwrap(), bob.user_id().unwrap());
    let before = alice.snapshot();
    let shared = alice.admin(list).unwrap().links().next().unwrap().clone();
    assert_eq!(shared.id, link);
    let bob_as_owner = Member {
        user: b,
        keys: MemberKeys {
            sign: identity(2).public().sign,
            agree: identity(2).public().agree,
        },
        role: Role::Owner,
        display_name: None,
    };

    let task_writes = vec![
        TaskField::Title("Forged".into()),
        TaskField::Deleted(true),
        TaskField::Flagged(true),
        TaskField::Comment {
            id: CommentId::from_random_bytes([7; 16]),
            comment: Some(Comment {
                author: CommentAuthor::Member(b),
                text: "Forged".into(),
            }),
        },
        TaskField::Tag {
            name: "forged".into(),
            on: true,
        },
        TaskField::Extension {
            name: ENERGY.into(),
            value: Some(low()),
        },
    ];
    let list_writes = vec![
        ListField::Name("Forged".into()),
        ListField::SortKey(key(1)),
        ListField::Archived(true),
        ListField::Icon(ListAppearance::ICONS[1].into()),
        ListField::Color(Some(ListAppearance::COLORS[1].into())),
        ListField::Deleted(true),
        ListField::Extension {
            name: ENERGY.into(),
            value: Some(low()),
        },
        ListField::Member {
            user: b,
            member: Some(bob_as_owner),
        },
        ListField::Member {
            user: a,
            member: None,
        },
        ListField::ShareLink {
            id: link,
            link: Some(ShareLink {
                revoked: true,
                ..shared
            }),
        },
        // Someone else's profile and ops version.
        ListField::Profile {
            user: a,
            profile: None,
        },
        ListField::OpsVersion {
            user: a,
            version: 2,
        },
    ];
    let mut kinds = vec![
        OpKind::CreateTask {
            task: TaskId::from_random_bytes([8; 16]),
            parent: None,
            fields: vec![
                TaskField::Title("Forged".into()),
                TaskField::SortKey(key(2)),
            ],
        },
        OpKind::Record {
            kind: 100,
            id: vec![0x41, 1],
            fields: Vec::new(),
        },
    ];
    kinds.extend(task_writes.into_iter().map(|f| OpKind::UpdateTask {
        task: milk,
        fields: vec![f],
    }));
    kinds.extend(
        list_writes
            .into_iter()
            .map(|f| OpKind::UpdateList { fields: vec![f] }),
    );
    let forged = kinds.len();
    for (n, kind) in kinds.into_iter().enumerate() {
        forge(&mut net, list, &identity(2), n as u32, kind);
    }
    net.settle(&mut [&mut alice, &mut bob, &mut tablet]);

    for d in [&alice, &bob, &tablet] {
        assert_eq!(not_permitted(d, list), forged, "every one refused");
        assert_eq!(d.snapshot(), before, "nothing changed");
        assert_eq!(d.confirmed(list), alice.confirmed(list));
        assert_eq!(role_of(d, list, b), Some(Role::Viewer));
        assert!(d.admin(list).unwrap().is_live(&link));
    }
}

#[test]
fn a_viewer_writes_their_own_profile_and_keys_and_can_leave() {
    let mut net = Net::default();
    let (mut alice, mut bob, mut tablet, list) = household(&mut net);
    let b = bob.user_id().unwrap();
    let profile = Profile {
        name: "Bob".into(),
        avatar: None,
        color: "teal".into(),
    };
    bob.set_profile(profile.clone()).unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut tablet]);
    assert_eq!(alice.profiles(list).get(&b), Some(&profile));

    // As his app writes them for him.
    let me = identity(2);
    let pin = crypto::RecoveryPin::sign(&me, &crypto::RecoverySecret::from_bytes([7; 32]));
    let mine = [
        ListField::KemKey(me.kem_key_statement().to_bytes()),
        ListField::RecoveryPin(pin.to_bytes()),
        ListField::OpsVersion {
            user: b,
            version: 2,
        },
    ];
    for (n, f) in mine.into_iter().enumerate() {
        forge(
            &mut net,
            list,
            &me,
            n as u32,
            OpKind::UpdateList { fields: vec![f] },
        );
    }
    net.settle(&mut [&mut alice, &mut bob, &mut tablet]);
    for d in [&alice, &bob, &tablet] {
        assert_eq!(not_permitted(d, list), 0);
        let admin = d.admin(list).unwrap();
        assert!(admin.kem_key(&b).is_some());
        assert!(admin.recovery_pin(&b).is_some());
        assert_eq!(
            d.confirmed(list).unwrap().ops_versions(list).get(&b),
            Some(&2)
        );
    }

    bob.remove_member(list, b).unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut tablet]);
    assert_eq!(role_of(&alice, list, b), None);
    assert_eq!(not_permitted(&alice, list), 0);
    assert!(!bob.lists().contains(&list));
}

#[test]
fn an_editor_made_a_viewer_keeps_what_they_did_and_is_refused_after() {
    let mut net = Net::default();
    let (mut alice, mut bob, mut tablet, list) = household_as(&mut net, Role::Editor);
    let b = bob.user_id().unwrap();
    let milk = task(&bob, "Buy milk");
    bob.add_task(list, None, "Bread").unwrap();
    let undo = bob.complete(milk, noon(today()), Tz::UTC).unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut tablet]);

    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Viewer)
        .unwrap();
    net.sync(&mut alice);
    // Bob hasn't heard yet: his app still lets him.
    assert!(bob.can_edit(list));
    bob.add_task(list, None, "Cheese").unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut tablet]);

    for d in [&alice, &bob, &tablet] {
        // His earlier changes stay; the one after he became a viewer
        // doesn't.
        assert_eq!(titles(d), vec!["Bread", "Buy milk"]);
        assert!(!d.snapshot().task(milk).unwrap().is_open());
        assert_eq!(not_permitted(d, list), 1);
        assert_eq!(role_of(d, list, b), Some(Role::Viewer));
    }
    assert!(!bob.can_edit(list));
    assert_eq!(
        bob.add_task(list, None, "Cheese").map(drop),
        Err(CommandError::ReadOnly)
    );
    assert_eq!(bob.undo_complete(&undo), Err(CommandError::ReadOnly));
    assert!(bob.outbox().is_empty());

    // An editor again.
    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut tablet]);
    assert!(bob.can_edit(list));
    bob.add_task(list, None, "Cheese").unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut tablet]);
    assert_eq!(titles(&alice), vec!["Bread", "Buy milk", "Cheese"]);
}

/// A sync round's end, as `SyncEngine` runs it (see `vault.rs`).
fn settle_ready(net: &mut Net, devices: &mut [&mut Dev]) {
    for _ in 0..4 {
        for d in devices.iter_mut() {
            net.sync(d);
            if !d.has_personal_list() {
                d.set_layout(vec![1]).unwrap();
            }
            d.publish_ops_version();
        }
        net.settle(devices);
    }
}

#[test]
fn a_viewer_of_a_vault_reads_its_documents_and_changes_none() {
    let mut net = Net::default();
    let mut alice = device(1);
    let mut bob = device(2);
    settle_ready(&mut net, &mut [&mut alice, &mut bob]);
    let vault = alice.create_vault("Household").unwrap();
    let doc = alice
        .add_document(vault, "Car insurance", DocumentKind::Insurance)
        .unwrap();
    alice
        .set_document_date(
            doc,
            DocumentDate::CancelBy,
            Some(NaiveDate::from_ymd_opt(2027, 1, 31).unwrap()),
        )
        .unwrap();
    alice.add_document_file(doc, file()).unwrap();
    alice
        .add_member(vault, bob.public_identity().unwrap(), Role::Viewer)
        .unwrap();
    net.sync(&mut alice);
    bob.join_list(vault, alice.user_id().unwrap());
    let mine = bob.create_list("Mine").unwrap();
    let own = bob.add_task(mine, None, "Own").unwrap();
    settle_ready(&mut net, &mut [&mut alice, &mut bob]);

    // He reads it all, files included.
    let shown = bob.document(doc).unwrap();
    assert_eq!(shown.title, "Car insurance");
    assert_eq!(shown.attachments.len(), 1);
    assert!(!bob.can_edit(vault) && alice.can_edit(vault));

    let before = bob.snapshot();
    let tries: Vec<(&str, Result<(), CommandError>)> = vec![
        (
            "add a document",
            bob.add_document(vault, "x", DocumentKind::Other).map(drop),
        ),
        ("retitle", bob.set_document_title(doc, "x")),
        (
            "set its kind",
            bob.set_document_kind(doc, DocumentKind::Tax),
        ),
        ("write notes", bob.set_document_notes(doc, Some("x".into()))),
        (
            "date it",
            bob.set_document_date(doc, DocumentDate::ValidUntil, Some(today())),
        ),
        ("tag it", bob.set_document_tags(doc, &[]).map(drop)),
        ("link a task", bob.link_document(doc, own, true)),
        ("drag it", bob.move_document(doc, 0)),
        ("delete it", bob.delete_document(doc)),
        ("restore it", bob.restore_document(vault, doc)),
        ("add a file", bob.add_document_file(doc, file()).map(drop)),
        (
            "a task from its date",
            bob.task_from_date(doc, DocumentDate::CancelBy, mine, "Cancel")
                .map(drop),
        ),
        ("rename the vault", bob.rename_list(vault, "x")),
    ];
    for (what, r) in tries {
        assert_eq!(r, Err(CommandError::ReadOnly), "{what}");
        assert!(bob.outbox().is_empty(), "{what}: nothing queued");
    }
    // Not even the task in his own list.
    assert_eq!(bob.snapshot(), before);

    let me = identity(2);
    forge(
        &mut net,
        vault,
        &me,
        0,
        OpKind::CreateDocument {
            document: DocumentId::from_random_bytes([9; 16]),
            fields: vec![
                DocumentField::Title("Forged".into()),
                DocumentField::Kind(0),
                DocumentField::SortKey(key(3)),
            ],
        },
    );
    forge(
        &mut net,
        vault,
        &me,
        1,
        OpKind::UpdateDocument {
            document: doc,
            fields: vec![DocumentField::Title("Forged".into())],
        },
    );
    settle_ready(&mut net, &mut [&mut alice, &mut bob]);
    for d in [&alice, &bob] {
        assert_eq!(not_permitted(d, vault), 2);
        let docs: Vec<String> = d
            .snapshot()
            .documents
            .iter()
            .map(|d| d.title.clone())
            .collect();
        assert_eq!(docs, vec!["Car insurance"]);
    }
}

/// What a device does with the relay's listing (see `invitations.rs`).
fn discover(net: &Net, d: &mut Dev) -> usize {
    let listed = net.relay.listing_for_user(d.user_id().unwrap());
    let mut new = 0;
    for (list, position) in d.invites_to_fetch(&listed) {
        let got = net.relay.fetch(list, position as usize, 1);
        if d.offer_invitation(list, position, got.first().map(|r| &r.entry)) {
            new += 1;
        }
    }
    new
}

#[test]
fn an_invitation_as_a_viewer_says_so_and_joins_as_one() {
    let mut net = Net::default();
    let mut anna = device(1);
    let mut ben = device(2);
    let (_, url) = ben.new_contact_link("Anna", today(), BASE).unwrap();
    net.settle(&mut [&mut ben]);
    let list = anna.create_list("Groceries").unwrap();
    anna.add_task(list, None, "Milk").unwrap();
    anna.invite_member(
        list,
        &crypto::parse_contact_url(&url).unwrap(),
        Role::Viewer,
    )
    .unwrap();
    net.settle(&mut [&mut anna]);

    assert_eq!(discover(&net, &mut ben), 1);
    let waiting = ben.invitations();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].role, Role::Viewer);
    ben.accept_invitation(list).unwrap();
    net.settle(&mut [&mut anna, &mut ben]);
    assert_eq!(titles(&ben), vec!["Milk"]);
    assert_eq!(
        role_of(&anna, list, ben.user_id().unwrap()),
        Some(Role::Viewer)
    );
    assert!(!ben.can_edit(list));
    assert_eq!(anna.rejections(list), ben.rejections(list));
    assert_eq!(not_permitted(&anna, list), 0);
}

/// Midday UTC on `date`: a tick then, from a device in UTC.
fn noon(date: NaiveDate) -> chrono::DateTime<chrono::Utc> {
    date.and_hms_opt(12, 0, 0).unwrap().and_utc()
}
