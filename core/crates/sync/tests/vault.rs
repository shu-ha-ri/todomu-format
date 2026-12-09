//! The Vault (docs/adr/0047): vaults hold documents and nothing else,
//! sync like lists, need every member on `0x02` (my own devices aside), link tasks across lists, make
//! tasks from dates, keep their files, and come back after a restart and
//! from a snapshot.

mod common;

use chrono::NaiveDate;
use common::*;
use todomu_model::*;
use todomu_sync::*;

/// A sync round's end, as `SyncEngine` runs it (see
/// `extension_fields.rs`).
fn sync_ready(net: &mut Net, d: &mut Dev) {
    net.sync(d);
    if !d.has_personal_list() {
        d.set_layout(vec![1]).unwrap();
    }
    d.publish_ops_version();
}

fn settle_ready(net: &mut Net, devices: &mut [&mut Dev]) {
    for _ in 0..4 {
        for d in devices.iter_mut() {
            sync_ready(net, d);
        }
        net.settle(devices);
    }
}

fn day(y: i32, m: u32, d: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(y, m, d).unwrap()
}

fn file(name: &str) -> Attachment {
    Attachment {
        name: name.into(),
        media_type: "application/pdf".into(),
        size: 2 * 1024 * 1024,
        file_id: [1; 16],
        key: [2; 32],
        chunks: vec![[3; 32], [4; 32]],
        thumbnail: None,
        places: vec![Place::Relay],
    }
}

/// Alice and Bob, both on apps that read `0x02`, share "Household", a
/// vault Alice made, Bob as an editor.
fn household(net: &mut Net) -> (Dev, Dev, ListId) {
    let mut alice = device(1);
    let mut bob = device(2);
    settle_ready(net, &mut [&mut alice, &mut bob]);
    let vault = alice.create_vault("Household").unwrap();
    alice
        .add_member(vault, bob.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.sync(&mut alice);
    bob.join_list(vault, alice.user_id().unwrap());
    settle_ready(net, &mut [&mut alice, &mut bob]);
    (alice, bob, vault)
}

#[test]
fn a_vault_holds_documents_and_nothing_else() {
    let mut net = Net::default();
    let mut alice = device(1);
    // A lone device makes one straight away, before any sync round.
    let vault = alice.create_vault("My vault").unwrap();
    // Straight away, before the relay has seen any of it.
    let doc = alice
        .add_document(vault, " Car insurance ", DocumentKind::Insurance)
        .unwrap();
    alice
        .set_document_date(doc, DocumentDate::CancelBy, Some(day(2027, 1, 31)))
        .unwrap();
    net.settle(&mut [&mut alice]);
    assert_eq!(alice.list_ops_version(vault), Some(2));

    let snap = alice.snapshot();
    assert_eq!(snap.list(vault).unwrap().kind, ListKind::Vault);
    let d = snap.document(doc).unwrap();
    assert_eq!(
        (d.title.as_str(), d.kind, d.dates.cancel_by),
        (
            "Car insurance",
            DocumentKind::Insurance,
            Some(day(2027, 1, 31))
        )
    );
    assert_eq!(
        d.dates.next(day(2026, 11, 28)),
        Some((DocumentDate::CancelBy, day(2027, 1, 31)))
    );

    // Tasks go in lists, documents in vaults.
    assert_eq!(
        alice.add_task(vault, None, "Milk"),
        Err(CommandError::WrongKindOfList)
    );
    let list = alice.create_list("Home").unwrap();
    assert_eq!(
        alice.add_document(list, "Lease", DocumentKind::Contract),
        Err(CommandError::WrongKindOfList)
    );
    // No guests in a vault.
    assert!(matches!(
        alice.create_share_link(vault, None, "https://todomu.app"),
        Err(CommandError::NotAllowed)
    ));
    // A title of 1 to 200 characters.
    for bad in ["  ".to_string(), "x".repeat(201)] {
        assert_eq!(
            alice.add_document(vault, &bad, DocumentKind::Other),
            Err(CommandError::InvalidTitle)
        );
    }
    alice
        .add_document(vault, &"x".repeat(200), DocumentKind::Other)
        .unwrap();
    assert!(alice.fully_readable(vault));
}

#[test]
fn a_vault_doesnt_wait_for_my_other_devices() {
    let mut net = Net::default();
    let mut phone = device_of(1, 0);
    let mut laptop = device_of(1, 1);
    let list = phone.create_list("Errands").unwrap();
    net.sync(&mut phone);
    laptop.join_list(list, phone.user_id().unwrap());
    net.settle(&mut [&mut phone, &mut laptop]);
    // The laptop writes something as me and hasn't said it reads `0x02`
    // (an app that hasn't updated, or one I no longer use).
    laptop.add_task(list, None, "Stamps").unwrap();
    net.settle(&mut [&mut phone, &mut laptop]);
    let me = phone.user_id().unwrap();
    let vault = phone.create_vault("My vault").unwrap();
    let doc = phone
        .add_document(vault, "Passport", DocumentKind::Id)
        .unwrap();
    // Once updated, the laptop reads the vault and writes to it.
    laptop.join_list(vault, me);
    net.settle(&mut [&mut phone, &mut laptop]);
    assert_eq!(phone.list_ops_version(vault), Some(2));
    assert_eq!(laptop.list_ops_version(vault), Some(2));
    assert_eq!(laptop.document(doc).unwrap().title, "Passport");
    laptop
        .set_document_notes(doc, Some("Renew in time".into()))
        .unwrap();
    net.settle(&mut [&mut phone, &mut laptop]);
    assert_eq!(
        phone.document(doc).unwrap().notes.as_deref(),
        Some("Renew in time")
    );
}

#[test]
fn a_shared_vault_waits_for_everyone_then_syncs() {
    let mut net = Net::default();
    let mut alice = device(1);
    let mut bob = device(2);
    settle_ready(&mut net, &mut [&mut alice]);
    let vault = alice.create_vault("Household").unwrap();
    alice
        .add_member(vault, bob.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.sync(&mut alice);
    bob.join_list(vault, alice.user_id().unwrap());
    net.settle(&mut [&mut alice, &mut bob]);
    // Bob's app hasn't said it reads `0x02`: nothing goes in yet.
    assert_eq!(alice.list_ops_version(vault), Some(1));
    assert_eq!(
        alice.add_document(vault, "Lease", DocumentKind::Contract),
        Err(CommandError::NeedsNewerApps)
    );

    settle_ready(&mut net, &mut [&mut alice, &mut bob]);
    let doc = alice
        .add_document(vault, "Lease", DocumentKind::Contract)
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(bob.snapshot().list(vault).unwrap().kind, ListKind::Vault);
    assert_eq!(bob.document(doc).unwrap().title, "Lease");

    // Bob edits it; Alice sees it.
    bob.set_document_notes(doc, Some("Flat 3".into())).unwrap();
    bob.set_document_tags(doc, &["Home".into()]).unwrap();
    bob.set_document_kind(doc, DocumentKind::Letter).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    let d = alice.document(doc).unwrap();
    assert_eq!(d.notes.as_deref(), Some("Flat 3"));
    assert_eq!(d.kind, DocumentKind::Letter);
    assert_eq!(
        d.tags.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(),
        ["Home"]
    );

    // Deleting takes it away for both; undoing brings it back.
    alice.delete_document(doc).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert!(bob.snapshot().documents.is_empty());
    alice.restore_document(vault, doc).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(bob.document(doc).unwrap().title, "Lease");
    assert!(alice.fully_readable(vault) && bob.fully_readable(vault));
}

#[test]
fn documents_are_in_their_own_order() {
    let mut net = Net::default();
    let (mut alice, mut bob, vault) = household(&mut net);
    let a = alice.add_document(vault, "A", DocumentKind::Other).unwrap();
    let b = alice.add_document(vault, "B", DocumentKind::Other).unwrap();
    let c = alice.add_document(vault, "C", DocumentKind::Other).unwrap();
    alice.move_document(c, 0).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    let mut docs = bob.snapshot().documents.clone();
    docs.sort_by(document_order);
    assert_eq!(docs.iter().map(|d| d.id).collect::<Vec<_>>(), [c, a, b]);
}

#[test]
fn links_show_only_where_both_sides_can_be_read() {
    let mut net = Net::default();
    let (mut alice, mut bob, vault) = household(&mut net);
    // "Car" is Alice's and Carol's; Bob isn't in it.
    let mut carol = device(3);
    let car = alice.create_list("Car").unwrap();
    let task = alice.add_task(car, None, "Book the inspection").unwrap();
    alice
        .add_member(car, carol.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.sync(&mut alice);
    carol.join_list(car, alice.user_id().unwrap());
    net.settle(&mut [&mut alice, &mut bob, &mut carol]);

    let doc = alice
        .add_document(vault, "Registration", DocumentKind::Other)
        .unwrap();
    alice.link_document(doc, task, true).unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut carol]);

    // Alice reads both: the task shows the document.
    let ids = |d: &Dev| {
        d.snapshot()
            .documents_of(task)
            .iter()
            .map(|d| d.id)
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(&alice), [doc]);
    // Bob reads the vault, not the list: the link is there, the task isn't.
    assert_eq!(bob.document(doc).unwrap().links, [task]);
    assert!(bob.snapshot().task(task).is_none());
    // Carol reads the list, not the vault: nothing of the document.
    assert!(carol.snapshot().documents.is_empty());
    assert!(ids(&carol).is_empty());
    // A link to a task this device can't see can't be made.
    assert_eq!(
        bob.link_document(doc, task, true),
        Err(CommandError::UnknownTask)
    );
    // But Bob can take it off.
    bob.link_document(doc, task, false).unwrap();
    net.settle(&mut [&mut alice, &mut bob, &mut carol]);
    assert!(ids(&alice).is_empty());
}

#[test]
fn a_date_makes_a_task_that_links_the_document() {
    let mut net = Net::default();
    let (mut alice, mut bob, vault) = household(&mut net);
    let doc = alice
        .add_document(vault, "Car insurance", DocumentKind::Insurance)
        .unwrap();
    alice
        .set_document_date(doc, DocumentDate::CancelBy, Some(day(2027, 1, 31)))
        .unwrap();
    let list = alice.create_list("Car").unwrap();
    // Not from a date that isn't set, nor into a vault.
    assert!(
        alice
            .task_from_date(doc, DocumentDate::RenewsOn, list, "Renew")
            .is_err()
    );
    assert_eq!(
        alice.task_from_date(doc, DocumentDate::CancelBy, vault, "Cancel"),
        Err(CommandError::WrongKindOfList)
    );
    let task = alice
        .task_from_date(doc, DocumentDate::CancelBy, list, "Cancel: Car insurance")
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    let snap = alice.snapshot();
    let t = snap.task(task).unwrap();
    assert_eq!(t.title, "Cancel: Car insurance");
    assert_eq!(t.deadline, Some(When::Date(day(2027, 1, 31))));
    assert_eq!(snap.document(doc).unwrap().links, [task]);
    assert_eq!(bob.document(doc).unwrap().links, [task]);
}

#[test]
fn a_files_text_syncs_is_cut_at_the_limit_and_goes_with_the_file() {
    let mut net = Net::default();
    let (mut alice, mut bob, vault) = household(&mut net);
    let doc = alice
        .add_document(vault, "Tax assessment", DocumentKind::Tax)
        .unwrap();
    let scan = alice.add_document_file(doc, file("scan.pdf")).unwrap();
    // Only a file the document has.
    assert_eq!(
        alice.set_document_file_text(doc, AttachmentId::from_random_bytes([9; 16]), Some("x")),
        Err(CommandError::NotAllowed)
    );
    alice
        .set_document_file_text(doc, scan, Some("  Einspruch bis 12.03.2027  "))
        .unwrap();
    // A letter by a deadline, as a task in my list.
    let list = alice.create_list("Admin").unwrap();
    let task = alice
        .document_task(doc, list, "Object: Tax assessment", day(2027, 3, 12))
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    let d = bob.document(doc).unwrap();
    assert_eq!(
        d.texts.get(&scan).map(String::as_str),
        Some("Einspruch bis 12.03.2027")
    );
    assert_eq!(d.links, [task]);
    assert_eq!(
        alice.snapshot().task(task).unwrap().deadline,
        Some(When::Date(day(2027, 3, 12)))
    );

    // Past the limit, cut at a space.
    let long = "Wort ".repeat(FILE_TEXT_MAX / 5 + 100);
    alice
        .set_document_file_text(doc, scan, Some(&long))
        .unwrap();
    let kept = alice.document(doc).unwrap().texts[&scan].clone();
    assert!(kept.len() <= FILE_TEXT_MAX);
    assert!(kept.ends_with("Wort"));

    // Removing the file removes its text, on every device.
    alice.remove_document_file(doc, scan).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert!(bob.document(doc).unwrap().texts.is_empty());
    assert!(alice.document(doc).unwrap().texts.is_empty());
}

#[test]
fn a_document_holds_up_to_20_files_and_every_device_keeps_them() {
    let mut net = Net::default();
    let (mut alice, mut bob, vault) = household(&mut net);
    let doc = alice
        .add_document(vault, "Tax 2026", DocumentKind::Tax)
        .unwrap();
    let mut first = None;
    for i in 0..DOCUMENT_FILES_MAX {
        let id = alice
            .add_document_file(doc, file(&format!("page {i}.pdf")))
            .unwrap();
        first.get_or_insert(id);
    }
    assert_eq!(
        alice.add_document_file(doc, file("one more.pdf")),
        Err(CommandError::TooManyFiles)
    );
    alice.remove_document_file(doc, first.unwrap()).unwrap();
    alice.add_document_file(doc, file("one more.pdf")).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(
        bob.document(doc).unwrap().attachments.len(),
        DOCUMENT_FILES_MAX
    );

    // Bob downloads only what he opens; a document's files all the same.
    bob.files_mut().set_auto_download(false);
    let catalog = bob.file_catalog();
    assert_eq!(catalog.len(), DOCUMENT_FILES_MAX);
    for e in &catalog {
        assert_eq!(e.holder, FileHolder::Document(doc));
        assert!(bob.files().wants(e));
        assert!(e.kept());
    }
    // Freeing space leaves them.
    for e in &catalog {
        for h in &e.attachment.chunks {
            bob.files_mut().hold(*h, 10);
            bob.files_mut().confirm_at_relay(*h, NOW_MS);
        }
    }
    let gone = bob.files_mut().free(&catalog, &Default::default(), NOW_MS);
    assert!(gone.is_empty());
}

#[test]
fn a_vault_comes_back_after_a_restart_and_from_a_snapshot() {
    let mut net = Net::default();
    let mut alice = device(1);
    settle_ready(&mut net, &mut [&mut alice]);
    let vault = alice.create_vault("My vault").unwrap();
    let doc = alice
        .add_document(vault, "Passport", DocumentKind::Id)
        .unwrap();
    alice
        .set_document_date(doc, DocumentDate::ValidUntil, Some(day(2031, 5, 1)))
        .unwrap();

    // Not uploaded yet: kept in the store.
    let back = restart(&alice, 1, 9);
    assert_eq!(back.document(doc).unwrap().title, "Passport");
    assert_eq!(back.snapshot().list(vault).unwrap().kind, ListKind::Vault);
    net.settle(&mut [&mut alice]);
    let back = restart(&alice, 1, 9);
    assert_eq!(back.snapshot().list(vault).unwrap().kind, ListKind::Vault);
    // Still a vault to the rules, after the restart.
    let mut back = back;
    assert_eq!(
        back.add_task(vault, None, "x"),
        Err(CommandError::WrongKindOfList)
    );

    // A snapshot carries it to a device that starts at it.
    net.sync(&mut alice);
    let at = alice.cursor(vault);
    let entry = alice
        .snapshot_entry(vault)
        .expect("an owner who read it all");
    net.relay.append(vault, &[entry], NOW_MS);
    net.sync(&mut alice);
    let mut tablet = device_of(1, 1);
    tablet.join_list(vault, alice.user_id().unwrap());
    assert!(tablet.restart_from(vault, at));
    tablet.receive(vault, net.relay.fetch(vault, at, usize::MAX));
    assert!(tablet.fully_readable(vault));
    let snap = tablet.snapshot();
    assert_eq!(snap.list(vault).unwrap().kind, ListKind::Vault);
    assert_eq!(
        snap.document(doc).unwrap().dates.valid_until,
        Some(day(2031, 5, 1))
    );
    assert_eq!(tablet.confirmed(vault), alice.confirmed(vault));
}
