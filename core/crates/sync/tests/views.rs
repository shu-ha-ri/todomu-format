//! Saved views (docs/adr/0051), end to end through my personal list's log:
//! they need it on `0x02`, follow me to my other devices (the newest write
//! per view wins), keep what a newer app wrote, stay within the limits on
//! writing and on arrival, and come back after a restart and from a
//! snapshot.

mod common;

use common::*;
use std::collections::BTreeMap;
use todomu_crypto as crypto;
use todomu_crypto::{Identity, ListKeyring};
use todomu_model::*;
use todomu_sync::*;

/// A sync round's end, as `SyncEngine` runs it (see extension_fields.rs).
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

fn personal_list(d: &Dev) -> ListId {
    d.lists()
        .into_iter()
        .find(|l| d.confirmed(*l).is_some_and(|r| r.is_personal(*l)))
        .expect("a personal list")
}

/// My phone and laptop, both on this core, my personal list on `0x02`.
fn my_devices(net: &mut Net) -> (Dev, Dev) {
    let mut phone = device_of(1, 0);
    let mut laptop = device_of(1, 1);
    settle_ready(net, &mut [&mut phone]);
    let me = phone.user_id().unwrap();
    for l in phone.lists() {
        laptop.join_list(l, me);
    }
    settle_ready(net, &mut [&mut phone, &mut laptop]);
    assert_eq!(phone.list_ops_version(personal_list(&phone)), Some(2));
    (phone, laptop)
}

fn view(name: &str) -> SavedView {
    SavedView {
        name: name.into(),
        sort_key: FractionalIndex::first(),
        lists: vec![],
        tags: vec![],
        dates: 0,
        flagged_only: false,
        state: 0,
        sort: 0,
        group: 0,
        extensions: BTreeMap::new(),
    }
}

fn names(d: &Dev) -> Vec<String> {
    d.views().into_iter().map(|(_, v)| v.name).collect()
}

#[test]
fn a_view_waits_for_my_personal_list_on_0x02() {
    let mut net = Net::default();
    let mut phone = device(1);
    phone.set_layout(vec![1]).unwrap();
    net.sync(&mut phone);
    let list = personal_list(&phone);
    assert_eq!(phone.list_ops_version(list), Some(1));
    assert_eq!(
        phone.create_view(view("Work")),
        Err(CommandError::NeedsNewerApps)
    );
    assert!(phone.views().is_empty());

    settle_ready(&mut net, &mut [&mut phone]);
    assert_eq!(phone.list_ops_version(list), Some(2));
    phone.create_view(view("Work")).unwrap();
    assert_eq!(names(&phone), ["Work"]);
}

#[test]
fn views_follow_me_to_my_other_devices() {
    let mut net = Net::default();
    let (mut phone, mut laptop) = my_devices(&mut net);

    let work = phone.create_view(view("Work")).unwrap();
    let home = phone.create_view(view("Home")).unwrap();
    net.settle(&mut [&mut phone, &mut laptop]);
    assert_eq!(laptop.views(), phone.views());
    assert_eq!(names(&laptop), ["Work", "Home"]);

    // Moved and renamed on the laptop.
    laptop.move_view(home, Some(work)).unwrap();
    let mut renamed = laptop.view(work).unwrap();
    renamed.name = "Work this week".into();
    laptop.update_view(work, renamed).unwrap();
    net.settle(&mut [&mut phone, &mut laptop]);
    assert_eq!(names(&phone), ["Home", "Work this week"]);
    phone.move_view(home, None).unwrap();
    assert_eq!(names(&phone), ["Work this week", "Home"]);
    net.settle(&mut [&mut phone, &mut laptop]);
    assert_eq!(laptop.views(), phone.views());

    // Edited on both at once: the later edit wins, on both.
    let mut a = phone.view(home).unwrap();
    a.flagged_only = true;
    let mut b = laptop.view(home).unwrap();
    b.name = "Home, flagged".into();
    phone.env_mut().now_ms += 1_000;
    laptop.env_mut().now_ms += 2_000;
    phone.update_view(home, a).unwrap();
    laptop.update_view(home, b.clone()).unwrap();
    net.settle(&mut [&mut phone, &mut laptop]);
    assert_eq!(phone.view(home), Ok(b.clone()));
    assert_eq!(laptop.view(home), Ok(b));

    // Deleted on the phone, gone on the laptop.
    phone.delete_view(work).unwrap();
    net.settle(&mut [&mut phone, &mut laptop]);
    assert_eq!(names(&laptop), ["Home, flagged"]);
    assert_eq!(laptop.view(work), Err(CommandError::UnknownView));
    assert_eq!(laptop.delete_view(work), Err(CommandError::UnknownView));
    assert_eq!(
        laptop.move_view(home, Some(work)),
        Err(CommandError::UnknownView)
    );
}

#[test]
fn what_a_newer_app_wrote_survives_an_edit_here() {
    let mut net = Net::default();
    let (mut phone, mut laptop) = my_devices(&mut net);
    // The laptop runs a newer app: a sort this app doesn't know, and an
    // option of its own.
    let mut newer = view("Work");
    newer.sort = 9;
    newer.extensions.insert(
        "example.app/icon".into(),
        vec![0x64, b'w', b'o', b'r', b'k'],
    );
    let id = laptop.create_view(newer).unwrap();
    net.settle(&mut [&mut phone, &mut laptop]);

    // This app renames it, writing back what it read.
    let mut seen = phone.view(id).unwrap();
    assert_eq!((seen.sort, seen.extensions.len()), (9, 1));
    seen.name = "Work, all of it".into();
    phone.update_view(id, seen).unwrap();
    net.settle(&mut [&mut phone, &mut laptop]);
    let back = laptop.view(id).unwrap();
    assert_eq!(back.name, "Work, all of it");
    assert_eq!(back.sort, 9);
    assert_eq!(
        back.extensions.get("example.app/icon"),
        Some(&vec![0x64, b'w', b'o', b'r', b'k'])
    );
}

#[test]
fn views_keep_within_the_limits_when_written() {
    let mut net = Net::default();
    let (mut phone, _) = my_devices(&mut net);
    let bad = |d: &mut Dev, v: SavedView| {
        assert_eq!(d.create_view(v), Err(CommandError::InvalidView));
    };
    bad(&mut phone, view(""));
    bad(&mut phone, view(" Work"));
    bad(&mut phone, view(&"x".repeat(51)));
    let mut ext = view("Work");
    ext.extensions.insert("icon".into(), vec![0x01]);
    bad(&mut phone, ext);
    let mut not_one_item = view("Work");
    not_one_item
        .extensions
        .insert("example.app/icon".into(), vec![0x01, 0x02]);
    bad(&mut phone, not_one_item);
    let mut many = view("Work");
    for i in 0..33 {
        many.extensions
            .insert(format!("example.app/f{i}"), vec![0x01]);
    }
    bad(&mut phone, many);

    let ids: Vec<ViewId> = (0..100)
        .map(|i| phone.create_view(view(&format!("View {i}"))).unwrap())
        .collect();
    bad(&mut phone, view("View 100"));
    // Changing or deleting one still works; then there's room again.
    let mut v = phone.view(ids[0]).unwrap();
    v.name = "First".into();
    phone.update_view(ids[0], v).unwrap();
    phone.delete_view(ids[1]).unwrap();
    phone.create_view(view("View 100")).unwrap();
    assert_eq!(phone.views().len(), 100);
    // An edit can't break one.
    let mut v = phone.view(ids[0]).unwrap();
    v.name = String::new();
    assert_eq!(phone.update_view(ids[0], v), Err(CommandError::InvalidView));
}

/// Everything `who` can unwrap from the log (as in comments.rs).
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

/// Uploads views written by a buggy app of mine, past every local check.
fn forge(net: &mut Net, list: ListId, n: u8, fields: Vec<ListField>) {
    let me = identity(1);
    let ring = keys_from_log(net, list, &me);
    let op = Op {
        hlc: Hlc {
            wall_ms: NOW_MS + 99_999,
            counter: u32::from(n),
            device: DeviceId::from_random_bytes([66; 16]),
        },
        list,
        kind: OpKind::UpdateList { fields },
    };
    let blob = crypto::seal_member_op(&me, &ring, &list, OP_CONTEXT, &op.encode_v2(None)).unwrap();
    net.relay.append(list, &[LogEntry::Op(blob)], NOW_MS);
}

#[test]
fn views_past_the_limits_are_ignored_when_they_arrive() {
    let mut net = Net::default();
    let (mut phone, mut laptop) = my_devices(&mut net);
    let list = personal_list(&phone);
    let id = |n: u8| ViewId::from_random_bytes([n; 16]);

    // A name out of bounds: ignored, the rest of the op stands.
    forge(
        &mut net,
        list,
        1,
        vec![
            ListField::View {
                id: id(1),
                view: Some(view("")),
            },
            ListField::View {
                id: id(2),
                view: Some(view("Fine")),
            },
        ],
    );
    net.settle(&mut [&mut phone, &mut laptop]);
    assert_eq!(names(&laptop), ["Fine"]);

    // A 101st view: the op is refused, on every device alike.
    let ninety_nine: Vec<ListField> = (10..109)
        .map(|n| ListField::View {
            id: id(n),
            view: Some(view("v")),
        })
        .collect();
    forge(&mut net, list, 2, ninety_nine);
    forge(
        &mut net,
        list,
        3,
        vec![ListField::View {
            id: id(200),
            view: Some(view("One too many")),
        }],
    );
    net.settle(&mut [&mut phone, &mut laptop]);
    assert_eq!(phone.views().len(), 100);
    assert_eq!(laptop.views(), phone.views());
    assert!(!names(&phone).contains(&"One too many".to_string()));
    assert!(
        phone
            .rejections(list)
            .iter()
            .any(|r| r.reason == RejectReason::NotPermitted)
    );
}

#[test]
fn views_come_back_after_a_restart_and_from_a_snapshot() {
    let mut net = Net::default();
    let (mut phone, mut laptop) = my_devices(&mut net);
    let list = personal_list(&phone);
    let mut v = view("Work");
    v.extensions
        .insert("example.app/icon".into(), vec![0x61, b'w']);
    let id = phone.create_view(v).unwrap();

    // Not uploaded yet: kept in the store.
    let back = restart(&phone, 1, 9);
    assert_eq!(names(&back), ["Work"]);
    net.settle(&mut [&mut phone, &mut laptop]);
    let back = restart(&laptop, 1, 9);
    assert_eq!(back.views(), phone.views());

    // A snapshot carries them to a device that starts at it.
    net.sync(&mut phone);
    let at = phone.cursor(list);
    let entry = phone
        .snapshot_entry(list)
        .expect("an owner who read it all");
    net.relay.append(list, &[entry], NOW_MS);
    net.sync(&mut phone);
    let mut tablet = device_of(1, 2);
    tablet.join_list(list, phone.user_id().unwrap());
    assert!(tablet.restart_from(list, at));
    tablet.receive(list, net.relay.fetch(list, at, usize::MAX));
    assert!(tablet.fully_readable(list));
    assert_eq!(tablet.views(), phone.views());
    assert_eq!(tablet.view(id).unwrap().extensions.len(), 1);
    assert_eq!(tablet.confirmed(list), phone.confirmed(list));
}
