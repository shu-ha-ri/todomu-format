//! A list's icon and color (issue #52): two fields synced like its name,
//! changed by whoever may rename the list.

mod common;

use common::*;
use todomu_model::*;
use todomu_sync::*;

const BASE: &str = "https://app.example.org";

/// Alice creates "Home" and invites Bob as an editor.
fn household(net: &mut Net) -> (Dev, Dev, ListId) {
    let mut alice = device(1);
    let mut bob = device(2);
    let list = alice.create_list("Home").unwrap();
    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.sync(&mut alice);
    bob.join_list(list, alice.user_id().unwrap());
    net.settle(&mut [&mut alice, &mut bob]);
    (alice, bob, list)
}

fn appearance(d: &Dev, list: ListId) -> ListAppearance {
    d.snapshot().list(list).unwrap().appearance.clone()
}

fn look(icon: &str, color: Option<&str>) -> ListAppearance {
    ListAppearance {
        icon: icon.into(),
        color: color.map(String::from),
    }
}

fn icon(id: &str) -> ListField {
    ListField::Icon(id.into())
}

fn color(id: Option<&str>) -> ListField {
    ListField::Color(id.map(String::from))
}

/// The list fields of the ops `d` hasn't uploaded yet, one entry per op.
fn unsent(d: &Dev, list: ListId) -> Vec<Vec<ListField>> {
    d.pending_ops(list)
        .into_iter()
        .filter_map(|op| match op.kind {
            OpKind::UpdateList { fields } => Some(fields),
            _ => None,
        })
        .collect()
}

/// Whether `d` holds `id` for the list. The snapshot only has what this
/// build can draw; the registers print what is stored.
fn stores(d: &Dev, list: ListId, id: &str) -> bool {
    format!("{:?}", d.confirmed(list).unwrap()).contains(&format!("{id:?}"))
}

#[test]
fn a_new_list_has_the_default_icon_and_no_color() {
    let mut net = Net::default();
    let (alice, bob, list) = household(&mut net);
    for d in [&alice, &bob] {
        assert_eq!(appearance(d, list), look("list-task", None));
    }
}

#[test]
fn the_appearance_syncs_to_every_member() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    alice
        .set_list_appearance(list, look("cart", Some("purple")))
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(appearance(&bob, list), look("cart", Some("purple")));

    // Editors may change it, as they may rename the list; back to the
    // viewer's own color.
    bob.set_list_appearance(list, look("house-door", None))
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(appearance(&alice, list), look("house-door", None));
    assert_eq!(alice.confirmed(list), bob.confirmed(list));
    assert!(alice.rejections(list).is_empty() && bob.rejections(list).is_empty());
}

#[test]
fn guests_cannot_change_it() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    let (_, url) = alice.create_share_link(list, None, BASE).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    let mut anna =
        Workspace::new_guest(DeviceId::from_random_bytes([50; 16]), test_env(50), &url).unwrap();
    net.settle(&mut [&mut anna, &mut alice]);
    assert_eq!(
        anna.rename_list(list, "Anna's"),
        Err(CommandError::NotAllowed)
    );
    // Neither field, alone or together, nor what the list has already.
    for want in [
        look("gift", None),
        look("list-task", Some("blue")),
        look("gift", Some("blue")),
        look("list-task", None),
    ] {
        assert_eq!(
            anna.set_list_appearance(list, want),
            Err(CommandError::NotAllowed)
        );
    }
    assert!(anna.pending_ops(list).is_empty());
    net.settle(&mut [&mut anna, &mut alice, &mut bob]);
    assert_eq!(appearance(&alice, list), look("list-task", None));
}

#[test]
fn only_what_changes_is_written() {
    let mut net = Net::default();
    let (mut alice, _bob, list) = household(&mut net);
    // Both at once: one op.
    alice
        .set_list_appearance(list, look("cart", Some("purple")))
        .unwrap();
    assert_eq!(
        unsent(&alice, list),
        [vec![icon("cart"), color(Some("purple"))]]
    );
    net.sync(&mut alice);

    alice
        .set_list_appearance(list, look("gift", Some("purple")))
        .unwrap();
    assert_eq!(unsent(&alice, list), [vec![icon("gift")]]);
    net.sync(&mut alice);

    alice.set_list_appearance(list, look("gift", None)).unwrap();
    assert_eq!(unsent(&alice, list), [vec![color(None)]]);
    net.sync(&mut alice);

    // The same again: nothing.
    alice.set_list_appearance(list, look("gift", None)).unwrap();
    assert!(alice.outbox().is_empty());
    assert_eq!(
        alice.set_list_appearance(ListId::from_random_bytes([9; 16]), look("gift", None)),
        Err(CommandError::UnknownList)
    );
}

#[test]
fn an_icon_and_a_color_changed_at_the_same_time_both_stay() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    alice
        .set_list_appearance(list, look("cart", Some("green")))
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);

    // Alice picks another icon while Bob picks another color.
    alice
        .set_list_appearance(list, look("airplane", Some("green")))
        .unwrap();
    bob.set_list_appearance(list, look("cart", Some("blue")))
        .unwrap();
    assert_eq!(unsent(&alice, list), [vec![icon("airplane")]]);
    assert_eq!(unsent(&bob, list), [vec![color(Some("blue"))]]);
    net.settle(&mut [&mut alice, &mut bob]);
    for d in [&alice, &bob] {
        assert_eq!(appearance(d, list), look("airplane", Some("blue")));
    }

    // The other way round, and whoever syncs first.
    bob.set_list_appearance(list, look("sun", Some("blue")))
        .unwrap();
    alice
        .set_list_appearance(list, look("airplane", None))
        .unwrap();
    net.settle(&mut [&mut bob, &mut alice]);
    for d in [&alice, &bob] {
        assert_eq!(appearance(d, list), look("sun", None));
    }
    assert_eq!(alice.confirmed(list), bob.confirmed(list));
    assert!(alice.rejections(list).is_empty() && bob.rejections(list).is_empty());
}

#[test]
fn the_same_field_changed_at_the_same_time_has_one_winner() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    alice.set_list_appearance(list, look("cart", None)).unwrap();
    bob.set_list_appearance(list, look("gift", None)).unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    let winner = appearance(&alice, list);
    assert!(winner == look("cart", None) || winner == look("gift", None));
    assert_eq!(appearance(&bob, list), winner);
}

#[test]
fn ids_from_a_newer_app_fall_back() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    // A newer app knows a "rocket" icon and an "orange" theme.
    bob.set_list_appearance(list, look("rocket", Some("orange")))
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(appearance(&alice, list), look("list-task", None));
    assert!(alice.rejections(list).is_empty());

    bob.set_list_appearance(list, look("rocket", Some("blue")))
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(appearance(&alice, list), look("list-task", Some("blue")));
}

#[test]
fn an_icon_from_a_newer_app_survives_a_color_change() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    bob.set_list_appearance(list, look("rocket", Some("orange")))
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);

    // Alice's app shows the default icon and her own color, and she picks
    // blue: only the color is written.
    assert_eq!(appearance(&alice, list), look("list-task", None));
    alice
        .set_list_appearance(list, look("list-task", Some("blue")))
        .unwrap();
    assert_eq!(unsent(&alice, list), [vec![color(Some("blue"))]]);
    net.settle(&mut [&mut alice, &mut bob]);
    for d in [&alice, &bob] {
        assert_eq!(appearance(d, list), look("list-task", Some("blue")));
        assert!(stores(d, list, "rocket"), "the newer app's icon is kept");
        assert!(!stores(d, list, "orange"));
    }

    // And the other field: an unknown color survives an icon change.
    bob.set_list_appearance(list, look("list-task", Some("orange")))
        .unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    alice.set_list_appearance(list, look("cart", None)).unwrap();
    assert_eq!(unsent(&alice, list), [vec![icon("cart")]]);
    net.settle(&mut [&mut alice, &mut bob]);
    for d in [&alice, &bob] {
        assert_eq!(appearance(d, list), look("cart", None));
        assert!(stores(d, list, "orange"), "the newer app's color is kept");
        assert!(!stores(d, list, "rocket"));
    }
}

#[test]
fn malformed_ids_are_refused() {
    let mut net = Net::default();
    let (mut alice, _bob, list) = household(&mut net);
    let long = "x".repeat(25);
    for bad in [
        look("Not An Id!", None),
        look("", None),
        look(&long, None),
        look("list-task", Some("Blue")),
        look("list-task", Some("")),
        // One bad field refuses the whole change.
        look("cart", Some(&long)),
        look("car t", Some("blue")),
    ] {
        assert_eq!(
            alice.set_list_appearance(list, bad),
            Err(CommandError::NotAllowed)
        );
    }
    assert!(alice.outbox().is_empty());
    assert_eq!(appearance(&alice, list), look("list-task", None));

    // And a replica ignores ones that reach it anyway, each field alone.
    let at = |ms| Hlc {
        wall_ms: ms,
        counter: 0,
        device: DeviceId::from_random_bytes([1; 16]),
    };
    let mut r = Replica::new();
    for (ms, fields) in [
        (1, vec![icon("cart"), color(Some("green"))]),
        (2, vec![icon(""), color(Some(&long))]),
        (3, vec![icon("Cart")]),
        (4, vec![color(Some("light blue"))]),
    ] {
        r.apply(&Op {
            hlc: at(ms),
            list,
            kind: if ms == 1 {
                OpKind::CreateList { fields }
            } else {
                OpKind::UpdateList { fields }
            },
        });
    }
    assert_eq!(
        r.snapshot().lists[0].appearance,
        look("cart", Some("green"))
    );
    r.apply(&Op {
        hlc: at(5),
        list,
        kind: OpKind::UpdateList {
            fields: vec![icon("Gift"), color(None)],
        },
    });
    assert_eq!(r.snapshot().lists[0].appearance, look("cart", None));
}

#[test]
fn lists_from_before_appearances_keep_the_defaults() {
    let list = ListId::from_random_bytes([1; 16]);
    let hlc = Hlc {
        wall_ms: 1,
        counter: 0,
        device: DeviceId::from_random_bytes([1; 16]),
    };
    // An op as older apps wrote it decodes and applies as before.
    let old = Op {
        hlc,
        list,
        kind: OpKind::CreateList {
            fields: vec![ListField::Name("Home".into())],
        },
    };
    let decoded = Op::decode(list, &old.encode()).unwrap();
    assert_eq!(decoded, old);
    let mut r = Replica::new();
    r.apply(&decoded);
    assert_eq!(r.snapshot().lists[0].appearance, ListAppearance::default());

    // The two fields are appended as tags 11 and 12; the variants before
    // them encode as they always did.
    let with = |fields| {
        Op {
            hlc,
            list,
            kind: OpKind::UpdateList { fields },
        }
        .encode()
    };
    let empty = with(vec![]);
    let (head, count) = empty.split_at(empty.len() - 1);
    assert_eq!(count, [0], "no fields");
    let user = UserId([2; 32]);
    let id16 = |b: u8| {
        [
            16,
            b,
            b,
            b,
            b,
            b,
            b,
            b | 0x40,
            b,
            b | 0x80,
            b,
            b,
            b,
            b,
            b,
            b,
            b,
        ]
    };
    let user_bytes = [2u8; 32];
    let cases: Vec<(ListField, Vec<u8>)> = vec![
        (
            ListField::Name("Home".into()),
            [&[0, 4][..], b"Home"].concat(),
        ),
        (
            ListField::SortKey(FractionalIndex::first()),
            vec![1, 1, b'V'],
        ),
        (ListField::Archived(true), vec![2, 1]),
        (ListField::Deleted(true), vec![3, 1]),
        (
            ListField::Member { user, member: None },
            [&[4][..], &user_bytes, &[0]].concat(),
        ),
        (
            ListField::ShareLink {
                id: ShareLinkId::from_random_bytes([3; 16]),
                link: None,
            },
            [&[5][..], &id16(3), &[0]].concat(),
        ),
        (ListField::Personal(true), vec![6, 1]),
        (
            ListField::Followed {
                list: ListId::from_random_bytes([4; 16]),
                creator: None,
            },
            [&[7][..], &id16(4), &[0]].concat(),
        ),
        (ListField::Layout(vec![7, 8]), vec![8, 2, 7, 8]),
        (
            ListField::Profile {
                user,
                profile: None,
            },
            [&[9][..], &user_bytes, &[0]].concat(),
        ),
        (
            ListField::MyProfile(Profile {
                name: "Al".into(),
                avatar: None,
                color: "blue".into(),
            }),
            [&[10, 2][..], b"Al", &[0, 4], b"blue"].concat(),
        ),
        (icon("cart"), [&[11, 4][..], b"cart"].concat()),
        (color(Some("green")), [&[12, 1, 5][..], b"green"].concat()),
        (color(None), vec![12, 0]),
        (
            ListField::ContactLink {
                secret: [5; 16],
                name: "Bo".into(),
                made: chrono::NaiveDate::from_ymd_opt(2026, 11, 4).unwrap(),
                stopped: true,
            },
            [&[13][..], &[5; 16], &[2], b"Bo", &[10], b"2026-11-04", &[1]].concat(),
        ),
        (
            ListField::Declined {
                list: ListId::from_random_bytes([4; 16]),
                creator: UserId([6; 32]),
                invite: 300,
            },
            [&[14][..], &id16(4), &[6; 32], &[0xac, 0x02]].concat(),
        ),
    ];
    for (field, want) in &cases {
        let bytes = with(vec![field.clone()]);
        assert_eq!(bytes[..head.len()], *head);
        assert_eq!(bytes[head.len()], 1, "one field");
        assert_eq!(bytes[head.len() + 1..], want[..], "{field:?}");
        let round = Op::decode(list, &bytes).unwrap();
        assert!(matches!(
            &round.kind,
            OpKind::UpdateList { fields } if fields == std::slice::from_ref(field)
        ));
    }

    // Both in one op, as a change of both is sent.
    let both = with(vec![icon("cart"), color(Some("green"))]);
    assert_eq!(
        both[head.len()..],
        [&[2, 11, 4][..], b"cart", &[12, 1, 5], b"green"].concat()[..]
    );
}
