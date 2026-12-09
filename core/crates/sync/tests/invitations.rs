//! In-app invitations (docs/adr/0022), end to end through the logs: whose
//! "added you" is shown, through which contact link, and whose is not.

mod common;

use chrono::NaiveDate;
use common::*;
use std::collections::BTreeMap;
use todomu_crypto as crypto;
use todomu_crypto::ContactSecret;
use todomu_model::*;
use todomu_protocol as protocol;
use todomu_sync::*;

const BASE: &str = "https://app.example.org";

fn today() -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 11, 4).unwrap()
}

fn annas_profile() -> Profile {
    Profile {
        name: "Anna".into(),
        avatar: Some("fox".into()),
        color: "teal".into(),
    }
}

fn contact(url: &str) -> crypto::ContactLink {
    crypto::parse_contact_url(url).unwrap()
}

/// What a device does with the relay's listing: it fetches each invite
/// the listing names, that one entry, and looks at it. Returns how many
/// new invitations that gave.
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

/// The invites in `list`'s log, with their positions.
fn invites(relay: &MemoryRelay, list: ListId) -> Vec<(u64, LogEntry)> {
    relay
        .log(list)
        .iter()
        .enumerate()
        .filter(|(_, r)| matches!(r.entry, LogEntry::Invite { .. }))
        .map(|(i, r)| (i as u64, r.entry.clone()))
        .collect()
}

/// Ben makes a contact link he calls "Anna" and gives it to her; she adds
/// him to "Groceries" with it. He hasn't looked yet.
fn invited(net: &mut Net) -> (Dev, Dev, ListId, ContactLinkId) {
    let mut anna = device(1);
    let mut ben = device(2);
    let (link, url) = ben.new_contact_link("Anna", today(), BASE).unwrap();
    net.settle(&mut [&mut ben]);
    anna.set_profile(annas_profile()).unwrap();
    let list = anna.create_list("Groceries").unwrap();
    anna.add_task(list, None, "Milk").unwrap();
    anna.invite_member(list, &contact(&url), Role::Editor)
        .unwrap();
    net.settle(&mut [&mut anna]);
    (anna, ben, list, link)
}

/// Another device of the same person, following what they created (their
/// personal list), as a new device does after pairing.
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

fn is_member(d: &Dev, list: ListId, user: UserId) -> bool {
    d.admin(list).unwrap().members().any(|m| m.user == user)
}

#[test]
fn an_invitation_names_the_list_the_inviter_and_the_link() {
    let mut net = Net::default();
    let (anna, mut ben, list, link) = invited(&mut net);
    // Another link of Ben's, for someone else.
    let (other, mathildas) = ben.new_contact_link("Mathilda", today(), BASE).unwrap();
    net.settle(&mut [&mut ben]);

    assert_eq!(invites(&net.relay, list).len(), 1);
    assert_eq!(discover(&net, &mut ben), 1);
    let LogEntry::Invite { sealed, .. } = &invites(&net.relay, list)[0].1 else {
        unreachable!()
    };
    assert_eq!(
        ben.invitations(),
        [PendingInvitation {
            id: crypto::invite_id(sealed),
            list,
            creator: anna.user_id().unwrap(),
            list_name: "Groceries".into(),
            inviter: anna.public_identity().unwrap(),
            profile: Some(annas_profile()),
            role: Role::Editor,
            kind: ListKind::Tasks,
            link: Some(link),
            link_name: Some("Anna".into()),
        }]
    );
    // Nothing is followed or shown before he answers.
    assert!(!ben.lists().contains(&list));
    assert!(ben.snapshot().lists.is_empty());
    // Looking again finds nothing new.
    assert_eq!(discover(&net, &mut ben), 0);
    assert_eq!(ben.invitations().len(), 1);

    // Mathilda adds him with the link he gave her: hers is the one named.
    let mut mathilda = device(3);
    let trip = mathilda.create_list("Trip").unwrap();
    mathilda
        .invite_member(trip, &contact(&mathildas), Role::Owner)
        .unwrap();
    net.settle(&mut [&mut mathilda]);
    assert_eq!(discover(&net, &mut ben), 1);
    let found = ben.invitations();
    assert_eq!(found.len(), 2);
    let t = found.iter().find(|i| i.list == trip).unwrap();
    assert_eq!(
        (t.link, t.link_name.as_deref(), t.role, &t.profile),
        (Some(other), Some("Mathilda"), Role::Owner, &None)
    );
    assert_eq!(t.inviter, mathilda.public_identity().unwrap());
    assert_eq!(t.list_name, "Trip");
}

#[test]
fn accepting_follows_the_list_on_all_my_devices() {
    let mut net = Net::default();
    let (mut anna, mut phone, list, _) = invited(&mut net);
    let mut laptop = second_device(&mut net, &mut phone, 2);
    assert_eq!(discover(&net, &mut phone), 1);
    assert_eq!(discover(&net, &mut laptop), 1);

    phone.accept_invitation(list).unwrap();
    assert!(phone.invitations().is_empty());
    assert_eq!(
        phone.accept_invitation(list),
        Err(CommandError::NoInvitation)
    );
    net.settle(&mut [&mut phone, &mut anna, &mut laptop]);
    for d in [&phone, &laptop] {
        assert_eq!(titles(d), ["Milk"]);
        assert!(d.invitations().is_empty());
        assert_eq!(d.creator(list), anna.user_id());
    }
    assert_eq!(discover(&net, &mut laptop), 0);
    assert!(laptop.invitations().is_empty());
    assert!(is_member(&anna, list, phone.user_id().unwrap()));
}

#[test]
fn an_invite_with_the_wrong_secret_is_ignored() {
    let mut net = Net::default();
    let mut ben = device(2);
    ben.new_contact_link("Anna", today(), BASE).unwrap();
    net.settle(&mut [&mut ben]);
    let ben_id = ben.user_id().unwrap();

    // Mallory knows Ben's public keys and guesses the rest of a link.
    let mut mallory = device(9);
    let list = mallory.create_list("Free money").unwrap();
    let guess = crypto::ContactLink {
        identity: ben.public_identity().unwrap(),
        secret: ContactSecret::from_bytes([7; 16]),
    };
    mallory.invite_member(list, &guess, Role::Editor).unwrap();
    net.settle(&mut [&mut mallory]);
    let position = invites(&net.relay, list)[0].0;

    assert_eq!(discover(&net, &mut ben), 0);
    assert!(ben.invitations().is_empty());
    assert!(ben.snapshot().lists.is_empty());
    assert!(!ben.lists().contains(&list));
    // It cost one small fetch, once.
    let listed = net.relay.listing_for_user(ben_id);
    assert!(listed.contains(&(list, Some(position))));
    assert!(ben.invites_to_fetch(&listed).is_empty());

    // Once ever: not again when Ben's personal list changes, when he
    // makes or stops a link, or when the app starts again. What a device
    // fetches says nothing about which invites were real.
    let mut laptop = second_device(&mut net, &mut ben, 2);
    assert_eq!(discover(&net, &mut laptop), 0);
    let (other, _) = laptop.new_contact_link("Mathilda", today(), BASE).unwrap();
    net.settle(&mut [&mut laptop, &mut ben]);
    assert_eq!(ben.contact_links().len(), 2);
    assert!(ben.invites_to_fetch(&listed).is_empty());
    assert!(laptop.invites_to_fetch(&listed).is_empty());
    ben.stop_contact_link(other).unwrap();
    assert!(ben.invites_to_fetch(&listed).is_empty());
    let mut ben = restart(&ben, 2, 58);
    assert!(ben.invites_to_fetch(&listed).is_empty());
    assert!(ben.invitations().is_empty());
}

#[test]
fn every_invite_is_fetched_once_with_or_without_a_live_link() {
    let mut net = Net::default();
    // Ben never made a contact link; Carol stopped hers.
    let mut ben = device(2);
    let mut carol = device(3);
    let (link, url) = carol.new_contact_link("Anna", today(), BASE).unwrap();
    carol.stop_contact_link(link).unwrap();
    net.settle(&mut [&mut ben, &mut carol]);

    let mut mallory = device(9);
    let list = mallory.create_list("Free money").unwrap();
    let guess = crypto::ContactLink {
        identity: ben.public_identity().unwrap(),
        secret: ContactSecret::from_bytes([7; 16]),
    };
    mallory.invite_member(list, &guess, Role::Editor).unwrap();
    mallory
        .invite_member(list, &contact(&url), Role::Editor)
        .unwrap();
    net.settle(&mut [&mut mallory]);
    assert_eq!(invites(&net.relay, list).len(), 2);

    // Both look at their invite all the same, so the relay can't tell
    // who has a live link, and neither shows anything.
    for (d, person) in [(&mut ben, 2), (&mut carol, 3)] {
        let listed = net.relay.listing_for_user(d.user_id().unwrap());
        assert_eq!(d.invites_to_fetch(&listed).len(), 1);
        assert_eq!(discover(&net, d), 0);
        assert!(d.invitations().is_empty());
        assert!(d.invites_to_fetch(&listed).is_empty());
        let mut again = restart(d, person, 59);
        assert!(again.invites_to_fetch(&listed).is_empty());
    }
}

#[test]
fn a_link_that_arrives_later_matches_without_another_fetch() {
    let mut net = Net::default();
    let mut phone = device(2);
    net.settle(&mut [&mut phone]);
    phone.set_layout(vec![1]).unwrap();
    let mut laptop = second_device(&mut net, &mut phone, 2);
    let ben_id = phone.user_id().unwrap();

    // Ben shows Anna a new link on his phone, which is offline. She adds
    // him before the phone has told his laptop about the link.
    let (link, url) = phone.new_contact_link("Anna", today(), BASE).unwrap();
    let mut anna = device(1);
    let list = anna.create_list("Groceries").unwrap();
    anna.invite_member(list, &contact(&url), Role::Editor)
        .unwrap();
    net.settle(&mut [&mut anna]);
    let listed = net.relay.listing_for_user(ben_id);

    // The laptop looks at the invite and can't place it yet.
    assert_eq!(discover(&net, &mut laptop), 0);
    assert!(laptop.invitations().is_empty());
    let mut laptop = restart(&laptop, 2, 61);

    // The link arrives: the laptop places the invite it kept. It does
    // not ask the relay again.
    net.settle(&mut [&mut phone]);
    net.sync(&mut laptop);
    assert!(laptop.invites_to_fetch(&listed).is_empty());
    let found = laptop.invitations();
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].list, found[0].link), (list, Some(link)));
    laptop.accept_invitation(list).unwrap();
    net.settle(&mut [&mut laptop, &mut anna, &mut phone]);
    assert!(phone.lists().contains(&list));
}

#[test]
fn a_stopped_link_never_matches() {
    let mut net = Net::default();
    let (mut anna, mut phone, list, link) = invited(&mut net);
    // A second link that stays live, so the devices keep looking.
    phone.new_contact_link("Mathilda", today(), BASE).unwrap();
    let mut laptop = second_device(&mut net, &mut phone, 2);
    assert_eq!(discover(&net, &mut phone), 1);
    assert_eq!(discover(&net, &mut laptop), 1);
    let url = phone.contact_link_url(link, BASE).unwrap();

    // Stopping the link takes its invitation away, on every device.
    phone.stop_contact_link(link).unwrap();
    assert!(phone.invitations().is_empty());
    assert!(phone.contact_link_url(link, BASE).is_none());
    net.settle(&mut [&mut phone, &mut laptop]);
    assert!(laptop.invitations().is_empty());
    assert!(
        laptop
            .contact_links()
            .iter()
            .any(|l| l.id == link && l.stopped)
    );
    for d in [&mut phone, &mut laptop] {
        assert_eq!(discover(&net, d), 0);
        assert!(d.invitations().is_empty());
    }
    let (position, entry) = invites(&net.relay, list).remove(0);
    assert!(!phone.offer_invitation(list, position, Some(&entry)));

    // An invite made with the stopped link later fares no better.
    anna.invite_member(list, &contact(&url), Role::Editor)
        .unwrap();
    net.settle(&mut [&mut anna]);
    assert_eq!(invites(&net.relay, list).len(), 2);
    for d in [&mut phone, &mut laptop] {
        assert_eq!(discover(&net, d), 0);
        assert!(d.invitations().is_empty());
    }
}

#[test]
fn a_stranger_with_only_my_public_keys_is_ignored() {
    let mut net = Net::default();
    let mut ben = device(2);
    ben.new_contact_link("Anna", today(), BASE).unwrap();
    net.settle(&mut [&mut ben]);
    let ben_id = ben.user_id().unwrap();

    // Mallory has Ben's public keys, not a contact link of his. She can
    // give him a list; no invite goes with it and his device shows nothing.
    let mut mallory = device(9);
    let list = mallory.create_list("Free money").unwrap();
    mallory
        .add_member(list, ben.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.settle(&mut [&mut mallory]);
    assert!(is_member(&mallory, list, ben_id));
    assert!(invites(&net.relay, list).is_empty());
    assert!(net.relay.listing_for_user(ben_id).contains(&(list, None)));
    assert_eq!(discover(&net, &mut ben), 0);
    assert!(ben.invitations().is_empty());
    assert!(ben.snapshot().lists.is_empty());
    assert!(!ben.lists().contains(&list));
}

#[test]
fn the_relay_cannot_forge_an_invitation() {
    let mut net = Net::default();
    let (anna, mut ben, list, _) = invited(&mut net);
    let ben_id = ben.user_id().unwrap();
    let (position, genuine) = invites(&net.relay, list).remove(0);
    let LogEntry::Invite { to, sealed } = genuine.clone() else {
        unreachable!()
    };
    assert_eq!(to, ben_id);
    assert!(sealed.len() <= crypto::MAX_SEALED_INVITE);

    // A changed or shortened blob.
    for i in [0, 1, 40, sealed.len() / 2, sealed.len() - 1] {
        let mut bad = sealed.clone();
        bad[i] ^= 1;
        let entry = LogEntry::Invite { to, sealed: bad };
        assert!(!ben.offer_invitation(list, position, Some(&entry)), "{i}");
    }
    let cut = LogEntry::Invite {
        to,
        sealed: sealed[..sealed.len() - 1].to_vec(),
    };
    assert!(!ben.offer_invitation(list, position, Some(&cut)));
    // Something else, or nothing, where the invite should be.
    let other = net.relay.log(list)[0].entry.clone();
    assert!(!ben.offer_invitation(list, 0, Some(&other)));
    assert!(!ben.offer_invitation(list, position, None));

    // Anna's invite, moved into a list of the relay's own.
    let mut relay = device(9);
    let fake = relay.create_list("Groceries").unwrap();
    relay
        .add_member(fake, ben.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.settle(&mut [&mut relay]);
    assert!(!ben.offer_invitation(fake, 0, Some(&genuine)));
    net.relay
        .append(fake, std::slice::from_ref(&genuine), NOW_MS);
    assert_eq!(discover(&net, &mut ben), 0);

    // One the relay seals itself: it has Ben's public keys, not his link.
    let forged = crypto::seal_invite(
        &identity(9),
        &ben.public_identity().unwrap(),
        &ContactSecret::from_bytes([0; 16]),
        &crypto::InviteDetails {
            list: &fake,
            creator: &identity(9).user_id(),
            list_name: "Groceries",
            profile: Some(&annas_profile()),
            role: Role::Editor,
            kind: ListKind::Tasks,
        },
    )
    .unwrap();
    net.relay
        .append(fake, &[LogEntry::Invite { to, sealed: forged }], NOW_MS);
    assert_eq!(discover(&net, &mut ben), 0);

    // Anna's invite, handed to someone else.
    let mut carol = device(3);
    carol.new_contact_link("Anna", today(), BASE).unwrap();
    let readdressed = LogEntry::Invite {
        to: carol.user_id().unwrap(),
        sealed: sealed.clone(),
    };
    assert!(!carol.offer_invitation(list, position, Some(&readdressed)));
    assert!(!carol.offer_invitation(list, position, Some(&genuine)));
    assert!(carol.invitations().is_empty());

    // After all that, only Anna's own invite, as she wrote it, counts.
    assert!(ben.invitations().is_empty());
    assert!(ben.offer_invitation(list, position, Some(&genuine)));
    let found = ben.invitations();
    assert_eq!(found.len(), 1);
    assert_eq!(
        (found[0].list, found[0].inviter),
        (list, anna.public_identity().unwrap())
    );
}

#[test]
fn the_relay_cannot_swap_the_creator() {
    let mut net = Net::default();
    let (anna, mut ben, list, _) = invited(&mut net);
    assert_eq!(discover(&net, &mut ben), 1);
    // The creator comes sealed from Anna, not from the relay's listing.
    assert_eq!(ben.invitations()[0].creator, anna.user_id().unwrap());

    // The relay serves a list of its own under that id, Anna's invite
    // included.
    let mut mallory = device(9);
    let fake = mallory.create_list("Looks legit").unwrap();
    mallory.add_task(fake, None, "Send money").unwrap();
    mallory
        .add_member(fake, ben.public_identity().unwrap(), Role::Editor)
        .unwrap();
    let mut elsewhere = Net::default();
    elsewhere.settle(&mut [&mut mallory]);
    let entries = |relay: &MemoryRelay, l: ListId| -> Vec<LogEntry> {
        relay.log(l).iter().map(|r| r.entry.clone()).collect()
    };
    let mut served = MemoryRelay::new();
    for l in ben.lists() {
        served.append(l, &entries(&net.relay, l), NOW_MS);
    }
    served.append(list, &entries(&elsewhere.relay, fake), NOW_MS);
    served.append(list, &[invites(&net.relay, list).remove(0).1], NOW_MS);
    net.relay = served;

    ben.accept_invitation(list).unwrap();
    net.settle(&mut [&mut ben]);
    assert_eq!(ben.creator(list), anna.user_id());
    assert!(ben.snapshot().lists.is_empty());
    assert!(titles(&ben).is_empty());
    assert!(!ben.rejections(list).is_empty());
}

#[test]
fn removed_before_answering() {
    let mut net = Net::default();
    let (mut anna, mut phone, list, _) = invited(&mut net);
    let mut laptop = second_device(&mut net, &mut phone, 2);
    let ben_id = phone.user_id().unwrap();
    // The phone has seen the invitation, the laptop not yet.
    assert_eq!(discover(&net, &mut phone), 1);

    anna.remove_member(list, ben_id).unwrap();
    net.settle(&mut [&mut anna]);
    // The relay no longer lists Groceries for Ben: the invitation is gone.
    assert!(
        net.relay
            .listing_for_user(ben_id)
            .iter()
            .all(|(l, _)| *l != list)
    );
    for d in [&mut phone, &mut laptop] {
        assert_eq!(discover(&net, d), 0);
        assert!(d.invitations().is_empty());
    }
    assert_eq!(
        phone.accept_invitation(list),
        Err(CommandError::NoInvitation)
    );
    assert_eq!(
        phone.decline_invitation(list),
        Err(CommandError::NoInvitation)
    );
}

#[test]
fn someone_removed_before_the_invite_went_out_gets_none() {
    let mut net = Net::default();
    let mut anna = device(1);
    let mut ben = device(2);
    let (_, url) = ben.new_contact_link("Anna", today(), BASE).unwrap();
    net.settle(&mut [&mut ben]);
    let list = anna.create_list("Groceries").unwrap();
    net.settle(&mut [&mut anna]);

    // Added and removed again while offline.
    anna.invite_member(list, &contact(&url), Role::Editor)
        .unwrap();
    anna.remove_member(list, ben.user_id().unwrap()).unwrap();
    net.settle(&mut [&mut anna]);
    assert!(invites(&net.relay, list).is_empty());
    assert_eq!(discover(&net, &mut ben), 0);
}

#[test]
fn declining_on_one_device_clears_the_other() {
    let mut net = Net::default();
    let (mut anna, mut phone, list, _) = invited(&mut net);
    let mut laptop = second_device(&mut net, &mut phone, 2);
    let ben_id = phone.user_id().unwrap();
    assert_eq!(discover(&net, &mut phone), 1);
    assert_eq!(discover(&net, &mut laptop), 1);
    let epochs = anna.key_epochs(list).len();

    phone.decline_invitation(list).unwrap();
    assert!(phone.invitations().is_empty());
    // The phone follows the list only to leave it: it shows nothing.
    assert!(phone.snapshot().lists.is_empty());
    net.sync(&mut phone);
    assert!(phone.snapshot().lists.is_empty() && titles(&phone).is_empty());
    let kept = saved(&phone, list);
    net.settle(&mut [&mut phone, &mut anna, &mut laptop]);

    // The other device dropped the invitation and won't find it again.
    assert!(laptop.invitations().is_empty());
    assert_eq!(discover(&net, &mut laptop), 0);
    assert_eq!(discover(&net, &mut phone), 0);
    // Ben left: Anna sees him gone, and the keys rotated away from him.
    assert!(!is_member(&anna, list, ben_id));
    assert_eq!(anna.key_epochs(list).len(), epochs + 1);
    assert!(
        net.relay
            .listing_for_user(ben_id)
            .iter()
            .all(|(l, _)| *l != list)
    );
    // Neither device follows the list, or has anything left to send it.
    for d in [&phone, &laptop] {
        assert!(!d.lists().contains(&list));
        assert!(d.outbox().is_empty());
        assert!(d.snapshot().lists.is_empty());
    }
    // The phone's store may still hold the list's records. It doesn't
    // follow the list again when the app opens.
    let phone = restart_keeping(&phone, 2, 52, vec![kept]);
    assert!(!phone.lists().contains(&list));
    assert!(phone.outbox().is_empty());

    // He declined that one invite. When Anna adds him again, as her app
    // says she can, it is a new invitation on both devices.
    let mut phone = phone;
    let url = phone.contact_link_url(phone.contact_links()[0].id, BASE);
    anna.invite_member(list, &contact(&url.unwrap()), Role::Editor)
        .unwrap();
    net.settle(&mut [&mut anna]);
    assert_eq!(invites(&net.relay, list).len(), 2);
    for d in [&mut laptop, &mut phone] {
        assert_eq!(discover(&net, d), 1);
        assert_eq!(d.invitations().len(), 1);
        assert!(!d.lists().contains(&list));
    }
    // Declining it again, on the other device this time, works the same.
    laptop.decline_invitation(list).unwrap();
    net.settle(&mut [&mut laptop, &mut anna, &mut phone]);
    assert!(!is_member(&anna, list, ben_id));
    for d in [&mut laptop, &mut phone] {
        assert!(d.invitations().is_empty());
        assert_eq!(discover(&net, d), 0);
        assert!(!d.lists().contains(&list));
    }
    // And a third invite can be accepted.
    let url = phone.contact_link_url(phone.contact_links()[0].id, BASE);
    anna.invite_member(list, &contact(&url.unwrap()), Role::Editor)
        .unwrap();
    net.settle(&mut [&mut anna]);
    assert_eq!(discover(&net, &mut phone), 1);
    phone.accept_invitation(list).unwrap();
    net.settle(&mut [&mut phone, &mut anna, &mut laptop]);
    for d in [&phone, &laptop] {
        assert_eq!(titles(d), ["Milk"]);
    }
    assert!(is_member(&anna, list, ben_id));
}

#[test]
fn another_device_finishes_a_decline() {
    let mut net = Net::default();
    let (mut anna, mut phone, list, _) = invited(&mut net);
    let mut laptop = second_device(&mut net, &mut phone, 2);
    let ben_id = phone.user_id().unwrap();
    assert_eq!(discover(&net, &mut phone), 1);
    assert_eq!(discover(&net, &mut laptop), 1);
    let epochs = anna.key_epochs(list).len();

    // The phone declines and tells Ben's other devices, but is lost
    // before its leaving reaches the list.
    phone.decline_invitation(list).unwrap();
    net.sync(&mut phone);
    assert!(phone.outbox().iter().all(|o| o.list == list));
    assert!(!phone.outbox().is_empty());
    drop(phone);
    net.settle(&mut [&mut anna]);
    assert!(is_member(&anna, list, ben_id));

    // The laptop drops the invitation, and leaves in the phone's place:
    // it follows the list, unseen, just for that.
    net.sync(&mut laptop);
    assert!(laptop.invitations().is_empty());
    assert_eq!(discover(&net, &mut laptop), 0);
    assert!(laptop.lists().contains(&list));
    assert!(laptop.snapshot().lists.is_empty());
    net.settle(&mut [&mut laptop, &mut anna]);
    assert!(!is_member(&anna, list, ben_id));
    assert_eq!(anna.key_epochs(list).len(), epochs + 1);
    assert!(!laptop.lists().contains(&list));
    assert!(laptop.outbox().is_empty());
    assert_eq!(discover(&net, &mut laptop), 0);
    assert!(!laptop.lists().contains(&list));
}

#[test]
fn a_device_takes_up_a_finished_decline_once() {
    let mut net = Net::default();
    let (mut anna, mut phone, list, _) = invited(&mut net);
    let mut laptop = second_device(&mut net, &mut phone, 2);
    assert_eq!(discover(&net, &mut phone), 1);
    phone.decline_invitation(list).unwrap();
    // The phone left; Anna's device hasn't seen it yet, so the relay
    // still lists Ben.
    net.settle(&mut [&mut phone]);
    assert!(!phone.lists().contains(&list));
    let listed = net.relay.listing_for_user(phone.user_id().unwrap());
    assert!(
        listed
            .iter()
            .any(|(l, invite)| *l == list && invite.is_some())
    );

    // The laptop looks once, sees him gone and lets go, for good: also
    // after a restart.
    let sent = net.relay.len(list);
    net.sync(&mut laptop);
    assert_eq!(discover(&net, &mut laptop), 0);
    assert!(laptop.lists().contains(&list));
    net.settle(&mut [&mut laptop]);
    assert_eq!(net.relay.len(list), sent);
    assert!(!laptop.lists().contains(&list));
    for d in [&mut phone, &mut laptop] {
        assert_eq!(discover(&net, d), 0);
        assert!(!d.lists().contains(&list));
    }
    let mut laptop = restart(&laptop, 2, 54);
    let mut phone = restart(&phone, 2, 55);
    for d in [&mut phone, &mut laptop] {
        assert_eq!(discover(&net, d), 0);
        assert!(!d.lists().contains(&list));
        assert!(d.outbox().is_empty());
    }
    net.settle(&mut [&mut anna]);
}

/// A relay holding what `net`'s holds, with `list`'s log changed by `f`.
fn forged(net: &Net, list: ListId, f: impl Fn(LogEntry) -> LogEntry) -> Net {
    let mut out = Net::default();
    for (id, _) in net.relay.listing_for_user(identity(2).user_id()) {
        for r in net.relay.log(id) {
            let entry = if id == list {
                f(r.entry.clone())
            } else {
                r.entry.clone()
            };
            out.relay.append(id, &[entry], NOW_MS);
        }
    }
    out
}

#[test]
fn a_declined_invitation_naming_the_wrong_creator_is_let_go() {
    let mut net = Net::default();
    let mut ben = device(2);
    let (_, url) = ben.new_contact_link("Mallory", today(), BASE).unwrap();
    net.settle(&mut [&mut ben]);
    let ben_id = ben.user_id().unwrap();

    // Mallory holds a contact link of Ben's. She adds him to a list of
    // hers, and seals an invitation that says Anna created it.
    let mut mallory = device(9);
    let list = mallory.create_list("Free money").unwrap();
    mallory
        .add_member(list, ben.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.settle(&mut [&mut mallory]);
    let sealed = crypto::seal_invite(
        &identity(9),
        &ben.public_identity().unwrap(),
        &contact(&url).secret,
        &crypto::InviteDetails {
            list: &list,
            creator: &identity(1).user_id(),
            list_name: "Free money",
            profile: None,
            role: Role::Editor,
            kind: ListKind::Tasks,
        },
    )
    .unwrap();
    net.relay
        .append(list, &[LogEntry::Invite { to: ben_id, sealed }], NOW_MS);

    assert_eq!(discover(&net, &mut ben), 1);
    assert_eq!(ben.invitations()[0].creator, identity(1).user_id());
    ben.decline_invitation(list).unwrap();
    // The log isn't Anna's list, so there is nothing Ben could leave.
    // His device reads it once and lets go.
    net.settle(&mut [&mut ben]);
    assert!(!ben.lists().contains(&list));
    assert!(ben.outbox().is_empty());
    assert_eq!(discover(&net, &mut ben), 0);
    assert!(!ben.lists().contains(&list));
    let mut ben = restart(&ben, 2, 56);
    assert_eq!(discover(&net, &mut ben), 0);
    assert!(!ben.lists().contains(&list) && ben.invitations().is_empty());
}

#[test]
fn a_declined_invitation_whose_key_does_not_open_is_let_go() {
    let mut net = Net::default();
    let (mut anna, mut ben, list, _) = invited(&mut net);
    let ben_id = ben.user_id().unwrap();
    assert_eq!(discover(&net, &mut ben), 1);

    // The grant that should give Ben the list's key is damaged on the
    // way: he can't read the list, let alone write his leaving.
    let no_grant = forged(&net, list, |e| match e {
        LogEntry::KeyGrant {
            to,
            mut wraps,
            signer,
            signature,
        } if to == Grantee::Member(ben_id) => {
            for (_, wrap) in &mut wraps {
                wrap[20] ^= 1;
            }
            LogEntry::KeyGrant {
                to,
                wraps,
                signer,
                signature,
            }
        }
        other => other,
    });
    let mut first = restart(&ben, 2, 57);
    first.decline_invitation(list).unwrap();
    let mut no_grant = no_grant;
    no_grant.settle(&mut [&mut first]);
    assert!(!first.lists().contains(&list));
    assert!(first.outbox().is_empty());

    // Or he holds the first key and sees himself in the list, but the
    // key the list moved on to doesn't open for him.
    let carol = device(3).public_identity().unwrap();
    anna.add_member(list, carol, Role::Editor).unwrap();
    net.settle(&mut [&mut anna]);
    anna.remove_member(list, carol.user_id()).unwrap();
    net.settle(&mut [&mut anna]);
    assert_eq!(anna.key_epochs(list).len(), 2);
    let mut no_key = forged(&net, list, |e| match e {
        LogEntry::KeyEpoch {
            announcement,
            mut member_wraps,
            link_wraps,
        } => {
            for (to, wrap) in &mut member_wraps {
                if *to == ben_id && member_wraps_is_rotation(&announcement) {
                    wrap[20] ^= 1;
                }
            }
            LogEntry::KeyEpoch {
                announcement,
                member_wraps,
                link_wraps,
            }
        }
        other => other,
    });
    ben.decline_invitation(list).unwrap();
    no_key.settle(&mut [&mut ben]);
    assert!(!ben.lists().contains(&list));
    assert!(ben.outbox().is_empty());
    assert_eq!(discover(&no_key, &mut ben), 0);
    assert!(!ben.lists().contains(&list));
}

#[test]
fn a_restart_while_declining_still_leaves() {
    let mut net = Net::default();
    let (mut anna, mut ben, list, _) = invited(&mut net);
    let ben_id = ben.user_id().unwrap();
    assert_eq!(discover(&net, &mut ben), 1);
    ben.decline_invitation(list).unwrap();

    let mut ben = restart(&ben, 2, 53);
    assert!(ben.invitations().is_empty());
    assert!(ben.snapshot().lists.is_empty());
    net.settle(&mut [&mut ben, &mut anna]);
    assert!(!ben.lists().contains(&list));
    assert!(!is_member(&anna, list, ben_id));
}

#[test]
fn the_invitation_link_still_works() {
    let mut net = Net::default();
    let (mut anna, mut ben, list, _) = invited(&mut net);
    let anna_id = anna.user_id().unwrap();
    assert_eq!(discover(&net, &mut ben), 1);

    // Anna also sent the invitation link. Opening it joins as before, and
    // counts as accepting.
    ben.join_list(list, anna_id);
    assert!(ben.invitations().is_empty());
    net.settle(&mut [&mut ben, &mut anna]);
    assert_eq!(titles(&ben), ["Milk"]);
    assert_eq!(discover(&net, &mut ben), 0);
    assert!(ben.invitations().is_empty());
}

#[test]
fn the_later_answer_wins_on_all_my_devices() {
    // The laptop answers a minute after the phone, before it hears of the
    // phone's answer. `left`: the phone's leaving is in the log by then.
    for (accepts, left) in [(false, false), (true, false), (true, true)] {
        let mut net = Net::default();
        let (mut anna, mut phone, list, _) = invited(&mut net);
        let mut laptop = second_device(&mut net, &mut phone, 2);
        assert_eq!(discover(&net, &mut phone), 1);
        assert_eq!(discover(&net, &mut laptop), 1);

        laptop.env_mut().now_ms += 60_000;
        if accepts {
            phone.decline_invitation(list).unwrap();
            if left {
                net.settle(&mut [&mut phone]);
            }
            laptop.accept_invitation(list).unwrap();
        } else {
            phone.accept_invitation(list).unwrap();
            laptop.decline_invitation(list).unwrap();
        }
        net.settle(&mut [&mut laptop, &mut phone, &mut anna]);

        for d in [&phone, &laptop] {
            assert_eq!(d.lists().contains(&list), accepts);
            assert_eq!(titles(d), if accepts { vec!["Milk"] } else { vec![] });
            assert!(d.invitations().is_empty() && d.outbox().is_empty());
        }
        // As built: a leaving already in the log stands. Both devices then
        // follow the list while Anna has Ben gone.
        let ben_id = phone.user_id().unwrap();
        assert_eq!(is_member(&anna, list, ben_id), accepts && !left);
    }
}

#[test]
fn a_declined_list_can_still_be_joined_by_its_link() {
    let mut net = Net::default();
    let (mut anna, mut phone, list, _) = invited(&mut net);
    let mut laptop = second_device(&mut net, &mut phone, 2);
    let anna_id = anna.user_id().unwrap();
    assert_eq!(discover(&net, &mut phone), 1);
    phone.decline_invitation(list).unwrap();
    net.settle(&mut [&mut phone, &mut anna, &mut laptop]);
    assert!(!is_member(&anna, list, phone.user_id().unwrap()));

    // Ben changed his mind; Anna adds him again and sends the link.
    anna.add_member(list, phone.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.settle(&mut [&mut anna]);
    laptop.join_list(list, anna_id);
    net.settle(&mut [&mut laptop, &mut anna, &mut phone]);
    for d in [&laptop, &phone] {
        assert_eq!(titles(d), ["Milk"]);
    }
    // And it stays followed after a restart.
    let phone = restart(&phone, 2, 54);
    assert_eq!(titles(&phone), ["Milk"]);
}

#[test]
fn an_invite_entry_changes_no_judged_state() {
    let mut net = Net::default();
    let (mut anna, mut ben, list, _) = invited(&mut net);
    let (anna_id, ben_id) = (anna.user_id().unwrap(), ben.user_id().unwrap());
    ben.join_list(list, anna_id);
    net.settle(&mut [&mut anna, &mut ben]);

    let judged = |d: &Dev| {
        format!(
            "{:?}",
            (
                d.confirmed(list),
                d.admin(list),
                d.key_owners(list),
                d.key_epochs(list),
                d.rejections(list),
                d.fully_readable(list),
                d.snapshot(),
            )
        )
    };
    let before = (judged(&anna), judged(&ben), anna.cursor(list));

    // Invites from anyone, for anyone, readable or not.
    let (_, genuine) = invites(&net.relay, list).remove(0);
    let more = [
        genuine,
        LogEntry::Invite {
            to: identity(7).user_id(),
            sealed: vec![0xFF; crypto::MAX_SEALED_INVITE],
        },
        LogEntry::Invite {
            to: ben_id,
            sealed: Vec::new(),
        },
    ];
    net.relay.append(list, &more, NOW_MS);
    net.settle(&mut [&mut anna, &mut ben]);

    assert_eq!(anna.cursor(list), before.2 + more.len());
    assert_eq!(ben.cursor(list), before.2 + more.len());
    assert_eq!((judged(&anna), judged(&ben)), (before.0, before.1));
    assert!(anna.outbox().is_empty() && ben.outbox().is_empty());

    // A device that reads the log from the start gets the same list.
    let mut laptop = device_of(1, 1);
    laptop.join_list(list, anna_id);
    net.settle(&mut [&mut laptop]);
    assert_eq!(laptop.confirmed(list), anna.confirmed(list));
    assert_eq!(laptop.admin(list), anna.admin(list));
    assert!(laptop.rejections(list).is_empty());
}

#[test]
fn contact_links_are_shared_by_my_devices() {
    let mut net = Net::default();
    let mut phone = device(2);
    let invalid = Some(CommandError::InvalidName);
    assert_eq!(phone.new_contact_link("  ", today(), BASE).err(), invalid);
    let long = "x".repeat(Profile::MAX_NAME + 1);
    assert_eq!(phone.new_contact_link(&long, today(), BASE).err(), invalid);
    assert!(phone.contact_links().is_empty());

    let tomorrow = today().succ_opt().unwrap();
    let (anna, anna_url) = phone.new_contact_link(" Anna ", today(), BASE).unwrap();
    let (bob, bob_url) = phone.new_contact_link("Bob", tomorrow, BASE).unwrap();
    assert_ne!(anna, bob);
    assert_ne!(anna_url.as_str(), bob_url.as_str());
    // The link is mine, holds its secret, and can be shown again.
    let parsed = contact(&anna_url);
    assert_eq!(parsed.identity, phone.public_identity().unwrap());
    assert_eq!(parsed.secret.link_id(), anna);
    assert_eq!(
        phone.contact_link_url(anna, BASE).unwrap().as_str(),
        anna_url.as_str()
    );

    let mut laptop = second_device(&mut net, &mut phone, 2);
    let link = |id, name: &str, made, stopped| ContactLinkInfo {
        id,
        name: name.into(),
        made,
        stopped,
    };
    let both = [
        link(anna, "Anna", today(), false),
        link(bob, "Bob", tomorrow, false),
    ];
    assert_eq!(phone.contact_links(), both);
    assert_eq!(laptop.contact_links(), both);
    assert_eq!(
        laptop.contact_link_url(bob, BASE).unwrap().as_str(),
        bob_url.as_str()
    );

    // Stopped on one device, stopped on the other, for good.
    laptop.stop_contact_link(bob).unwrap();
    assert_eq!(
        laptop.stop_contact_link([0; 16]),
        Err(CommandError::UnknownContactLink)
    );
    net.settle(&mut [&mut laptop, &mut phone]);
    let after = [
        link(anna, "Anna", today(), false),
        link(bob, "Bob", tomorrow, true),
    ];
    assert_eq!(phone.contact_links(), after);
    assert!(phone.contact_link_url(bob, BASE).is_none());
    phone.stop_contact_link(bob).unwrap();
    assert!(phone.outbox().is_empty());
}

#[test]
fn invitations_survive_a_restart() {
    let mut net = Net::default();
    let mut anna = device(1);
    let mut ben = device(2);
    let (link, url) = ben.new_contact_link("Anna", today(), BASE).unwrap();
    net.settle(&mut [&mut ben]);
    let list = anna.create_list("Groceries").unwrap();
    anna.invite_member(list, &contact(&url), Role::Editor)
        .unwrap();

    // Anna's app closes before the invite could go out.
    let mut anna = restart(&anna, 1, 50);
    net.settle(&mut [&mut anna]);
    assert_eq!(invites(&net.relay, list).len(), 1);
    // It went out once: nothing is waiting any more.
    let mut anna = restart(&anna, 1, 51);
    net.settle(&mut [&mut anna]);
    assert_eq!(invites(&net.relay, list).len(), 1);

    // Ben's app closes with the invitation unanswered.
    assert_eq!(discover(&net, &mut ben), 1);
    let shown = ben.invitations();
    assert_eq!(shown[0].link, Some(link));
    let mut ben = restart(&ben, 2, 52);
    assert_eq!(ben.invitations(), shown);
    assert_eq!(discover(&net, &mut ben), 0);
    ben.accept_invitation(list).unwrap();
    net.settle(&mut [&mut ben, &mut anna]);
    assert!(ben.snapshot().list(list).is_some());
}

#[test]
fn state_saved_before_invitations_still_restores() {
    let mut net = Net::default();
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    a.add_task(list, None, "Milk").unwrap();
    net.settle(&mut [&mut a]);
    a.add_task(list, None, "Eggs").unwrap();

    // What was saved before: the same without the part added for
    // invitations, which is empty here (four bytes). Lists saved before
    // them: `persist`'s own tests.
    let device_state = a.save_device();
    let (old_device, added) = device_state.split_at(device_state.len() - 4);
    assert_eq!(added, [0, 0, 0, 0]);
    let lists = a
        .lists()
        .into_iter()
        .map(|l| (l, a.save_list(l).unwrap(), a.log(l).to_vec()))
        .collect();
    let b = Workspace::restore(a.device(), test_env(60), identity(1), old_device, lists).unwrap();
    assert_eq!(b.snapshot(), a.snapshot());
    assert_eq!(b.outbox(), a.outbox());
    assert_eq!(b.save_device(), device_state);
    assert_eq!(b.save_list(list), a.save_list(list));
}

// ---- through the engine ----

const ORIGIN: &str = "https://sync.example.org";

/// Just enough of the relay's HTTP side to drive the engine: anyone logs
/// in, and nothing is checked.
#[derive(Default)]
struct Server {
    relay: MemoryRelay,
    creators: BTreeMap<ListId, UserId>,
    /// Refuse an append that carries an invite.
    refuse_invites: bool,
    appends: Vec<Vec<LogEntry>>,
    fetches: Vec<(ListId, u64, u32)>,
}

impl Server {
    fn answer(&mut self, user: UserId, http: &protocol::HttpRequest) -> protocol::Response {
        use protocol::{Request, Response};
        match Request::from_http(http.method, &http.path, &http.body).unwrap() {
            Request::Challenge { purpose } => Response::Challenge(protocol::Challenge {
                origin: ORIGIN.into(),
                purpose,
                nonce: [3; 32],
                issued_at_ms: NOW_MS,
                pow_bits: 0,
            }),
            Request::Login { .. } | Request::Register { .. } => Response::Session {
                token: "session".into(),
                expires_in_ms: 3_600_000,
                list: None,
            },
            Request::Lists => Response::Lists(
                self.relay
                    .listing_for_user(user)
                    .into_iter()
                    .map(|(id, invite)| protocol::ListInfo {
                        id,
                        len: self.relay.len(id) as u64,
                        creator: self.creators[&id],
                        invite,
                    })
                    .collect(),
            ),
            Request::Append { list, entries, .. } => {
                let entries: Vec<LogEntry> = entries
                    .iter()
                    .map(|e| LogEntry::decode(e).unwrap())
                    .collect();
                self.appends.push(entries.clone());
                if self.refuse_invites && entries.iter().any(is_invite) {
                    return Response::Error(protocol::ApiError::new(protocol::ErrorCode::NoAccess));
                }
                self.creators.entry(list).or_insert(user);
                self.relay.append(list, &entries, NOW_MS);
                Response::Appended {
                    len: self.relay.len(list) as u64,
                }
            }
            Request::Fetch { list, after, limit } => {
                self.fetches.push((list, after, limit));
                Response::Entries {
                    entries: self
                        .relay
                        .fetch(list, after as usize, limit as usize)
                        .iter()
                        .map(Received::encode)
                        .collect(),
                    len: self.relay.len(list) as u64,
                }
            }
            // Nobody moved here (docs/adr/0025).
            Request::Moves => Response::Moves(Vec::new()),
            other => panic!("unexpected request: {other:?}"),
        }
    }

    /// One round of `d` against this server.
    fn round(&mut self, engine: &mut SyncEngine, d: &mut Dev) -> SyncReport {
        let user = d.user_id().unwrap();
        let mut step = engine.start(d);
        loop {
            match step {
                SyncStep::Send(http) => {
                    let resp = self.answer(user, &http);
                    step = engine.on_response(d, resp.status(), &resp.encode());
                }
                SyncStep::Done(report) => {
                    assert_eq!(report.error, None);
                    return report;
                }
            }
        }
    }
}

fn is_invite(e: &LogEntry) -> bool {
    matches!(e, LogEntry::Invite { .. })
}

/// Whether a round since `seen` fetched an invite of `list`: that one
/// entry.
fn looked_at_an_invite(server: &Server, seen: usize, list: ListId) -> bool {
    server.fetches[seen..]
        .iter()
        .any(|f| f.0 == list && f.2 == 1)
}

#[test]
fn a_new_device_finds_the_invitation_in_its_first_round() {
    let mut server = Server::default();
    let (mut anna, mut phone) = (device(1), device(2));
    let (mut annas, mut phones) = (SyncEngine::new(ORIGIN), SyncEngine::new(ORIGIN));
    let (link, url) = phone.new_contact_link("Anna", today(), BASE).unwrap();
    server.round(&mut phones, &mut phone);
    let list = anna.create_list("Groceries").unwrap();
    anna.invite_member(list, &contact(&url), Role::Editor)
        .unwrap();
    server.round(&mut annas, &mut anna);

    // Ben's new laptop knows nothing yet, his contact links neither. It
    // gets his personal list first and judges the invite with it.
    let mut laptop = device_of(2, 1);
    let mut laptops = SyncEngine::new(ORIGIN);
    let report = server.round(&mut laptops, &mut laptop);
    assert_eq!(report.joined.len(), 1);
    assert_eq!(report.invitations, [list]);
    let found = laptop.invitations();
    assert_eq!((found[0].list, found[0].link), (list, Some(link)));
    assert!(!laptop.lists().contains(&list));
    // It read that one entry, and doesn't read or report it again.
    assert!(looked_at_an_invite(&server, 0, list));
    let seen = server.fetches.len();
    let report = server.round(&mut laptops, &mut laptop);
    assert!(report.invitations.is_empty());
    assert!(!looked_at_an_invite(&server, seen, list));
}

#[test]
fn an_invitation_answered_on_another_device_is_not_looked_at() {
    for accept in [true, false] {
        let mut server = Server::default();
        let (mut anna, mut phone) = (device(1), device(2));
        let (mut annas, mut phones) = (SyncEngine::new(ORIGIN), SyncEngine::new(ORIGIN));
        let (_, url) = phone.new_contact_link("Anna", today(), BASE).unwrap();
        server.round(&mut phones, &mut phone);
        // Ben's laptop is up to date, and then off for a while.
        let mut laptop = device_of(2, 1);
        let mut laptops = SyncEngine::new(ORIGIN);
        server.round(&mut laptops, &mut laptop);
        assert_eq!(laptop.contact_links().len(), 1);

        let list = anna.create_list("Groceries").unwrap();
        anna.add_task(list, None, "Milk").unwrap();
        anna.invite_member(list, &contact(&url), Role::Editor)
            .unwrap();
        server.round(&mut annas, &mut anna);
        assert_eq!(server.round(&mut phones, &mut phone).invitations, [list]);
        if accept {
            phone.accept_invitation(list).unwrap();
        } else {
            phone.decline_invitation(list).unwrap();
        }
        server.round(&mut phones, &mut phone);

        // Back on: the relay still lists the invite, but the answer is in
        // Ben's personal list, and that is read first.
        let seen = server.fetches.len();
        let report = server.round(&mut laptops, &mut laptop);
        assert!(report.invitations.is_empty(), "accept: {accept}");
        assert!(laptop.invitations().is_empty());
        assert!(!looked_at_an_invite(&server, seen, list));
        assert_eq!(laptop.lists().contains(&list), accept);
        if accept {
            assert_eq!(titles(&laptop), ["Milk"]);
        }
    }
}

#[test]
fn an_invite_the_relay_refuses_is_dropped() {
    let mut server = Server {
        refuse_invites: true,
        ..Server::default()
    };
    let (mut anna, mut ben) = (device(1), device(2));
    let (mut annas, mut bens) = (SyncEngine::new(ORIGIN), SyncEngine::new(ORIGIN));
    let (_, url) = ben.new_contact_link("Anna", today(), BASE).unwrap();
    server.round(&mut bens, &mut ben);

    let list = anna.create_list("Groceries").unwrap();
    anna.add_task(list, None, "Milk").unwrap();
    anna.invite_member(list, &contact(&url), Role::Editor)
        .unwrap();
    server.round(&mut annas, &mut anna);
    // Ben is added all the same; the invite is not tried again.
    assert!(anna.outbox().is_empty());
    assert!(invites(&server.relay, list).is_empty());
    assert!(is_member(&anna, list, ben.user_id().unwrap()));
    server.round(&mut annas, &mut anna);
    let refused = server.appends.iter().filter(|a| a.iter().any(is_invite));
    assert_eq!(refused.count(), 1);

    // The invitation link remains.
    let report = server.round(&mut bens, &mut ben);
    assert!(report.invitations.is_empty());
    ben.join_list(list, anna.user_id().unwrap());
    server.round(&mut bens, &mut ben);
    assert_eq!(titles(&ben), ["Milk"]);
}

/// Whether a key epoch's announcement is a rotation, not the first key.
fn member_wraps_is_rotation(announcement: &[u8]) -> bool {
    crypto::SignedKeyAnnouncement::from_bytes(announcement).is_ok_and(|a| a.announcement.epoch > 0)
}

// ---- a new device follows the right shared lists (#63, docs/adr/0017) ----

/// Syncs each device with its own engine until two rounds in a row leave
/// nothing to send.
fn settle_all(server: &mut Server, devices: &mut [(&mut SyncEngine, &mut Dev)]) {
    let mut quiet = 0;
    for _ in 0..20 {
        for (engine, d) in devices.iter_mut() {
            server.round(engine, d);
        }
        quiet = if devices.iter().any(|(_, d)| !d.outbox().is_empty()) {
            0
        } else {
            quiet + 1
        };
        if quiet == 2 {
            return;
        }
    }
    panic!("outbox did not drain");
}

/// Alice's list "Home", Bob added as an editor. Bob joins it unless
/// `join` is false.
fn alices_home(server: &mut Server, join: bool) -> (Dev, SyncEngine, Dev, SyncEngine, ListId) {
    let (mut alice, mut bob) = (device(1), device(2));
    let (mut alices, mut bobs) = (SyncEngine::new(ORIGIN), SyncEngine::new(ORIGIN));
    let list = alice.create_list("Home").unwrap();
    alice.add_task(list, None, "Buy milk").unwrap();
    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Editor)
        .unwrap();
    server.round(&mut alices, &mut alice);
    if join {
        bob.join_list(list, alice.user_id().unwrap());
    }
    settle_all(
        server,
        &mut [(&mut alices, &mut alice), (&mut bobs, &mut bob)],
    );
    (alice, alices, bob, bobs, list)
}

/// Bob's new device `n`, given only his identity, after its rounds.
fn bobs_new_device(server: &mut Server, n: u8) -> Dev {
    let mut d = device_of(2, n);
    let mut engine = SyncEngine::new(ORIGIN);
    settle_all(server, &mut [(&mut engine, &mut d)]);
    d
}

fn recorded(d: &Dev, list: ListId) -> Option<Option<UserId>> {
    d.personal().followed.get(&list).map(|(_, c)| *c)
}

#[test]
fn a_new_device_follows_a_shared_list_through_the_personal_list_alone() {
    let mut server = Server::default();
    let (alice, _, bob, _, list) = alices_home(&mut server, true);
    let laptop = bobs_new_device(&mut server, 1);
    assert!(laptop.lists().contains(&list));
    assert_eq!(laptop.confirmed(list), bob.confirmed(list));
    let shown = laptop.snapshot();
    assert_eq!(shown.list(list).map(|l| l.name.as_str()), Some("Home"));
    assert_eq!(
        recorded(&laptop, list),
        Some(Some(alice.user_id().unwrap()))
    );
}

#[test]
fn a_list_i_left_doesnt_come_back_on_a_new_device() {
    let mut server = Server::default();
    let (mut alice, mut alices, mut bob, mut bobs, list) = alices_home(&mut server, true);
    bob.remove_member(list, bob.user_id().unwrap()).unwrap();
    assert_eq!(recorded(&bob, list), Some(None));
    settle_all(
        &mut server,
        &mut [(&mut alices, &mut alice), (&mut bobs, &mut bob)],
    );
    let laptop = bobs_new_device(&mut server, 1);
    assert!(!laptop.lists().contains(&list));
    assert!(laptop.snapshot().list(list).is_none());
}

/// Bob's phone follows `list` without his personal list saying so: how a
/// device that joined before joining recorded it (61accd3) looks.
fn join_unrecorded(
    server: &mut Server,
    alice: &Dev,
    bob: &mut Dev,
    bobs: &mut SyncEngine,
    list: ListId,
) {
    // His personal list exists on the server…
    bob.set_layout(vec![1]).unwrap();
    server.round(bobs, bob);
    let personal: Vec<ListId> = bob.lists();
    // …and the follow joining writes into it is never sent.
    bob.join_list(list, alice.user_id().unwrap());
    for p in personal {
        bob.discard_outgoing(p);
    }
    assert_eq!(recorded(bob, list), None);
}

#[test]
fn a_list_joined_before_follows_were_recorded_is_recorded_on_the_next_sync() {
    let mut server = Server::default();
    let (alice, _, mut bob, mut bobs, list) = alices_home(&mut server, false);
    join_unrecorded(&mut server, &alice, &mut bob, &mut bobs, list);
    settle_all(&mut server, &mut [(&mut bobs, &mut bob)]);
    assert_eq!(recorded(&bob, list), Some(Some(alice.user_id().unwrap())));
    let laptop = bobs_new_device(&mut server, 1);
    assert!(laptop.lists().contains(&list));
}

#[test]
fn catching_up_doesnt_undo_a_leave_from_another_device() {
    let mut server = Server::default();
    let (mut alice, mut alices, mut bob, mut bobs, list) = alices_home(&mut server, false);
    join_unrecorded(&mut server, &alice, &mut bob, &mut bobs, list);
    // Bob's tablet joins and leaves before the phone syncs again; then
    // Alice adds Bob back, and he hasn't joined since.
    let mut tablet = device_of(2, 2);
    let mut tablets = SyncEngine::new(ORIGIN);
    tablet.join_list(list, alice.user_id().unwrap());
    settle_all(
        &mut server,
        &mut [(&mut alices, &mut alice), (&mut tablets, &mut tablet)],
    );
    tablet
        .remove_member(list, tablet.user_id().unwrap())
        .unwrap();
    settle_all(
        &mut server,
        &mut [(&mut alices, &mut alice), (&mut tablets, &mut tablet)],
    );
    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Editor)
        .unwrap();
    settle_all(
        &mut server,
        &mut [(&mut alices, &mut alice), (&mut bobs, &mut bob)],
    );
    // Bob is a member again, but his personal list says he left and he
    // hasn't joined since: catching up leaves that as it is, and the
    // phone stops following the list, as his other devices do (#78).
    assert!(!bob.lists().contains(&list));
    assert_eq!(recorded(&bob, list), Some(None));
    let laptop = bobs_new_device(&mut server, 3);
    assert!(!laptop.lists().contains(&list));
}

// ---- a list an owner removed me from (#78, docs/adr/0017) ----

#[test]
fn a_list_i_was_removed_from_doesnt_come_back_on_a_new_device() {
    let mut server = Server::default();
    let (mut alice, mut alices, mut bob, mut bobs, list) = alices_home(&mut server, true);
    alice.remove_member(list, bob.user_id().unwrap()).unwrap();
    settle_all(
        &mut server,
        &mut [(&mut alices, &mut alice), (&mut bobs, &mut bob)],
    );
    // The server lets Bob read up to his removal, as the relay does: his
    // phone records it and stops following the list.
    assert_eq!(recorded(&bob, list), Some(None));
    assert!(!bob.lists().contains(&list));
    let laptop = bobs_new_device(&mut server, 1);
    assert!(!laptop.lists().contains(&list));
    assert!(laptop.snapshot().list(list).is_none());
}

#[test]
fn joining_again_after_a_removal_is_kept() {
    let mut server = Server::default();
    let (mut alice, mut alices, mut bob, mut bobs, list) = alices_home(&mut server, true);
    alice.remove_member(list, bob.user_id().unwrap()).unwrap();
    settle_all(
        &mut server,
        &mut [(&mut alices, &mut alice), (&mut bobs, &mut bob)],
    );
    assert_eq!(recorded(&bob, list), Some(None));

    // Bob opens the invitation link again before Alice adds him back:
    // the removal, older than his join, isn't recorded over it.
    let alice_id = alice.user_id().unwrap();
    bob.join_list(list, alice_id);
    settle_all(&mut server, &mut [(&mut bobs, &mut bob)]);
    assert_eq!(recorded(&bob, list), Some(Some(alice_id)));

    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Editor)
        .unwrap();
    settle_all(
        &mut server,
        &mut [(&mut alices, &mut alice), (&mut bobs, &mut bob)],
    );
    assert_eq!(bob.still_participant(list), Some(true));
    let laptop = bobs_new_device(&mut server, 1);
    assert!(laptop.lists().contains(&list));
}

#[test]
fn a_device_that_missed_the_removal_records_it_on_its_next_round() {
    let mut server = Server::default();
    let (mut alice, mut alices, mut bob, mut bobs, list) = alices_home(&mut server, true);
    // Bob's tablet follows the list too, then is switched off.
    let mut tablet = device_of(2, 2);
    let mut tablets = SyncEngine::new(ORIGIN);
    settle_all(&mut server, &mut [(&mut tablets, &mut tablet)]);
    assert!(tablet.lists().contains(&list));
    // Alice removes Bob; only the tablet syncs afterwards.
    alice.remove_member(list, bob.user_id().unwrap()).unwrap();
    settle_all(
        &mut server,
        &mut [(&mut alices, &mut alice), (&mut tablets, &mut tablet)],
    );
    assert_eq!(recorded(&tablet, list), Some(None));
    assert!(!tablet.lists().contains(&list));
    // The phone catches up and agrees, writing nothing more.
    settle_all(&mut server, &mut [(&mut bobs, &mut bob)]);
    assert_eq!(recorded(&bob, list), Some(None));
    assert!(!bob.lists().contains(&list));
    assert!(bob.outbox().is_empty());
}

// ---- people I know (docs/adr/0036) ----

/// Anna added Ben to "Groceries" through his link, and he accepted.
fn connected(net: &mut Net) -> (Dev, Dev, ListId) {
    let (mut anna, mut ben, list, _) = invited(net);
    assert_eq!(discover(net, &mut ben), 1);
    ben.accept_invitation(list).unwrap();
    net.settle(&mut [&mut ben, &mut anna]);
    net.settle(&mut [&mut ben, &mut anna]);
    (anna, ben, list)
}

fn knows(d: &Dev, other: &Dev) -> bool {
    let them = other.user_id().unwrap();
    d.known_people()
        .iter()
        .any(|p| p.identity.user_id() == them)
}

#[test]
fn people_on_a_shared_list_know_each_other_both_ways() {
    let mut net = Net::default();
    let (anna, ben, _) = connected(&mut net);
    assert!(knows(&anna, &ben));
    assert!(knows(&ben, &anna));
    let annas = ben
        .known_people()
        .into_iter()
        .find(|p| Some(p.identity.user_id()) == anna.user_id())
        .unwrap();
    assert_eq!(annas.profile, Some(annas_profile()));
    // Nobody knows themselves.
    assert!(!knows(&anna, &anna));
}

#[test]
fn someone_i_know_invites_me_without_a_link_and_back() {
    let mut net = Net::default();
    let (mut anna, mut ben, _) = connected(&mut net);

    // Ben invites Anna to his own list: she never gave him a link.
    let trip = ben.create_list("Trip").unwrap();
    ben.invite_known(trip, anna.user_id().unwrap(), Role::Editor)
        .unwrap();
    net.settle(&mut [&mut ben]);
    assert_eq!(invites(&net.relay, trip).len(), 1);
    assert_eq!(discover(&net, &mut anna), 1);
    let shown = anna.invitations();
    assert_eq!(shown.len(), 1);
    assert_eq!(
        (shown[0].list, shown[0].link, shown[0].link_name.clone()),
        (trip, None, None)
    );
    assert_eq!(shown[0].inviter, ben.public_identity().unwrap());
    anna.accept_invitation(trip).unwrap();
    net.settle(&mut [&mut anna, &mut ben]);
    assert!(anna.lists().contains(&trip));

    // And Anna invites Ben to another list the same way.
    let party = anna.create_list("Party").unwrap();
    anna.invite_known(party, ben.user_id().unwrap(), Role::Editor)
        .unwrap();
    net.settle(&mut [&mut anna]);
    assert_eq!(discover(&net, &mut ben), 1);
    assert_eq!(ben.invitations()[0].list, party);
}

#[test]
fn inviting_someone_already_on_the_list_changes_nothing() {
    let mut net = Net::default();
    let (mut anna, ben, list) = connected(&mut net);
    let before = net.relay.log(list).len();
    anna.invite_known(list, ben.user_id().unwrap(), Role::Owner)
        .unwrap();
    net.settle(&mut [&mut anna]);
    assert_eq!(net.relay.log(list).len(), before);
    let role = anna
        .admin(list)
        .unwrap()
        .members()
        .find(|m| Some(m.user) == ben.user_id())
        .unwrap()
        .role;
    assert_eq!(role, Role::Editor);
}

#[test]
fn a_stranger_cannot_invite_me_without_a_tag() {
    let mut net = Net::default();
    let mut ben = device(2);
    ben.new_contact_link("Anna", today(), BASE).unwrap();
    net.settle(&mut [&mut ben]);

    // Mallory doesn't know Ben, so she can't add him as someone she knows.
    let mut mallory = device(9);
    let list = mallory.create_list("Free money").unwrap();
    assert!(matches!(
        mallory.invite_known(list, ben.user_id().unwrap(), Role::Editor),
        Err(CommandError::UnknownPerson)
    ));
    // With his public keys and a secret of her own, the invite goes out,
    // but its tag matches none of his links and he doesn't know her.
    let fake = crypto::ContactLink {
        identity: ben.public_identity().unwrap(),
        secret: ContactSecret::generate().unwrap(),
    };
    mallory.invite_member(list, &fake, Role::Editor).unwrap();
    net.settle(&mut [&mut mallory]);
    assert_eq!(invites(&net.relay, list).len(), 1);
    assert_eq!(discover(&net, &mut ben), 0);
    assert!(ben.invitations().is_empty());
}

#[test]
fn forgetting_someone_ignores_their_untagged_invitations_on_all_my_devices() {
    let mut net = Net::default();
    let (mut anna, mut ben, _) = connected(&mut net);
    let mut laptop = second_device(&mut net, &mut ben, 2);
    ben.forget_person(anna.user_id().unwrap()).unwrap();
    net.settle(&mut [&mut ben, &mut laptop]);
    assert!(!knows(&ben, &anna));
    assert!(!knows(&laptop, &anna));

    // Anna still knows Ben; her invitation without a tag is ignored.
    let trip = anna.create_list("Trip").unwrap();
    anna.invite_known(trip, ben.user_id().unwrap(), Role::Editor)
        .unwrap();
    net.settle(&mut [&mut anna]);
    assert_eq!(discover(&net, &mut ben), 0);
    assert_eq!(discover(&net, &mut laptop), 0);

    // Adding her by her contact link again takes it back.
    let (_, url) = anna.new_contact_link("Ben", today(), BASE).unwrap();
    net.settle(&mut [&mut anna]);
    let mine = ben.create_list("Mine").unwrap();
    ben.invite_member(mine, &contact(&url), Role::Editor)
        .unwrap();
    net.settle(&mut [&mut ben, &mut laptop]);
    assert!(knows(&ben, &anna));
    assert!(knows(&laptop, &anna));
}

#[test]
fn people_are_remembered_after_we_share_nothing_any_more() {
    let mut net = Net::default();
    let (mut anna, mut ben, list) = connected(&mut net);
    ben.remove_member(list, ben.user_id().unwrap()).unwrap();
    net.settle(&mut [&mut ben, &mut anna]);
    net.settle(&mut [&mut ben, &mut anna]);
    assert!(!is_member(&anna, list, ben.user_id().unwrap()));

    // A device paired now has only the personal list to go by.
    let laptop = second_device(&mut net, &mut ben, 2);
    let annas = laptop
        .known_people()
        .into_iter()
        .find(|p| Some(p.identity.user_id()) == anna.user_id())
        .expect("remembered");
    assert_eq!(annas.profile, Some(annas_profile()));

    // And she can still invite him without a link.
    let trip = anna.create_list("Trip").unwrap();
    anna.invite_known(trip, ben.user_id().unwrap(), Role::Editor)
        .unwrap();
    net.settle(&mut [&mut anna]);
    assert_eq!(discover(&net, &mut ben), 1);
}
