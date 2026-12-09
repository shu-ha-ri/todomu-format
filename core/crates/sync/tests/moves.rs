//! Replacing an identity (docs/adr/0025): a move swaps the new identity in
//! for the old one in every list, and the lost phone that keeps the old
//! one is shut out, with nobody acting by hand.

mod common;

use common::*;
use std::collections::{BTreeMap, BTreeSet};
use todomu_crypto::{self as crypto, Identity, Moved, RecoveryPin, RecoverySecret};
use todomu_model::{DeviceId, ListId, Role, UserId};
use todomu_protocol as protocol;
use todomu_sync::{LogEntry, MemoryRelay, Received, SyncEngine, SyncReport, SyncStep, Workspace};

const ORIGIN: &str = "https://sync.test";

/// The relay, as far as moves go: pins first-come, a move checked against
/// the pin and appended to every list the old identity holds the key of,
/// and the old identity refused from then on.
#[derive(Default)]
struct Server {
    relay: MemoryRelay,
    creators: BTreeMap<ListId, UserId>,
    pins: BTreeMap<UserId, [u8; 32]>,
    moved: BTreeSet<UserId>,
    statements: Vec<Vec<u8>>,
    /// Lists whose log the relay won't serve for now.
    withheld: BTreeSet<ListId>,
}

impl Server {
    fn refuse(code: protocol::ErrorCode) -> protocol::Response {
        protocol::Response::Error(protocol::ApiError::new(code))
    }

    fn answer(&mut self, user: UserId, http: &protocol::HttpRequest) -> protocol::Response {
        use protocol::{Request, Response};
        let req = Request::from_http(http.method, &http.path, &http.body).unwrap();
        if self.moved.contains(&user) && !matches!(req, Request::PostMoved { .. }) {
            return Self::refuse(protocol::ErrorCode::Moved);
        }
        match req {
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
                if entries.iter().any(|e| matches!(e, LogEntry::Moved(_))) {
                    return Self::refuse(protocol::ErrorCode::BadRequest);
                }
                self.creators.entry(list).or_insert(user);
                self.relay.append(list, &entries, NOW_MS);
                Response::Appended {
                    len: self.relay.len(list) as u64,
                }
            }
            Request::Fetch { list, .. } if self.withheld.contains(&list) => {
                Self::refuse(protocol::ErrorCode::NoAccess)
            }
            Request::Fetch { list, after, limit } => Response::Entries {
                entries: self
                    .relay
                    .fetch(list, after as usize, limit as usize)
                    .iter()
                    .map(Received::encode)
                    .collect(),
                len: self.relay.len(list) as u64,
            },
            Request::PutRecoveryPin { pin } => {
                let pin = RecoveryPin::from_bytes(&pin).unwrap();
                pin.verify().unwrap();
                assert_eq!(pin.user_id(), user);
                match self.pins.get(&user) {
                    Some(k) if *k != pin.recovery => Self::refuse(protocol::ErrorCode::Conflict),
                    _ => {
                        self.pins.insert(user, pin.recovery);
                        Response::Done
                    }
                }
            }
            Request::Moves => Response::Moves(
                self.statements
                    .iter()
                    .filter(|b| Moved::from_bytes(b).unwrap().new_id() == user)
                    .cloned()
                    .collect(),
            ),
            Request::PostMoved { statement } => {
                let m = Moved::from_bytes(&statement).unwrap();
                let old = m.old_id();
                let Some(pinned) = self.pins.get(&old) else {
                    return Self::refuse(protocol::ErrorCode::NotFound);
                };
                if m.verify(pinned).is_err() {
                    return Self::refuse(protocol::ErrorCode::ChallengeFailed);
                }
                if self.moved.contains(&old) {
                    // The same move again is fine; another one isn't.
                    return if self.statements.contains(&statement) {
                        Response::Done
                    } else {
                        Self::refuse(protocol::ErrorCode::Conflict)
                    };
                }
                self.moved.insert(old);
                self.pins.entry(m.new_id()).or_insert(m.new_recovery);
                self.statements.push(statement.clone());
                for (list, _) in self.relay.listing_for_user(old) {
                    self.relay
                        .append(list, &[LogEntry::Moved(statement.clone())], NOW_MS);
                }
                Response::Done
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }

    /// One round of `d`; `Err` with the report if it stopped on a problem.
    fn try_round(
        &mut self,
        engine: &mut SyncEngine,
        d: &mut Dev,
    ) -> Result<SyncReport, Box<SyncReport>> {
        let user = d.user_id().unwrap();
        let mut step = engine.start(d);
        loop {
            match step {
                SyncStep::Send(http) => {
                    let resp = self.answer(user, &http);
                    step = engine.on_response(d, resp.status(), &resp.encode());
                }
                SyncStep::Done(report) if report.error.is_some() => return Err(Box::new(report)),
                SyncStep::Done(report) => return Ok(report),
            }
        }
    }

    fn round(&mut self, engine: &mut SyncEngine, d: &mut Dev) -> SyncReport {
        self.try_round(engine, d).unwrap()
    }
}

/// A person with a recovery secret: their identity comes from it.
struct Person {
    secret: RecoverySecret,
}

impl Person {
    fn new(n: u8) -> Self {
        Self {
            secret: RecoverySecret::from_bytes([n; 32]),
        }
    }

    fn identity(&self) -> Identity {
        Identity::from_seed(self.secret.identity_seed())
    }

    fn device(&self, n: u8) -> (Dev, SyncEngine) {
        let id = self.identity();
        let tag = id.user_id().as_bytes()[0];
        let d = Workspace::new(
            DeviceId::from_random_bytes([tag, n, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            test_env(tag.wrapping_add(n)),
            id,
        );
        (d, SyncEngine::new(ORIGIN))
    }

    fn pin(&self) -> RecoveryPin {
        RecoveryPin::sign(&self.identity(), &self.secret)
    }
}

/// Syncs every device in turn until two passes in a row upload nothing.
fn settle(server: &mut Server, devices: &mut [(&mut SyncEngine, &mut Dev)]) {
    let mut quiet = 0;
    for _ in 0..30 {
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

fn titles_in(d: &Dev, list: ListId) -> Vec<String> {
    let mut t: Vec<String> = d
        .snapshot()
        .tasks
        .iter()
        .filter(|t| t.list_id == list)
        .map(|t| t.title.clone())
        .collect();
    t.sort();
    t
}

/// Who each key epoch of `list` went to, in log order.
fn epochs(server: &Server, list: ListId) -> Vec<Vec<UserId>> {
    server
        .relay
        .log(list)
        .iter()
        .filter_map(|r| match &r.entry {
            LogEntry::KeyEpoch { member_wraps, .. } => {
                Some(member_wraps.iter().map(|(u, _)| *u).collect())
            }
            _ => None,
        })
        .collect()
}

fn role_of(d: &Dev, list: ListId, user: UserId) -> Option<Role> {
    d.admin(list)?
        .members()
        .find(|m| m.user == user)
        .map(|m| m.role)
}

/// Alice's "Home" with Bob as an editor, and Bob's own "Garage". Bob has a
/// laptop and a phone (the one he'll lose), and has pinned his recovery
/// key.
struct World {
    server: Server,
    alice: (Dev, SyncEngine),
    bob: Person,
    laptop: (Dev, SyncEngine),
    phone: (Dev, SyncEngine),
    home: ListId,
    garage: ListId,
}

fn world() -> World {
    let mut server = Server::default();
    let (mut alice, mut alices) = Person::new(1).device(0);
    let bob = Person::new(2);
    let (mut laptop, mut laptops) = bob.device(0);
    let (mut phone, mut phones) = bob.device(1);
    let bob_id = bob.identity().user_id();

    let garage = laptop.create_list("Garage").unwrap();
    laptop.add_task(garage, None, "Oil change").unwrap();
    settle(&mut server, &mut [(&mut laptops, &mut laptop)]);

    let home = alice.create_list("Home").unwrap();
    alice.add_task(home, None, "Buy milk").unwrap();
    alice
        .add_member(home, *bob.identity().public(), Role::Editor)
        .unwrap();
    settle(&mut server, &mut [(&mut alices, &mut alice)]);
    laptop.join_list(home, alice.user_id().unwrap());
    laptop.set_recovery_pin(&bob.pin()).unwrap();
    settle(
        &mut server,
        &mut [
            (&mut alices, &mut alice),
            (&mut laptops, &mut laptop),
            (&mut phones, &mut phone),
        ],
    );
    // The pin is in every list Bob is in, and at the relay, from the
    // laptop alone; the phone has it through Bob's personal list.
    for list in [home, garage] {
        assert_eq!(
            alice_or(&alice, &laptop, list)
                .admin(list)
                .unwrap()
                .recovery_key(&bob_id),
            Some(bob.secret.recovery_key().public())
        );
    }
    assert_eq!(
        server.pins.get(&bob_id),
        Some(&bob.secret.recovery_key().public())
    );
    assert_eq!(phone.my_recovery_pin(), Some(bob.pin().to_bytes()));
    assert_eq!(titles_in(&phone, home), ["Buy milk"]);
    World {
        server,
        alice: (alice, alices),
        bob,
        laptop: (laptop, laptops),
        phone: (phone, phones),
        home,
        garage,
    }
}

fn alice_or<'a>(alice: &'a Dev, other: &'a Dev, list: ListId) -> &'a Dev {
    if alice.lists().contains(&list) {
        alice
    } else {
        other
    }
}

#[test]
fn a_move_swaps_me_in_everywhere_and_shuts_the_lost_phone_out() {
    let World {
        mut server,
        alice: (mut alice, mut alices),
        bob,
        laptop: (mut laptop, mut laptops),
        phone: (mut phone, mut phones),
        home,
        garage,
    } = world();
    let old = bob.identity().user_id();

    // The laptop moves Bob to a new identity, from a new secret.
    let new_secret = RecoverySecret::from_bytes([22; 32]);
    let new = Identity::from_seed(new_secret.identity_seed());
    let statement = Moved::sign(bob.identity().public(), &bob.secret, &new, &new_secret);
    laptop.prepare_move(new.public()).unwrap();
    laptops.queue_move(statement.to_bytes());
    let mut moved = false;
    for _ in 0..10 {
        let r = server.round(&mut laptops, &mut laptop);
        moved |= r.moved;
        if moved {
            break;
        }
    }
    assert!(moved, "the move never went out");
    // Bob's own list had the new identity added (and given every key)
    // before the move.
    assert!(server.moved.contains(&old));

    // Alice's app swaps Bob in, as an editor, and cuts the old identity
    // off with a new key, without Alice doing anything.
    settle(&mut server, &mut [(&mut alices, &mut alice)]);
    assert_eq!(role_of(&alice, home, new.user_id()), Some(Role::Editor));
    assert_eq!(role_of(&alice, home, old), None);
    let last = epochs(&server, home).pop().unwrap();
    assert!(last.contains(&new.user_id()) && !last.contains(&old));

    // Bob's new phone, from the new phrase: his lists, his personal list.
    let (mut fresh, mut freshs) = (
        Workspace::new(
            DeviceId::from_random_bytes([77; 16]),
            test_env(77),
            Identity::from_seed(new_secret.identity_seed()),
        ),
        SyncEngine::new(ORIGIN),
    );
    settle(
        &mut server,
        &mut [(&mut alices, &mut alice), (&mut freshs, &mut fresh)],
    );
    assert_eq!(titles_in(&fresh, home), ["Buy milk"]);
    assert_eq!(titles_in(&fresh, garage), ["Oil change"]);
    assert_eq!(role_of(&fresh, garage, new.user_id()), Some(Role::Owner));
    // Garage's key changed too: the new identity's device rotated it.
    let last = epochs(&server, garage).pop().unwrap();
    assert!(last.contains(&new.user_id()) && !last.contains(&old));
    // It edits as before.
    fresh.add_task(home, None, "Call the plumber").unwrap();
    settle(
        &mut server,
        &mut [(&mut alices, &mut alice), (&mut freshs, &mut fresh)],
    );
    assert_eq!(titles_in(&alice, home), ["Buy milk", "Call the plumber"]);

    // The lost phone: refused by the relay, and no key it could use.
    let r = server.try_round(&mut phones, &mut phone).unwrap_err();
    assert_eq!(
        r.error,
        Some(todomu_sync::SyncError::Server(protocol::ApiError::new(
            protocol::ErrorCode::Moved
        )))
    );
    for list in [home, garage] {
        let current = epochs(&server, list).len() - 1;
        assert!(!epochs(&server, list)[current].contains(&old));
    }
}

#[test]
fn a_move_not_signed_by_the_pinned_recovery_key_changes_nothing() {
    let World {
        mut server,
        alice: (mut alice, mut alices),
        bob,
        home,
        ..
    } = world();
    let old = bob.identity().user_id();
    // A thief with the phone's seed, but not the recovery secret, signs
    // with a recovery key of their own.
    let theirs = RecoverySecret::from_bytes([66; 32]);
    let thief = Identity::from_seed(theirs.identity_seed());
    let forged = Moved::sign(bob.identity().public(), &theirs, &thief, &theirs);
    // The relay refuses it…
    let req = protocol::Request::PostMoved {
        statement: forged.to_bytes(),
    }
    .to_http();
    assert!(matches!(
        server.answer(thief.user_id(), &req),
        protocol::Response::Error(_)
    ));
    // …and a relay that appended it anyway changes nothing on devices.
    server
        .relay
        .append(home, &[LogEntry::Moved(forged.to_bytes())], NOW_MS);
    settle(&mut server, &mut [(&mut alices, &mut alice)]);
    assert_eq!(role_of(&alice, home, old), Some(Role::Editor));
    assert_eq!(role_of(&alice, home, thief.user_id()), None);
}

#[test]
fn a_pin_is_first_come_in_each_list() {
    let World {
        mut server,
        alice: (mut alice, mut alices),
        bob,
        phone: (mut phone, mut phones),
        home,
        ..
    } = world();
    let old = bob.identity().user_id();
    // The thief's phone pins another recovery key after Bob's: ignored.
    let theirs = RecoverySecret::from_bytes([66; 32]);
    let their_pin = RecoveryPin::sign(&bob.identity(), &theirs);
    phone.set_recovery_pin(&their_pin).unwrap();
    // set_recovery_pin keeps the first pin: nothing new to write.
    assert!(phone.outbox().is_empty());
    settle(
        &mut server,
        &mut [(&mut alices, &mut alice), (&mut phones, &mut phone)],
    );
    assert_eq!(
        alice.admin(home).unwrap().recovery_key(&old),
        Some(bob.secret.recovery_key().public())
    );
}

#[test]
fn the_first_move_counts() {
    let World {
        mut server,
        alice: (mut alice, mut alices),
        bob,
        home,
        ..
    } = world();
    let old = bob.identity().user_id();
    let first_secret = RecoverySecret::from_bytes([31; 32]);
    let first = Identity::from_seed(first_secret.identity_seed());
    let second_secret = RecoverySecret::from_bytes([32; 32]);
    let second = Identity::from_seed(second_secret.identity_seed());
    let a = Moved::sign(bob.identity().public(), &bob.secret, &first, &first_secret);
    let b = Moved::sign(
        bob.identity().public(),
        &bob.secret,
        &second,
        &second_secret,
    );
    // Both reach the log (a relay that let the second through).
    server.relay.append(
        home,
        &[LogEntry::Moved(a.to_bytes()), LogEntry::Moved(b.to_bytes())],
        NOW_MS,
    );
    settle(&mut server, &mut [(&mut alices, &mut alice)]);
    assert_eq!(role_of(&alice, home, first.user_id()), Some(Role::Editor));
    assert_eq!(role_of(&alice, home, second.user_id()), None);
    assert_eq!(role_of(&alice, home, old), None);
    let _ = crypto::RECOVERY_WORDS;
}

#[test]
fn a_lost_answer_to_my_move_still_ends_in_the_move() {
    let World {
        mut server,
        bob,
        laptop: (mut laptop, mut laptops),
        ..
    } = world();
    let new_secret = RecoverySecret::from_bytes([23; 32]);
    let new = Identity::from_seed(new_secret.identity_seed());
    let statement = Moved::sign(bob.identity().public(), &bob.secret, &new, &new_secret);
    laptop.prepare_move(new.public()).unwrap();
    laptops.queue_move(statement.to_bytes());
    // Rounds until the move goes out; the relay takes it, but its answer
    // never arrives.
    let user = laptop.user_id().unwrap();
    let mut posted = false;
    for _ in 0..10 {
        let mut step = laptops.start(&mut laptop);
        while let SyncStep::Send(http) = step {
            let resp = server.answer(user, &http);
            step = if http.path.ends_with("/moved") && http.method == protocol::Method::Post {
                posted = true;
                laptops.on_network_error(&mut laptop)
            } else {
                laptops.on_response(&mut laptop, resp.status(), &resp.encode())
            };
        }
        if posted {
            break;
        }
    }
    assert!(posted && server.moved.contains(&bob.identity().user_id()));
    // The next round: refused as moved, it sends the same move again and
    // learns it went through.
    let r = server.round(&mut laptops, &mut laptop);
    assert!(r.moved);
    assert_eq!(r.move_refused, None);
}

#[test]
fn a_move_that_lost_to_another_ends_shut_out() {
    let World {
        mut server,
        bob,
        laptop: (mut laptop, mut laptops),
        ..
    } = world();
    // Someone with the phrase moved Bob first.
    let theirs = RecoverySecret::from_bytes([24; 32]);
    let first = Moved::sign(
        bob.identity().public(),
        &bob.secret,
        &Identity::from_seed(theirs.identity_seed()),
        &theirs,
    );
    let req = protocol::Request::PostMoved {
        statement: first.to_bytes(),
    }
    .to_http();
    assert_eq!(
        server.answer(bob.identity().user_id(), &req),
        protocol::Response::Done
    );
    // The laptop's own move: refused, and the laptop is shut out.
    let mine_secret = RecoverySecret::from_bytes([25; 32]);
    let mine = Identity::from_seed(mine_secret.identity_seed());
    laptops.queue_move(
        Moved::sign(bob.identity().public(), &bob.secret, &mine, &mine_secret).to_bytes(),
    );
    let r = server.try_round(&mut laptops, &mut laptop).unwrap_err();
    assert!(!r.moved);
    assert_eq!(r.move_refused, Some(protocol::ErrorCode::Conflict));
    assert!(!laptops.move_pending());
}

#[test]
fn a_move_after_being_removed_leaves_the_new_identity_removed() {
    let World {
        mut server,
        alice: (mut alice, mut alices),
        bob,
        home,
        ..
    } = world();
    let old = bob.identity().user_id();
    // Alice removes Bob from Home after he pinned his recovery key there.
    alice.remove_member(home, old).unwrap();
    settle(&mut server, &mut [(&mut alices, &mut alice)]);
    let admin = alice.admin(home).unwrap();
    assert!(admin.is_removed(&old));
    assert!(admin.removed_by_another(&old).is_some());

    // Then Bob moves, and the move reaches Home's log anyway (the relay
    // goes by who held a key of it, not by who is a member).
    let new_secret = RecoverySecret::from_bytes([22; 32]);
    let new = Identity::from_seed(new_secret.identity_seed()).user_id();
    let statement = Moved::sign(
        bob.identity().public(),
        &bob.secret,
        &Identity::from_seed(new_secret.identity_seed()),
        &new_secret,
    );
    server
        .relay
        .append(home, &[LogEntry::Moved(statement.to_bytes())], NOW_MS);
    settle(&mut server, &mut [(&mut alices, &mut alice)]);

    // Bob is still out, under either identity, and his new identity is
    // the one Alice removed (#78), not a stranger to the list.
    let admin = alice.admin(home).unwrap();
    assert!(admin.has_moved(&old));
    assert_eq!(role_of(&alice, home, old), None);
    assert_eq!(role_of(&alice, home, new), None);
    assert!(admin.is_removed(&new));
    assert!(admin.removed_by_another(&new).is_some());
}

/// A move from a device that couldn't read one of my lists in that round
/// waits for it: there it can't tell whether I'm the only owner, and if I
/// am, the new identity must hold the keys before the old one goes. The
/// simulator (seed 281) had a new device of mine read a list again from
/// the start in the round its move went out; the move left the list with
/// no owner holding a key, and the lost phone kept the current one.
#[test]
fn a_move_waits_for_a_list_of_mine_this_device_couldnt_read() {
    let World {
        mut server,
        bob,
        phone: (mut phone, mut phones),
        garage,
        ..
    } = world();
    let old = bob.identity().user_id();
    let (mut tablet, mut tablets) = bob.device(2);
    tablet.set_recovery_pin(&bob.pin()).unwrap();

    let new_secret = RecoverySecret::from_bytes([23; 32]);
    let new = Identity::from_seed(new_secret.identity_seed());
    let statement = Moved::sign(bob.identity().public(), &bob.secret, &new, &new_secret);
    tablet.prepare_move(new.public()).unwrap();
    tablets.queue_move(statement.to_bytes());
    server.withheld.insert(garage);
    for _ in 0..3 {
        let r = server.round(&mut tablets, &mut tablet);
        assert!(!r.moved, "the move went out with Garage unread");
    }
    assert!(!server.moved.contains(&old));

    server.withheld.clear();
    let mut moved = false;
    for _ in 0..10 {
        moved |= server.round(&mut tablets, &mut tablet).moved;
        if moved {
            break;
        }
    }
    assert!(moved, "the move never went out");

    // The new identity held Garage's keys, so its devices cut the old one
    // off there.
    let (mut fresh, mut freshs) = (
        Workspace::new(
            DeviceId::from_random_bytes([78; 16]),
            test_env(78),
            Identity::from_seed(new_secret.identity_seed()),
        ),
        SyncEngine::new(ORIGIN),
    );
    settle(&mut server, &mut [(&mut freshs, &mut fresh)]);
    assert_eq!(titles_in(&fresh, garage), ["Oil change"]);
    let last = epochs(&server, garage).pop().unwrap();
    assert!(last.contains(&new.user_id()) && !last.contains(&old));
    assert!(server.try_round(&mut phones, &mut phone).is_err());
}
