//! A relay that loses what it acknowledged (#60): a device notices once it
//! has read the whole log, and takes up again what is missing. And one
//! that rolls a log back, forks it or withholds part of it (#59,
//! docs/adr/0028): devices notice, say so, and heal.

mod common;

use common::*;
use std::collections::BTreeMap;
use todomu_model::*;
use todomu_protocol as protocol;
use todomu_sync::*;

/// Alice creates "Home" with one task and adds Bob as an editor.
fn household(net: &mut Net) -> (Dev, Dev, ListId) {
    let mut alice = device(1);
    let mut bob = device(2);
    let list = alice.create_list("Home").unwrap();
    alice.add_task(list, None, "Buy milk").unwrap();
    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Editor)
        .unwrap();
    net.sync(&mut alice);
    bob.join_list(list, alice.user_id().unwrap());
    net.settle(&mut [&mut alice, &mut bob]);
    (alice, bob, list)
}

/// The relay answers "appended" to everything `d` uploads, and stores none
/// of it.
fn acknowledged_and_dropped(d: &mut Dev) {
    let n = d.outbox().len();
    d.acknowledge(n);
}

fn rotations_waiting(d: &Dev, list: ListId) -> usize {
    d.outbox()
        .iter()
        .filter(|o| o.list == list && matches!(o.entry, LogEntry::KeyEpoch { .. }))
        .count()
}

#[test]
fn an_owner_takes_key_upkeep_up_again_after_its_rotation_is_lost() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    alice.remove_member(list, bob.user_id().unwrap()).unwrap();
    // The removal reaches the log; reading it back, Alice's device rotates.
    net.sync(&mut alice);
    assert_eq!(rotations_waiting(&alice, list), 1);
    acknowledged_and_dropped(&mut alice);
    // Restarted in between: what is in flight is saved, and so is the way
    // out.
    let mut alice = restart(&alice, 1, 9);
    net.sync(&mut alice);
    assert_eq!(
        rotations_waiting(&alice, list),
        1,
        "the whole log is read and the rotation isn't in it: key upkeep works it out again"
    );
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(alice.key_epochs(list), vec![0, 1], "the key rotated");
    assert_eq!(bob.key_epochs(list), vec![0], "Bob has no current key");
    let rotations = net
        .relay
        .log(list)
        .iter()
        .filter(|r| matches!(r.entry, LogEntry::KeyEpoch { .. }))
        .count();
    assert_eq!(rotations, 2, "the genesis and one rotation");
}

#[test]
fn a_lost_rotation_that_turns_up_late_loses_to_the_new_one() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    alice.remove_member(list, bob.user_id().unwrap()).unwrap();
    net.sync(&mut alice);
    // The relay held the rotation back rather than losing it...
    let held: Vec<LogEntry> = alice.outbox().iter().map(|o| o.entry.clone()).collect();
    acknowledged_and_dropped(&mut alice);
    net.sync(&mut alice);
    net.settle(&mut [&mut alice]);
    // ...and appends it after all, once the new one is in.
    net.relay.append(list, &held, NOW_MS);
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(alice.key_epochs(list), vec![0, 1]);
    assert!(
        alice
            .rejections(list)
            .iter()
            .any(|r| matches!(r.reason, RejectReason::EpochOutOfOrder { .. })),
        "the late one is refused: epoch 1 is taken"
    );
    assert_eq!(bob.key_epochs(list), vec![0]);
    alice.add_task(list, None, "After Bob left").unwrap();
    net.settle(&mut [&mut alice, &mut bob]);
    assert!(!titles(&bob).contains(&"After Bob left".to_string()));
}

#[test]
fn a_lost_grant_is_given_again() {
    let mut net = Net::default();
    let mut alice = device(1);
    let mut bob = device(2);
    let list = alice.create_list("Home").unwrap();
    alice.add_task(list, None, "Buy milk").unwrap();
    net.sync(&mut alice);
    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Editor)
        .unwrap();
    // The addition reaches the log; reading it back, Alice grants Bob the
    // keys, and the relay loses the grant.
    net.sync(&mut alice);
    assert!(
        alice
            .outbox()
            .iter()
            .any(|o| matches!(o.entry, LogEntry::KeyGrant { .. }))
    );
    acknowledged_and_dropped(&mut alice);
    bob.join_list(list, alice.user_id().unwrap());
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(bob.key_epochs(list), vec![0]);
    assert_eq!(titles(&bob), vec!["Buy milk"]);
}

#[test]
fn lost_ops_go_up_again() {
    let mut net = Net::default();
    let (mut alice, mut bob, list) = household(&mut net);
    alice.add_task(list, None, "Lost once").unwrap();
    acknowledged_and_dropped(&mut alice);
    assert_eq!(alice.pending_ops(list).len(), 1);
    net.sync(&mut alice);
    assert_eq!(alice.outbox().len(), 1, "queued again");
    net.settle(&mut [&mut alice, &mut bob]);
    assert!(titles(&bob).contains(&"Lost once".to_string()));
    assert!(alice.pending_ops(list).is_empty());
}

#[test]
fn a_lost_list_is_created_again() {
    let mut net = Net::default();
    let mut alice = device(1);
    let list = alice.create_list("Home").unwrap();
    alice.add_task(list, None, "Buy milk").unwrap();
    // The genesis, the list's creation and the task, all lost.
    acknowledged_and_dropped(&mut alice);
    net.sync(&mut alice);
    assert!(
        matches!(alice.outbox()[0].entry, LogEntry::KeyEpoch { .. }),
        "the genesis goes up again, first"
    );
    net.settle(&mut [&mut alice]);
    let mut bob = device(2);
    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Editor)
        .unwrap();
    bob.join_list(list, alice.user_id().unwrap());
    net.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(titles(&bob), vec!["Buy milk"]);
    assert!(bob.rejections(list).is_empty());
}

// ---- a relay that rolls back, forks or withholds a log (#59, ADR 0028) ----

const ORIGIN: &str = "https://sync.example.org";
const DAY_MS: u64 = HEAD_EVERY_MS;

/// A relay's HTTP side that can lie: each list's log as stored bytes, and
/// for some people another view of a list.
#[derive(Default)]
struct Server {
    logs: BTreeMap<ListId, Vec<Vec<u8>>>,
    /// `(person, list)`: the log they are shown instead, and their uploads
    /// go there too (a fork).
    branches: BTreeMap<(UserId, ListId), Vec<Vec<u8>>>,
    /// Lists whose next fetch answers with junk.
    junk: Vec<ListId>,
}

impl Server {
    fn log_for(&self, user: UserId, list: ListId) -> &[Vec<u8>] {
        self.branches
            .get(&(user, list))
            .or_else(|| self.logs.get(&list))
            .map_or(&[], Vec::as_slice)
    }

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
                expires_in_ms: u64::MAX / 4,
                list: None,
            },
            Request::Lists => Response::Lists(Vec::new()),
            Request::Moves => Response::Moves(Vec::new()),
            Request::Append { list, entries, .. } => {
                let stamped = entries.iter().map(|e| Received::stamp(NOW_MS, e));
                let log = match self.branches.get_mut(&(user, list)) {
                    Some(branch) => branch,
                    None => self.logs.entry(list).or_default(),
                };
                log.extend(stamped);
                Response::Appended {
                    len: log.len() as u64,
                }
            }
            Request::Fetch { list, after, limit } => {
                if let Some(i) = self.junk.iter().position(|l| *l == list) {
                    self.junk.remove(i);
                    return Response::Entries {
                        entries: vec![vec![1, 0, 0, 0, 0, 0xEE, 0xEE]],
                        len: after + 1,
                    };
                }
                let log = self.log_for(user, list);
                let from = usize::try_from(after).unwrap().min(log.len());
                let to = from.saturating_add(limit as usize).min(log.len());
                Response::Entries {
                    entries: log[from..to].to_vec(),
                    len: log.len() as u64,
                }
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }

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

    /// Rounds until nobody has anything to upload, twice. The problems
    /// reported, by device.
    fn settle(&mut self, devs: &mut [(&mut SyncEngine, &mut Dev)]) -> Vec<(usize, ListProblem)> {
        let mut problems = Vec::new();
        let mut quiet = 0;
        for _ in 0..20 {
            for (i, (e, d)) in devs.iter_mut().enumerate() {
                let r = self.round(e, d);
                problems.extend(r.list_problems.into_iter().map(|(_, p)| (i, p)));
            }
            quiet = if devs.iter().all(|(_, d)| d.outbox().is_empty()) {
                quiet + 1
            } else {
                0
            };
            if quiet == 2 {
                return problems;
            }
        }
        panic!("never went quiet");
    }
}

/// Alice and Bob share "Home" through `server`.
fn shared(server: &mut Server) -> (Dev, SyncEngine, Dev, SyncEngine, ListId) {
    let (mut alice, mut bob) = (device(1), device(2));
    let (mut a, mut b) = (SyncEngine::new(ORIGIN), SyncEngine::new(ORIGIN));
    let list = alice.create_list("Home").unwrap();
    alice.add_task(list, None, "Milk").unwrap();
    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Editor)
        .unwrap();
    server.round(&mut a, &mut alice);
    bob.join_list(list, alice.user_id().unwrap());
    let problems = server.settle(&mut [(&mut a, &mut alice), (&mut b, &mut bob)]);
    assert!(problems.is_empty(), "an honest relay: {problems:?}");
    (alice, a, bob, b, list)
}

#[test]
fn devices_agree_on_the_chain_and_keep_it_over_a_restart() {
    let mut server = Server::default();
    let (alice, _, bob, _, list) = shared(&mut server);
    let head = alice.log_head(list).unwrap();
    assert_eq!(head.len, server.logs[&list].len() as u64);
    assert_eq!(bob.log_head(list), Some(head));
    // Over the bytes as served.
    let chain = server.logs[&list]
        .iter()
        .fold(LogHead::start(&list), |h, e| h.next(e));
    assert_eq!(chain, head);
    let alice = restart(&alice, 1, 7);
    assert_eq!(alice.log_head(list), Some(head));
    assert_eq!(
        alice.log_head_at(list, 1),
        Some(LogHead::start(&list).next(&server.logs[&list][0]))
    );
}

#[test]
fn a_rollback_is_reported_and_what_it_lost_goes_up_again() {
    let mut server = Server::default();
    let (mut alice, mut a, mut bob, mut b, list) = shared(&mut server);
    let other = alice.create_list("Other").unwrap();
    server.round(&mut a, &mut alice);
    let kept = server.logs[&list].len();
    alice.add_task(list, None, "Eggs").unwrap();
    alice.add_task(list, None, "Bread").unwrap();
    server.round(&mut a, &mut alice);
    let had = alice.cursor(list) as u64;
    // Restored from last night's backup: Alice's two tasks are gone.
    server.logs.get_mut(&list).unwrap().truncate(kept);
    alice.add_task(other, None, "Elsewhere").unwrap();
    let report = server.round(&mut a, &mut alice);
    assert!(
        report.list_problems.iter().any(|(l, p)| *l == list
            && *p
                == ListProblem::RolledBack {
                    had,
                    len: kept as u64
                }),
        "{:?}",
        report.list_problems
    );
    assert!(report.list_problems.iter().all(|(l, _)| *l == list));
    assert!(
        alice.pending_ops(other).is_empty(),
        "the other list synced on"
    );
    server.settle(&mut [(&mut a, &mut alice), (&mut b, &mut bob)]);
    assert_eq!(titles(&bob), vec!["Bread", "Eggs", "Milk"]);
    assert_eq!(alice.log_head(list), bob.log_head(list));
    assert!(alice.pending_ops(list).is_empty());
}

#[test]
fn a_relay_that_cuts_one_device_short_makes_it_rewind_without_duplicates() {
    let mut server = Server::default();
    let (mut alice, mut a, mut bob, mut b, list) = shared(&mut server);
    alice.add_task(list, None, "Eggs").unwrap();
    server.round(&mut a, &mut alice);
    let mut short = server.logs[&list].clone();
    short.pop();
    // Alice alone is shown the log without its end, for one round.
    server
        .branches
        .insert((alice.user_id().unwrap(), list), short);
    let report = server.round(&mut a, &mut alice);
    assert!(
        matches!(
            report.list_problems[..],
            [(l, ListProblem::RolledBack { .. })] if l == list
        ),
        "{:?}",
        report.list_problems
    );
    server.branches.clear();
    server.settle(&mut [(&mut a, &mut alice), (&mut b, &mut bob)]);
    assert_eq!(titles(&alice), vec!["Eggs", "Milk"]);
    assert_eq!(titles(&bob), vec!["Eggs", "Milk"]);
    assert_eq!(alice.log_head(list), bob.log_head(list));
}

#[test]
fn a_fork_is_caught_on_both_sides_and_heals() {
    let mut server = Server::default();
    let (mut alice, mut a, mut bob, mut b, list) = shared(&mut server);
    // From here the relay shows Bob a branch of his own.
    let base = server.logs[&list].clone();
    server.branches.insert((bob.user_id().unwrap(), list), base);
    alice.add_task(list, None, "Alice's side").unwrap();
    bob.add_task(list, None, "Bob's side").unwrap();
    let problems = server.settle(&mut [(&mut a, &mut alice), (&mut b, &mut bob)]);
    assert!(problems.is_empty(), "each side looks sound: {problems:?}");
    assert!(!titles(&alice).contains(&"Bob's side".to_string()));

    // The relay ends the fork: Bob is shown the real log again. A day on,
    // head ops carry everyone's heads across.
    server.branches.clear();
    alice.env_mut().now_ms += DAY_MS + 1;
    bob.env_mut().now_ms += DAY_MS + 1;
    let problems = server.settle(&mut [(&mut a, &mut alice), (&mut b, &mut bob)]);
    let seen_by = |i: usize| problems.iter().any(|(who, _)| *who == i);
    assert!(seen_by(0), "Alice saw the fork: {problems:?}");
    assert!(seen_by(1), "Bob saw the fork: {problems:?}");
    assert_eq!(titles(&alice), titles(&bob));
    assert!(titles(&alice).contains(&"Bob's side".to_string()));
    assert!(titles(&bob).contains(&"Alice's side".to_string()));
    assert_eq!(alice.log_head(list), bob.log_head(list));
    assert!(bob.pending_ops(list).is_empty());
}

/// The side shown a branch never saw the rotation on the real log, so what
/// it sends after the fork is sealed under the old key and refused as
/// stale. The head it carries is still evidence: the simulator (seed 991)
/// had every op and the head op of the device shown a branch refused that
/// way, and the others never noticed the fork.
#[test]
fn a_head_in_an_op_refused_for_a_stale_key_still_shows_a_fork() {
    let mut server = Server::default();
    let (mut alice, mut a, mut bob, mut b, list) = shared(&mut server);
    let carol = device(3);
    alice
        .add_member(list, carol.public_identity().unwrap(), Role::Editor)
        .unwrap();
    server.settle(&mut [(&mut a, &mut alice), (&mut b, &mut bob)]);

    // Bob is shown a branch. His first edit lands there and he reads it
    // back, so his second one carries a head only the branch has.
    let base = server.logs[&list].len();
    let branch = server.logs[&list].clone();
    server
        .branches
        .insert((bob.user_id().unwrap(), list), branch);
    bob.add_task(list, None, "Bob's first").unwrap();
    server.round(&mut b, &mut bob);
    bob.add_task(list, None, "Bob's second").unwrap();
    server.round(&mut b, &mut bob);
    let second = server.branches[&(bob.user_id().unwrap(), list)][base + 1].clone();

    // Meanwhile Alice removes Carol, and the key rotates on the real log.
    alice.remove_member(list, carol.user_id().unwrap()).unwrap();
    for _ in 0..3 {
        server.round(&mut a, &mut alice);
    }
    assert!(alice.key_epochs(list).len() > 1, "the key rotated");

    // Bob's second edit reaches the real log, under the key from before.
    let at = server.logs[&list].len();
    server.logs.get_mut(&list).unwrap().push(second);
    let report = server.round(&mut a, &mut alice);
    assert!(
        alice
            .rejections(list)
            .iter()
            .any(|r| r.position == at && matches!(r.reason, RejectReason::StaleEpoch { .. })),
        "refused for its stale key: {:?}",
        alice.rejections(list)
    );
    assert!(
        report.list_problems.iter().any(|(l, p)| *l == list
            && *p
                == ListProblem::Forked {
                    position: at as u64,
                    len: base as u64 + 1
                }),
        "its head says Bob read another log: {:?}",
        report.list_problems
    );
}

/// The device shown a branch can find the fork itself, comparing its log
/// with the relay's because something it uploaded there never showed up.
/// The first entry that differs is a fork, and it says so: the simulator
/// (seed 164) had it rewind and heal without a word, and no head of the
/// others' ever crossed (they had read nothing past where the logs part).
#[test]
fn a_device_that_finds_its_log_differs_while_comparing_reports_the_fork() {
    let mut server = Server::default();
    let (mut alice, mut a, mut bob, mut b, list) = shared(&mut server);
    let me = bob.user_id().unwrap();
    let base = server.logs[&list].len();
    server
        .branches
        .insert((me, list), server.logs[&list].clone());
    bob.add_task(list, None, "Bob's first").unwrap();
    let report = server.round(&mut b, &mut bob);
    assert!(report.list_problems.is_empty());
    // His second edit reaches the branch, and the answer is lost with the
    // connection: he hasn't read it back when the fork ends.
    bob.add_task(list, None, "Bob's second").unwrap();
    let sent: Vec<Vec<u8>> = bob.outbox().iter().map(|o| o.entry.encode()).collect();
    server
        .branches
        .get_mut(&(me, list))
        .unwrap()
        .extend(sent.iter().map(|e| Received::stamp(NOW_MS, e)));
    bob.acknowledge(sent.len());
    // Alice writes on the real log, having read only what came before.
    alice.add_task(list, None, "Alice's side").unwrap();
    server.round(&mut a, &mut alice);

    server.branches.clear();
    let report = server.round(&mut b, &mut bob);
    assert!(
        report.list_problems.iter().any(|(l, p)| *l == list
            && matches!(p, ListProblem::Forked { position, .. } if *position == base as u64)),
        "Bob's log differs from the relay's at {base}: {:?}",
        report.list_problems
    );
    server.settle(&mut [(&mut a, &mut alice), (&mut b, &mut bob)]);
    assert_eq!(alice.log_head(list), bob.log_head(list));
    assert_eq!(titles(&alice), titles(&bob));
    assert!(titles(&alice).contains(&"Bob's second".to_string()));
}

/// In the branch he was shown, Bob (an owner, not yet a key owner)
/// removed Alice, so to his device her ops on the real log are a stranger's
/// and refused. What she had read is still evidence: the simulator (seed
/// 1803) had such a device read the real log on top of its branch for good,
/// sure it was the only owner, as no head it could open ever disagreed.
#[test]
fn a_head_in_an_op_of_someone_no_longer_a_member_still_shows_a_fork() {
    let mut net = Net::default();
    let mut alice = device(1);
    let mut bob = device(2);
    let list = alice.create_list("Home").unwrap();
    alice.add_task(list, None, "Milk").unwrap();
    net.sync(&mut alice);
    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Owner)
        .unwrap();
    // The addition goes up. Reading it back, Alice's device does its key
    // upkeep, and last says who the key owners are now: all but that goes
    // up.
    net.sync(&mut alice);
    let mut upkeep = alice.outbox().to_vec();
    assert!(matches!(
        upkeep.pop().map(|o| o.entry),
        Some(LogEntry::Owners(_))
    ));
    for o in &upkeep {
        net.relay
            .append(o.list, std::slice::from_ref(&o.entry), NOW_MS);
    }
    alice.acknowledge(upkeep.len());
    bob.join_list(list, alice.user_id().unwrap());
    net.sync(&mut bob);
    assert!(
        !bob.key_owners(list)
            .unwrap()
            .contains(&bob.user_id().unwrap())
    );

    // Bob is shown a branch, and removes Alice there.
    let mut branch = Net {
        relay: net.relay.clone(),
    };
    let base = net.relay.len(list);
    bob.remove_member(list, alice.user_id().unwrap()).unwrap();
    branch.sync(&mut bob);
    assert!(
        !bob.admin(list)
            .unwrap()
            .members()
            .any(|m| Some(m.user) == alice.user_id())
    );
    assert!(bob.take_list_problems().is_empty());

    // Alice goes on on the real log, past where the two parted and past
    // where Bob has read.
    net.sync(&mut alice);
    for title in ["Eggs", "Bread", "Tea"] {
        alice.add_task(list, None, title).unwrap();
        net.sync(&mut alice);
    }
    assert!(net.relay.len(list) > bob.cursor(list));

    // The relay shows Bob the real log again, after what he read.
    net.sync(&mut bob);
    let problems = bob.take_list_problems();
    assert!(
        problems.iter().any(|(l, p)| *l == list
            && matches!(p, ListProblem::Forked { len, .. } if *len > base as u64)),
        "Alice's heads, past where the two parted, disagree with Bob's chain: {problems:?}"
    );
}

/// A list's creator whose device hasn't read the list's log yet doesn't
/// know it is a key owner; it learns that from the log, and gives out the
/// keys in the round it reads it. So a fork shown to that device is a fork
/// on a key owner's device (docs/adr/0028, "Limits"): its grants go to the
/// branch, and the members it added never get a key on the real log. The
/// simulator (seed 329) asked the device, not the relay, whether it was a
/// key owner before showing it a branch.
#[test]
fn a_creator_learns_from_its_log_that_it_owns_the_keys_and_grants_in_that_round() {
    let mut server = Server::default();
    let mut alice = device(1);
    let bob = device(2);
    let mut a = SyncEngine::new(ORIGIN);
    let list = alice.create_list("Home").unwrap();
    alice
        .add_member(list, bob.public_identity().unwrap(), Role::Editor)
        .unwrap();
    // Her upload reaches the relay, and the round ends before she reads
    // anything back.
    let up: Vec<Vec<u8>> = alice
        .outbox()
        .iter()
        .filter(|o| o.list == list)
        .map(|o| Received::stamp(NOW_MS, &o.entry.encode()))
        .collect();
    let n = up.len();
    server.logs.insert(list, up);
    alice.acknowledge_list(list, n);
    let me = alice.user_id().unwrap();
    assert!(
        !alice.key_owners(list).unwrap().contains(&me),
        "she can't know yet: no device knows before it reads the log"
    );

    // The relay shows her a branch of the log as it is now.
    let base = server.logs[&list].clone();
    server.branches.insert((me, list), base);
    server.round(&mut a, &mut alice);
    assert!(alice.key_owners(list).unwrap().contains(&me));
    let grant_to_bob = |log: &[Vec<u8>]| {
        log.iter().any(|b| {
            matches!(
                Received::decode(b).unwrap().entry,
                LogEntry::KeyGrant { to: Grantee::Member(u), .. } if u == bob.user_id().unwrap()
            )
        })
    };
    assert!(
        grant_to_bob(&server.branches[&(me, list)]),
        "she gave Bob the key in the round she read the log"
    );
    assert!(
        !grant_to_bob(&server.logs[&list]),
        "and only the branch has it"
    );
}

#[test]
fn a_bad_entry_stops_its_list_only() {
    let mut server = Server::default();
    let (mut alice, mut a, _, _, list) = shared(&mut server);
    let other = alice.create_list("Other").unwrap();
    server.round(&mut a, &mut alice);
    let before = alice.cursor(list);
    alice.add_task(other, None, "Elsewhere").unwrap();
    // One entry of "Home" comes back as junk.
    server.junk.push(list);
    let report = server.round(&mut a, &mut alice);
    assert_eq!(
        report.list_problems,
        vec![(
            list,
            ListProblem::Malformed {
                position: before as u64
            }
        )]
    );
    assert_eq!(alice.cursor(list), before, "nothing of it was read");
    assert!(
        alice.pending_ops(other).is_empty(),
        "the other list synced on"
    );
}
