//! A browser's push schedule (docs/adr/0024) through the sync engine: each
//! change is sent once, after login, and a relay that refuses it doesn't
//! stop the round.

mod common;

use common::*;
use std::collections::VecDeque;
use todomu_protocol::{
    ApiError, Challenge, ErrorCode, HttpRequest, Request, Response, WEBPUSH_PAYLOAD, WebPushEntry,
};
use todomu_sync::*;

const ORIGIN: &str = "https://sync.example.org";
const CHROME: &str = "https://fcm.googleapis.com/fcm/send/abc";
const SAFARI: &str = "https://web.push.apple.com/xyz";

/// Just enough of the relay to drive the engine: anyone logs in, appends
/// land in a memory relay, and web push calls get the answers queued in
/// `web_push_answers` (`Done` when none is).
#[derive(Default)]
struct Server {
    relay: MemoryRelay,
    web_push_answers: VecDeque<ErrorCode>,
    /// Every web push call, in order.
    web_push: Vec<Request>,
    /// Every request, in order.
    log: Vec<Request>,
}

impl Server {
    fn answer(&mut self, http: &HttpRequest) -> Response {
        let req = Request::from_http(http.method, &http.path, &http.body).unwrap();
        self.log.push(req.clone());
        match req {
            Request::Challenge { purpose } => Response::Challenge(Challenge {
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
            Request::Lists => Response::Lists(Vec::new()),
            Request::Append { list, entries, .. } => {
                let entries: Vec<LogEntry> = entries
                    .iter()
                    .map(|e| LogEntry::decode(e).unwrap())
                    .collect();
                self.relay.append(list, &entries, NOW_MS);
                Response::Appended {
                    len: self.relay.len(list) as u64,
                }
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
            Request::PutWebPush { .. } | Request::DeleteWebPush { .. } => {
                assert_eq!(http.bearer.as_deref(), Some("session"), "after login");
                self.web_push.push(req);
                match self.web_push_answers.pop_front() {
                    Some(code) => Response::Error(ApiError::new(code)),
                    None => Response::Done,
                }
            }
            Request::Moves => Response::Moves(Vec::new()),
            other => panic!("unexpected request: {other:?}"),
        }
    }

    /// One round; `between` runs before each answer is handed back.
    fn round_with(
        &mut self,
        engine: &mut SyncEngine,
        d: &mut Dev,
        mut between: impl FnMut(&Request, &mut SyncEngine),
    ) -> SyncReport {
        let mut step = engine.start(d);
        loop {
            match step {
                SyncStep::Send(http) => {
                    let resp = self.answer(&http);
                    between(self.log.last().unwrap(), engine);
                    step = engine.on_response(d, 200, &resp.encode());
                }
                SyncStep::Done(report) => return report,
            }
        }
    }

    fn round(&mut self, engine: &mut SyncEngine, d: &mut Dev) -> SyncReport {
        let report = self.round_with(engine, d, |_, _| {});
        assert_eq!(report.error, None);
        report
    }

    /// The web push calls since `seen`.
    fn web_push_since(&self, seen: usize) -> &[Request] {
        &self.web_push[seen..]
    }
}

fn schedule(minutes: &[u32]) -> Vec<WebPushEntry> {
    minutes
        .iter()
        .map(|&minute| WebPushEntry {
            minute,
            payload: vec![minute as u8; WEBPUSH_PAYLOAD],
        })
        .collect()
}

fn put(endpoint: &str, minutes: &[u32]) -> Request {
    Request::PutWebPush {
        endpoint: endpoint.into(),
        schedule: schedule(minutes),
    }
}

fn delete(endpoint: &str) -> Request {
    Request::DeleteWebPush {
        endpoint: endpoint.into(),
    }
}

fn set(engine: &mut SyncEngine, endpoint: &str, minutes: &[u32]) {
    engine.queue_web_push(endpoint.into(), WebPushAction::Put(schedule(minutes)));
}

fn clear(engine: &mut SyncEngine, endpoint: &str) {
    engine.queue_web_push(endpoint.into(), WebPushAction::Delete);
}

#[test]
fn a_schedule_is_sent_once_after_login() {
    let mut server = Server::default();
    let mut d = device(1);
    let mut engine = SyncEngine::new(ORIGIN);
    set(&mut engine, CHROME, &[100, 200]);
    assert!(engine.web_push_pending());
    server.round(&mut engine, &mut d);
    assert_eq!(server.web_push, [put(CHROME, &[100, 200])]);
    assert!(!engine.web_push_pending());
    // Right after logging in, before anything is uploaded or downloaded.
    let at = server
        .log
        .iter()
        .position(|r| r == &put(CHROME, &[100, 200]));
    let login = server
        .log
        .iter()
        .position(|r| matches!(r, Request::Register { .. } | Request::Login { .. }));
    assert!(login < at);
    assert!(!server.log[..at.unwrap()].iter().any(|r| matches!(
        r,
        Request::Lists | Request::Fetch { .. } | Request::Append { .. }
    )));

    // Not again.
    server.round(&mut engine, &mut d);
    assert_eq!(server.web_push.len(), 1);
}

#[test]
fn a_later_change_is_sent_too() {
    let mut server = Server::default();
    let mut d = device(1);
    let mut engine = SyncEngine::new(ORIGIN);
    set(&mut engine, CHROME, &[100]);
    server.round(&mut engine, &mut d);
    set(&mut engine, CHROME, &[100, 300]);
    server.round(&mut engine, &mut d);
    assert_eq!(server.web_push_since(1), [put(CHROME, &[100, 300])]);
    // Even the same schedule again: the browser decides what changed.
    set(&mut engine, CHROME, &[100, 300]);
    server.round(&mut engine, &mut d);
    assert_eq!(server.web_push_since(2), [put(CHROME, &[100, 300])]);
}

#[test]
fn a_newer_change_replaces_one_not_yet_sent() {
    let mut server = Server::default();
    let mut d = device(1);
    let mut engine = SyncEngine::new(ORIGIN);
    set(&mut engine, CHROME, &[100]);
    set(&mut engine, SAFARI, &[150]);
    set(&mut engine, CHROME, &[200]);
    server.round(&mut engine, &mut d);
    // One call per endpoint, the newest; in the order the endpoints'
    // newest changes were made.
    assert_eq!(server.web_push, [put(SAFARI, &[150]), put(CHROME, &[200])]);

    // Set, then turned off before it went out: only the delete.
    set(&mut engine, CHROME, &[400]);
    clear(&mut engine, CHROME);
    server.round(&mut engine, &mut d);
    assert_eq!(server.web_push_since(2), [delete(CHROME)]);
}

#[test]
fn turning_it_off_deletes_what_was_uploaded() {
    let mut server = Server::default();
    let mut d = device(1);
    let mut engine = SyncEngine::new(ORIGIN);
    set(&mut engine, CHROME, &[100]);
    server.round(&mut engine, &mut d);
    clear(&mut engine, CHROME);
    server.round(&mut engine, &mut d);
    assert_eq!(server.web_push, [put(CHROME, &[100]), delete(CHROME)]);
    server.round(&mut engine, &mut d);
    assert_eq!(server.web_push.len(), 2);
}

#[test]
fn a_change_made_while_one_is_on_its_way_still_goes_out() {
    let mut server = Server::default();
    let mut d = device(1);
    let mut engine = SyncEngine::new(ORIGIN);
    set(&mut engine, CHROME, &[100]);
    let mut once = true;
    server.round_with(&mut engine, &mut d, |req, engine| {
        if matches!(req, Request::PutWebPush { .. }) && once {
            once = false;
            set(engine, CHROME, &[100, 500]);
        }
    });
    // The first answer doesn't take the newer one with it.
    assert_eq!(
        server.web_push,
        [put(CHROME, &[100]), put(CHROME, &[100, 500])]
    );
    assert!(!engine.web_push_pending());
}

#[test]
fn a_refusal_is_dropped_and_the_round_goes_on() {
    for code in [
        // A relay from before web push.
        ErrorCode::NotFound,
        // An endpoint another user registered first.
        ErrorCode::NoAccess,
        ErrorCode::Conflict,
        ErrorCode::BadRequest,
        ErrorCode::TooLarge,
        ErrorCode::QuotaExceeded,
    ] {
        let mut server = Server {
            web_push_answers: [code].into(),
            ..Server::default()
        };
        let mut d = device(1);
        let list = d.create_list("Home").unwrap();
        d.add_task(list, None, "Milk").unwrap();
        let mut engine = SyncEngine::new(ORIGIN);
        set(&mut engine, CHROME, &[100]);
        let report = server.round(&mut engine, &mut d);
        // The rest of the round happened: uploaded and downloaded.
        assert!(report.pushed > 0, "{code:?}");
        assert!(d.outbox().is_empty(), "{code:?}");
        assert_eq!(server.web_push.len(), 1, "{code:?}");
        // Dropped, not tried again.
        assert!(!engine.web_push_pending(), "{code:?}");
        server.round(&mut engine, &mut d);
        assert_eq!(server.web_push.len(), 1, "{code:?}");
    }
}

#[test]
fn asked_to_wait_it_goes_out_next_round() {
    for code in [ErrorCode::RateLimited, ErrorCode::Internal] {
        let mut server = Server {
            web_push_answers: [code].into(),
            ..Server::default()
        };
        let mut d = device(1);
        let list = d.create_list("Home").unwrap();
        d.add_task(list, None, "Milk").unwrap();
        let mut engine = SyncEngine::new(ORIGIN);
        set(&mut engine, CHROME, &[100]);
        set(&mut engine, SAFARI, &[200]);
        let report = server.round(&mut engine, &mut d);
        assert!(report.pushed > 0, "{code:?}");
        // Once this round: not the other endpoint either, nor again.
        assert_eq!(server.web_push, [put(CHROME, &[100])], "{code:?}");
        assert!(engine.web_push_pending(), "{code:?}");

        server.round(&mut engine, &mut d);
        assert_eq!(
            server.web_push_since(1),
            [put(CHROME, &[100]), put(SAFARI, &[200])],
            "{code:?}"
        );
        assert!(!engine.web_push_pending(), "{code:?}");
    }
}

#[test]
fn an_expired_session_logs_in_again_and_sends_it() {
    let mut server = Server {
        web_push_answers: [ErrorCode::Unauthenticated].into(),
        ..Server::default()
    };
    let mut d = device(1);
    let mut engine = SyncEngine::new(ORIGIN);
    set(&mut engine, CHROME, &[100]);
    server.round(&mut engine, &mut d);
    assert_eq!(server.web_push, [put(CHROME, &[100]), put(CHROME, &[100])]);
    assert!(!engine.web_push_pending());
}

#[test]
fn no_answer_keeps_it_for_the_next_round() {
    let mut server = Server::default();
    let mut d = device(1);
    let mut engine = SyncEngine::new(ORIGIN);
    set(&mut engine, CHROME, &[100]);
    let mut step = engine.start(&mut d);
    loop {
        let SyncStep::Send(http) = step else {
            panic!("the round ended before web push");
        };
        if Request::from_http(http.method, &http.path, &http.body)
            .is_ok_and(|r| matches!(r, Request::PutWebPush { .. }))
        {
            let SyncStep::Done(report) = engine.on_network_error(&mut d) else {
                panic!("a network error ends the round");
            };
            assert_eq!(report.error, Some(SyncError::Network));
            break;
        }
        let resp = server.answer(&http);
        step = engine.on_response(&mut d, 200, &resp.encode());
    }
    assert!(engine.web_push_pending());
    server.round(&mut engine, &mut d);
    assert_eq!(server.web_push, [put(CHROME, &[100])]);
}
