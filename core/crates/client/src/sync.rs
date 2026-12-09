//! Sync with the relay (docs/adr/0009). The core decides every request;
//! the app only moves bytes, with its own HTTP stack, so platform features
//! (background sessions, proxies, certificate pinning) keep working.
//!
//! A round: `sync_start(origin)` → send the request → `sync_response` →
//! … until `SyncStep::Done`. Between rounds, an app in the foreground can
//! long-poll `watch_request()` and sync when `WatchResult` says so.

use crate::records::*;
use crate::{Client, Env};
use todomu_protocol::{ErrorCode, HttpRequest, Method};
use todomu_sync::{ChunkTransfer, ListProblem, SyncEngine, SyncError, hash_hex};

pub(crate) fn call(origin: &str, req: HttpRequest) -> HttpCall {
    let mut headers = vec![HttpHeader {
        name: "Accept".into(),
        value: "application/octet-stream".into(),
    }];
    if req.method != Method::Get {
        headers.push(HttpHeader {
            name: "Content-Type".into(),
            value: "application/octet-stream".into(),
        });
    }
    if let Some(t) = req.bearer {
        headers.push(HttpHeader {
            name: "Authorization".into(),
            value: format!("Bearer {t}"),
        });
    }
    HttpCall {
        method: req.method.as_str().into(),
        url: format!("{origin}{}", req.path),
        headers,
        body: req.body,
        chunk_body: None,
        keep_body_as: None,
    }
}

fn code_name(c: ErrorCode) -> String {
    format!("{c:?}")
}

fn report(mut r: todomu_sync::SyncReport) -> SyncReport {
    let ids = |v: Vec<todomu_model::ListId>| v.iter().map(ToString::to_string).collect();
    let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    // A full list (docs/adr/0029) reaches the app the way a refusal does,
    // naming the list; the round itself went on with the others.
    let full = (!r.full.is_empty()).then(|| SyncProblem {
        kind: SyncProblemKind::Server,
        code: Some(code_name(ErrorCode::QuotaExceeded)),
        retry_after_ms: None,
        detail: format!(
            "the server takes no more changes to {}: the list is full until one of its owners' \
             devices compacts it (or, for a new list, its maker has too many); changes to it \
             wait on this device",
            r.full
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
    });
    let problem = r.error.take().map(|e| match e {
        SyncError::Network => SyncProblem {
            kind: SyncProblemKind::Network,
            code: None,
            retry_after_ms: None,
            detail: "no answer from the server".into(),
        },
        SyncError::Server(api) => SyncProblem {
            kind: SyncProblemKind::Server,
            code: Some(code_name(api.code)),
            retry_after_ms: api
                .retry_after_ms
                .map(|ms| u32::try_from(ms).unwrap_or(u32::MAX)),
            detail: format!("server refused: {:?}", api.code),
        },
        SyncError::Unexpected(why) => SyncProblem {
            kind: SyncProblemKind::Unexpected,
            code: None,
            retry_after_ms: None,
            detail: why.into(),
        },
        SyncError::Crypto(c) => SyncProblem {
            kind: SyncProblemKind::Crypto,
            code: None,
            retry_after_ms: None,
            detail: c.to_string(),
        },
    });
    SyncReport {
        pushed: count(r.pushed),
        received: count(r.received),
        joined: ids(r.joined),
        no_access: ids(r.no_access),
        left: ids(r.left),
        // Filled in by `Client::report_invitations`.
        invitations: Vec::new(),
        paired: count(r.paired),
        pairing_failed: count(r.pairing_failed),
        helped: count(r.helped),
        help_failed: count(r.help_failed),
        moved: r.moved,
        files_changed: r.files_changed,
        // Filled in by `Client::report_comments`.
        comments: Vec::new(),
        list_problems: r
            .list_problems
            .into_iter()
            .map(|(list, p)| list_problem(list, p))
            .collect(),
        // The round's own problem first: it stopped early.
        problem: problem.or(full),
    }
}

fn list_problem(list: todomu_model::ListId, p: ListProblem) -> ListSyncProblem {
    let (kind, code, detail) = match p {
        ListProblem::RolledBack { had, len } => (
            ListProblemKind::RolledBack,
            None,
            format!("the server has {len} entries, this device had read {had}"),
        ),
        ListProblem::Forked { position, len } => (
            ListProblemKind::Forked,
            None,
            format!("entry {position} was written after seeing another history ({len} entries)"),
        ),
        ListProblem::Malformed { position } => (
            ListProblemKind::Malformed,
            None,
            format!("entry {position} can't be read"),
        ),
        ListProblem::Refused(api) => (
            ListProblemKind::Refused,
            Some(code_name(api.code)),
            format!("server refused: {:?}", api.code),
        ),
    };
    ListSyncProblem {
        list_id: list.to_string(),
        kind,
        code,
        detail,
    }
}

/// `https://host[:port]` (or `http://` for local testing), without a
/// trailing slash or path.
pub(crate) fn normalize_origin(origin: &str) -> Result<String, crate::ClientError> {
    let o = origin.trim_end_matches('/');
    let rest = o
        .strip_prefix("https://")
        .or_else(|| o.strip_prefix("http://"))
        .ok_or_else(|| crate::ClientError::invalid("the server origin must start with https://"))?;
    if rest.is_empty() || rest.contains(['/', '?', '#', ' ']) {
        return Err(crate::ClientError::invalid(format!(
            "not a server origin: {origin:?} (scheme and host only)"
        )));
    }
    Ok(o.to_string())
}

impl<E: Env> Client<E> {
    fn step(&mut self, s: todomu_sync::SyncStep) -> SyncStep {
        let origin = self.engine.as_ref().map_or("", SyncEngine::origin);
        match s {
            todomu_sync::SyncStep::Send(req) => {
                let mut request = call(origin, req);
                match self.engine.as_ref().and_then(SyncEngine::chunk_transfer) {
                    Some(ChunkTransfer::Send(h)) => request.chunk_body = Some(hash_hex(&h)),
                    Some(ChunkTransfer::Keep(h)) => request.keep_body_as = Some(hash_hex(&h)),
                    None => {}
                }
                SyncStep::Send { request }
            }
            todomu_sync::SyncStep::Done(r) => {
                self.note_move(&r);
                self.note_session_end(&r);
                let mut report = report(r);
                self.report_invitations(&mut report);
                self.report_comments(&mut report);
                self.note_link_refused(&report);
                SyncStep::Done { report }
            }
        }
    }

    /// Starts a sync round with the relay at `server_origin`, e.g.
    /// `https://sync.example.org`. Abandons a round already under way.
    pub fn sync_start(&mut self, server_origin: &str) -> Result<SyncStep, crate::ClientError> {
        let origin = normalize_origin(server_origin)?;
        if self.engine.as_ref().is_none_or(|e| e.origin() != origin) {
            self.engine = Some(SyncEngine::new(origin));
            self.resume_saved_session();
        }
        // Groups made before they synced between devices (docs/adr/0017):
        // share them once.
        if self.ws.user_id().is_some()
            && self.ws.layout().is_none()
            && self.layout != crate::sidebar::Layout::default()
        {
            self.ws.set_layout(self.layout.encode())?;
        }
        let engine = self.engine.as_mut().expect("just set");
        engine.set_push_token(self.push.clone());
        if let Some(statement) = self.move_state.pending() {
            engine.queue_move(statement.to_vec());
        }
        for (endpoint, action) in self.web_push.drain(..) {
            engine.queue_web_push(endpoint, action);
        }
        self.note_comments_before();
        let engine = self.engine.as_mut().expect("just set");
        let s = engine.start(&mut self.ws);
        let step = self.step(s);
        Ok(self.save_after_sync(step))
    }

    /// The answer to the last request: its HTTP status and body.
    pub fn sync_response(&mut self, status: u16, body: &[u8]) -> SyncStep {
        let Some(engine) = self.engine.as_mut() else {
            return self.step(not_started());
        };
        let s = engine.on_response(&mut self.ws, status, body);
        let step = self.step(s);
        // Saved before the next request goes out, so nothing is uploaded
        // that storage doesn't hold.
        self.save_after_sync(step)
    }

    /// The last request got no answer (offline, timeout). Ends the round.
    pub fn sync_network_error(&mut self) -> SyncStep {
        let Some(engine) = self.engine.as_mut() else {
            return self.step(not_started());
        };
        let s = engine.on_network_error(&mut self.ws);
        let step = self.step(s);
        self.save_after_sync(step)
    }

    /// This device's push token, from the OS (docs/adr/0016). The next sync
    /// round registers it, so the server can wake the app when one of its
    /// lists changes. A device setting: not stored, so set it on every
    /// launch. An empty token turns push off.
    pub fn set_push_token(&mut self, service: PushService, token: &[u8]) {
        self.push = (!token.is_empty()).then(|| todomu_protocol::PushToken {
            service: match service {
                PushService::Apns => todomu_protocol::PushService::Apns,
                PushService::ApnsSandbox => todomu_protocol::PushService::ApnsSandbox,
                PushService::Fcm => todomu_protocol::PushService::Fcm,
            },
            token: token.to_vec(),
        });
        if let Some(engine) = self.engine.as_mut() {
            engine.set_push_token(self.push.clone());
        }
    }

    /// A long-poll request that the server answers when any of this
    /// device's lists changes (or after about 25 seconds). `None` until a
    /// sync round has logged in.
    pub fn watch_request(&mut self) -> Option<HttpCall> {
        let engine = self.engine.as_ref()?;
        let origin = engine.origin().to_string();
        engine.watch_request(&mut self.ws).map(|r| call(&origin, r))
    }

    /// Reads the answer to a watch.
    pub fn watch_result(&self, body: &[u8]) -> WatchResult {
        match SyncEngine::parse_watch(body) {
            Ok(lists) => WatchResult {
                changed: lists.iter().map(ToString::to_string).collect(),
                sync_needed: false,
            },
            Err(_) => WatchResult {
                changed: Vec::new(),
                sync_needed: true,
            },
        }
    }
}

fn not_started() -> todomu_sync::SyncStep {
    todomu_sync::SyncStep::Done(todomu_sync::SyncReport {
        error: Some(SyncError::Unexpected("no sync round under way")),
        ..todomu_sync::SyncReport::default()
    })
}

#[cfg(test)]
mod tests {
    use super::normalize_origin;

    #[test]
    fn origins() {
        assert_eq!(
            normalize_origin("https://sync.example.org/").unwrap(),
            "https://sync.example.org"
        );
        assert_eq!(
            normalize_origin("http://127.0.0.1:8787").unwrap(),
            "http://127.0.0.1:8787"
        );
        assert!(normalize_origin("sync.example.org").is_err());
        assert!(normalize_origin("https://sync.example.org/v1").is_err());
        assert!(normalize_origin("https://").is_err());
    }
}
