//! The client side of the relay protocol (docs/adr/0009), without I/O.
//!
//! The engine never touches the network. Each step returns the next HTTP
//! request; the app sends it with its own HTTP stack (URLSession, OkHttp,
//! `fetch`) and feeds the answer back:
//!
//! ```text
//! let mut step = engine.start(&mut ws);
//! while let SyncStep::Send(req) = step {
//!     step = match http(req) {
//!         Ok((status, body)) => engine.on_response(&mut ws, status, &body),
//!         Err(_) => engine.on_network_error(&mut ws),
//!     };
//! }
//! ```
//!
//! One round: log in if needed (registering on first contact), register
//! share links this device made, the push token and a browser's push
//! schedule, upload the outbox list by list, find my
//! lists (members) and the invitations waiting in lists I don't follow
//! yet (docs/adr/0022), then download every followed list until caught up.
//! Key upkeep that downloading triggers is uploaded in the same round, and
//! downloaded once more so the round ends with my changes confirmed.

use crate::files::FileEntry;
use crate::log::{ListProblem, LogEntry, Received};
use crate::workspace::{AuthProof, Env, Workspace};
use std::collections::{BTreeMap, BTreeSet};
use todomu_crypto::CryptoError;
use todomu_model::{ListId, ShareLinkId, UserId};
use todomu_protocol::{
    ApiError, Challenge, ChunkHash, ErrorCode, HelpRequestId, HttpRequest, MAX_CHUNK_HASHES,
    PairingChannel, Purpose, PushDevice, PushToken, Request, Response, Signature, WebPushEntry,
    pow,
};

/// What to do next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncStep {
    /// Send this request, then call [`SyncEngine::on_response`] or
    /// [`SyncEngine::on_network_error`].
    Send(HttpRequest),
    /// The round is over.
    Done(SyncReport),
}

/// How a round went.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Entries uploaded.
    pub pushed: usize,
    /// Entries downloaded.
    pub received: usize,
    /// Lists found on the server and followed (my lists, on a new device).
    pub joined: Vec<ListId>,
    /// Lists with a new invitation waiting for my answer (see
    /// [`Workspace::invitations`]): what to notify about.
    pub invitations: Vec<ListId>,
    /// Lists the server refused this device (removed, or not yet given the
    /// key). Their local data stays.
    pub no_access: Vec<ListId>,
    /// Lists this device learned it was removed from; their unsent changes
    /// were dropped.
    pub left: Vec<ListId>,
    /// Lists the relay took no more changes for: their log is full
    /// (`QuotaExceeded`) until a key owner's device snapshots it
    /// (docs/adr/0029). Their changes wait; the others synced.
    pub full: Vec<ListId>,
    /// Identities sent to new devices (docs/adr/0017).
    pub paired: usize,
    /// Pairings the relay refused (an expired or reused code); dropped.
    pub pairing_failed: usize,
    /// Helper parts posted for new devices (docs/adr/0053).
    pub helped: usize,
    /// Helper parts the relay refused (the request is full, or I posted
    /// too many); dropped.
    pub help_failed: usize,
    /// The relay took my move to a new identity (docs/adr/0025): switch
    /// to it.
    pub moved: bool,
    /// The relay refused my move, and why (another move came first,
    /// say). It is dropped.
    pub move_refused: Option<ErrorCode>,
    /// Attachment states changed (docs/adr/0026): chunks came or went,
    /// or the relay was found missing some. With chunks still to move,
    /// sync again soon.
    pub files_changed: bool,
    /// What went wrong in one list only, in the order found: the relay
    /// rolled its log back or showed it differently to someone else
    /// (docs/adr/0028), served an entry that doesn't decode, or refused a
    /// request for it. The other lists synced on.
    pub list_problems: Vec<(ListId, ListProblem)>,
    /// Why the round stopped early, if it did. What finished before still
    /// counts.
    pub error: Option<SyncError>,
}

/// Why a sync round stopped early.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncError {
    /// No answer (offline, timeout, TLS). Try again later.
    Network,
    /// The server refused; `RateLimited` carries when to retry.
    Server(ApiError),
    /// The answer made no sense (wrong server, a proxy's error page, a
    /// protocol bug).
    Unexpected(&'static str),
    /// This device couldn't sign the server's login challenge.
    Crypto(CryptoError),
}

#[derive(Clone, Debug)]
struct Session {
    token: String,
    /// By this device's clock (the server says how long, not until when,
    /// so a wrong device clock doesn't matter).
    expires_at_ms: u64,
}

/// What the outstanding request was.
#[derive(Clone, Debug)]
enum Waiting {
    Challenge(Purpose),
    Auth(Purpose),
    PutLink(ShareLinkId),
    PutPush(PushToken),
    /// A web push upload or delete: its serial number.
    WebPush(u64),
    PutPairing(PairingChannel),
    /// A helper's sealed part (docs/adr/0053), for this request.
    PutHelp(HelpRequestId),
    /// My recovery pin (docs/adr/0025), as sent.
    PutPin(Vec<u8>),
    PostMoved,
    Moves,
    Append {
        list: ListId,
        count: usize,
    },
    /// One invite, uploaded on its own.
    AppendInvite {
        list: ListId,
    },
    /// My snapshot of a list (docs/adr/0029), uploaded on its own.
    AppendSnapshot {
        list: ListId,
    },
    Lists,
    /// The one entry said to be an invite for me.
    Invite {
        list: ListId,
        position: u64,
    },
    Fetch {
        list: ListId,
        after: u64,
    },
    /// Entries to compare with this device's copy (docs/adr/0028).
    Verify {
        list: ListId,
        after: u64,
    },
    /// A chunk of mine, or one another device asked for, going up.
    PutChunk {
        list: ListId,
        hash: ChunkHash,
    },
    GetChunk {
        list: ListId,
        hash: ChunkHash,
    },
    /// Which of these the mailbox holds: chunks of my uploads, or chunks
    /// it didn't have before.
    HaveChunks {
        list: ListId,
        hashes: Vec<ChunkHash>,
        uploads: bool,
    },
    WantChunks {
        list: ListId,
        hashes: Vec<ChunkHash>,
    },
    Wanted,
}

/// How the app moves the body of the outstanding request
/// (docs/process/attachments-brief.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkTransfer {
    /// Send the stored chunk with this hash as the body; answer 410 if it
    /// is gone.
    Send(ChunkHash),
    /// Store a 200's body as this chunk once its SHA-256 checks out;
    /// answer 502 if it doesn't.
    Keep(ChunkHash),
}

/// The files phase of a round (docs/adr/0026).
#[derive(Debug, Default)]
struct FileRound {
    /// The attachments that travel through the relay, as of the phase's
    /// start (nothing downloaded changes them).
    catalog: Option<Vec<FileEntry>>,
    /// The relay can't take more now, or has no mailbox: next round.
    off: bool,
    /// Lists whose uploads (a quota, a full mailbox), downloads, or
    /// asking their devices the relay refused: not again this round. One
    /// full list holds up no other.
    no_uploads: BTreeSet<ListId>,
    no_downloads_in: BTreeSet<ListId>,
    no_asking: BTreeSet<ListId>,
    /// Lists the relay refused this device.
    blocked: BTreeSet<ListId>,
    /// Chunk bytes moved, either way: only transfers that succeeded.
    bytes: u64,
    /// The size of the chunk on the way, counted once it arrives.
    sending: u64,
    /// More to move than this round carries.
    more: bool,
    /// Chunks sent or fetched (or tried) this round: a failed one waits
    /// for a later round.
    tried: BTreeSet<ChunkHash>,
    /// Lists asked about my uploads' chunks, and about missing ones.
    asked_uploads: BTreeSet<ListId>,
    asked_missing: BTreeSet<ListId>,
    /// Lists whose devices were asked for missing chunks.
    want_sent: BTreeSet<ListId>,
    wanted_asked: bool,
    /// The app couldn't store a download (its disk is full): none more
    /// this round, in any list.
    no_downloads: bool,
    /// Chunks other devices asked for that I hold.
    answers: Vec<(ListId, ChunkHash)>,
}

#[derive(Debug, Default)]
struct Round {
    waiting: Option<Waiting>,
    auth_attempts: u8,
    discovered: bool,
    /// What the listing named, each list with my newest invite position,
    /// until everything followed is downloaded and it can be judged.
    listed: Option<Vec<(ListId, Option<u64>)>>,
    /// Invites the listing named, still to fetch.
    invites: Vec<(ListId, u64)>,
    /// Every list the listing named: the relay has me in it, so my move
    /// goes there too (docs/adr/0025).
    in_lists: BTreeSet<ListId>,
    push_blocked: BTreeSet<ListId>,
    pulled: BTreeSet<ListId>,
    /// Lists whose log the relay rolled back this round (docs/adr/0028):
    /// compared once, then left for the next round if it does it again.
    rolled_back: BTreeSet<ListId>,
    links_failed: BTreeSet<ShareLinkId>,
    /// The push token was offered this round (registered or not).
    push_tried: bool,
    /// The relay asked to wait (rate limit, or its own failure): web push
    /// changes wait for the next round.
    web_push_later: bool,
    /// The recovery pin, and the move, were tried this round.
    pin_tried: bool,
    move_tried: bool,
    /// The move went out again after the relay said my identity moved.
    move_resent: bool,
    /// Passes made for a waiting move, and what had been uploaded and
    /// downloaded at the last one.
    move_passes: u8,
    move_progress: (usize, usize),
    pushed_since_pull: bool,
    pull_passes: u8,
    /// Lists offered a snapshot this round, and lists started again at
    /// the relay's base (docs/adr/0029).
    snapshots_tried: BTreeSet<ListId>,
    restarted: BTreeSet<ListId>,
    requests: usize,
    files: FileRound,
    report: SyncReport,
}

/// Renew a session this long before it expires.
const SESSION_MARGIN_MS: u64 = 5 * 60 * 1000;
/// Guard against a confused server looping us forever.
const MAX_REQUESTS_PER_ROUND: usize = 20_000;
/// Download passes per round (the first, plus confirmations).
const MAX_PULL_PASSES: u8 = 3;
/// Extra passes a round makes to get a waiting move ready.
const MAX_MOVE_PASSES: u8 = 6;
/// Chunk bytes a round moves at most, so it stays short; the rest comes
/// with the next rounds.
pub const MAX_FILE_BYTES_PER_ROUND: u64 = 4 << 20;
/// How long before the list's devices are asked again for a chunk the
/// relay doesn't have: once the relay's request ended. A request lasts
/// [`todomu_protocol::FILE_STAY_MS`] from the first ask, and asking again
/// while it is open doesn't renew it, so asking sooner only spends the
/// relay's limit on new requests. (Each round still checks whether the
/// chunk arrived, with `HaveChunks`.)
pub const ASK_AGAIN_MS: u64 = todomu_protocol::FILE_STAY_MS;
/// Without a `retry_after_ms`, how long asking the list's devices waits
/// after the relay said too many requests.
pub const ASK_PAUSE_MS: u64 = 10 * 60 * 1000;
/// A chunk whose transfer failed this many rounds in a row (a corrupt
/// copy, a store that can't take it) is left alone for
/// [`CHUNK_RETRY_MS`].
pub const CHUNK_FAILURES_BEFORE_PAUSE: u32 = 2;
/// How long a chunk that kept failing is left alone, in ms.
pub const CHUNK_RETRY_MS: u64 = 10 * 60 * 1000;

/// Syncs one [`Workspace`] with one relay. Keeps the session and which
/// share links it registered between rounds.
#[derive(Debug)]
pub struct SyncEngine {
    origin: String,
    session: Option<Session>,
    /// Log in by registering: the relay doesn't know this identity, or
    /// this device thinks so ([`SyncEngine::register_first`]).
    need_register: bool,
    links_registered: BTreeSet<ShareLinkId>,
    /// This device's push token, and the one the relay last accepted.
    push: Option<PushToken>,
    push_registered: Option<PushToken>,
    /// The recovery pin the relay last took (docs/adr/0025).
    pin_registered: Option<Vec<u8>>,
    /// A move to a new identity, waiting until it can go out.
    moving: Option<Vec<u8>>,
    /// Identities that moved to mine (docs/adr/0025), from moves my new
    /// identity signed: lists they created are mine. Asked once.
    predecessors: Option<BTreeSet<UserId>>,
    /// Picked at random when push is first set; sent with appends so the
    /// relay doesn't wake the device that made the change.
    device: Option<PushDevice>,
    /// Identities sealed for new devices, waiting to be posted.
    pairings: Vec<(PairingChannel, Vec<u8>)>,
    /// Helper parts sealed for new devices, waiting to be posted
    /// (docs/adr/0053).
    helps: Vec<(HelpRequestId, Vec<u8>)>,
    /// A browser's push schedule changes, waiting to be sent: the newest
    /// for each endpoint, oldest first.
    web_push: Vec<PendingWebPush>,
    web_push_serial: u64,
    round: Option<Round>,
    /// Chunks whose transfer failed: how many times in a row, and when
    /// last. Kept in memory only.
    chunk_failures: BTreeMap<ChunkHash, (u32, u64)>,
    /// No `WantChunks` before this (the relay's limit on new requests,
    /// per member across lists).
    asking_paused_until: u64,
    /// The relay said where its logs start (docs/adr/0029): it takes
    /// snapshots and drops what they stand in for. A relay from before
    /// would keep a snapshot as an op it can't read, so none goes to it.
    compacting_relay: bool,
    /// Entries per download request.
    pub fetch_limit: u32,
    /// Entries per upload request.
    pub batch_limit: usize,
}

/// About the most bytes of entries one upload sends (a single larger entry
/// still goes alone): far below the relay's 34 MiB request body, whatever
/// the entries hold.
pub const MAX_APPEND_BYTES: usize = 4 * 1024 * 1024;

impl SyncEngine {
    /// `origin` is the relay's origin, e.g. `https://sync.example.org`,
    /// exactly as the server names itself in its challenges.
    pub fn new(origin: impl Into<String>) -> Self {
        Self {
            origin: origin.into(),
            session: None,
            need_register: false,
            links_registered: BTreeSet::new(),
            push: None,
            push_registered: None,
            pin_registered: None,
            moving: None,
            predecessors: None,
            device: None,
            pairings: Vec::new(),
            helps: Vec::new(),
            web_push: Vec::new(),
            web_push_serial: 0,
            round: None,
            chunk_failures: BTreeMap::new(),
            asking_paused_until: 0,
            compacting_relay: false,
            fetch_limit: 500,
            batch_limit: 200,
        }
    }

    /// The relay's origin, as given to [`SyncEngine::new`].
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The login this engine holds: its token and when it ends, by this
    /// device's clock. The client keeps it across launches and reloads,
    /// so a launch doesn't log in again (issue #64, docs/adr/0010). A
    /// bearer secret: store it sealed.
    pub fn session(&self) -> Option<(&str, u64)> {
        self.session
            .as_ref()
            .map(|s| (s.token.as_str(), s.expires_at_ms))
    }

    /// Takes up a login [`session`](Self::session) returned before, for
    /// this same relay. One the relay no longer takes is dropped on its
    /// first refusal, and the engine logs in again.
    pub fn resume_session(&mut self, token: String, expires_at_ms: u64) {
        self.session = Some(Session {
            token,
            expires_at_ms,
        });
    }

    /// Posts `statement`, a signed `todomu_crypto::Moved`, once the
    /// workspace says every list is ready for it
    /// ([`Workspace::move_ready`]), after the relay has my recovery pin.
    /// [`SyncReport::moved`] says when the relay took it.
    pub fn queue_move(&mut self, statement: Vec<u8>) {
        self.moving = Some(statement);
    }

    /// Drops a move that hasn't gone out.
    pub fn cancel_move(&mut self) {
        self.moving = None;
    }

    /// Whether a move waits to go out.
    pub fn move_pending(&self) -> bool {
        self.moving.is_some()
    }

    /// This device's push token (`None`: no push). The next round registers
    /// it with the relay; a relay that can't push, or predates push, is
    /// fine: sync goes on without it.
    pub fn set_push_token(&mut self, token: Option<PushToken>) {
        self.push = token;
    }

    /// Posts `blob` (an identity sealed for a new device) to the pairing
    /// mailbox `channel` in the next round (docs/adr/0017).
    pub fn queue_pairing(&mut self, channel: PairingChannel, blob: Vec<u8>) {
        self.pairings.retain(|(c, _)| *c != channel);
        self.pairings.push((channel, blob));
    }

    /// Posts `blob` (my part of someone's recovery secret, sealed to a new
    /// device's request) to the relay's help mailbox `request` in the
    /// next round (docs/adr/0053). Members only.
    pub fn queue_help(&mut self, request: HelpRequestId, blob: Vec<u8>) {
        self.helps.retain(|(r, b)| (*r, b) != (request, &blob));
        self.helps.push((request, blob));
    }

    /// Drops the first part queued for `request`: the one just sent.
    fn drop_help(&mut self, request: HelpRequestId) {
        if let Some(i) = self.helps.iter().position(|(r, _)| *r == request) {
            self.helps.remove(i);
        }
    }

    /// Sends a browser's push schedule change (docs/adr/0024) in the next
    /// round: upload `endpoint`'s schedule, or delete it. It replaces a
    /// change for the same endpoint that hasn't gone out yet. Each change
    /// is sent once; a relay that refuses it (one from before web push
    /// answers `NotFound`) doesn't stop the round, and the change is
    /// dropped. Rate limited, it waits for the next round. Members only:
    /// a guest's change is never sent.
    ///
    /// Sizes aren't checked here; the client checks them.
    pub fn queue_web_push(&mut self, endpoint: String, action: WebPushAction) {
        self.web_push_serial += 1;
        self.web_push.retain(|p| p.endpoint != endpoint);
        self.web_push.push(PendingWebPush {
            endpoint,
            action,
            serial: self.web_push_serial,
        });
    }

    /// Whether a web push change is waiting to be sent.
    pub fn web_push_pending(&self) -> bool {
        !self.web_push.is_empty()
    }

    /// Forgets the session (e.g. after the identity changed).
    pub fn forget_session(&mut self) {
        self.session = None;
    }

    /// This identity never had a session from this relay, as far as the
    /// device knows (it was made here and hasn't synced yet): the next
    /// login registers it right away instead of trying a login first
    /// (issue #98). Saves the relay's login budget a challenge, and a new
    /// app a round trip.
    ///
    /// A wrong guess is harmless: registering an identity the relay
    /// already has is a login, after the proof of work (a second device,
    /// a restored identity). One that moved is refused with `Moved`
    /// either way.
    pub fn register_first(&mut self) {
        self.need_register = true;
    }

    /// Starts a round. A round already under way is abandoned.
    pub fn start<E: Env>(&mut self, ws: &mut Workspace<E>) -> SyncStep {
        self.round = Some(Round::default());
        self.next(ws)
    }

    /// The outstanding request got an HTTP answer.
    pub fn on_response<E: Env>(
        &mut self,
        ws: &mut Workspace<E>,
        status: u16,
        body: &[u8],
    ) -> SyncStep {
        // Otherwise the body says everything; status is for proxies.
        let Some(round) = self.round.as_mut() else {
            return SyncStep::Done(SyncReport {
                error: Some(SyncError::Unexpected("no round under way")),
                ..SyncReport::default()
            });
        };
        let Some(waiting) = round.waiting.take() else {
            return self.finish(SyncError::Unexpected("no request outstanding"));
        };
        // The app's own answers about chunks (docs/process/attachments-brief.md).
        match (&waiting, status) {
            (Waiting::PutChunk { hash, .. }, 410) => {
                // The app lost it: it is not here anymore.
                ws.files_mut().forget(hash);
                round.report.files_changed = true;
                return self.next(ws);
            }
            // A wrong hash: not this round, and after a few times not for
            // a while.
            (Waiting::GetChunk { hash, .. }, 502) => {
                let hash = *hash;
                self.chunk_failed(ws, hash);
                return self.next(ws);
            }
            // The app couldn't store it (its disk is full): no more
            // downloads this round; the chunk comes in a later one.
            (Waiting::GetChunk { hash, .. }, 507) => {
                let hash = *hash;
                round.files.no_downloads = true;
                self.chunk_failed(ws, hash);
                return self.next(ws);
            }
            _ => {}
        }
        let resp = match &waiting {
            Waiting::GetChunk { .. } => Response::decode_chunk(status, body),
            _ => Response::decode(body),
        };
        let Ok(resp) = resp else {
            if let Waiting::GetChunk { hash, .. } = waiting {
                // A proxy's page instead of a chunk: not this round.
                self.chunk_failed(ws, hash);
                return self.next(ws);
            }
            return self.finish(SyncError::Unexpected("unreadable response"));
        };
        self.handle(ws, waiting, resp)
    }

    /// The outstanding request got no answer. Ends the round; entries whose
    /// upload may or may not have landed are sent again next time (devices
    /// tolerate duplicates).
    pub fn on_network_error<E: Env>(&mut self, _ws: &mut Workspace<E>) -> SyncStep {
        if self.round.is_none() {
            return SyncStep::Done(SyncReport::default());
        }
        self.finish(SyncError::Network)
    }

    /// A long-poll request that returns when any followed list changes on
    /// the server. `None` without a live session: run a round first.
    pub fn watch_request<E: Env>(&self, ws: &mut Workspace<E>) -> Option<HttpRequest> {
        let now = ws.env_mut().now_ms();
        let s = self.session.as_ref().filter(|s| s.expires_at_ms > now)?;
        let lists = ws
            .lists()
            .into_iter()
            .map(|l| (l, ws.cursor(l) as u64))
            .collect();
        let mut req = Request::Watch { lists }.to_http();
        req.bearer = Some(s.token.clone());
        Some(req)
    }

    /// Reads a watch answer: the lists that changed (empty after the
    /// server's timeout). `Err` means log in again with a round.
    pub fn parse_watch(body: &[u8]) -> Result<Vec<ListId>, SyncError> {
        match Response::decode(body) {
            Ok(Response::Changed(lists)) => Ok(lists),
            Ok(Response::Error(e)) => Err(SyncError::Server(e)),
            _ => Err(SyncError::Unexpected("unreadable watch response")),
        }
    }

    fn finish(&mut self, error: SyncError) -> SyncStep {
        let mut report = self.round.take().map(|r| r.report).unwrap_or_default();
        report.error = Some(error);
        SyncStep::Done(report)
    }

    /// How the app moves the outstanding request's body, if it carries a
    /// chunk: [`ChunkTransfer`].
    pub fn chunk_transfer(&self) -> Option<ChunkTransfer> {
        match self.round.as_ref()?.waiting.as_ref()? {
            Waiting::PutChunk { hash, .. } => Some(ChunkTransfer::Send(*hash)),
            Waiting::GetChunk { hash, .. } => Some(ChunkTransfer::Keep(*hash)),
            _ => None,
        }
    }

    fn send(&mut self, req: Request, waiting: Waiting) -> SyncStep {
        let mut http = req.to_http();
        if req.needs_session() {
            http.bearer = self.session.as_ref().map(|s| s.token.clone());
        }
        if let Some(r) = self.round.as_mut() {
            r.waiting = Some(waiting);
            r.requests += 1;
        }
        SyncStep::Send(http)
    }

    /// Decides the next request from the workspace and the round so far.
    fn next<E: Env>(&mut self, ws: &mut Workspace<E>) -> SyncStep {
        let now = ws.env_mut().now_ms();
        let Some(round) = self.round.as_mut() else {
            return SyncStep::Done(SyncReport::default());
        };
        if round.requests >= MAX_REQUESTS_PER_ROUND {
            return self.finish(SyncError::Unexpected("too many requests in one round"));
        }

        // 1. A session.
        let live = self
            .session
            .as_ref()
            .is_some_and(|s| s.expires_at_ms > now.saturating_add(SESSION_MARGIN_MS));
        if !live {
            if round.auth_attempts >= 3 {
                return self.finish(SyncError::Unexpected("login keeps failing"));
            }
            round.auth_attempts += 1;
            let purpose = if ws.guest_link().is_some() {
                Purpose::LinkAccess
            } else if self.need_register {
                Purpose::Register
            } else {
                Purpose::Login
            };
            return self.send(Request::Challenge { purpose }, Waiting::Challenge(purpose));
        }

        // 2. Share links I made, so guests can log in with them.
        if let Some(me) = ws.user_id() {
            for list in ws.lists() {
                let Some(admin) = ws.admin(list) else {
                    continue;
                };
                let link = admin.links().find(|l| {
                    l.created_by == me
                        && !l.revoked
                        && !self.links_registered.contains(&l.id)
                        && !round.links_failed.contains(&l.id)
                });
                if let Some(l) = link {
                    let (id, auth_key) = (l.id, l.auth_key);
                    return self.send(
                        Request::PutLink {
                            list,
                            link: id,
                            auth_key,
                        },
                        Waiting::PutLink(id),
                    );
                }
            }
        }

        // 2b. This device's push token (members only; guests are browsers).
        if let Some(token) = self.push.clone()
            && !round.push_tried
            && self.push_registered.as_ref() != Some(&token)
            && ws.user_id().is_some()
            && ws.guest_link().is_none()
        {
            round.push_tried = true;
            let device = match self.device {
                Some(d) => d,
                None => {
                    let mut d = [0u8; 16];
                    ws.env_mut().fill_random(&mut d);
                    self.device = Some(d);
                    d
                }
            };
            return self.send(
                Request::PutPush {
                    device,
                    token: token.clone(),
                },
                Waiting::PutPush(token),
            );
        }

        // 2b'. A browser's push schedule (docs/adr/0024; members only).
        if !round.web_push_later
            && ws.user_id().is_some()
            && ws.guest_link().is_none()
            && let Some(p) = self.web_push.first()
        {
            let endpoint = p.endpoint.clone();
            let req = match &p.action {
                WebPushAction::Put(schedule) => Request::PutWebPush {
                    endpoint,
                    schedule: schedule.clone(),
                },
                WebPushAction::Delete => Request::DeleteWebPush { endpoint },
            };
            let serial = p.serial;
            return self.send(req, Waiting::WebPush(serial));
        }

        // 2c. Identities for new devices (members only).
        if let Some((channel, blob)) = self.pairings.first().cloned()
            && ws.user_id().is_some()
            && ws.guest_link().is_none()
        {
            return self.send(
                Request::PutPairing { channel, blob },
                Waiting::PutPairing(channel),
            );
        }

        // 2c'. Helper parts for new devices (docs/adr/0053; members only).
        if let Some((request, blob)) = self.helps.first().cloned()
            && ws.user_id().is_some()
            && ws.guest_link().is_none()
        {
            return self.send(
                Request::PutHelp { request, blob },
                Waiting::PutHelp(request),
            );
        }

        // 2d. My recovery pin, so the relay can check a move of mine
        // (docs/adr/0025). Any device of mine sends it: my personal list
        // holds it.
        if !round.pin_tried
            && ws.guest_link().is_none()
            && let Some(pin) = ws.my_recovery_pin()
            && self.pin_registered.as_ref() != Some(&pin)
        {
            round.pin_tried = true;
            return self.send(
                Request::PutRecoveryPin { pin: pin.clone() },
                Waiting::PutPin(pin),
            );
        }

        // 3. Upload, list by list, in outbox order within each list. An
        // invite goes alone: the relay may refuse it (the invitee lost the
        // key meanwhile), and an append is all or nothing.
        let next_list = ws
            .outbox()
            .iter()
            .map(|o| o.list)
            .find(|l| !round.push_blocked.contains(l));
        if let Some(list) = next_list {
            let is_invite = |e: &LogEntry| matches!(e, LogEntry::Invite { .. });
            let mut mine = ws.outbox().iter().filter(|o| o.list == list).peekable();
            let invite = mine.peek().is_some_and(|o| is_invite(&o.entry));
            let entries: Vec<Vec<u8>> = if invite {
                mine.take(1).map(|o| o.entry.encode()).collect()
            } else {
                // At most `batch_limit` entries and, past the first, about
                // `MAX_APPEND_BYTES`: key entries with hybrid wraps run to
                // a kilobyte or more per member (docs/adr/0030).
                let mut bytes = 0;
                mine.take_while(|o| !is_invite(&o.entry))
                    .take(self.batch_limit.max(1))
                    .map(|o| o.entry.encode())
                    .take_while(|e| {
                        let first = bytes == 0;
                        bytes += e.len();
                        first || bytes <= MAX_APPEND_BYTES
                    })
                    .collect()
            };
            let count = entries.len();
            let device = self.push.as_ref().and(self.device);
            let waiting = if invite {
                Waiting::AppendInvite { list }
            } else {
                Waiting::Append { list, count }
            };
            return self.send(
                Request::Append {
                    list,
                    entries,
                    device,
                },
                waiting,
            );
        }

        // 4. Find my lists (a member's new device), knowing first which
        // identities moved to mine.
        if self.predecessors.is_none() && ws.user_id().is_some() && ws.guest_link().is_none() {
            return self.send(Request::Moves, Waiting::Moves);
        }
        if !round.discovered && ws.user_id().is_some() {
            return self.send(Request::Lists, Waiting::Lists);
        }

        // 4b. Look at the invites picked in step 7, one entry each.
        if let Some(&(list, position)) = round.invites.first() {
            return self.send(
                Request::Fetch {
                    list,
                    after: position,
                    limit: 1,
                },
                Waiting::Invite { list, position },
            );
        }

        // 5. Download. A list whose copy is being compared with the
        // relay's (docs/adr/0028) is compared first.
        if let Some(list) = ws.lists().into_iter().find(|l| !round.pulled.contains(l)) {
            if let Some(after) = ws.verify_from(list) {
                return self.send(
                    Request::Fetch {
                        list,
                        after,
                        limit: self.fetch_limit.max(1),
                    },
                    Waiting::Verify { list, after },
                );
            }
            let after = ws.cursor(list) as u64;
            return self.send(
                Request::Fetch {
                    list,
                    after,
                    limit: self.fetch_limit.max(1),
                },
                Waiting::Fetch { list, after },
            );
        }

        // 6. Uploaded since the last download? Download again to confirm.
        if round.pushed_since_pull && round.pull_passes + 1 < MAX_PULL_PASSES {
            round.pull_passes += 1;
            round.pushed_since_pull = false;
            round.pulled.clear();
            return self.next(ws);
        }

        // 6b. A snapshot of a list whose log grew enough, now that it is
        // downloaded: the relay can drop what it stands in for
        // (docs/adr/0029). Alone, at the log's end.
        if self.compacting_relay
            && let Some(list) = ws
                .lists()
                .into_iter()
                .find(|l| !round.snapshots_tried.contains(l) && ws.snapshot_due(*l))
        {
            round.snapshots_tried.insert(list);
            let Some(entry) = ws.snapshot_entry(list) else {
                return self.next(ws);
            };
            let bytes = entry.encode();
            if bytes.len() > todomu_protocol::MAX_SNAPSHOT_ENTRY {
                // Too large to send: the list stays as it is.
                ws.snapshot_refused(list);
                return self.next(ws);
            }
            let device = self.push.as_ref().and(self.device);
            return self.send(
                Request::Append {
                    list,
                    entries: vec![bytes],
                    device,
                },
                Waiting::AppendSnapshot { list },
            );
        }

        // 7. Invitations, judged only now: my personal list is up to date,
        // so one answered on another device of mine isn't taken for new,
        // and a new device knows my contact links. A list I declined
        // elsewhere may be followed here to leave it: download it too.
        if let Some(listed) = round.listed.take() {
            // Every list is downloaded, my personal lists too: a list
            // joined before joining recorded it can be recorded now (#63).
            ws.record_missing_follows();
            // And a list an owner removed me from, so a new device of mine
            // doesn't follow it again (#78).
            ws.record_removals();
            // …and none of my devices keeps following it.
            ws.unfollow_personal();
            // Hybrid key wraps: this device reads them, and once all mine
            // in use do, my ML-KEM key goes into my lists (docs/adr/0030).
            ws.publish_hybrid_key();
            // The op encoding, the same way (docs/adr/0046).
            ws.publish_ops_version();
            round.invites = ws.invites_to_fetch(&listed);
            return self.next(ws);
        }

        // 8. My move to a new identity, once everything it needs is in
        // the logs and the relay has my pin. A list I came to own since
        // the move began gets the new identity too (uploaded next round).
        if !round.move_tried
            && let Some(statement) = self.moving.as_ref()
            && let Ok(m) = todomu_crypto::Moved::from_bytes(statement)
        {
            let _ = ws.prepare_move(&m.new);
        }
        if !round.move_tried
            && let Some(statement) = self.moving.clone()
            && self.pin_registered.is_some()
            && self.pin_registered == ws.my_recovery_pin()
            && ws.move_ready(&statement)
            // A list of mine this device couldn't read this round (the
            // relay refused it, or it had to read it again from the
            // start): whether the move leaves it to nobody can't be told.
            && !round.in_lists.iter().any(|l| ws.holds_nothing_of(*l))
        {
            round.move_tried = true;
            return self.send(Request::PostMoved { statement }, Waiting::PostMoved);
        }

        // A move still waits: getting it ready takes steps that each need
        // the last one in the log (the new identity added, then given the
        // keys). Go round again while that makes progress, rather than
        // leave it to the app's next round.
        let progress = (round.report.pushed, round.report.received);
        if self.moving.is_some()
            && !round.move_tried
            && round.move_passes < MAX_MOVE_PASSES
            && (!ws.outbox().is_empty() || progress != round.move_progress)
        {
            round.move_passes += 1;
            round.move_progress = progress;
            round.pulled.clear();
            round.pushed_since_pull = false;
            return self.next(ws);
        }

        // 9. Attachment files (docs/adr/0026).
        if let Some(step) = self.next_file(ws) {
            return step;
        }

        let Some(round) = self.round.as_mut() else {
            return SyncStep::Done(SyncReport::default());
        };
        if round.files.more {
            round.report.files_changed = true;
        }
        let report = std::mem::take(&mut round.report);
        self.round = None;
        SyncStep::Done(report)
    }

    fn handle<E: Env>(
        &mut self,
        ws: &mut Workspace<E>,
        waiting: Waiting,
        resp: Response,
    ) -> SyncStep {
        // A relay that says where its logs start compacts them, and takes
        // snapshots (docs/adr/0029).
        let resp = match resp {
            Response::EntriesFrom { entries, len, .. } => {
                self.compacting_relay = true;
                Response::Entries { entries, len }
            }
            Response::Compacted { base } => {
                self.compacting_relay = true;
                Response::Compacted { base }
            }
            other => other,
        };
        let round = self.round.as_mut().expect("checked by the caller");
        if let Response::Error(e) = resp {
            match (&waiting, e.code) {
                (Waiting::Challenge(_) | Waiting::Auth(_), ErrorCode::Unregistered) => {
                    self.need_register = true;
                    return self.next(ws);
                }
                (Waiting::Auth(_), ErrorCode::ChallengeFailed) => return self.next(ws),
                (_, ErrorCode::Unauthenticated) => {
                    self.session = None;
                    return self.next(ws);
                }
                // Files never fail a round: what's left goes next time.
                (
                    Waiting::PutChunk { list, .. }
                    | Waiting::GetChunk { list, .. }
                    | Waiting::HaveChunks { list, .. }
                    | Waiting::WantChunks { list, .. },
                    ErrorCode::NoAccess,
                ) => {
                    round.files.blocked.insert(*list);
                    return self.next(ws);
                }
                (Waiting::GetChunk { hash, .. }, ErrorCode::NotFound) => {
                    let hash = *hash;
                    ws.files_mut().mark_missing(hash);
                    round.report.files_changed = true;
                    return self.next(ws);
                }
                // Too many new requests for other devices: no asking until
                // the relay says, in any list; uploads and downloads go on.
                (Waiting::WantChunks { .. }, ErrorCode::RateLimited) => {
                    let now = ws.env_mut().now_ms();
                    let wait = e.retry_after_ms.unwrap_or(ASK_PAUSE_MS).max(60_000);
                    self.asking_paused_until = now.saturating_add(wait);
                    return self.next(ws);
                }
                // Asked to wait, or a relay without a mailbox: no more
                // files this round.
                (
                    Waiting::PutChunk { .. }
                    | Waiting::GetChunk { .. }
                    | Waiting::HaveChunks { .. }
                    | Waiting::WantChunks { .. }
                    | Waiting::Wanted,
                    ErrorCode::RateLimited | ErrorCode::Internal | ErrorCode::NotFound,
                ) => {
                    round.files.off = true;
                    return self.next(ws);
                }
                // This chunk is refused (it doesn't match its hash, or is
                // too large): not this round, and after a few times not
                // for a while.
                (
                    Waiting::PutChunk { hash, .. } | Waiting::GetChunk { hash, .. },
                    ErrorCode::BadRequest | ErrorCode::TooLarge,
                ) => {
                    let hash = *hash;
                    self.chunk_failed(ws, hash);
                    return self.next(ws);
                }
                // Refused for another reason (the list's quota, its full
                // mailbox): that kind of request waits for the next round
                // in that list, so one list can't hold up the others.
                (
                    Waiting::PutChunk { list, .. }
                    | Waiting::HaveChunks {
                        list,
                        uploads: true,
                        ..
                    },
                    _,
                ) => {
                    round.files.no_uploads.insert(*list);
                    return self.next(ws);
                }
                (Waiting::GetChunk { list, .. } | Waiting::HaveChunks { list, .. }, _) => {
                    round.files.no_downloads_in.insert(*list);
                    return self.next(ws);
                }
                (Waiting::WantChunks { list, .. }, _) => {
                    round.files.no_asking.insert(*list);
                    return self.next(ws);
                }
                (Waiting::Wanted, _) => return self.next(ws),
                // The relay won't take this invite: drop it. The person
                // is added all the same, and the invitation link remains.
                (
                    Waiting::AppendInvite { list },
                    ErrorCode::NoAccess
                    | ErrorCode::BadRequest
                    | ErrorCode::TooLarge
                    | ErrorCode::Conflict
                    | ErrorCode::NotFound,
                ) => {
                    ws.acknowledge_list(*list, 1);
                    return self.next(ws);
                }
                // An invite that can't be fetched is ignored, silently.
                (
                    Waiting::Invite { list, position },
                    ErrorCode::NoAccess
                    | ErrorCode::BadRequest
                    | ErrorCode::NotFound
                    | ErrorCode::Conflict
                    | ErrorCode::TooLarge,
                ) => {
                    round.invites.retain(|i| i != &(*list, *position));
                    ws.offer_invitation(*list, *position, None);
                    return self.next(ws);
                }
                // This list's log is full (docs/adr/0029): its changes wait
                // until a key owner's snapshot makes room; the other lists
                // go on.
                (Waiting::Append { list, .. }, ErrorCode::QuotaExceeded) => {
                    round.push_blocked.insert(*list);
                    push_unique(&mut round.report.full, *list);
                    return self.next(ws);
                }
                // My snapshot didn't go in. Someone appended first, or the
                // relay asks to wait: next round. Refused (too large, a
                // full list): not until the log grew some more.
                (Waiting::AppendSnapshot { list }, code) if code != ErrorCode::Moved => {
                    if !matches!(
                        code,
                        ErrorCode::Conflict | ErrorCode::RateLimited | ErrorCode::Internal
                    ) {
                        ws.snapshot_refused(*list);
                    }
                    return self.next(ws);
                }
                (Waiting::Append { list, .. }, ErrorCode::NoAccess) => {
                    round.push_blocked.insert(*list);
                    push_unique(&mut round.report.no_access, *list);
                    return self.next(ws);
                }
                (
                    Waiting::Fetch { list, .. } | Waiting::Verify { list, .. },
                    ErrorCode::NoAccess,
                ) => {
                    let list = *list;
                    round.pulled.insert(list);
                    push_unique(&mut round.report.no_access, list);
                    self.after_pull(ws, list);
                    return self.next(ws);
                }
                // Refused for this list only: the others sync on.
                (
                    Waiting::Fetch { list, .. } | Waiting::Verify { list, .. },
                    ErrorCode::BadRequest
                    | ErrorCode::NotFound
                    | ErrorCode::TooLarge
                    | ErrorCode::Conflict
                    | ErrorCode::QuotaExceeded,
                ) => {
                    let list = *list;
                    round.pulled.insert(list);
                    round
                        .report
                        .list_problems
                        .push((list, ListProblem::Refused(e)));
                    return self.next(ws);
                }
                (
                    Waiting::Append { list, .. },
                    ErrorCode::BadRequest
                    | ErrorCode::NotFound
                    | ErrorCode::TooLarge
                    | ErrorCode::Conflict,
                ) => {
                    let list = *list;
                    round.push_blocked.insert(list);
                    round
                        .report
                        .list_problems
                        .push((list, ListProblem::Refused(e)));
                    return self.next(ws);
                }
                (Waiting::PutLink(link), ErrorCode::NoAccess | ErrorCode::Conflict) => {
                    round.links_failed.insert(*link);
                    return self.next(ws);
                }
                // Push is a nicety: a relay that refuses it (or doesn't
                // know the route yet) still syncs.
                (Waiting::PutPush(_), _) => return self.next(ws),
                // A pin the relay won't take (another came first, or a
                // relay from before moves): nothing to retry. Asked to
                // wait: the next round.
                (Waiting::PutPin(_), ErrorCode::RateLimited | ErrorCode::Internal) => {
                    return self.next(ws);
                }
                (Waiting::PutPin(pin), _) => {
                    self.pin_registered = Some(pin.clone());
                    return self.next(ws);
                }
                // A relay from before moves: no identity moved to mine.
                (Waiting::Moves, ErrorCode::NotFound | ErrorCode::BadRequest) => {
                    self.predecessors = Some(BTreeSet::new());
                    return self.next(ws);
                }
                (Waiting::PostMoved, ErrorCode::RateLimited | ErrorCode::Internal) => {
                    return self.next(ws);
                }
                (Waiting::PostMoved, code) => {
                    self.moving = None;
                    round.report.move_refused = Some(code);
                    if round.move_resent {
                        // Another move of my identity came first: it is
                        // shut out here.
                        return self.finish(SyncError::Server(ApiError::new(ErrorCode::Moved)));
                    }
                    return self.next(ws);
                }
                // Web push too. Asked to wait: next round. Refused (a relay
                // without it, an endpoint someone else registered, a
                // schedule it won't take): dropped. The browser sends a
                // new one when its plan changes.
                (Waiting::WebPush(_), ErrorCode::RateLimited | ErrorCode::Internal) => {
                    round.web_push_later = true;
                    return self.next(ws);
                }
                (Waiting::WebPush(serial), _) => {
                    let serial = *serial;
                    self.web_push.retain(|p| p.serial != serial);
                    return self.next(ws);
                }
                // A code that expired or was used: drop it, say so.
                (
                    Waiting::PutPairing(channel),
                    ErrorCode::Conflict
                    | ErrorCode::TooLarge
                    | ErrorCode::NoAccess
                    | ErrorCode::BadRequest
                    | ErrorCode::NotFound,
                ) => {
                    let channel = *channel;
                    self.pairings.retain(|(c, _)| *c != channel);
                    if let Some(r) = self.round.as_mut() {
                        r.report.pairing_failed += 1;
                    }
                    return self.next(ws);
                }
                // A request that is full, a part too large, or more than I
                // may post: dropped, said so. Rate limited: next round.
                (
                    Waiting::PutHelp(request),
                    ErrorCode::QuotaExceeded
                    | ErrorCode::TooLarge
                    | ErrorCode::NoAccess
                    | ErrorCode::BadRequest
                    | ErrorCode::NotFound
                    | ErrorCode::Conflict,
                ) => {
                    let request = *request;
                    self.drop_help(request);
                    if let Some(r) = self.round.as_mut() {
                        r.report.help_failed += 1;
                    }
                    return self.next(ws);
                }
                // My identity moved while my own move was waiting: the
                // relay took it but its answer was lost, or another move
                // came first. Send it again, once: the relay says `Done`
                // to the same move and `Conflict` to mine if another won
                // (docs/adr/0025). It needs no session.
                (_, ErrorCode::Moved) if self.moving.is_some() && !round.move_tried => {
                    round.move_tried = true;
                    round.move_resent = true;
                    let statement = self.moving.clone().expect("checked");
                    return self.send(Request::PostMoved { statement }, Waiting::PostMoved);
                }
                _ => return self.finish(SyncError::Server(e)),
            }
        }

        match (waiting, resp) {
            (Waiting::Challenge(purpose), Response::Challenge(ch)) => self.answer(ws, purpose, ch),
            (
                Waiting::Auth(purpose),
                Response::Session {
                    token,
                    expires_in_ms,
                    list,
                },
            ) => {
                if purpose == Purpose::LinkAccess && ws.guest_link().map(|(_, l)| l) != list {
                    return self.finish(SyncError::Unexpected("link opens a different list"));
                }
                if purpose == Purpose::Register {
                    self.need_register = false;
                }
                let now = ws.env_mut().now_ms();
                self.session = Some(Session {
                    token,
                    expires_at_ms: now.saturating_add(expires_in_ms),
                });
                self.next(ws)
            }
            (Waiting::PutLink(link), Response::Done) => {
                self.links_registered.insert(link);
                self.next(ws)
            }
            (Waiting::PutPairing(channel), Response::Done) => {
                self.pairings.retain(|(c, _)| *c != channel);
                round.report.paired += 1;
                self.next(ws)
            }
            (Waiting::PutHelp(request), Response::Done) => {
                round.report.helped += 1;
                self.drop_help(request);
                self.next(ws)
            }
            (Waiting::PutPush(token), Response::Done) => {
                self.push_registered = Some(token);
                self.next(ws)
            }
            (Waiting::Moves, Response::Moves(statements)) => {
                let me = ws.user_id();
                let from = statements
                    .iter()
                    .filter_map(|b| todomu_crypto::Moved::from_bytes(b).ok())
                    .filter(|m| Some(m.new_id()) == me && m.verify_by_new().is_ok())
                    .map(|m| m.old_id())
                    .collect();
                self.predecessors = Some(from);
                self.next(ws)
            }
            (Waiting::PutPin(pin), Response::Done) => {
                self.pin_registered = Some(pin);
                self.next(ws)
            }
            (Waiting::PostMoved, Response::Done) => {
                self.moving = None;
                round.report.moved = true;
                if round.move_resent {
                    // This identity can do nothing more here: done.
                    let report = std::mem::take(&mut round.report);
                    self.round = None;
                    return SyncStep::Done(report);
                }
                self.next(ws)
            }
            (Waiting::WebPush(serial), Response::Done) => {
                // A newer change made meanwhile has another serial: it
                // still goes out.
                self.web_push.retain(|p| p.serial != serial);
                self.next(ws)
            }
            (Waiting::Append { list, count }, Response::Appended { .. }) => {
                ws.acknowledge_list(list, count);
                round.report.pushed += count;
                round.pushed_since_pull = true;
                self.next(ws)
            }
            (Waiting::AppendInvite { list }, Response::Appended { .. }) => {
                ws.acknowledge_list(list, 1);
                round.report.pushed += 1;
                round.pushed_since_pull = true;
                self.next(ws)
            }
            (Waiting::Lists, Response::Lists(infos)) => {
                round.discovered = true;
                round.in_lists = infos.iter().map(|i| i.id).collect();
                if let Some(me) = ws.user_id() {
                    let followed: BTreeSet<ListId> = ws.lists().into_iter().collect();
                    // Only lists I created: joining someone else's list
                    // needs its creator from the invitation, or the server
                    // could slip in a list of its own.
                    // Lists an identity that moved to mine created are
                    // mine too (docs/adr/0025).
                    let mine = |c: &UserId| {
                        *c == me || self.predecessors.as_ref().is_some_and(|p| p.contains(c))
                    };
                    // Not one I left (docs/adr/0017): being added back
                    // comes as an invitation, like for anyone's list.
                    let personal = ws.personal();
                    let left = |l: &ListId| matches!(personal.followed.get(l), Some((_, None)));
                    for info in &infos {
                        if !followed.contains(&info.id) && mine(&info.creator) && !left(&info.id) {
                            ws.join_list(info.id, info.creator);
                            round.report.joined.push(info.id);
                        }
                    }
                    // Other people's lists show up only as invitations,
                    // and only when the sealed invite checks out: step 7.
                    round.listed = Some(infos.iter().map(|i| (i.id, i.invite)).collect());
                }
                self.next(ws)
            }
            (Waiting::Invite { list, position }, Response::Entries { entries, .. }) => {
                round.invites.retain(|i| i != &(list, position));
                let entry = entries.first().and_then(|e| Received::decode(e).ok());
                if ws.offer_invitation(list, position, entry.as_ref().map(|r| &r.entry)) {
                    push_unique(&mut round.report.invitations, list);
                }
                self.next(ws)
            }
            // The relay no longer has this list's log before `base`
            // (docs/adr/0029): start again at the snapshot there, once a
            // round. Otherwise, like any list it won't let me read.
            (Waiting::Fetch { list, .. }, Response::Compacted { base }) => {
                let base = usize::try_from(base).unwrap_or(usize::MAX);
                if round.restarted.insert(list) && ws.restart_from(list, base) {
                    return self.next(ws);
                }
                round.pulled.insert(list);
                push_unique(&mut round.report.no_access, list);
                self.after_pull(ws, list);
                self.next(ws)
            }
            // Comparing from before the relay's base (docs/adr/0029): the
            // relay has nothing there to compare; compare from the base.
            (Waiting::Verify { list, .. }, Response::Compacted { base }) => {
                ws.verify_from_base(list, base);
                self.next(ws)
            }
            // An invite the relay dropped with what came before its base.
            (Waiting::Invite { list, position }, Response::Compacted { .. }) => {
                round.invites.retain(|i| i != &(list, position));
                ws.offer_invitation(list, position, None);
                self.next(ws)
            }
            (Waiting::AppendSnapshot { .. }, Response::Appended { .. }) => {
                round.report.pushed += 1;
                round.pushed_since_pull = true;
                self.next(ws)
            }
            (Waiting::Fetch { list, after }, Response::Entries { entries, len }) => {
                if after != ws.cursor(list) as u64 {
                    return self.finish(SyncError::Unexpected("download out of order"));
                }
                // Started again at the relay's base, which then lets me
                // read nothing from it, not even its snapshot: a rotation
                // cut me off before the base, where I can't read it
                // (docs/adr/0029). Removed.
                if entries.is_empty() && len <= after && ws.awaits_snapshot(list) {
                    ws.discard_outgoing(list);
                    push_unique(&mut round.report.left, list);
                    round.pulled.insert(list);
                    return self.next(ws);
                }
                // Shorter than what I read: not caught up, a rollback
                // (docs/adr/0028). Compared, then downloaded on.
                if len < after {
                    ws.rolled_back(list, len);
                    self.take_problems(ws);
                    let round = self.round.as_mut().expect("round under way");
                    if !round.rolled_back.insert(list) {
                        round.pulled.insert(list);
                    }
                    return self.next(ws);
                }
                let n = entries.len();
                // Entries come back as the server stored them, stamped. One
                // that doesn't decode stops this list, not the round.
                if n > 0
                    && let Err(problem) = ws.receive_bytes(list, &entries)
                {
                    round.pulled.insert(list);
                    round.report.list_problems.push((list, problem));
                    return self.next(ws);
                }
                self.take_problems(ws);
                let round = self.round.as_mut().expect("round under way");
                round.report.received += n;
                // Fork evidence came in: compare first (step 5).
                if ws.verify_from(list).is_some() {
                    return self.next(ws);
                }
                if n == 0 || ws.cursor(list) as u64 >= len {
                    round.pulled.insert(list);
                    self.after_pull(ws, list);
                }
                self.next(ws)
            }
            (Waiting::Verify { list, after }, Response::Entries { entries, len }) => {
                if len < ws.cursor(list) as u64 {
                    ws.rolled_back(list, len);
                }
                ws.verify_entries(list, after, &entries, len);
                self.take_problems(ws);
                self.next(ws)
            }
            (Waiting::PutChunk { hash, .. }, Response::Done) => {
                let now = ws.env_mut().now_ms();
                round.files.bytes += round.files.sending;
                self.chunk_failures.remove(&hash);
                ws.files_mut().confirm_at_relay(hash, now);
                self.uploads_progress(ws, &hash);
                self.next(ws)
            }
            (Waiting::GetChunk { hash, .. }, Response::Chunk(bytes)) => {
                // The app checked it already; so does the core.
                if todomu_crypto::chunk_hash(&bytes) != hash {
                    self.chunk_failed(ws, hash);
                } else {
                    round.files.bytes += bytes.len() as u64;
                    self.chunk_failures.remove(&hash);
                    let catalog = round.files.catalog.as_deref().unwrap_or_default();
                    // A download cancelled while this was on the way: the
                    // app stored it all the same, so it goes.
                    let wanted = catalog
                        .iter()
                        .any(|e| e.attachment.chunks.contains(&hash) && ws.files().wants(e));
                    // Uploaded when its file was added, or since.
                    let since = catalog
                        .iter()
                        .filter(|e| e.attachment.chunks.contains(&hash))
                        .map(|e| e.added_ms)
                        .max()
                        .unwrap_or(0);
                    let files = ws.files_mut();
                    if wanted {
                        files.hold(hash, bytes.len());
                    } else {
                        files.discard(hash);
                    }
                    files.seen_at_relay(hash, since);
                    round.report.files_changed = true;
                }
                self.next(ws)
            }
            (Waiting::HaveChunks { hashes, .. }, Response::Have(have)) => {
                if have.len() != hashes.len() {
                    round.files.off = true;
                    return self.next(ws);
                }
                let files = ws.files_mut();
                for (h, there) in hashes.iter().zip(have) {
                    if there {
                        if files.is_missing(h) {
                            round.report.files_changed = true;
                        }
                        files.found(h);
                    } else {
                        files.gone_from_relay(h);
                    }
                }
                for h in hashes {
                    self.uploads_progress(ws, &h);
                }
                self.next(ws)
            }
            (Waiting::WantChunks { hashes, .. }, Response::Done) => {
                let now = ws.env_mut().now_ms();
                for h in &hashes {
                    ws.files_mut().asked_for(h, now);
                }
                self.next(ws)
            }
            (Waiting::Wanted, Response::Wanted(asked)) => {
                round.files.wanted_asked = true;
                let catalog = round.files.catalog.as_deref().unwrap_or_default();
                let files = ws.files();
                let mut answers = Vec::new();
                for (list, hashes) in asked {
                    for h in hashes {
                        let mine = catalog
                            .iter()
                            .any(|e| e.list == list && e.attachment.chunks.contains(&h));
                        if mine && files.holds(&h) && !answers.contains(&(list, h)) {
                            answers.push((list, h));
                        }
                    }
                }
                round.files.answers = answers;
                self.next(ws)
            }
            _ => self.finish(SyncError::Unexpected("answer doesn't match the request")),
        }
    }

    /// A transfer of `hash` failed: it waits for a later round, and after
    /// [`CHUNK_FAILURES_BEFORE_PAUSE`] rounds in a row for
    /// [`CHUNK_RETRY_MS`]. A failure moves nothing, so it never counts
    /// towards the round's bytes nor asks for another round soon.
    fn chunk_failed<E: Env>(&mut self, ws: &mut Workspace<E>, hash: ChunkHash) {
        let now = ws.env_mut().now_ms();
        let f = self.chunk_failures.entry(hash).or_insert((0, now));
        f.0 = f.0.saturating_add(1);
        f.1 = now;
    }

    /// Whether `hash` failed too often lately to try now.
    fn paused(failures: &BTreeMap<ChunkHash, (u32, u64)>, hash: &ChunkHash, now: u64) -> bool {
        failures.get(hash).is_some_and(|&(n, at)| {
            n >= CHUNK_FAILURES_BEFORE_PAUSE && now.saturating_sub(at) < CHUNK_RETRY_MS
        })
    }

    /// After the relay confirmed `hash`: an upload with every chunk there
    /// is done.
    fn uploads_progress<E: Env>(&mut self, ws: &mut Workspace<E>, hash: &ChunkHash) {
        let Some(round) = self.round.as_mut() else {
            return;
        };
        let catalog = round.files.catalog.as_deref().unwrap_or_default();
        let files = ws.files();
        if !files.is_at_relay(hash) {
            return;
        }
        let mut done = Vec::new();
        for e in catalog {
            if files.is_upload(&e.id) && e.attachment.chunks.contains(hash) {
                round.report.files_changed = true;
                if e.attachment.chunks.iter().all(|h| files.is_at_relay(h)) {
                    done.push(e.id);
                }
            }
        }
        for id in done {
            ws.files_mut().upload_done(&id);
        }
    }

    /// The next request of the files phase, if any: my uploads (asking
    /// first what the relay has, so an upload resumes), the files wanted
    /// here (asking the list's devices for what the relay lost), then
    /// what other devices asked for.
    fn next_file<E: Env>(&mut self, ws: &mut Workspace<E>) -> Option<SyncStep> {
        let now = ws.env_mut().now_ms();
        let round = self.round.as_mut()?;
        let fr = &mut round.files;
        if fr.off {
            return None;
        }
        if fr.catalog.is_none() {
            fr.catalog = Some(
                ws.file_catalog()
                    .into_iter()
                    .filter(FileEntry::at_relay)
                    .collect(),
            );
        }
        let catalog = fr.catalog.as_deref().unwrap_or_default();
        let files = ws.files();
        let room = fr.bytes < MAX_FILE_BYTES_PER_ROUND;
        let open = |e: &&FileEntry| !fr.blocked.contains(&e.list);
        let failures = &self.chunk_failures;
        let paused = |h: &ChunkHash| Self::paused(failures, h, now);

        // Uploads: ask what the relay has, then send the rest.
        let mut step: Option<(Request, Waiting, u64)> = None;
        'uploads: for e in catalog.iter().filter(open) {
            if fr.no_uploads.contains(&e.list) || !files.is_upload(&e.id) {
                continue;
            }
            for (i, h) in e.attachment.chunks.iter().enumerate() {
                if files.is_at_relay(h) || !files.holds(h) || fr.tried.contains(h) || paused(h) {
                    continue;
                }
                if !fr.asked_uploads.contains(&e.list) {
                    let hashes: Vec<ChunkHash> = catalog
                        .iter()
                        .filter(|o| o.list == e.list && files.is_upload(&o.id))
                        .flat_map(|o| o.attachment.chunks.iter())
                        .filter(|h| !files.is_at_relay(h) && files.holds(h))
                        .copied()
                        .take(MAX_CHUNK_HASHES)
                        .collect();
                    fr.asked_uploads.insert(e.list);
                    step = Some((
                        Request::HaveChunks {
                            list: e.list,
                            hashes: hashes.clone(),
                        },
                        Waiting::HaveChunks {
                            list: e.list,
                            hashes,
                            uploads: true,
                        },
                        0,
                    ));
                    break 'uploads;
                }
                if !room {
                    fr.more = true;
                    break 'uploads;
                }
                let len = files.held_len(h).map_or_else(|| e.chunk_len(i), u64::from);
                step = Some(put(e.list, *h, len));
                break 'uploads;
            }
        }

        // Downloads of the files wanted here.
        if step.is_none() && !fr.no_downloads {
            'downloads: for e in catalog.iter().filter(open) {
                if !files.wants(e) || fr.no_downloads_in.contains(&e.list) {
                    continue;
                }
                for (i, h) in e.attachment.chunks.iter().enumerate() {
                    if files.holds(h) || fr.tried.contains(h) || paused(h) {
                        continue;
                    }
                    if files.is_missing(h) {
                        if fr.asked_missing.contains(&e.list) {
                            continue;
                        }
                        let hashes = missing_in(catalog, files, e.list, |_| true);
                        fr.asked_missing.insert(e.list);
                        step = Some((
                            Request::HaveChunks {
                                list: e.list,
                                hashes: hashes.clone(),
                            },
                            Waiting::HaveChunks {
                                list: e.list,
                                hashes,
                                uploads: false,
                            },
                            0,
                        ));
                        break 'downloads;
                    }
                    if !room {
                        fr.more = true;
                        break 'downloads;
                    }
                    let (list, hash) = (e.list, *h);
                    step = Some((
                        Request::GetChunk { list, hash },
                        Waiting::GetChunk { list, hash },
                        e.chunk_len(i),
                    ));
                    break 'downloads;
                }
            }
        }

        // Ask the list's devices for what the relay doesn't have: what it
        // just said it lacks, and again once the relay's request ended.
        if step.is_none() && now >= self.asking_paused_until {
            let lists: BTreeSet<ListId> = catalog.iter().filter(open).map(|e| e.list).collect();
            for list in lists {
                if fr.want_sent.contains(&list)
                    || fr.no_asking.contains(&list)
                    || fr.no_downloads_in.contains(&list)
                {
                    continue;
                }
                let hashes = missing_in(catalog, files, list, |h| {
                    let checked = fr.asked_missing.contains(&list) || fr.tried.contains(h);
                    let due = files
                        .missing_asked_at(h)
                        .is_some_and(|at| at == 0 || now.saturating_sub(at) >= ASK_AGAIN_MS);
                    checked && due
                });
                if hashes.is_empty() {
                    continue;
                }
                fr.want_sent.insert(list);
                step = Some((
                    Request::WantChunks {
                        list,
                        hashes: hashes.clone(),
                    },
                    Waiting::WantChunks { list, hashes },
                    0,
                ));
                break;
            }
        }

        // What other devices asked for, in the lists where I hold chunks.
        if step.is_none() && !fr.wanted_asked {
            let lists: BTreeSet<ListId> = catalog
                .iter()
                .filter(open)
                .filter(|e| e.attachment.chunks.iter().any(|h| files.holds(h)))
                .map(|e| e.list)
                .collect();
            fr.wanted_asked = true;
            if !lists.is_empty() {
                step = Some((
                    Request::Wanted {
                        lists: lists.into_iter().collect(),
                    },
                    Waiting::Wanted,
                    0,
                ));
            }
        }
        if step.is_none() {
            while let Some((list, h)) = fr.answers.first().copied() {
                if fr.tried.contains(&h)
                    || fr.blocked.contains(&list)
                    || fr.no_uploads.contains(&list)
                    || !files.holds(&h)
                    || paused(&h)
                {
                    fr.answers.remove(0);
                    continue;
                }
                if !room {
                    fr.more = true;
                    break;
                }
                fr.answers.remove(0);
                let len = files.held_len(&h).map_or(0, u64::from);
                step = Some(put(list, h, len));
                break;
            }
        }

        let (req, waiting, bytes) = step?;
        if let Waiting::PutChunk { hash, .. } | Waiting::GetChunk { hash, .. } = &waiting {
            fr.tried.insert(*hash);
            fr.sending = bytes;
        }
        Some(self.send(req, waiting))
    }

    /// Signs a challenge (and solves its proof of work) for a login.
    fn answer<E: Env>(
        &mut self,
        ws: &mut Workspace<E>,
        purpose: Purpose,
        ch: Challenge,
    ) -> SyncStep {
        if ch.origin != self.origin || ch.purpose != purpose {
            return self.finish(SyncError::Unexpected("challenge from another server"));
        }
        let Some(pow) = pow::solve(&ch.nonce, ch.pow_bits) else {
            return self.finish(SyncError::Unexpected("proof of work too hard"));
        };
        let proof = match ws.sign_auth(&ch.auth()) {
            Ok(p) => p,
            Err(e) => return self.finish(SyncError::Crypto(e)),
        };
        let req = match (purpose, proof) {
            (
                Purpose::Register,
                AuthProof::Member {
                    identity,
                    signature,
                },
            ) => Request::Register {
                nonce: ch.nonce,
                sign_key: identity.sign,
                agree_key: identity.agree,
                signature: Signature::from_bytes(signature),
                pow,
            },
            (
                Purpose::Login,
                AuthProof::Member {
                    identity,
                    signature,
                },
            ) => Request::Login {
                nonce: ch.nonce,
                user: identity.user_id(),
                signature: Signature::from_bytes(signature),
            },
            (Purpose::LinkAccess, AuthProof::Link { link, signature }) => Request::LinkLogin {
                nonce: ch.nonce,
                link,
                signature: Signature::from_bytes(signature),
                pow,
            },
            _ => return self.finish(SyncError::Unexpected("wrong kind of login")),
        };
        self.send(req, Waiting::Auth(purpose))
    }

    /// What the workspace found wrong with a list's log, into the report,
    /// each once.
    fn take_problems<E: Env>(&mut self, ws: &mut Workspace<E>) {
        let problems = ws.take_list_problems();
        if let Some(round) = self.round.as_mut() {
            for p in problems {
                if !round.report.list_problems.contains(&p) {
                    round.report.list_problems.push(p);
                }
            }
        }
    }

    /// After downloading what the server allows: if the server refused this
    /// device and the log says it was removed, drop its unsent changes.
    fn after_pull<E: Env>(&mut self, ws: &mut Workspace<E>, list: ListId) {
        let Some(round) = self.round.as_mut() else {
            return;
        };
        let refused = round.push_blocked.contains(&list) || round.report.no_access.contains(&list);
        // A list I declined: leave it, then stop following it.
        ws.caught_up(list, refused);
        let removed = match ws.still_participant(list) {
            Some(p) => !p,
            None => ws.shut_out_at_snapshot(list),
        };
        if refused && removed {
            ws.discard_outgoing(list);
            push_unique(&mut round.report.left, list);
        }
    }
}

/// What to do with a browser's push subscription (docs/adr/0024).
#[derive(Clone, PartialEq, Eq)]
pub enum WebPushAction {
    /// Replace its schedule with this one (at most
    /// [`todomu_protocol::MAX_WEBPUSH_ENTRIES`] entries).
    Put(Vec<WebPushEntry>),
    /// Delete the subscription and its schedule.
    Delete,
}

impl std::fmt::Debug for WebPushAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WebPushAction::Put(s) => write!(f, "Put({} entries)", s.len()),
            WebPushAction::Delete => write!(f, "Delete"),
        }
    }
}

/// A web push change waiting to be sent.
#[derive(Clone)]
struct PendingWebPush {
    endpoint: String,
    action: WebPushAction,
    serial: u64,
}

impl std::fmt::Debug for PendingWebPush {
    // The endpoint is the browser's push address: kept out of logs, like
    // push tokens on the relay.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PendingWebPush({}, {:?})", self.serial, self.action)
    }
}

fn push_unique(v: &mut Vec<ListId>, l: ListId) {
    if !v.contains(&l) {
        v.push(l);
    }
}

/// A chunk going up; the app supplies the body.
fn put(list: ListId, hash: ChunkHash, len: u64) -> (Request, Waiting, u64) {
    (
        Request::PutChunk {
            list,
            hash,
            chunk: Vec::new(),
        },
        Waiting::PutChunk { list, hash },
        len,
    )
}

/// The chunks of `list`'s wanted files that the relay lacked, not here,
/// that pass `pick`; at most what one request names.
fn missing_in(
    catalog: &[FileEntry],
    files: &crate::files::FileIndex,
    list: ListId,
    pick: impl Fn(&ChunkHash) -> bool,
) -> Vec<ChunkHash> {
    let mut out: Vec<ChunkHash> = Vec::new();
    for e in catalog.iter().filter(|e| e.list == list && files.wants(e)) {
        for h in &e.attachment.chunks {
            if !files.holds(h) && files.is_missing(h) && pick(h) && !out.contains(h) {
                out.push(*h);
            }
        }
    }
    out.truncate(MAX_CHUNK_HASHES);
    out
}
