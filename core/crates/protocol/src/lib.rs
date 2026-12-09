//! The relay's wire contract (docs/adr/0009), shared by the apps' sync
//! engine and the server. No I/O: callers move the bytes.
//!
//! * Routes live under `/v1`. Ids in paths are hyphenated UUIDs.
//! * Request and response bodies are `0x01 ‖ postcard(body)`.
//! * Every response, errors included, carries a [`Response`] body; the
//!   HTTP status mirrors it for proxies and logs.
//! * Authenticated routes take `Authorization: Bearer <token>`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod http;
pub mod pow;

pub use http::{HttpRequest, Method, RouteError};

use serde::{Deserialize, Serialize};
use todomu_crypto::{AuthChallenge, AuthPurpose};
use todomu_model::{ListId, ShareLinkId, UserId};

/// Version byte in front of every body.
pub const BODY_V1: u8 = 0x01;

/// What a login challenge is for (mirrors [`AuthPurpose`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Purpose {
    /// First contact: register an identity (lazy registration).
    Register,
    /// A registered identity opening a session.
    Login,
    /// A browser guest proving it holds a share link's secret.
    LinkAccess,
}

impl From<Purpose> for AuthPurpose {
    fn from(p: Purpose) -> Self {
        match p {
            Purpose::Register => AuthPurpose::RegisterIdentity,
            Purpose::Login => AuthPurpose::Login,
            Purpose::LinkAccess => AuthPurpose::LinkAccess,
        }
    }
}

/// A login challenge. The client signs [`Challenge::auth`] and, when
/// `pow_bits > 0`, also solves the proof of work on `nonce`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Challenge {
    /// The relay's origin, e.g. `https://sync.example.org`. The client must
    /// check it is the origin it was configured with.
    pub origin: String,
    /// What the challenge is for; the client must check it is what it asked.
    pub purpose: Purpose,
    /// Random, single-use.
    pub nonce: [u8; 32],
    /// The relay's clock when it issued the challenge, in Unix milliseconds.
    /// The challenge is valid for 2 minutes from then.
    pub issued_at_ms: u64,
    /// Leading zero bits the proof of work needs ([`pow`]); 0 for none.
    pub pow_bits: u8,
}

impl Challenge {
    /// The signed form (crate `todomu-crypto`).
    pub fn auth(&self) -> AuthChallenge {
        AuthChallenge {
            origin: self.origin.clone(),
            purpose: self.purpose.into(),
            nonce: self.nonce,
            issued_at_ms: self.issued_at_ms,
        }
    }
}

/// A 64-byte signature (serde has no impl for `[u8; 64]`).
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature(pub [u8; 32], pub [u8; 32]);

impl Signature {
    /// Splits a raw 64-byte signature into its two halves.
    pub fn from_bytes(b: [u8; 64]) -> Self {
        let mut lo = [0; 32];
        let mut hi = [0; 32];
        lo.copy_from_slice(&b[..32]);
        hi.copy_from_slice(&b[32..]);
        Self(lo, hi)
    }

    /// The raw 64-byte signature.
    pub fn to_bytes(self) -> [u8; 64] {
        let mut b = [0; 64];
        b[..32].copy_from_slice(&self.0);
        b[32..].copy_from_slice(&self.1);
        b
    }
}

impl std::fmt::Debug for Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Signature(..)")
    }
}

/// Which push service a device token belongs to (docs/adr/0016). Only
/// appended to: the variant index is on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PushService {
    /// Apple's production APNs (App Store and TestFlight builds).
    Apns,
    /// Apple's sandbox APNs (builds signed for development).
    ApnsSandbox,
    /// Google's Firebase Cloud Messaging (the Android app, ADR 0021).
    Fcm,
}

/// A device's push token, as the push service issued it.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PushToken {
    /// The push service that issued the token.
    pub service: PushService,
    /// The token: raw bytes for APNs, the UTF-8 registration token for FCM.
    /// 1 to [`MAX_PUSH_TOKEN`] bytes.
    pub token: Vec<u8>,
}

impl std::fmt::Debug for PushToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "PushToken({:?}, {} bytes)",
            self.service,
            self.token.len()
        )
    }
}

/// The longest push token accepted (APNs tokens are 32 bytes today, FCM
/// tokens around 160 characters).
pub const MAX_PUSH_TOKEN: usize = 512;

/// A random id an app picks each time it starts, so the relay can leave
/// the device that made a change out of the "sync now" push about it.
/// Not stored anywhere but next to the device's push token.
pub type PushDevice = [u8; 16];

/// One reminder a browser sealed for itself (docs/adr/0024): the minute
/// it fires (minutes since the Unix epoch, UTC) and its Web Push payload,
/// encrypted by the browser to its own subscription (RFC 8291,
/// aes128gcm), exactly [`WEBPUSH_PAYLOAD`] bytes. The relay can't read it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebPushEntry {
    /// When to send it: minutes since the Unix epoch, UTC. After the
    /// current minute and at most [`WEBPUSH_AHEAD_MINUTES`] ahead.
    pub minute: u32,
    /// The sealed Web Push payload, sent as it is.
    pub payload: Vec<u8>,
}

impl std::fmt::Debug for WebPushEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "WebPushEntry({}, {} bytes)",
            self.minute,
            self.payload.len()
        )
    }
}

/// Every web push payload's size: 1,024 padded bytes, sealed.
pub const WEBPUSH_PAYLOAD: usize = 1126;
/// The most entries one subscription's schedule holds.
pub const MAX_WEBPUSH_ENTRIES: usize = 64;
/// How far ahead an entry may be: 15 days, in minutes.
pub const WEBPUSH_AHEAD_MINUTES: u32 = 15 * 24 * 60;
/// The longest push subscription endpoint accepted.
pub const MAX_WEBPUSH_ENDPOINT: usize = 1024;

/// Every call the relay answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// `POST /v1/auth/challenge`
    Challenge {
        /// What the challenge will be for.
        purpose: Purpose,
    },
    /// `POST /v1/auth/register`: an identity's public keys, its signature
    /// over a `Register` challenge, and the proof of work. Returns a
    /// session, so registration is also the first login.
    Register {
        /// The challenge's nonce.
        nonce: [u8; 32],
        /// The identity's Ed25519 public key.
        sign_key: [u8; 32],
        /// The identity's X25519 public key.
        agree_key: [u8; 32],
        /// Ed25519 signature by `sign_key` over the challenge
        /// ([`Challenge::auth`]).
        signature: Signature,
        /// The proof-of-work solution ([`pow`]); 0 when none was asked.
        pow: u64,
    },
    /// `POST /v1/auth/login`
    Login {
        /// The challenge's nonce.
        nonce: [u8; 32],
        /// The registered identity's user ID.
        user: UserId,
        /// Ed25519 signature by the identity's signing key over the
        /// challenge ([`Challenge::auth`]).
        signature: Signature,
    },
    /// `POST /v1/auth/link`: a browser guest's login, scoped to the
    /// link's list (returned in the session).
    LinkLogin {
        /// The challenge's nonce.
        nonce: [u8; 32],
        /// The share link the guest holds.
        link: ShareLinkId,
        /// Ed25519 signature by the link's auth key over the challenge
        /// ([`Challenge::auth`]).
        signature: Signature,
        /// The proof-of-work solution ([`pow`]); 0 when none was asked.
        pow: u64,
    },
    /// `GET /v1/lists`: the lists I can currently access.
    Lists,
    /// `POST /v1/lists/{list}/entries[?device=…]`: append encoded log
    /// entries, in order, all or nothing. `device` is the sender's
    /// [`PushDevice`], left out of the push this append causes.
    Append {
        /// The list. An unknown one is created if the first entry is the
        /// session member's valid genesis.
        list: ListId,
        /// Encoded log entries, unstamped (docs/spec/4-log.md). Empty just
        /// asks for the length.
        entries: Vec<Vec<u8>>,
        /// The sender's push device, in the query as 32 lowercase hex
        /// digits; `None` to wake every device.
        device: Option<PushDevice>,
    },
    /// `GET /v1/lists/{list}/entries?after={n}&limit={m}`
    Fetch {
        /// The list.
        list: ListId,
        /// How many entries the client has read: the first position to
        /// return.
        after: u64,
        /// The most entries to return (the relay caps it at 1,000).
        limit: u32,
    },
    /// `PUT /v1/lists/{list}/links/{link}`: the link's public login key,
    /// so guests holding its secret can log in. First write wins.
    PutLink {
        /// The list the link opens.
        list: ListId,
        /// The share link.
        link: ShareLinkId,
        /// The link's Ed25519 auth public key
        /// (`todomu_crypto::LinkAuthPublic`).
        auth_key: [u8; 32],
    },
    /// `POST /v1/watch`: waits (long poll) until one of these logs is
    /// longer than the length given, or a timeout.
    Watch {
        /// Each list with how many of its entries the client has read.
        lists: Vec<(ListId, u64)>,
    },
    /// `PUT /v1/push`: this device's push token, so the relay can wake it
    /// when one of its lists changes. Members only. A relay without push
    /// set up answers `Done` and keeps nothing.
    PutPush {
        /// This app run's [`PushDevice`].
        device: PushDevice,
        /// The device's push token.
        token: PushToken,
    },
    /// `PUT /v1/pair/{channel}`: an identity sealed for a new device
    /// (docs/adr/0017). Members only; the first write wins.
    PutPairing {
        /// The new device's pairing channel; in the path as 32 lowercase hex
        /// digits.
        channel: PairingChannel,
        /// The sealed identity, 1 to [`MAX_PAIRING_BLOB`] bytes.
        blob: Vec<u8>,
    },
    /// `GET /v1/pair/{channel}`: the new device picks it up, once. No
    /// session: the channel id is the capability.
    GetPairing {
        /// The pairing channel the new device picked.
        channel: PairingChannel,
    },
    /// `GET /v1/webpush/key`: the relay's VAPID public key (docs/adr/0024).
    /// No session. `NotFound` when the relay has no web push set up.
    WebPushKey,
    /// `PUT /v1/webpush`: replaces this push subscription's schedule.
    /// Members only; an endpoint belongs to the user who sent it first.
    PutWebPush {
        /// The push subscription's endpoint URL, at most
        /// [`MAX_WEBPUSH_ENDPOINT`] bytes.
        endpoint: String,
        /// Every reminder to send, at most [`MAX_WEBPUSH_ENTRIES`].
        schedule: Vec<WebPushEntry>,
    },
    /// `DELETE /v1/webpush`: deletes the subscription and its schedule.
    DeleteWebPush {
        /// The push subscription's endpoint URL.
        endpoint: String,
    },
    /// `PUT /v1/recovery-key`: pins the session's identity to its recovery
    /// key (docs/adr/0025): a `todomu_crypto::RecoveryPin`. Members only;
    /// the first pin stays, the same one again is fine, another is
    /// `Conflict`.
    PutRecoveryPin {
        /// The encoded pin (`RecoveryPin::to_bytes`).
        pin: Vec<u8>,
    },
    /// `POST /v1/moved`: an identity moved to a new one, a signed
    /// `todomu_crypto::Moved` checked against the old identity's pinned
    /// recovery key. No session: the signatures are the authority.
    PostMoved {
        /// The encoded statement (`Moved::to_bytes`).
        statement: Vec<u8>,
    },
    /// `GET /v1/moved`: the moves whose new identity is the session's
    /// (docs/adr/0025), so its devices can tell the lists the old identity
    /// created from lists the relay slips in. Members only.
    Moves,
    /// `PUT /v1/lists/{list}/files/{hash}`: one encrypted file chunk
    /// (docs/adr/0026), `hash` being the SHA-256 of `chunk`. The body is
    /// the raw chunk, not an encoded body. Current
    /// members and live links of the list. The relay keeps it
    /// [`FILE_STAY_MS`] from this upload; the same chunk again restarts
    /// the stay. Answers `Done`.
    PutChunk {
        /// The list whose mailbox takes the chunk.
        list: ListId,
        /// SHA-256 of `chunk`; in the path as 64 lowercase hex digits.
        hash: ChunkHash,
        /// The encrypted chunk, at most [`MAX_CHUNK`] bytes.
        chunk: Vec<u8>,
    },
    /// `GET /v1/lists/{list}/files/{hash}`: a chunk, as `Response::Chunk`
    /// (a 200 whose body is the raw chunk), or `NotFound` once its stay
    /// ended. Current members and live links.
    GetChunk {
        /// The list whose mailbox holds the chunk.
        list: ListId,
        /// The chunk's SHA-256.
        hash: ChunkHash,
    },
    /// `POST /v1/lists/{list}/files/have`: which of these chunks the
    /// mailbox holds, as `Response::Have` in the same order. At most
    /// [`MAX_CHUNK_HASHES`].
    HaveChunks {
        /// The list whose mailbox to ask.
        list: ListId,
        /// The chunks to ask about.
        hashes: Vec<ChunkHash>,
    },
    /// `POST /v1/lists/{list}/files/wanted`: asks the list's devices to
    /// upload these chunks again. At most [`MAX_CHUNK_HASHES`]. Answers
    /// `Done`; the relay wakes the list's devices.
    WantChunks {
        /// The list whose devices to ask.
        list: ListId,
        /// The chunks wanted.
        hashes: Vec<ChunkHash>,
    },
    /// `POST /v1/files/wanted`: the open requests in these lists, as
    /// `Response::Wanted`. Lists the caller can't read are left out.
    Wanted {
        /// The lists to ask about.
        lists: Vec<ListId>,
    },
    /// `PUT /v1/help/{request}`: a recovery helper's part, sealed to a new
    /// device's help request (docs/adr/0053), at most [`MAX_HELP_BLOB`]
    /// bytes. Members only; at most [`MAX_HELP_PARTS`] per request and
    /// [`MAX_HELP_PARTS_TOTAL`] kept in all (`QuotaExceeded` past either),
    /// the same blob again is `Done` and stored once. Kept
    /// [`HELP_STAY_MS`].
    PutHelp {
        /// The new device's help request; in the path as 32 lowercase hex
        /// digits.
        request: HelpRequestId,
        /// The sealed part (`todomu_crypto::seal_part`).
        blob: Vec<u8>,
    },
    /// `GET /v1/help/{request}`: every part posted for the request and
    /// still kept, oldest first, as `Response::Help`; an empty list for a
    /// request nobody answered (or whose parts expired). No session: the
    /// request id is the capability, and the parts are sealed. Reading
    /// doesn't delete, so the new device can poll.
    GetHelp {
        /// The new device's help request.
        request: HelpRequestId,
    },
}

/// The SHA-256 of an encrypted file chunk: its name in the mailbox.
pub type ChunkHash = [u8; 32];

/// The largest chunk the relay takes: 1 MiB of file plus the version byte
/// and the tag (`todomu_crypto::FILE_CHUNK` + `FILE_CHUNK_OVERHEAD`).
pub const MAX_CHUNK: usize = (1 << 20) + 17;

/// How long the relay keeps a chunk after its latest upload: 14 days.
pub const FILE_STAY_MS: u64 = 14 * 24 * 60 * 60 * 1000;

/// The most hashes one `HaveChunks` or `WantChunks` may name.
pub const MAX_CHUNK_HASHES: usize = 1024;

/// A pairing mailbox's id: 16 random bytes the new device picked.
pub type PairingChannel = [u8; 16];

/// The largest pairing blob the relay holds.
pub const MAX_PAIRING_BLOB: usize = 4096;

/// A help mailbox's id (docs/adr/0053): the new device's 16-byte request
/// id (`todomu_crypto::HelpRequest::request_id`).
pub type HelpRequestId = [u8; 16];

/// The largest sealed helper part the relay takes (a part sealed by
/// `todomu_crypto::seal_part` is 157 bytes).
pub const MAX_HELP_BLOB: usize = 256;

/// The most parts one help request holds.
pub const MAX_HELP_PARTS: usize = 8;

/// The most help parts a relay keeps at once, across every request, so
/// posting to made-up requests can't fill its disk (at most
/// [`MAX_HELP_BLOB`] each: about 26 MB).
pub const MAX_HELP_PARTS_TOTAL: u64 = 100_000;

/// How long the relay keeps a helper's part: 7 days from when it was
/// posted.
pub const HELP_STAY_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// The largest sealed invite a log entry carries (docs/adr/0022).
pub const MAX_SEALED_INVITE: usize = 4096;

impl Request {
    /// Whether the route needs a session token.
    pub fn needs_session(&self) -> bool {
        !matches!(
            self,
            Request::Challenge { .. }
                | Request::Register { .. }
                | Request::Login { .. }
                | Request::LinkLogin { .. }
                | Request::GetPairing { .. }
                | Request::GetHelp { .. }
                | Request::WebPushKey
                | Request::PostMoved { .. }
        )
    }

    /// Whether the route belongs to the file mailbox (docs/adr/0026).
    pub fn is_file_route(&self) -> bool {
        matches!(
            self,
            Request::PutChunk { .. }
                | Request::GetChunk { .. }
                | Request::HaveChunks { .. }
                | Request::WantChunks { .. }
                | Request::Wanted { .. }
        )
    }
}

/// A list I can access, for a new device to find its lists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListInfo {
    /// The list.
    pub id: ListId,
    /// Entries in the log.
    pub len: u64,
    /// Who signed the list's genesis. Devices check it again when they
    /// read the log.
    pub creator: UserId,
    /// Where the newest invite for me sits in the log, if there is one
    /// (docs/adr/0022). `Fetch` with `after` at this position and `limit`
    /// 1 returns just that entry.
    pub invite: Option<u64>,
}

/// Every answer, errors included.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Response {
    /// A login challenge, the answer to `Request::Challenge`.
    Challenge(Challenge),
    /// A session: send `token` as a bearer token for the next
    /// `expires_in_ms`. Relative, so a device whose clock is wrong still
    /// knows when to log in again.
    /// For a guest, `list` is the list its link opens.
    Session {
        /// The opaque session token. Secret.
        token: String,
        /// How long the session lasts from this answer, in milliseconds.
        expires_in_ms: u64,
        /// The list a guest's link opens; `None` for a member.
        list: Option<ListId>,
    },
    /// The lists the session can access, the answer to `Request::Lists`.
    Lists(Vec<ListInfo>),
    /// The answer to `Request::Append`.
    Appended {
        /// The log's length after the append.
        len: u64,
    },
    /// Entries after the cursor, and how many entries this caller may read
    /// in total (`len`). Fewer than `limit` entries with `after + n < len`
    /// can't happen; `after + n == len` means caught up.
    Entries {
        /// The stamped entries from position `after` on, in order.
        entries: Vec<Vec<u8>>,
        /// How many entries this session may read in all.
        len: u64,
    },
    /// The call succeeded and has nothing more to say.
    Done,
    /// Lists that need a round: their logs grew, they hold a new invite
    /// for me, or their file mailbox has news (empty after a timeout).
    Changed(Vec<ListId>),
    /// The call failed.
    Error(ApiError),
    /// A pairing mailbox's content.
    Pairing(Vec<u8>),
    /// The relay's VAPID public key: an uncompressed P-256 point, 65 bytes.
    WebPushKey(Vec<u8>),
    /// The signed `todomu_crypto::Moved` statements naming the session's
    /// identity as the new one.
    Moves(Vec<Vec<u8>>),
    /// A file chunk from the mailbox. Encoded as the raw chunk, with no
    /// version byte: decode it with [`Response::decode_chunk`].
    Chunk(Vec<u8>),
    /// Which of the asked chunks the mailbox holds.
    Have(Vec<bool>),
    /// Open requests for chunks, per list.
    Wanted(Vec<(ListId, Vec<ChunkHash>)>),
    /// A help mailbox's sealed parts, oldest first (docs/adr/0053).
    /// Before the skipped variants below: they would shift its index.
    Help(Vec<Vec<u8>>),
    /// `Entries` from a relay that compacts logs (docs/adr/0029), with
    /// `base`, the first position it still stores. On the wire it is
    /// `Entries` with the base after it ([`LogBase`]), which apps from
    /// before compaction don't read; it never travels as itself.
    #[serde(skip)]
    EntriesFrom {
        /// As in `Entries`.
        entries: Vec<Vec<u8>>,
        /// As in `Entries`.
        len: u64,
        /// The first position the relay still stores.
        base: u64,
    },
    /// A fetch from before `base`: the relay no longer has those entries,
    /// only the snapshot at `base` that stands in for them
    /// (docs/adr/0029). On the wire it is `Error(NoAccess)` with the base
    /// after it: an app from before compaction takes the list as one it
    /// can't read, and goes on with the others.
    #[serde(skip)]
    Compacted {
        /// The first position the relay still stores, where the snapshot
        /// sits.
        base: u64,
    },
}

/// What a relay that compacts logs appends to a fetch's answer
/// (docs/adr/0029). A decoder stops reading where the answer ends, so an
/// older app never sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogBase {
    /// The first position the relay still stores; 0 for a log never
    /// compacted.
    pub base: u64,
}

/// The largest snapshot entry a relay takes (docs/adr/0029), against 256 KiB
/// for any other entry (`Quotas::max_entry_bytes`; older relays took 64 KiB).
pub const MAX_SNAPSHOT_ENTRY: usize = 16 << 20;

/// Why a call failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorCode {
    /// Malformed request or entry.
    BadRequest,
    /// No session, or it expired: log in again.
    Unauthenticated,
    /// The challenge is unknown, used, expired, or the signature or proof
    /// of work doesn't verify.
    ChallengeFailed,
    /// Login for an identity the server has never seen: register first.
    Unregistered,
    /// Not a current member of this list (or the link no longer works).
    NoAccess,
    /// Unknown route, an empty pairing mailbox, a chunk the mailbox doesn't
    /// hold, an identity without a recovery pin, or a feature this relay
    /// doesn't offer.
    NotFound,
    /// Something is already there and differs (a link registered with
    /// another key, a pairing channel already used, another recovery pin, …).
    Conflict,
    /// An entry or batch is larger than allowed.
    TooLarge,
    /// A plan limit (lists, log size) is reached.
    QuotaExceeded,
    /// Too many requests; see `retry_after_ms`.
    RateLimited,
    /// The relay failed; try again later.
    Internal,
    /// This identity moved to a new one (docs/adr/0025): it can't log in
    /// any more.
    Moved,
}

/// A failed call's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    /// Why it failed.
    pub code: ErrorCode,
    /// With `RateLimited`: how long to wait before trying again, in
    /// milliseconds. `None` otherwise.
    pub retry_after_ms: Option<u64>,
}

impl ApiError {
    /// An error with no wait.
    pub fn new(code: ErrorCode) -> Self {
        Self {
            code,
            retry_after_ms: None,
        }
    }
}

impl From<ErrorCode> for ApiError {
    fn from(code: ErrorCode) -> Self {
        Self::new(code)
    }
}

impl Response {
    /// The HTTP status this response is sent with.
    pub fn status(&self) -> u16 {
        if let Response::Compacted { .. } = self {
            return 403;
        }
        let Response::Error(e) = self else { return 200 };
        match e.code {
            ErrorCode::BadRequest => 400,
            ErrorCode::Unauthenticated | ErrorCode::ChallengeFailed => 401,
            ErrorCode::NoAccess | ErrorCode::QuotaExceeded | ErrorCode::Moved => 403,
            ErrorCode::Unregistered | ErrorCode::NotFound => 404,
            ErrorCode::Conflict => 409,
            ErrorCode::TooLarge => 413,
            ErrorCode::RateLimited => 429,
            ErrorCode::Internal => 500,
        }
    }

    /// The response body to send: `0x01 ‖ postcard(self)`, but the raw
    /// bytes for `Chunk`, and `Entries` or `Error(NoAccess)` followed by
    /// the [`LogBase`] for `EntriesFrom` and `Compacted`.
    pub fn encode(&self) -> Vec<u8> {
        let with_base = |mut body: Vec<u8>, base: u64| {
            body.extend(postcard::to_allocvec(&LogBase { base }).expect("a base serializes"));
            body
        };
        match self {
            Response::Chunk(raw) => raw.clone(),
            Response::EntriesFrom { entries, len, base } => {
                // `Entries`, field by field, without copying the entries.
                let mut body = vec![BODY_V1, ENTRIES_TAG];
                body.extend(
                    postcard::to_allocvec(&(entries, len))
                        .expect("protocol bodies always serialize"),
                );
                with_base(body, *base)
            }
            Response::Compacted { base } => with_base(
                encode_body(&Response::Error(ErrorCode::NoAccess.into())),
                *base,
            ),
            other => encode_body(other),
        }
    }

    /// The answer to a `GetChunk`: a 200 is the raw chunk; anything else
    /// is an encoded response (an error).
    pub fn decode_chunk(status: u16, body: &[u8]) -> Result<Response, RouteError> {
        if status == 200 {
            Ok(Response::Chunk(body.to_vec()))
        } else {
            decode_body(body)
        }
    }

    /// Decodes a response body. Anything else (a proxy's HTML error page,
    /// say) is an error for the caller to treat like a network failure.
    ///
    /// A fetch's answer with a log base after it (docs/adr/0029) comes back
    /// as `EntriesFrom` or `Compacted`.
    pub fn decode(body: &[u8]) -> Result<Response, RouteError> {
        let Some((&BODY_V1, rest)) = body.split_first() else {
            return Err(RouteError::BadBody);
        };
        let (resp, more): (Response, _) =
            postcard::take_from_bytes(rest).map_err(|_| RouteError::BadBody)?;
        let Ok(LogBase { base }) = postcard::from_bytes(more) else {
            return Ok(resp);
        };
        Ok(match resp {
            Response::Entries { entries, len } => Response::EntriesFrom { entries, len, base },
            Response::Error(e) if e.code == ErrorCode::NoAccess => Response::Compacted { base },
            other => other,
        })
    }
}

/// `Entries`' variant index in [`Response`].
const ENTRIES_TAG: u8 = 4;

pub(crate) fn encode_body<T: Serialize>(v: &T) -> Vec<u8> {
    let mut out = vec![BODY_V1];
    out.extend(postcard::to_allocvec(v).expect("protocol bodies always serialize"));
    out
}

pub(crate) fn decode_body<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, RouteError> {
    match body.split_first() {
        Some((&BODY_V1, rest)) => postcard::from_bytes(rest).map_err(|_| RouteError::BadBody),
        _ => Err(RouteError::BadBody),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How an app from before compaction decodes a body.
    fn old_decode(body: &[u8]) -> Response {
        decode_body(body).unwrap()
    }

    #[test]
    fn a_log_base_rides_after_the_answer() {
        let entries = vec![vec![1, 2, 3], vec![4; 300]];
        let from = Response::EntriesFrom {
            entries: entries.clone(),
            len: 9,
            base: 5,
        };
        let plain = Response::Entries {
            entries: entries.clone(),
            len: 9,
        };
        let body = from.encode();
        // The same bytes as `Entries`, then the base.
        assert!(body.starts_with(&plain.encode()));
        assert_eq!(old_decode(&body), plain);
        assert_eq!(Response::decode(&body).unwrap(), from);
        assert_eq!(from.status(), 200);
        // From a relay that doesn't compact: plain entries.
        assert_eq!(Response::decode(&plain.encode()).unwrap(), plain);

        let refused = Response::Compacted { base: 5 };
        let body = refused.encode();
        assert_eq!(
            old_decode(&body),
            Response::Error(ErrorCode::NoAccess.into())
        );
        assert_eq!(Response::decode(&body).unwrap(), refused);
        assert_eq!(refused.status(), 403);
        // A plain refusal stays one.
        let no = Response::Error(ErrorCode::NoAccess.into());
        assert_eq!(Response::decode(&no.encode()).unwrap(), no);
    }
}
