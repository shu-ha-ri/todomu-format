//! The HTTP mapping of [`Request`].

use crate::{
    ChunkHash, Purpose, PushDevice, PushToken, Request, Signature, decode_body, encode_body,
};
use serde::{Deserialize, Serialize};
use todomu_model::{ListId, ShareLinkId, UserId};

const PREFIX: &str = "/v1";

/// The HTTP methods the relay's routes use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Method {
    /// `GET`
    Get,
    /// `POST`
    Post,
    /// `PUT`
    Put,
    /// `DELETE`
    Delete,
}

impl Method {
    /// The method's name, in upper case.
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Put => "PUT",
            Method::Delete => "DELETE",
        }
    }

    /// Parses an upper-case method name; `None` for any other method.
    pub fn parse(s: &str) -> Option<Method> {
        match s {
            "GET" => Some(Method::Get),
            "POST" => Some(Method::Post),
            "PUT" => Some(Method::Put),
            "DELETE" => Some(Method::Delete),
            _ => None,
        }
    }
}

/// One HTTP request to make. `path` includes the query and is relative to
/// the server's origin; send `bearer` as `Authorization: Bearer …` and the
/// body as `application/octet-stream`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequest {
    /// The HTTP method.
    pub method: Method,
    /// The path, `/v1/…`, with any query.
    pub path: String,
    /// The encoded body (`0x01 ‖ postcard(body)`), the raw chunk for
    /// `PutChunk`, or empty for a route without one.
    pub body: Vec<u8>,
    /// The session token to send, if any. [`Request::to_http`] leaves it
    /// `None` for the caller to fill in.
    pub bearer: Option<String>,
}

/// Why an incoming request doesn't map to a [`Request`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RouteError {
    /// No route has this method and path.
    #[error("no such route")]
    NotFound,
    /// The body isn't `0x01` followed by the route's body.
    #[error("malformed body")]
    BadBody,
    /// An id or hash in the path isn't in its one canonical form, or a
    /// query parameter is missing, unknown or malformed.
    #[error("malformed path or query")]
    BadPath,
}

#[derive(Serialize, Deserialize)]
struct ChallengeBody {
    purpose: Purpose,
}

#[derive(Serialize, Deserialize)]
struct RegisterBody {
    nonce: [u8; 32],
    sign_key: [u8; 32],
    agree_key: [u8; 32],
    signature: Signature,
    pow: u64,
}

#[derive(Serialize, Deserialize)]
struct LoginBody {
    nonce: [u8; 32],
    user: UserId,
    signature: Signature,
}

#[derive(Serialize, Deserialize)]
struct LinkLoginBody {
    nonce: [u8; 32],
    link: ShareLinkId,
    signature: Signature,
    pow: u64,
}

#[derive(Serialize, Deserialize)]
struct AppendBody {
    entries: Vec<Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
struct HashesBody {
    hashes: Vec<ChunkHash>,
}

#[derive(Serialize, Deserialize)]
struct ListsBody {
    lists: Vec<ListId>,
}

#[derive(Serialize, Deserialize)]
struct PutLinkBody {
    auth_key: [u8; 32],
}

#[derive(Serialize, Deserialize)]
struct WatchBody {
    lists: Vec<(ListId, u64)>,
}

#[derive(Serialize, Deserialize)]
struct PutPairingBody {
    blob: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct PutHelpBody {
    blob: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct PutWebPushBody {
    endpoint: String,
    schedule: Vec<crate::WebPushEntry>,
}

#[derive(Serialize, Deserialize)]
struct DeleteWebPushBody {
    endpoint: String,
}

#[derive(Serialize, Deserialize)]
struct RecoveryPinBody {
    pin: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct MovedBody {
    statement: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct PutPushBody {
    device: PushDevice,
    token: PushToken,
}

impl Request {
    /// The HTTP request for this call (`bearer` is filled in by the caller).
    pub fn to_http(&self) -> HttpRequest {
        let (method, path, body) = match self {
            Request::Challenge { purpose } => (
                Method::Post,
                format!("{PREFIX}/auth/challenge"),
                encode_body(&ChallengeBody { purpose: *purpose }),
            ),
            Request::Register {
                nonce,
                sign_key,
                agree_key,
                signature,
                pow,
            } => (
                Method::Post,
                format!("{PREFIX}/auth/register"),
                encode_body(&RegisterBody {
                    nonce: *nonce,
                    sign_key: *sign_key,
                    agree_key: *agree_key,
                    signature: *signature,
                    pow: *pow,
                }),
            ),
            Request::Login {
                nonce,
                user,
                signature,
            } => (
                Method::Post,
                format!("{PREFIX}/auth/login"),
                encode_body(&LoginBody {
                    nonce: *nonce,
                    user: *user,
                    signature: *signature,
                }),
            ),
            Request::LinkLogin {
                nonce,
                link,
                signature,
                pow,
            } => (
                Method::Post,
                format!("{PREFIX}/auth/link"),
                encode_body(&LinkLoginBody {
                    nonce: *nonce,
                    link: *link,
                    signature: *signature,
                    pow: *pow,
                }),
            ),
            Request::Lists => (Method::Get, format!("{PREFIX}/lists"), Vec::new()),
            Request::Append {
                list,
                entries,
                device,
            } => (
                Method::Post,
                match device {
                    // In the query, which relays before push ignore.
                    Some(d) => format!("{PREFIX}/lists/{}/entries?device={}", list, hex(d)),
                    None => format!("{PREFIX}/lists/{}/entries", list),
                },
                encode_body(&AppendBody {
                    entries: entries.clone(),
                }),
            ),
            Request::Fetch { list, after, limit } => (
                Method::Get,
                format!(
                    "{PREFIX}/lists/{}/entries?after={after}&limit={limit}",
                    list
                ),
                Vec::new(),
            ),
            Request::PutLink {
                list,
                link,
                auth_key,
            } => (
                Method::Put,
                format!("{PREFIX}/lists/{}/links/{}", list, link),
                encode_body(&PutLinkBody {
                    auth_key: *auth_key,
                }),
            ),
            Request::Watch { lists } => (
                Method::Post,
                format!("{PREFIX}/watch"),
                encode_body(&WatchBody {
                    lists: lists.clone(),
                }),
            ),
            Request::PutPairing { channel, blob } => (
                Method::Put,
                format!("{PREFIX}/pair/{}", hex(channel)),
                encode_body(&PutPairingBody { blob: blob.clone() }),
            ),
            Request::GetPairing { channel } => (
                Method::Get,
                format!("{PREFIX}/pair/{}", hex(channel)),
                Vec::new(),
            ),
            Request::PutHelp { request, blob } => (
                Method::Put,
                format!("{PREFIX}/help/{}", hex(request)),
                encode_body(&PutHelpBody { blob: blob.clone() }),
            ),
            Request::GetHelp { request } => (
                Method::Get,
                format!("{PREFIX}/help/{}", hex(request)),
                Vec::new(),
            ),
            Request::PutPush { device, token } => (
                Method::Put,
                format!("{PREFIX}/push"),
                encode_body(&PutPushBody {
                    device: *device,
                    token: token.clone(),
                }),
            ),
            Request::WebPushKey => (Method::Get, format!("{PREFIX}/webpush/key"), Vec::new()),
            Request::PutWebPush { endpoint, schedule } => (
                Method::Put,
                format!("{PREFIX}/webpush"),
                encode_body(&PutWebPushBody {
                    endpoint: endpoint.clone(),
                    schedule: schedule.clone(),
                }),
            ),
            Request::DeleteWebPush { endpoint } => (
                Method::Delete,
                format!("{PREFIX}/webpush"),
                encode_body(&DeleteWebPushBody {
                    endpoint: endpoint.clone(),
                }),
            ),
            Request::PutRecoveryPin { pin } => (
                Method::Put,
                format!("{PREFIX}/recovery-key"),
                encode_body(&RecoveryPinBody { pin: pin.clone() }),
            ),
            Request::Moves => (Method::Get, format!("{PREFIX}/moved"), Vec::new()),
            Request::PutChunk { list, hash, chunk } => (
                Method::Put,
                format!("{PREFIX}/lists/{}/files/{}", list, hex(hash)),
                // The raw chunk, so an app can send it from its own file.
                chunk.clone(),
            ),
            Request::GetChunk { list, hash } => (
                Method::Get,
                format!("{PREFIX}/lists/{}/files/{}", list, hex(hash)),
                Vec::new(),
            ),
            Request::HaveChunks { list, hashes } => (
                Method::Post,
                format!("{PREFIX}/lists/{}/files/have", list),
                encode_body(&HashesBody {
                    hashes: hashes.clone(),
                }),
            ),
            Request::WantChunks { list, hashes } => (
                Method::Post,
                format!("{PREFIX}/lists/{}/files/wanted", list),
                encode_body(&HashesBody {
                    hashes: hashes.clone(),
                }),
            ),
            Request::Wanted { lists } => (
                Method::Post,
                format!("{PREFIX}/files/wanted"),
                encode_body(&ListsBody {
                    lists: lists.clone(),
                }),
            ),
            Request::PostMoved { statement } => (
                Method::Post,
                format!("{PREFIX}/moved"),
                encode_body(&MovedBody {
                    statement: statement.clone(),
                }),
            ),
        };
        HttpRequest {
            method,
            path,
            body,
            bearer: None,
        }
    }

    /// Parses an incoming HTTP request (server side). `path` may include a
    /// query.
    pub fn from_http(method: Method, path: &str, body: &[u8]) -> Result<Request, RouteError> {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let rest = path.strip_prefix(PREFIX).ok_or(RouteError::NotFound)?;
        let segs: Vec<&str> = rest.split('/').skip(1).collect();
        match (method, segs.as_slice()) {
            (Method::Post, ["auth", "challenge"]) => {
                let b: ChallengeBody = decode_body(body)?;
                Ok(Request::Challenge { purpose: b.purpose })
            }
            (Method::Post, ["auth", "register"]) => {
                let b: RegisterBody = decode_body(body)?;
                Ok(Request::Register {
                    nonce: b.nonce,
                    sign_key: b.sign_key,
                    agree_key: b.agree_key,
                    signature: b.signature,
                    pow: b.pow,
                })
            }
            (Method::Post, ["auth", "login"]) => {
                let b: LoginBody = decode_body(body)?;
                Ok(Request::Login {
                    nonce: b.nonce,
                    user: b.user,
                    signature: b.signature,
                })
            }
            (Method::Post, ["auth", "link"]) => {
                let b: LinkLoginBody = decode_body(body)?;
                Ok(Request::LinkLogin {
                    nonce: b.nonce,
                    link: b.link,
                    signature: b.signature,
                    pow: b.pow,
                })
            }
            (Method::Get, ["lists"]) => Ok(Request::Lists),
            (Method::Post, ["lists", list, "entries"]) => {
                let b: AppendBody = decode_body(body)?;
                let mut device = None;
                for pair in query.split('&').filter(|p| !p.is_empty()) {
                    match pair.split_once('=') {
                        Some(("device", v)) => device = Some(parse_hex(v)?),
                        _ => return Err(RouteError::BadPath),
                    }
                }
                Ok(Request::Append {
                    list: ListId(parse_id(list)?),
                    entries: b.entries,
                    device,
                })
            }
            (Method::Get, ["lists", list, "entries"]) => {
                let mut after = None;
                let mut limit = None;
                for pair in query.split('&').filter(|p| !p.is_empty()) {
                    match pair.split_once('=') {
                        Some(("after", v)) => after = v.parse().ok(),
                        Some(("limit", v)) => limit = v.parse().ok(),
                        _ => return Err(RouteError::BadPath),
                    }
                }
                Ok(Request::Fetch {
                    list: ListId(parse_id(list)?),
                    after: after.ok_or(RouteError::BadPath)?,
                    limit: limit.ok_or(RouteError::BadPath)?,
                })
            }
            (Method::Put, ["lists", list, "links", link]) => {
                let b: PutLinkBody = decode_body(body)?;
                Ok(Request::PutLink {
                    list: ListId(parse_id(list)?),
                    link: ShareLinkId(parse_id(link)?),
                    auth_key: b.auth_key,
                })
            }
            (Method::Post, ["watch"]) => {
                let b: WatchBody = decode_body(body)?;
                Ok(Request::Watch { lists: b.lists })
            }
            (Method::Put, ["pair", channel]) => {
                let b: PutPairingBody = decode_body(body)?;
                Ok(Request::PutPairing {
                    channel: parse_hex(channel)?,
                    blob: b.blob,
                })
            }
            (Method::Get, ["pair", channel]) => Ok(Request::GetPairing {
                channel: parse_hex(channel)?,
            }),
            (Method::Put, ["help", request]) => {
                let b: PutHelpBody = decode_body(body)?;
                Ok(Request::PutHelp {
                    request: parse_hex(request)?,
                    blob: b.blob,
                })
            }
            (Method::Get, ["help", request]) => Ok(Request::GetHelp {
                request: parse_hex(request)?,
            }),
            (Method::Put, ["push"]) => {
                let b: PutPushBody = decode_body(body)?;
                Ok(Request::PutPush {
                    device: b.device,
                    token: b.token,
                })
            }
            (Method::Get, ["webpush", "key"]) => Ok(Request::WebPushKey),
            (Method::Put, ["webpush"]) => {
                let b: PutWebPushBody = decode_body(body)?;
                Ok(Request::PutWebPush {
                    endpoint: b.endpoint,
                    schedule: b.schedule,
                })
            }
            (Method::Delete, ["webpush"]) => {
                let b: DeleteWebPushBody = decode_body(body)?;
                Ok(Request::DeleteWebPush {
                    endpoint: b.endpoint,
                })
            }
            (Method::Put, ["recovery-key"]) => {
                let b: RecoveryPinBody = decode_body(body)?;
                Ok(Request::PutRecoveryPin { pin: b.pin })
            }
            (Method::Get, ["moved"]) => Ok(Request::Moves),
            (Method::Post, ["lists", list, "files", "have"]) => {
                let b: HashesBody = decode_body(body)?;
                Ok(Request::HaveChunks {
                    list: ListId(parse_id(list)?),
                    hashes: b.hashes,
                })
            }
            (Method::Post, ["lists", list, "files", "wanted"]) => {
                let b: HashesBody = decode_body(body)?;
                Ok(Request::WantChunks {
                    list: ListId(parse_id(list)?),
                    hashes: b.hashes,
                })
            }
            (Method::Put, ["lists", list, "files", hash]) => Ok(Request::PutChunk {
                list: ListId(parse_id(list)?),
                hash: parse_hex(hash)?,
                chunk: body.to_vec(),
            }),
            (Method::Get, ["lists", list, "files", hash]) => Ok(Request::GetChunk {
                list: ListId(parse_id(list)?),
                hash: parse_hex(hash)?,
            }),
            (Method::Post, ["files", "wanted"]) => {
                let b: ListsBody = decode_body(body)?;
                Ok(Request::Wanted { lists: b.lists })
            }
            (Method::Post, ["moved"]) => {
                let b: MovedBody = decode_body(body)?;
                Ok(Request::PostMoved {
                    statement: b.statement,
                })
            }
            _ => Err(RouteError::NotFound),
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Exactly `N` bytes as lowercase hex.
fn parse_hex<const N: usize>(s: &str) -> Result<[u8; N], RouteError> {
    if s.len() != 2 * N
        || !s
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(RouteError::BadPath);
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| RouteError::BadPath)?;
    }
    Ok(out)
}

fn parse_id(s: &str) -> Result<uuid::Uuid, RouteError> {
    // Only the canonical lowercase hyphenated form, so every id has one path.
    let u = uuid::Uuid::try_parse(s).map_err(|_| RouteError::BadPath)?;
    if u.hyphenated().to_string() != s {
        return Err(RouteError::BadPath);
    }
    Ok(u)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ApiError, ErrorCode, Response};

    #[test]
    fn every_request_round_trips() {
        let list = ListId::from_random_bytes([1; 16]);
        let link = ShareLinkId::from_random_bytes([2; 16]);
        let sig = Signature::from_bytes([7; 64]);
        let requests = [
            Request::Challenge {
                purpose: Purpose::LinkAccess,
            },
            Request::Register {
                nonce: [1; 32],
                sign_key: [2; 32],
                agree_key: [3; 32],
                signature: sig,
                pow: 99,
            },
            Request::Login {
                nonce: [1; 32],
                user: UserId([5; 32]),
                signature: sig,
            },
            Request::LinkLogin {
                nonce: [1; 32],
                link,
                signature: sig,
                pow: 3,
            },
            Request::Lists,
            Request::Append {
                list,
                entries: vec![vec![1, 2], vec![]],
                device: None,
            },
            Request::Append {
                list,
                entries: vec![vec![3]],
                device: Some([0xA5; 16]),
            },
            Request::Fetch {
                list,
                after: 10,
                limit: 500,
            },
            Request::PutLink {
                list,
                link,
                auth_key: [9; 32],
            },
            Request::Watch {
                lists: vec![(list, 4)],
            },
            Request::PutPairing {
                channel: [4; 16],
                blob: vec![1, 2, 3],
            },
            Request::GetPairing { channel: [5; 16] },
            Request::PutPush {
                device: [3; 16],
                token: crate::PushToken {
                    service: crate::PushService::ApnsSandbox,
                    token: vec![0xEE; 32],
                },
            },
            Request::WebPushKey,
            Request::PutWebPush {
                endpoint: "https://fcm.googleapis.com/fcm/send/abc".into(),
                schedule: vec![crate::WebPushEntry {
                    minute: 29_384_756,
                    payload: vec![7; crate::WEBPUSH_PAYLOAD],
                }],
            },
            Request::DeleteWebPush {
                endpoint: "https://web.push.apple.com/xyz".into(),
            },
            Request::PutRecoveryPin { pin: vec![1; 225] },
            Request::PostMoved {
                statement: vec![2; 289],
            },
            Request::Moves,
            Request::PutChunk {
                list,
                hash: [6; 32],
                chunk: vec![1; 100],
            },
            Request::GetChunk {
                list,
                hash: [7; 32],
            },
            Request::HaveChunks {
                list,
                hashes: vec![[8; 32], [9; 32]],
            },
            Request::WantChunks {
                list,
                hashes: vec![[10; 32]],
            },
            Request::Wanted { lists: vec![list] },
            Request::PutHelp {
                request: [0xC3; 16],
                blob: vec![1; 157],
            },
            Request::GetHelp {
                request: [0x0F; 16],
            },
        ];
        for r in requests {
            let h = r.to_http();
            assert_eq!(Request::from_http(h.method, &h.path, &h.body), Ok(r));
        }
    }

    #[test]
    fn bad_routes_and_ids() {
        let list = ListId::from_random_bytes([0xAB; 16]);
        let upper = list.to_string().to_uppercase();
        assert_eq!(
            Request::from_http(
                Method::Get,
                &format!("/v1/lists/{upper}/entries?after=0&limit=1"),
                &[]
            ),
            Err(RouteError::BadPath)
        );
        assert_eq!(
            Request::from_http(Method::Get, "/v2/lists", &[]),
            Err(RouteError::NotFound)
        );
        assert_eq!(
            Request::from_http(Method::Post, "/v1/auth/login", b"junk"),
            Err(RouteError::BadBody)
        );
        assert_eq!(
            Request::from_http(
                Method::Get,
                &format!("/v1/lists/{}/entries?after=1", list),
                &[]
            ),
            Err(RouteError::BadPath)
        );
    }

    #[test]
    fn help_routes() {
        let put = Request::PutHelp {
            request: [0xAB; 16],
            blob: vec![7; 3],
        }
        .to_http();
        assert_eq!(put.method, Method::Put);
        assert_eq!(put.path, format!("/v1/help/{}", "ab".repeat(16)));
        let get = Request::GetHelp { request: [1; 16] }.to_http();
        assert_eq!(get.method, Method::Get);
        assert_eq!(get.path, format!("/v1/help/{}", "01".repeat(16)));
        assert!(get.body.is_empty());
        assert!(!Request::GetHelp { request: [1; 16] }.needs_session());
        assert!(
            Request::PutHelp {
                request: [1; 16],
                blob: vec![]
            }
            .needs_session()
        );
        // Lowercase hex of exactly 16 bytes, nothing else.
        for bad in [
            "AB".repeat(16),
            "ab".repeat(15),
            "ab".repeat(17),
            format!("{}zz", "ab".repeat(15)),
        ] {
            assert_eq!(
                Request::from_http(Method::Get, &format!("/v1/help/{bad}"), &[]),
                Err(RouteError::BadPath)
            );
        }
        assert_eq!(
            Request::from_http(Method::Put, &format!("/v1/help/{}", "ab".repeat(16)), b"x"),
            Err(RouteError::BadBody)
        );
        assert_eq!(
            Request::from_http(
                Method::Delete,
                &format!("/v1/help/{}", "ab".repeat(16)),
                &[]
            ),
            Err(RouteError::NotFound)
        );

        let r = Response::Help(vec![vec![1, 2, 3], vec![4; 157]]);
        assert_eq!(r.status(), 200);
        assert_eq!(Response::decode(&r.encode()), Ok(r));
        assert_eq!(
            Response::decode(&Response::Help(vec![]).encode()),
            Ok(Response::Help(vec![]))
        );
    }

    #[test]
    fn responses_round_trip_with_status() {
        let r = Response::Error(ApiError {
            code: ErrorCode::RateLimited,
            retry_after_ms: Some(1500),
        });
        assert_eq!(r.status(), 429);
        assert_eq!(Response::decode(&r.encode()), Ok(r));
        assert_eq!(Response::Done.status(), 200);
        assert!(Response::decode(b"<html>").is_err());
    }

    #[test]
    fn a_listing_names_the_newest_invite() {
        let info = |invite| crate::ListInfo {
            id: ListId::from_random_bytes([1; 16]),
            len: 9,
            creator: UserId([5; 32]),
            invite,
        };
        let bytes = |invite| Response::Lists(vec![info(invite)]).encode();
        for invite in [None, Some(7)] {
            assert_eq!(
                Response::decode(&bytes(invite)),
                Ok(Response::Lists(vec![info(invite)]))
            );
        }
        // Appended: what was there before keeps its place.
        let (with, without) = (bytes(Some(7)), bytes(None));
        assert_eq!(with[..with.len() - 2], without[..without.len() - 1]);
        assert_eq!(with[with.len() - 2..], [1, 7]);
        assert_eq!(without[without.len() - 1..], [0]);
    }
}
