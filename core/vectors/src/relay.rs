//! Vectors for [The relay](../../../docs/spec/6-relay.md).
//!
//! Most vectors are encodings: request and response bodies
//! (`0x01 ‖ postcard`), routes and their queries, the sign-in challenge
//! and its signature, proof of work and receive stamps. They come from
//! the protocol crate's own encoders and decoders. A few drive the
//! reference client (`SyncEngine`) through a login, or the reference relay
//! (`todomu-relay`, in memory) through a short exchange, for rules that
//! only show in behaviour.

use crate::env::{NOW_MS, device, fixed_env};
use crate::{FORMAT, File, Vector, bytes_at, check_each, hex, str_at, unhex};
use serde_json::{Value, json};
use todomu_crypto::{
    AuthPurpose, GuestKey, KeyChangeReason, LinkAuthPublic, LinkKeys, ListKey, ShareLinkSecret,
    announce_key, chunk_hash, share_url,
};
use todomu_model::{DeviceId, ListId, ShareLinkId};
use todomu_protocol::{
    self as proto, ApiError, Challenge, ErrorCode, HttpRequest, ListInfo, Method, Purpose,
    PushService, PushToken, Request, Response, RouteError, Signature, WebPushEntry, pow,
};
#[cfg(feature = "relay")]
use todomu_relay::{Ctx, MemoryStore, Quotas, Relay, RelayConfig};
use todomu_sync::{LogEntry, Received, SyncEngine, SyncStep, Workspace};

const ORIGIN: &str = "https://sync.todomu.app";

/// The spec link for a heading anchor of 6-relay.md.
fn at(anchor: &str) -> String {
    format!("6-relay.md#{anchor}")
}

// ---------------------------------------------------------------------------
// Fixed values

fn list_a() -> ListId {
    ListId::from_random_bytes([0xa1; 16])
}

fn list_b() -> ListId {
    ListId::from_random_bytes([0xb2; 16])
}

fn link_a() -> ShareLinkId {
    ShareLinkId::from_random_bytes([0xc3; 16])
}

/// The challenge every signature vector signs: the spec's example.
fn spec_challenge(purpose: Purpose, pow_bits: u8) -> Challenge {
    Challenge {
        origin: ORIGIN.to_owned(),
        purpose,
        nonce: [0x2a; 32],
        issued_at_ms: 1_700_000_000_000,
        pow_bits,
    }
}

/// A test share link's secret and its link: never a real one.
fn link_secret() -> ShareLinkSecret {
    ShareLinkSecret::from_bytes([0x07; 32])
}

// ---------------------------------------------------------------------------
// JSON meanings

fn hexes(v: &[Vec<u8>]) -> Value {
    json!(v.iter().map(|b| hex(b)).collect::<Vec<_>>())
}

fn lid(l: &ListId) -> Value {
    json!(hex(l.as_bytes()))
}

fn name<T: std::fmt::Debug>(t: T) -> String {
    format!("{t:?}")
}

/// What a response means, as JSON. `Entries` carries `base` (`null` when
/// the relay sent none); `Compacted` is the `Error(NoAccess)` with a base.
fn response_json(r: &Response) -> Value {
    match r {
        Response::Challenge(c) => json!({
            "variant": "Challenge",
            "origin": c.origin,
            "purpose": name(c.purpose),
            "nonce": hex(&c.nonce),
            "issued_at_ms": c.issued_at_ms,
            "pow_bits": c.pow_bits,
        }),
        Response::Session {
            token,
            expires_in_ms,
            list,
        } => json!({
            "variant": "Session",
            "token": token,
            "expires_in_ms": expires_in_ms,
            "list": list.map(|l| hex(l.as_bytes())),
        }),
        Response::Lists(ls) => json!({
            "variant": "Lists",
            "lists": ls.iter().map(|i| json!({
                "id": lid(&i.id),
                "len": i.len,
                "creator": hex(&i.creator.0),
                "invite": i.invite,
            })).collect::<Vec<_>>(),
        }),
        Response::Appended { len } => json!({"variant": "Appended", "len": len}),
        Response::Entries { entries, len } => json!({
            "variant": "Entries", "entries": hexes(entries), "len": len, "base": null,
        }),
        Response::EntriesFrom { entries, len, base } => json!({
            "variant": "Entries", "entries": hexes(entries), "len": len, "base": base,
        }),
        Response::Done => json!({"variant": "Done"}),
        Response::Changed(ls) => json!({
            "variant": "Changed",
            "lists": ls.iter().map(lid).collect::<Vec<_>>(),
        }),
        Response::Error(e) => json!({
            "variant": "Error",
            "code": name(e.code),
            "retry_after_ms": e.retry_after_ms,
        }),
        Response::Pairing(b) => json!({"variant": "Pairing", "blob": hex(b)}),
        Response::WebPushKey(k) => json!({"variant": "WebPushKey", "key": hex(k)}),
        Response::Moves(s) => json!({"variant": "Moves", "statements": hexes(s)}),
        Response::Chunk(c) => json!({"variant": "Chunk", "chunk": hex(c)}),
        Response::Have(h) => json!({"variant": "Have", "have": h}),
        Response::Wanted(w) => json!({
            "variant": "Wanted",
            "lists": w.iter().map(|(l, hs)| json!({
                "list": lid(l),
                "hashes": hs.iter().map(|h| hex(h)).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        }),
        Response::Help(p) => json!({"variant": "Help", "parts": hexes(p)}),
        Response::Compacted { base } => json!({
            "variant": "Compacted", "code": "NoAccess", "base": base,
        }),
    }
}

/// What a request means, as JSON.
fn request_json(r: &Request) -> Value {
    let hashes = |hs: &[[u8; 32]]| json!(hs.iter().map(|h| hex(h)).collect::<Vec<_>>());
    match r {
        Request::Challenge { purpose } => json!({"route": "Challenge", "purpose": name(purpose)}),
        Request::Register {
            nonce,
            sign_key,
            agree_key,
            signature,
            pow,
        } => json!({
            "route": "Register",
            "nonce": hex(nonce),
            "sign_key": hex(sign_key),
            "agree_key": hex(agree_key),
            "signature": hex(&signature.to_bytes()),
            "pow": pow,
        }),
        Request::Login {
            nonce,
            user,
            signature,
        } => json!({
            "route": "Login",
            "nonce": hex(nonce),
            "user": hex(&user.0),
            "signature": hex(&signature.to_bytes()),
        }),
        Request::LinkLogin {
            nonce,
            link,
            signature,
            pow,
        } => json!({
            "route": "LinkLogin",
            "nonce": hex(nonce),
            "link": hex(link.as_bytes()),
            "signature": hex(&signature.to_bytes()),
            "pow": pow,
        }),
        Request::Lists => json!({"route": "Lists"}),
        Request::Append {
            list,
            entries,
            device,
        } => json!({
            "route": "Append",
            "list": lid(list),
            "entries": hexes(entries),
            "device": device.map(|d| hex(&d)),
        }),
        Request::Fetch { list, after, limit } => json!({
            "route": "Fetch", "list": lid(list), "after": after, "limit": limit,
        }),
        Request::PutLink {
            list,
            link,
            auth_key,
        } => json!({
            "route": "PutLink",
            "list": lid(list),
            "link": hex(link.as_bytes()),
            "auth_key": hex(auth_key),
        }),
        Request::Watch { lists } => json!({
            "route": "Watch",
            "lists": lists.iter().map(|(l, n)| json!({"list": lid(l), "read": n})).collect::<Vec<_>>(),
        }),
        Request::PutPush { device, token } => json!({
            "route": "PutPush",
            "device": hex(device),
            "service": name(token.service),
            "token": hex(&token.token),
        }),
        Request::PutPairing { channel, blob } => json!({
            "route": "PutPairing", "channel": hex(channel), "blob": hex(blob),
        }),
        Request::GetPairing { channel } => json!({"route": "GetPairing", "channel": hex(channel)}),
        Request::WebPushKey => json!({"route": "WebPushKey"}),
        Request::PutWebPush { endpoint, schedule } => json!({
            "route": "PutWebPush",
            "endpoint": endpoint,
            "schedule": schedule.iter().map(|e| json!({
                "minute": e.minute, "payload": hex(&e.payload),
            })).collect::<Vec<_>>(),
        }),
        Request::DeleteWebPush { endpoint } => {
            json!({"route": "DeleteWebPush", "endpoint": endpoint})
        }
        Request::PutRecoveryPin { pin } => json!({"route": "PutRecoveryPin", "pin": hex(pin)}),
        Request::PostMoved { statement } => {
            json!({"route": "PostMoved", "statement": hex(statement)})
        }
        Request::Moves => json!({"route": "Moves"}),
        Request::PutChunk { list, hash, chunk } => json!({
            "route": "PutChunk", "list": lid(list), "hash": hex(hash), "chunk": hex(chunk),
        }),
        Request::GetChunk { list, hash } => json!({
            "route": "GetChunk", "list": lid(list), "hash": hex(hash),
        }),
        Request::HaveChunks { list, hashes: hs } => json!({
            "route": "HaveChunks", "list": lid(list), "hashes": hashes(hs),
        }),
        Request::WantChunks { list, hashes: hs } => json!({
            "route": "WantChunks", "list": lid(list), "hashes": hashes(hs),
        }),
        Request::Wanted { lists } => json!({
            "route": "Wanted", "lists": lists.iter().map(lid).collect::<Vec<_>>(),
        }),
        Request::PutHelp { request, blob } => json!({
            "route": "PutHelp", "request": hex(request), "blob": hex(blob),
        }),
        Request::GetHelp { request } => json!({"route": "GetHelp", "request": hex(request)}),
    }
}

fn http_json(h: &HttpRequest) -> Value {
    json!({
        "method": h.method.as_str(),
        "path": h.path,
        "body": hex(&h.body),
        "bearer": h.bearer,
    })
}

// ---------------------------------------------------------------------------
// Check helpers

fn same(what: &str, got: &Value, want: Option<&Value>) -> Result<(), String> {
    match want {
        Some(w) if w == got => Ok(()),
        Some(w) => Err(format!("{what}: got {got}, expected {w}")),
        None => Err(format!("`{what}` missing from the vector")),
    }
}

fn u64_at(v: &Value, key: &str) -> Result<u64, String> {
    v.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("`{key}` isn't a number"))
}

fn arr32(v: &Value, key: &str) -> Result<[u8; 32], String> {
    bytes_at(v, key)?
        .try_into()
        .map_err(|_| format!("`{key}` isn't 32 bytes"))
}

#[cfg(feature = "relay")]
fn purpose_of(s: &str) -> Result<Purpose, String> {
    match s {
        "Register" => Ok(Purpose::Register),
        "Login" => Ok(Purpose::Login),
        "LinkAccess" => Ok(Purpose::LinkAccess),
        _ => Err(format!("unknown purpose `{s}`")),
    }
}

fn method_of(v: &Value) -> Result<Option<Method>, String> {
    Ok(Method::parse(str_at(v, "method")?))
}

// ---------------------------------------------------------------------------
// response-body, response-unreadable, error-codes

fn response_vector(name: &str, anchor: &str, description: &str, r: &Response) -> Vector {
    let body = r.encode();
    let mut input = json!({"body": hex(&body)});
    if let Response::Chunk(_) = r {
        input["get_chunk_status"] = json!(200);
    }
    let mut expect = json!({"status": r.status(), "response": response_json(r)});
    if matches!(r, Response::EntriesFrom { .. } | Response::Compacted { .. }) {
        expect["older_reader"] = older_reader(&body).expect("an older reader reads it");
    }
    Vector::new(
        name,
        "response-body",
        &at(anchor),
        description,
        input,
        expect,
    )
}

/// How a reader that doesn't know the log base reads a body: one value,
/// ignoring what follows it.
fn older_reader(body: &[u8]) -> Result<Value, String> {
    let rest = match body.split_first() {
        Some((&proto::BODY_V1, rest)) => rest,
        _ => return Err("no body version".into()),
    };
    let (r, _): (Response, _) =
        postcard::take_from_bytes(rest).map_err(|e| format!("older reader: {e}"))?;
    Ok(response_json(&r))
}

fn check_response(v: &Vector) -> Result<(), String> {
    let body = bytes_at(&v.input, "body")?;
    let r = match v.input.get("get_chunk_status").and_then(Value::as_u64) {
        Some(status) => Response::decode_chunk(status as u16, &body),
        None => Response::decode(&body),
    }
    .map_err(|e| format!("doesn't decode: {e}"))?;
    same("response", &response_json(&r), v.expect.get("response"))?;
    same("status", &json!(r.status()), v.expect.get("status"))?;
    // `canonical: false`: the body has more after its value, which a reader
    // ignores.
    let canonical = v.expect.get("canonical") != Some(&json!(false));
    let again = r.encode();
    if canonical && again != body || !canonical && (again == body || !body.starts_with(&again)) {
        return Err(format!("encodes back as {}", hex(&again)));
    }
    if let Some(old) = v.expect.get("older_reader") {
        same("older_reader", &older_reader(&body)?, Some(old))?;
    }
    Ok(())
}

fn unreadable_vector(name: &str, anchor: &str, description: &str, body: &[u8]) -> Vector {
    assert!(Response::decode(body).is_err(), "{name} must not decode");
    Vector::new(
        name,
        "response-unreadable",
        &at(anchor),
        description,
        json!({"body": hex(body)}),
        json!({"readable": false}),
    )
}

fn check_unreadable(v: &Vector) -> Result<(), String> {
    let body = bytes_at(&v.input, "body")?;
    match Response::decode(&body) {
        Err(_) => same("readable", &json!(false), v.expect.get("readable")),
        Ok(r) => Err(format!("decodes as {}", response_json(&r))),
    }
}

const ERROR_CODES: [ErrorCode; 12] = [
    ErrorCode::BadRequest,
    ErrorCode::Unauthenticated,
    ErrorCode::ChallengeFailed,
    ErrorCode::Unregistered,
    ErrorCode::NoAccess,
    ErrorCode::NotFound,
    ErrorCode::Conflict,
    ErrorCode::TooLarge,
    ErrorCode::QuotaExceeded,
    ErrorCode::RateLimited,
    ErrorCode::Internal,
    ErrorCode::Moved,
];

fn error_codes_vector() -> Vector {
    let bodies: Vec<String> = ERROR_CODES
        .iter()
        .map(|c| hex(&Response::Error((*c).into()).encode()))
        .collect();
    let codes: Vec<Value> = ERROR_CODES
        .iter()
        .map(|c| json!({"code": name(c), "status": Response::Error((*c).into()).status()}))
        .collect();
    Vector::new(
        "every-error-code",
        "error-codes",
        &at("errors"),
        "Every ErrorCode as an Error body without a retry time, in index order, with the HTTP \
         status that mirrors it.",
        json!({"bodies": bodies}),
        json!({"codes": codes}),
    )
}

fn check_error_codes(v: &Vector) -> Result<(), String> {
    let bodies = v
        .input
        .get("bodies")
        .and_then(Value::as_array)
        .ok_or("`bodies` isn't a list")?;
    let mut got = Vec::new();
    for b in bodies {
        let body = b.as_str().and_then(unhex).ok_or("a body isn't hex")?;
        match Response::decode(&body) {
            Ok(r @ Response::Error(ApiError { code, .. })) => {
                got.push(json!({"code": name(code), "status": r.status()}));
            }
            other => return Err(format!("{} isn't an error: {other:?}", hex(&body))),
        }
    }
    same("codes", &json!(got), v.expect.get("codes"))
}

// ---------------------------------------------------------------------------
// request-http, request-refused

fn request_vector(name: &str, anchor: &str, description: &str, r: &Request) -> Vector {
    let h = r.to_http();
    Vector::new(
        name,
        "request-http",
        &at(anchor),
        description,
        json!({"method": h.method.as_str(), "path": h.path, "body": hex(&h.body)}),
        json!({
            "request": request_json(r),
            "needs_session": r.needs_session(),
            "canonical": true,
        }),
    )
}

/// A request that parses but isn't written that way by `to_http`.
fn lenient_vector(
    name: &str,
    anchor: &str,
    description: &str,
    method: Method,
    path: &str,
    body: &[u8],
) -> Vector {
    let r = Request::from_http(method, path, body).expect("it parses");
    let h = r.to_http();
    let canonical = h.method == method && h.path == path && h.body == body;
    Vector::new(
        name,
        "request-http",
        &at(anchor),
        description,
        json!({"method": method.as_str(), "path": path, "body": hex(body)}),
        json!({
            "request": request_json(&r),
            "needs_session": r.needs_session(),
            "canonical": canonical,
        }),
    )
}

fn check_request(v: &Vector) -> Result<(), String> {
    let method = method_of(&v.input)?.ok_or("unknown method")?;
    let path = str_at(&v.input, "path")?;
    let body = bytes_at(&v.input, "body")?;
    let r = Request::from_http(method, path, &body).map_err(|e| format!("refused: {e}"))?;
    same("request", &request_json(&r), v.expect.get("request"))?;
    same(
        "needs_session",
        &json!(r.needs_session()),
        v.expect.get("needs_session"),
    )?;
    let h = r.to_http();
    let canonical = h.method == method && h.path == path && h.body == body;
    same("canonical", &json!(canonical), v.expect.get("canonical"))
}

/// What the relay answers a request that doesn't map to a route, and why.
fn refusal(method: &str, path: &str, body: &[u8]) -> Value {
    let (error, because) = match Method::parse(method) {
        None => ("NotFound", "method"),
        Some(m) => match Request::from_http(m, path, body) {
            Ok(r) => return json!({"parsed": request_json(&r)}),
            Err(RouteError::NotFound) => ("NotFound", "route"),
            Err(RouteError::BadPath) => ("BadRequest", "path"),
            Err(RouteError::BadBody) => ("BadRequest", "body"),
        },
    };
    json!({"error": error, "because": because})
}

fn refused_vector(
    name: &str,
    anchor: &str,
    description: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> Vector {
    let expect = refusal(method, path, body);
    assert!(expect.get("error").is_some(), "{name} must be refused");
    Vector::new(
        name,
        "request-refused",
        &at(anchor),
        description,
        json!({"method": method, "path": path, "body": hex(body)}),
        expect,
    )
}

fn check_refused(v: &Vector) -> Result<(), String> {
    let got = refusal(
        str_at(&v.input, "method")?,
        str_at(&v.input, "path")?,
        &bytes_at(&v.input, "body")?,
    );
    if got == v.expect {
        Ok(())
    } else {
        Err(format!("got {got}, expected {}", v.expect))
    }
}

// ---------------------------------------------------------------------------
// auth-signature, auth-verify

/// Who signs a challenge: a member (person `n`'s identity) or a guest (a
/// share link's auth key, from its secret and id).
type Signer = Box<dyn Fn(&Challenge) -> [u8; 64]>;

fn signer_key(signer: &Value) -> Result<(Signer, [u8; 32]), String> {
    if let Some(person) = signer.get("person").and_then(Value::as_u64) {
        let id = crate::env::identity(person as u8);
        let public = id.public().sign;
        return Ok((
            Box::new(move |c: &Challenge| id.sign_auth(&c.auth()).expect("signs")),
            public,
        ));
    }
    let secret = ShareLinkSecret::from_bytes(arr32(signer, "link_secret")?);
    let link: [u8; 16] = bytes_at(signer, "link")?
        .try_into()
        .map_err(|_| "`link` isn't 16 bytes")?;
    let keys = LinkKeys::derive(&secret, &ShareLinkId(uuid::Uuid::from_bytes(link)));
    let public = keys.auth_public().0;
    Ok((
        Box::new(move |c: &Challenge| keys.sign_auth(&c.auth()).expect("signs")),
        public,
    ))
}

fn challenge_in(v: &Value) -> Result<Challenge, String> {
    match Response::decode(&bytes_at(v, "challenge")?) {
        Ok(Response::Challenge(c)) => Ok(c),
        other => Err(format!("`challenge` isn't a Challenge body: {other:?}")),
    }
}

fn signature_expect(input: &Value) -> Result<Value, String> {
    let c = challenge_in(input)?;
    let (sign, public) = signer_key(input.get("signer").ok_or("no `signer`")?)?;
    let signature = sign(&c);
    LinkAuthPublic(public)
        .verify_auth(&c.auth(), &signature)
        .map_err(|e| format!("doesn't verify: {e}"))?;
    Ok(json!({
        "signed_purpose": AuthPurpose::from(c.purpose) as u8,
        "public_key": hex(&public),
        "signature": hex(&signature),
    }))
}

fn signature_vector(name: &str, anchor: &str, description: &str, input: Value) -> Vector {
    let expect = signature_expect(&input).expect("signs");
    Vector::new(
        name,
        "auth-signature",
        &at(anchor),
        description,
        input,
        expect,
    )
}

fn check_signature(v: &Vector) -> Result<(), String> {
    let got = signature_expect(&v.input)?;
    if got == v.expect {
        Ok(())
    } else {
        Err(format!("got {got}, expected {}", v.expect))
    }
}

fn verify_valid(input: &Value) -> Result<bool, String> {
    let c = challenge_in(input)?;
    let public = arr32(input, "public_key")?;
    let signature: [u8; 64] = bytes_at(input, "signature")?
        .try_into()
        .map_err(|_| "`signature` isn't 64 bytes")?;
    Ok(LinkAuthPublic(public)
        .verify_auth(&c.auth(), &signature)
        .is_ok())
}

fn verify_vector(name: &str, anchor: &str, description: &str, input: Value) -> Vector {
    let valid = verify_valid(&input).expect("well formed");
    Vector::new(
        name,
        "auth-verify",
        &at(anchor),
        description,
        input,
        json!({"valid": valid}),
    )
}

fn check_verify(v: &Vector) -> Result<(), String> {
    same(
        "valid",
        &json!(verify_valid(&v.input)?),
        v.expect.get("valid"),
    )
}

// ---------------------------------------------------------------------------
// pow, pow-solve

const POW_DOMAIN: &[u8] = b"todomu/v1/pow\0";

fn zero_bits(digest: &[u8]) -> u32 {
    let mut zeros = 0;
    for b in digest {
        if *b == 0 {
            zeros += 8;
        } else {
            zeros += b.leading_zeros();
            break;
        }
    }
    zeros
}

fn pow_expect(input: &Value) -> Result<Value, String> {
    let nonce = arr32(input, "nonce")?;
    let solution = u64_at(input, "solution")?;
    let bits = u8::try_from(u64_at(input, "bits")?).map_err(|_| "`bits` over 255")?;
    // How many zero bits the reference counts: the most `bits` it accepts.
    let counted = (1..=255u8)
        .take_while(|b| pow::check(&nonce, solution, *b))
        .count() as u32;
    let mut hashed = POW_DOMAIN.to_vec();
    hashed.extend_from_slice(&nonce);
    hashed.extend_from_slice(&solution.to_be_bytes());
    let digest = chunk_hash(&hashed);
    if zero_bits(&digest) != counted {
        return Err(format!(
            "the hashed layout gives {} zero bits, the reference {counted}",
            zero_bits(&digest)
        ));
    }
    Ok(json!({
        "valid": pow::check(&nonce, solution, bits),
        "zero_bits": counted,
        "hashed": hex(&hashed),
        "digest": hex(&digest),
    }))
}

fn pow_vector(name: &str, description: &str, nonce: [u8; 32], solution: u64, bits: u8) -> Vector {
    let input = json!({"nonce": hex(&nonce), "solution": solution, "bits": bits});
    let expect = pow_expect(&input).expect("pow vector");
    Vector::new(
        name,
        "pow",
        &at("proof-of-work"),
        description,
        input,
        expect,
    )
}

fn check_pow(v: &Vector) -> Result<(), String> {
    let got = pow_expect(&v.input)?;
    if got == v.expect {
        Ok(())
    } else {
        Err(format!("got {got}, expected {}", v.expect))
    }
}

fn pow_solve_vector(name: &str, description: &str, nonce: [u8; 32], bits: u8) -> Vector {
    Vector::new(
        name,
        "pow-solve",
        &at("proof-of-work"),
        description,
        json!({"nonce": hex(&nonce), "bits": bits}),
        json!({"solution": pow::solve(&nonce, bits), "max_bits": pow::MAX_BITS}),
    )
}

fn check_pow_solve(v: &Vector) -> Result<(), String> {
    let nonce = arr32(&v.input, "nonce")?;
    let bits = u8::try_from(u64_at(&v.input, "bits")?).map_err(|_| "`bits` over 255")?;
    same(
        "solution",
        &json!(pow::solve(&nonce, bits)),
        v.expect.get("solution"),
    )?;
    same("max_bits", &json!(pow::MAX_BITS), v.expect.get("max_bits"))
}

// ---------------------------------------------------------------------------
// client-login

/// Runs the reference client's login against the answers in `input`, and
/// says what it sent and whether it went on.
fn client_login(input: &Value) -> Result<Value, String> {
    let origin = str_at(input, "origin")?;
    let mut ws: Workspace<_> = match input.get("share_url") {
        Some(url) => Workspace::new_guest_with_key(
            DeviceId::from_random_bytes([0x99; 16]),
            fixed_env(99),
            url.as_str().ok_or("`share_url` isn't a string")?,
            GuestKey::from_bytes(arr32(input, "guest_key")?),
        )
        .map_err(|e| format!("not a share URL: {e:?}"))?,
        None => device(u64_at(input, "person")? as u8),
    };
    let mut engine = SyncEngine::new(origin);
    if input.get("register_first").and_then(Value::as_bool) == Some(true) {
        engine.register_first();
    }
    let SyncStep::Send(first) = engine.start(&mut ws) else {
        return Err("the round sent nothing".into());
    };
    let mut out = json!({"challenge_request": http_json(&first)});
    match engine.on_response(&mut ws, 200, &bytes_at(input, "challenge")?) {
        SyncStep::Done(_) => {
            out["answer"] = Value::Null;
            out["accepted"] = json!(false);
        }
        SyncStep::Send(answer) => {
            out["answer"] = http_json(&answer);
            out["accepted"] = json!(true);
            if input.get("session").is_some() {
                match engine.on_response(&mut ws, 200, &bytes_at(input, "session")?) {
                    SyncStep::Done(_) => out["session_accepted"] = json!(false),
                    SyncStep::Send(next) => {
                        out["session_accepted"] = json!(true);
                        out["next_bearer"] = json!(next.bearer);
                    }
                }
            }
        }
    }
    Ok(out)
}

fn client_login_vector(name: &str, anchor: &str, description: &str, input: Value) -> Vector {
    let expect = client_login(&input).expect("client login runs");
    Vector::new(
        name,
        "client-login",
        &at(anchor),
        description,
        input,
        expect,
    )
}

fn check_client_login(v: &Vector) -> Result<(), String> {
    let got = client_login(&v.input)?;
    if got == v.expect {
        Ok(())
    } else {
        Err(format!("got {got}, expected {}", v.expect))
    }
}

// ---------------------------------------------------------------------------
// receive-stamp, served-entry-refused

fn stamp_expect(input: &Value) -> Result<Value, String> {
    let now = u64_at(input, "received_at_ms")?;
    let entry = bytes_at(input, "entry")?;
    let served = Received::stamp(now, &entry);
    let back = Received::decode(&served).map_err(|e| format!("doesn't decode: {e:?}"))?;
    if back.entry.encode() != entry {
        return Err("the entry doesn't come back as it went in".into());
    }
    Ok(json!({"hour": back.hour, "served": hex(&served)}))
}

fn check_stamp(v: &Vector) -> Result<(), String> {
    let got = stamp_expect(&v.input)?;
    if got == v.expect {
        Ok(())
    } else {
        Err(format!("got {got}, expected {}", v.expect))
    }
}

fn served_refusal(served: &[u8]) -> Value {
    match Received::decode(served) {
        Ok(r) => json!({"hour": r.hour}),
        Err(e) => json!({"refused": name(e)}),
    }
}

fn check_served_refused(v: &Vector) -> Result<(), String> {
    let got = served_refusal(&bytes_at(&v.input, "served")?);
    if got.get("refused").is_none() {
        return Err(format!("decodes: {got}"));
    }
    if got == v.expect {
        Ok(())
    } else {
        Err(format!("got {got}, expected {}", v.expect))
    }
}

// ---------------------------------------------------------------------------
// limits

fn limits() -> Value {
    #[allow(unused_mut)]
    let mut limits = json!({
        "body_version": proto::BODY_V1,
        "received_version": todomu_sync::RECEIVED_V1,
        "pow_max_bits": pow::MAX_BITS,
        "max_push_token": proto::MAX_PUSH_TOKEN,
        "max_chunk": proto::MAX_CHUNK,
        "max_chunk_hashes": proto::MAX_CHUNK_HASHES,
        "max_pairing_blob": proto::MAX_PAIRING_BLOB,
        "max_help_blob": proto::MAX_HELP_BLOB,
        "max_help_parts": proto::MAX_HELP_PARTS,
        "max_help_parts_total": proto::MAX_HELP_PARTS_TOTAL,
        "max_sealed_invite": proto::MAX_SEALED_INVITE,
        "max_snapshot_entry": proto::MAX_SNAPSHOT_ENTRY,
        "webpush_payload": proto::WEBPUSH_PAYLOAD,
        "max_webpush_entries": proto::MAX_WEBPUSH_ENTRIES,
        "webpush_ahead_minutes": proto::WEBPUSH_AHEAD_MINUTES,
        "max_webpush_endpoint": proto::MAX_WEBPUSH_ENDPOINT,
        "file_stay_ms": proto::FILE_STAY_MS,
        "help_stay_ms": proto::HELP_STAY_MS,
    });
    #[cfg(feature = "relay")]
    {
        let cfg = RelayConfig::new(ORIGIN, [0; 32]);
        let q = Quotas::default();
        limits["relay"] = json!({
            "session_ttl_ms": cfg.session_ttl_ms,
            "challenge_ttl_ms": cfg.challenge_ttl_ms,
            "register_pow_bits": cfg.register_pow_bits,
            "link_pow_bits": cfg.link_pow_bits,
            "max_entry_bytes": q.max_entry_bytes,
            "max_batch": q.max_batch,
            "max_list_entries": q.max_list_entries,
            "max_list_bytes": q.max_list_bytes,
            "max_snapshot_bytes": q.max_snapshot_bytes,
            "compact_at_entries": q.compact_at_entries,
            "compact_at_bytes": q.compact_at_bytes,
            "max_lists_per_user": q.max_lists_per_user,
            "max_fetch": q.max_fetch,
            "max_watch": q.max_watch,
            "max_list_file_bytes": q.max_list_file_bytes,
        });
    }
    limits
}

fn check_limits(v: &Vector) -> Result<(), String> {
    same("limits", &limits(), Some(&v.expect))
}

// ---------------------------------------------------------------------------
// relay-challenge, relay-exchange

#[cfg(feature = "relay")]
fn relay_with(input: &Value) -> Result<Relay<MemoryStore>, String> {
    let mut cfg = RelayConfig::new(str_at(input, "origin")?, [0; 32]);
    if input.get("rate_limits").and_then(Value::as_bool) == Some(false) {
        cfg.rates = None;
    }
    if let Some(bits) = input.get("register_pow_bits").and_then(Value::as_u64) {
        cfg.register_pow_bits = bits as u8;
    }
    Ok(Relay::new(cfg, MemoryStore::new()))
}

#[cfg(feature = "relay")]
const CLIENT: &str = "192.0.2.1";

#[cfg(feature = "relay")]
/// A challenge answer without its random nonce.
fn without_nonce(r: &Response) -> Value {
    let mut j = response_json(r);
    if let Some(o) = j.as_object_mut() {
        o.remove("nonce");
    }
    j
}

#[cfg(feature = "relay")]
fn relay_challenge(input: &Value) -> Result<Value, String> {
    let mut relay = relay_with(input)?;
    let now_ms = u64_at(input, "now_ms")?;
    let purpose = purpose_of(str_at(input, "purpose")?)?;
    let ctx = Ctx {
        now_ms,
        client: CLIENT,
        bearer: None,
    };
    for i in 0..u64_at(input, "open_before")? {
        let r = relay.handle(&ctx, Request::Challenge { purpose });
        if !matches!(r, Response::Challenge(_)) {
            return Err(format!("challenge {i} refused: {r:?}"));
        }
    }
    let r = relay.handle(&ctx, Request::Challenge { purpose });
    Ok(json!({"status": r.status(), "response": without_nonce(&r)}))
}

#[cfg(feature = "relay")]
fn relay_challenge_vector(name: &str, description: &str, input: Value) -> Vector {
    let expect = relay_challenge(&input).expect("relay runs");
    Vector::new(
        name,
        "relay-challenge",
        &at("the-challenge"),
        description,
        input,
        expect,
    )
}

#[cfg(feature = "relay")]
fn check_relay_challenge(v: &Vector) -> Result<(), String> {
    let got = relay_challenge(&v.input)?;
    if got == v.expect {
        Ok(())
    } else {
        Err(format!("got {got}, expected {}", v.expect))
    }
}

#[cfg(feature = "relay")]
/// Registers person `n` with the relay the way a client does, and returns
/// the session token.
fn sign_in(
    relay: &mut Relay<MemoryStore>,
    now_ms: u64,
    person: u8,
) -> Result<(String, u64), String> {
    let ctx = Ctx {
        now_ms,
        client: CLIENT,
        bearer: None,
    };
    let Response::Challenge(c) = relay.handle(
        &ctx,
        Request::Challenge {
            purpose: Purpose::Register,
        },
    ) else {
        return Err("no challenge".into());
    };
    let id = crate::env::identity(person);
    let signature = id.sign_auth(&c.auth()).map_err(|e| e.to_string())?;
    let req = Request::Register {
        nonce: c.nonce,
        sign_key: id.public().sign,
        agree_key: id.public().agree,
        signature: Signature::from_bytes(signature),
        pow: pow::solve(&c.nonce, c.pow_bits).ok_or("pow too hard")?,
    };
    match relay.handle(&ctx, req) {
        Response::Session {
            token,
            expires_in_ms,
            ..
        } => Ok((token, expires_in_ms)),
        other => Err(format!("registering: {other:?}")),
    }
}

#[cfg(feature = "relay")]
fn relay_exchange(input: &Value) -> Result<Value, String> {
    let mut relay = relay_with(input)?;
    let now_ms = u64_at(input, "now_ms")?;
    let (token, expires_in_ms) = sign_in(&mut relay, now_ms, u64_at(input, "person")? as u8)?;
    let ctx = Ctx {
        now_ms,
        client: CLIENT,
        bearer: Some(&token),
    };
    let calls = input
        .get("calls")
        .and_then(Value::as_array)
        .ok_or("`calls` isn't a list")?;
    let mut answers = Vec::new();
    for c in calls {
        let r = relay.handle_http(
            &ctx,
            str_at(c, "method")?,
            str_at(c, "path")?,
            &bytes_at(c, "body")?,
        );
        answers.push(json!({"status": r.status(), "response": response_json(&r)}));
    }
    Ok(json!({"session_expires_in_ms": expires_in_ms, "answers": answers}))
}

#[cfg(feature = "relay")]
fn call(r: &Request) -> Value {
    let h = r.to_http();
    json!({"method": h.method.as_str(), "path": h.path, "body": hex(&h.body)})
}

#[cfg(feature = "relay")]
fn relay_exchange_vector(name: &str, anchor: &str, description: &str, input: Value) -> Vector {
    let expect = relay_exchange(&input).expect("relay runs");
    Vector::new(
        name,
        "relay-exchange",
        &at(anchor),
        description,
        input,
        expect,
    )
}

#[cfg(feature = "relay")]
fn check_relay_exchange(v: &Vector) -> Result<(), String> {
    let got = relay_exchange(&v.input)?;
    if got == v.expect {
        Ok(())
    } else {
        Err(format!("got {got}, expected {}", v.expect))
    }
}

// ---------------------------------------------------------------------------
// The vectors

/// Person 1's new list A: its genesis (a `KeyEpoch` for epoch 0 with the
/// signed announcement, from a fixed test key, and no wraps: the relay
/// checks only the announcement), and an op entry to append after (a
/// placeholder sealed blob: the relay never opens one).
fn a_new_list() -> (ListId, Vec<Vec<u8>>, Vec<u8>) {
    let list = list_a();
    let id = crate::env::identity(1);
    let key = ListKey::from_bytes(0, [0x4b; 32]);
    let announcement = announce_key(&id, &list, &key, KeyChangeReason::ListCreated, &[], &[])
        .and_then(|a| a.to_bytes())
        .expect("announces");
    let genesis = LogEntry::KeyEpoch {
        announcement,
        member_wraps: vec![],
        link_wraps: vec![],
    }
    .encode();
    let op = LogEntry::Op(vec![0x01; 24]).encode();
    (list, vec![genesis], op)
}

fn response_vectors(v: &mut Vec<Vector>) {
    v.push(response_vector(
        "response-challenge",
        "the-challenge",
        "The spec's example challenge: origin https://sync.todomu.app, purpose Login (wire index \
         1), nonce 32 × 0x2a, issued at 1,700,000,000,000 ms (varint 80d095ffbc31), no proof of \
         work.",
        &Response::Challenge(spec_challenge(Purpose::Login, 0)),
    ));
    v.push(response_vector(
        "response-session-member",
        "sessions",
        "A member's session: an opaque token, a lifetime of 24 hours relative to the answer, and \
         no list.",
        &Response::Session {
            token: "t1.opaque-token".into(),
            expires_in_ms: 86_400_000,
            list: None,
        },
    ));
    v.push(response_vector(
        "response-session-guest",
        "a-guests-login",
        "A guest's session names the list its link opens, as opt<id>: 01, then 0x10 and the \
         UUID's 16 bytes.",
        &Response::Session {
            token: "t2.opaque-token".into(),
            expires_in_ms: 86_400_000,
            list: Some(list_a()),
        },
    ));
    v.push(response_vector(
        "response-lists",
        "listing-my-lists",
        "Two lists: one with no invite (00), one whose newest invite for me sits at position 7 \
         (01 07). `invite` is the last field of each ListInfo, inside the sequence.",
        &Response::Lists(vec![
            ListInfo {
                id: list_a(),
                len: 9,
                creator: crate::env::identity(1).user_id(),
                invite: None,
            },
            ListInfo {
                id: list_b(),
                len: 300,
                creator: crate::env::identity(2).user_id(),
                invite: Some(7),
            },
        ]),
    ));
    v.push(response_vector(
        "response-appended",
        "appending",
        "An append's answer: the log's length after it, 300 as a varint (ac 02).",
        &Response::Appended { len: 300 },
    ));
    let (_, create, _) = a_new_list();
    let served = Received::stamp(NOW_MS, &create[0]);
    v.push(response_vector(
        "response-entries-with-base",
        "fetching",
        "A fetch's answer from a relay that compacts: Entries (one stamped entry, len 1), then the \
         log base 0 after the end of the value. A reader from before compaction stops before the \
         base.",
        &Response::EntriesFrom {
            entries: vec![served.clone()],
            len: 1,
            base: 0,
        },
    ));
    v.push(response_vector(
        "response-entries-plain",
        "fetching",
        "A fetch's answer from a relay that sends no base: Entries with nothing after it. Caught \
         up when after + n == len; here none came, and the log has 1,000 entries.",
        &Response::Entries {
            entries: vec![],
            len: 1000,
        },
    ));
    v.push(response_vector(
        "response-compacted",
        "snapshots-and-compaction",
        "A fetch from before the base: Error(NoAccess) with the base, 5, after it, status 403. A \
         reader from before compaction sees a plain NoAccess.",
        &Response::Compacted { base: 5 },
    ));
    v.push(response_vector(
        "response-done",
        "responses",
        "Done: 01 05, as in the spec's examples.",
        &Response::Done,
    ));
    v.push(response_vector(
        "response-changed-none",
        "66-watching",
        "A watch that timed out: Changed with no lists, 01 06 00.",
        &Response::Changed(vec![]),
    ));
    v.push(response_vector(
        "response-changed-two",
        "66-watching",
        "A watch answered for two lists.",
        &Response::Changed(vec![list_a(), list_b()]),
    ));
    v.push(response_vector(
        "response-error-no-access",
        "errors",
        "Error(NoAccess) with no retry time: 01 07 04 00, status 403.",
        &Response::Error(ErrorCode::NoAccess.into()),
    ));
    v.push(response_vector(
        "response-error-rate-limited",
        "errors",
        "Error(RateLimited, retry after 1,500 ms): 01 07 09 01 dc 0b, status 429.",
        &Response::Error(ApiError {
            code: ErrorCode::RateLimited,
            retry_after_ms: Some(1500),
        }),
    ));
    v.push(error_codes_vector());
    v.push(response_vector(
        "response-pairing",
        "pairing",
        "A pairing mailbox's blob, as bytes (placeholder content).",
        &Response::Pairing(vec![0xb1; 40]),
    ));
    v.push(response_vector(
        "response-webpush-key",
        "reminders-for-a-closed-web-app",
        "The relay's VAPID key: 65 bytes as bytes (41 then the point; placeholder content).",
        &Response::WebPushKey([vec![0x04], vec![0x5a; 64]].concat()),
    ));
    v.push(response_vector(
        "response-moves",
        "moves-and-recovery-pins",
        "Two move statements, as seq<bytes> (placeholder content).",
        &Response::Moves(vec![vec![0x01; 3], vec![0x02; 2]]),
    ));
    v.push(response_vector(
        "response-chunk",
        "download-a-chunk",
        "A chunk download's 200 body is the raw chunk: no version byte, no Response. Read it only \
         as the answer to GET …/files/{hash} with status 200.",
        &Response::Chunk([vec![0x01], vec![0xcc; 20]].concat()),
    ));
    v.push(response_vector(
        "response-have",
        "which-chunks-the-mailbox-holds",
        "Have: a bool per asked hash, in order.",
        &Response::Have(vec![true, false, true]),
    ));
    v.push(response_vector(
        "response-wanted",
        "open-requests",
        "Wanted: each list with open requests, and their hashes as [32] each.",
        &Response::Wanted(vec![(list_a(), vec![[0xd1; 32], [0xd2; 32]])]),
    ));
    v.push(response_vector(
        "response-help",
        "recovery-helpers",
        "Help: the parts still kept, oldest first (placeholder content); none is 01 0e 00.",
        &Response::Help(vec![vec![0xe1; 4], vec![0xe2; 2]]),
    ));
    v.push(response_vector(
        "response-trailing-data-ignored",
        "how-the-api-changes-within-v1",
        "New data after the end: a Done followed by bytes the reader doesn't know still reads \
         as Done.",
        &Response::Done,
    ));
    // That last one is Done; give it trailing bytes.
    if let Some(last) = v.last_mut() {
        last.input["body"] = json!("01052a2a");
        last.expect["canonical"] = json!(false);
    }
    // Bytes after a fetch's answer: a base, more after it, or bytes in its
    // place that don't read as one.
    let with_tail = |name: &str, description: &str, r: &Response, tail: &[u8]| {
        let mut x = response_vector(name, "fetching", description, r);
        let body = [r.encode(), tail.to_vec()].concat();
        x.input["body"] = json!(hex(&body));
        x.expect["canonical"] = json!(false);
        x.expect["older_reader"] = older_reader(&body).expect("an older reader reads it");
        x
    };
    v.push(with_tail(
        "response-entries-base-then-more",
        "Entries, the base 5, then a byte the reader doesn't know (2a): the base is read, what \
         follows it ignored.",
        &Response::EntriesFrom {
            entries: vec![],
            len: 7,
            base: 5,
        },
        &[0x2a],
    ));
    v.push(with_tail(
        "response-entries-cut-short-base",
        "Entries followed by a varint cut short (80): no base. The answer is Entries without \
         one, not unreadable.",
        &Response::Entries {
            entries: vec![],
            len: 7,
        },
        &[0x80],
    ));
    v.push(with_tail(
        "response-entries-overlong-base",
        "Entries followed by 11 varint bytes (ten ff, then 01), longer than a u64 takes: no \
         base. The answer is Entries without one.",
        &Response::Entries {
            entries: vec![],
            len: 7,
        },
        &[[0xff; 10].as_slice(), &[0x01]].concat(),
    ));

    let junk = [
        (
            "unreadable-html",
            "A proxy's HTML error page is not an answer: treat it like a network failure.",
            b"<html>".to_vec(),
        ),
        (
            "unreadable-body-version-2",
            "A body version the client doesn't know (02) is unreadable, even if the rest would \
             decode.",
            vec![0x02, 0x05],
        ),
        (
            "unreadable-unknown-variant",
            "A Response variant index past the last one the client knows (15) is unreadable.",
            vec![0x01, 0x0f],
        ),
        (
            "unreadable-unknown-error-code",
            "An ErrorCode index past the last one the client knows (12) is unreadable.",
            vec![0x01, 0x07, 0x0c, 0x00],
        ),
    ];
    for (n, d, body) in junk {
        v.push(unreadable_vector(
            n,
            "versions-a-client-doesnt-know",
            d,
            &body,
        ));
    }
}

fn request_vectors(v: &mut Vec<Vector>) {
    let list = list_a();
    let link = link_a();
    let id = crate::env::identity(1);
    let login = spec_challenge(Purpose::Login, 0);
    let register = spec_challenge(Purpose::Register, 8);
    let link_access = spec_challenge(Purpose::LinkAccess, 8);
    let sig = |c: &Challenge| Signature::from_bytes(id.sign_auth(&c.auth()).expect("signs"));
    let keys = LinkKeys::derive(&link_secret(), &link);

    let mut r = |name: &str, anchor: &str, description: &str, req: Request| {
        v.push(request_vector(name, anchor, description, &req));
    };
    r(
        "request-challenge",
        "the-challenge",
        "Asking for a Login challenge: POST /v1/auth/challenge with body 01 01 (purpose index 1).",
        Request::Challenge {
            purpose: Purpose::Login,
        },
    );
    r(
        "request-register",
        "register",
        "Person 1 registers: nonce, both public keys, the signature over the Register challenge \
         (signed purpose byte 1) and the proof of work for 8 bits as a varint.",
        Request::Register {
            nonce: register.nonce,
            sign_key: id.public().sign,
            agree_key: id.public().agree,
            signature: sig(&register),
            pow: pow::solve(&register.nonce, 8).expect("solves"),
        },
    );
    r(
        "request-login",
        "log-in",
        "Person 1 logs in: nonce, user id, and the signature over the spec's Login challenge.",
        Request::Login {
            nonce: login.nonce,
            user: id.user_id(),
            signature: sig(&login),
        },
    );
    r(
        "request-link-login",
        "a-guests-login",
        "A guest logs in: nonce, the link id as 0x10 ‖ 16 bytes, the link auth key's signature \
         and the proof of work.",
        Request::LinkLogin {
            nonce: link_access.nonce,
            link,
            signature: Signature::from_bytes(keys.sign_auth(&link_access.auth()).expect("signs")),
            pow: pow::solve(&link_access.nonce, 8).expect("solves"),
        },
    );
    r(
        "request-lists",
        "listing-my-lists",
        "GET /v1/lists: no body.",
        Request::Lists,
    );
    r(
        "request-append",
        "appending",
        "Appending two entries (placeholder bytes; the route doesn't read them) with no device.",
        Request::Append {
            list,
            entries: vec![vec![1, 2, 3], vec![]],
            device: None,
        },
    );
    r(
        "request-append-device",
        "appending",
        "Appending with ?device= naming the sender's push device as 32 lowercase hex digits.",
        Request::Append {
            list,
            entries: vec![vec![4]],
            device: Some([0xa5; 16]),
        },
    );
    r(
        "request-fetch",
        "fetching",
        "Fetching from position 10, at most 500: both parameters in the query.",
        Request::Fetch {
            list,
            after: 10,
            limit: 500,
        },
    );
    r(
        "request-put-link",
        "67-share-links",
        "Registering a share link's public auth key, derived from a test secret.",
        Request::PutLink {
            list,
            link,
            auth_key: keys.auth_public().0,
        },
    );
    r(
        "request-watch",
        "66-watching",
        "A watch over two lists: seq<(id, varint)>, each list with how many entries were read.",
        Request::Watch {
            lists: vec![(list, 0), (list_b(), 300)],
        },
    );
    r(
        "request-put-push",
        "sync-now-pushes",
        "A push token: device [16], then the service (ApnsSandbox, index 1) and the token bytes.",
        Request::PutPush {
            device: [0x03; 16],
            token: PushToken {
                service: PushService::ApnsSandbox,
                token: vec![0xee; 32],
            },
        },
    );
    r(
        "request-put-pairing",
        "pairing",
        "Posting a pairing blob to a channel named by 32 hex digits.",
        Request::PutPairing {
            channel: [0x04; 16],
            blob: vec![1, 2, 3],
        },
    );
    r(
        "request-get-pairing",
        "pairing",
        "Picking up a pairing blob: no session, the channel is the capability.",
        Request::GetPairing {
            channel: [0x05; 16],
        },
    );
    r(
        "request-webpush-key",
        "reminders-for-a-closed-web-app",
        "GET /v1/webpush/key: no session.",
        Request::WebPushKey,
    );
    r(
        "request-put-webpush",
        "reminders-for-a-closed-web-app",
        "A web push schedule of one entry: the minute as a varint and a 1,126-byte payload \
         (placeholder content).",
        Request::PutWebPush {
            endpoint: "https://fcm.googleapis.com/fcm/send/abc".into(),
            schedule: vec![WebPushEntry {
                minute: 29_896_380,
                payload: vec![0x07; proto::WEBPUSH_PAYLOAD],
            }],
        },
    );
    r(
        "request-delete-webpush",
        "reminders-for-a-closed-web-app",
        "DELETE /v1/webpush with the endpoint in the body.",
        Request::DeleteWebPush {
            endpoint: "https://web.push.apple.com/xyz".into(),
        },
    );
    r(
        "request-put-recovery-pin",
        "moves-and-recovery-pins",
        "PUT /v1/recovery-key: the pin as bytes (placeholder content).",
        Request::PutRecoveryPin { pin: vec![0x01; 5] },
    );
    r(
        "request-post-moved",
        "moves-and-recovery-pins",
        "POST /v1/moved: the statement as bytes, no session (placeholder content).",
        Request::PostMoved {
            statement: vec![0x02; 5],
        },
    );
    r(
        "request-moves",
        "moves-and-recovery-pins",
        "GET /v1/moved: no body, a member's session.",
        Request::Moves,
    );
    let chunk = [vec![0x01], vec![0xcc; 20]].concat();
    r(
        "request-put-chunk",
        "upload-a-chunk",
        "A chunk upload: the body is the raw chunk, no version byte; the path names its SHA-256.",
        Request::PutChunk {
            list,
            hash: chunk_hash(&chunk),
            chunk: chunk.clone(),
        },
    );
    r(
        "request-get-chunk",
        "download-a-chunk",
        "A chunk download: GET with the hash as 64 hex digits, no body.",
        Request::GetChunk {
            list,
            hash: chunk_hash(&chunk),
        },
    );
    r(
        "request-have-chunks",
        "which-chunks-the-mailbox-holds",
        "Which of two chunks the mailbox holds: seq<[32]>.",
        Request::HaveChunks {
            list,
            hashes: vec![[0x08; 32], [0x09; 32]],
        },
    );
    r(
        "request-want-chunks",
        "asking-for-chunks",
        "Asking for one chunk again.",
        Request::WantChunks {
            list,
            hashes: vec![[0x0a; 32]],
        },
    );
    r(
        "request-wanted",
        "open-requests",
        "The open requests in two lists: seq<id>.",
        Request::Wanted {
            lists: vec![list, list_b()],
        },
    );
    r(
        "request-put-help",
        "recovery-helpers",
        "A helper's part for a help request named by 32 hex digits (placeholder content).",
        Request::PutHelp {
            request: [0xc3; 16],
            blob: vec![0x01; 8],
        },
    );
    r(
        "request-get-help",
        "recovery-helpers",
        "Reading a help mailbox: no session.",
        Request::GetHelp {
            request: [0x0f; 16],
        },
    );
    r(
        "request-watch-large-count",
        "notation",
        "A watch's count is a u64: 5,000,000,000, past 2³²−1, as a 5-byte varint (80 e4 97 d0 \
         12).",
        Request::Watch {
            lists: vec![(list, 5_000_000_000)],
        },
    );

    // Leniencies the routes allow.
    v.push(lenient_vector(
        "request-query-ignored",
        "paths",
        "Routes other than the two entries routes ignore the query.",
        Method::Get,
        "/v1/lists?x=1",
        &[],
    ));
    v.push(lenient_vector(
        "request-get-body-ignored",
        "62-bodies",
        "GET routes send no body; the relay ignores one if sent.",
        Method::Get,
        "/v1/moved",
        b"anything",
    ));
    v.push(lenient_vector(
        "request-fetch-query-order",
        "paths",
        "The fetch's query keys may come in either order.",
        Method::Get,
        &format!("/v1/lists/{list}/entries?limit=1&after=7"),
        &[],
    ));
    v.push(lenient_vector(
        "request-fetch-empty-pairs",
        "paths",
        "Empty pairs in a query (a leading &, && and a trailing &) are skipped.",
        Method::Get,
        &format!("/v1/lists/{list}/entries?&after=1&&limit=1&"),
        &[],
    ));
    v.push(lenient_vector(
        "request-body-trailing-ignored",
        "versions-the-relay-doesnt-know",
        "Bytes after a request body's value are ignored: 01 01 00 asks for a Login challenge.",
        Method::Post,
        "/v1/auth/challenge",
        &[0x01, 0x01, 0x00],
    ));
}

fn refused_vectors(v: &mut Vec<Vector>) {
    let list = list_a();
    let upper = list.to_string().to_uppercase();
    let fetch = |q: &str| format!("/v1/lists/{list}/entries{q}");
    let append_body = Request::Append {
        list,
        entries: vec![],
        device: None,
    }
    .to_http()
    .body;
    let cases: Vec<(&str, &str, &str, String, Vec<u8>)> = vec![
        (
            "refused-v2-prefix",
            "Every API route is under /v1; /v2 is an unknown route.",
            "GET",
            "/v2/lists".into(),
            vec![],
        ),
        (
            "refused-unknown-method",
            "A method other than GET, POST, PUT and DELETE is answered NotFound.",
            "PATCH",
            "/v1/lists".into(),
            vec![],
        ),
        (
            "refused-wrong-method",
            "A known path with a method it doesn't take is an unknown route.",
            "DELETE",
            "/v1/lists".into(),
            vec![],
        ),
        (
            "refused-list-id-uppercase",
            "A list id must be the lowercase hyphenated UUID; uppercase is BadRequest.",
            "GET",
            format!("/v1/lists/{upper}/entries?after=0&limit=1"),
            vec![],
        ),
        (
            "refused-list-id-braces",
            "A list id in braces is BadRequest: every id has exactly one path.",
            "GET",
            format!("/v1/lists/{{{list}}}/entries?after=0&limit=1"),
            vec![],
        ),
        (
            "refused-request-wrong-length",
            "A help request id of 15 bytes is BadRequest.",
            "GET",
            format!("/v1/help/{}", "ab".repeat(15)),
            vec![],
        ),
        (
            "refused-fetch-missing-limit",
            "Both of after and limit are required.",
            "GET",
            fetch("?after=1"),
            vec![],
        ),
        (
            "refused-fetch-unknown-key",
            "The entries routes refuse a query key they don't know.",
            "GET",
            fetch("?after=0&limit=10&x=1"),
            vec![],
        ),
        (
            "refused-fetch-negative",
            "after is a decimal u64: -1 is BadRequest.",
            "GET",
            fetch("?after=-1&limit=10"),
            vec![],
        ),
        (
            "refused-fetch-limit-over-u32",
            "limit is a u32: 4294967296 is BadRequest.",
            "GET",
            fetch("?after=0&limit=4294967296"),
            vec![],
        ),
        (
            "refused-fetch-pair-without-value",
            "A query pair without = is BadRequest, whatever its key.",
            "GET",
            fetch("?after&limit=1"),
            vec![],
        ),
        (
            "refused-fetch-percent-encoded",
            "The query isn't percent-decoded: after=%31 isn't after=1, and is BadRequest.",
            "GET",
            fetch("?after=%31&limit=1"),
            vec![],
        ),
        (
            "refused-append-unknown-key",
            "Appending refuses a query key other than device.",
            "POST",
            format!("/v1/lists/{list}/entries?x=1"),
            append_body.clone(),
        ),
        (
            "refused-body-junk",
            "A request body that doesn't start with 01 is BadRequest.",
            "POST",
            "/v1/auth/login".into(),
            b"junk".to_vec(),
        ),
        (
            "refused-body-version-2",
            "A request body version the relay doesn't know is BadRequest.",
            "POST",
            "/v1/auth/challenge".into(),
            vec![0x02, 0x01],
        ),
        (
            "refused-unknown-purpose",
            "A Purpose index the relay doesn't know (3) is BadRequest.",
            "POST",
            "/v1/auth/challenge".into(),
            vec![0x01, 0x03],
        ),
    ];
    for (n, d, m, path, body) in cases {
        v.push(refused_vector(n, "paths", d, m, &path, &body));
    }
    // The body cases pin 6.2's rule rather than the path table.
    for x in v
        .iter_mut()
        .filter(|x| x.kind == "request-refused" && x.expect.get("because") == Some(&json!("body")))
    {
        x.spec = at("versions-the-relay-doesnt-know");
    }
    for x in v.iter_mut().filter(|x| {
        x.kind == "request-refused" && x.expect.get("because") == Some(&json!("method"))
    }) {
        x.spec = at("61-base-url-and-transport");
    }
    // A web push minute is a u32: 2³² (80 80 80 80 10) doesn't decode.
    let mut body = vec![proto::BODY_V1];
    body.extend(
        postcard::to_allocvec(&(
            "https://fcm.googleapis.com/fcm/send/abc",
            vec![(1u64 << 32, vec![0x07u8; 4])],
        ))
        .expect("serializes"),
    );
    v.push(refused_vector(
        "refused-webpush-minute-over-u32",
        "notation",
        "A web push entry's minute is a u32: 2³² as a varint (80 80 80 80 10) doesn't decode, so \
         the body is BadRequest.",
        "PUT",
        "/v1/webpush",
        &body,
    ));
}

fn signing_vectors(v: &mut Vec<Vector>) {
    let login = Response::Challenge(spec_challenge(Purpose::Login, 0)).encode();
    let register = Response::Challenge(spec_challenge(Purpose::Register, 20)).encode();
    let link_access = Response::Challenge(spec_challenge(Purpose::LinkAccess, 16)).encode();
    let link = link_a();
    v.push(signature_vector(
        "sign-login",
        "the-signature",
        "Person 1 answers the spec's Login challenge (wire Purpose 1). The signed message carries \
         purpose byte 2: AuthPurpose counts from 1.",
        json!({"challenge": hex(&login), "signer": {"person": 1}}),
    ));
    v.push(signature_vector(
        "sign-register",
        "the-signature",
        "Person 1 answers a Register challenge (wire Purpose 0): signed purpose byte 1.",
        json!({"challenge": hex(&register), "signer": {"person": 1}}),
    ));
    v.push(signature_vector(
        "sign-link-access",
        "the-signature",
        "A guest answers a LinkAccess challenge (wire Purpose 2) with the link's auth key, \
         derived from a test secret and the link id: signed purpose byte 3.",
        json!({
            "challenge": hex(&link_access),
            "signer": {"link_secret": hex(link_secret().expose_bytes()), "link": hex(link.as_bytes())},
        }),
    ));
    // The signature a reader makes if it signs the wire index: for Login
    // (1) that's AuthPurpose 1, a registration's byte.
    let id = crate::env::identity(1);
    let mut as_register = spec_challenge(Purpose::Login, 0).auth();
    as_register.purpose = AuthPurpose::RegisterIdentity;
    let wrong = id.sign_auth(&as_register).expect("signs");
    v.push(verify_vector(
        "verify-wire-index-signed",
        "the-signature",
        "A signature over purpose byte 1 (Login's wire index, but RegisterIdentity in the signed \
         message) doesn't verify for a Login challenge.",
        json!({
            "challenge": hex(&login),
            "public_key": hex(&id.public().sign),
            "signature": hex(&wrong),
        }),
    ));
    let mut other_origin = spec_challenge(Purpose::Login, 0).auth();
    other_origin.origin = "https://sync.example.org".into();
    let elsewhere = id.sign_auth(&other_origin).expect("signs");
    v.push(verify_vector(
        "verify-other-origin",
        "the-signature",
        "A signature over the same challenge for another origin doesn't verify: the origin is \
         bound into the message.",
        json!({
            "challenge": hex(&login),
            "public_key": hex(&id.public().sign),
            "signature": hex(&elsewhere),
        }),
    ));
}

fn pow_vectors(v: &mut Vec<Vector>) {
    let nonce = [0x2a; 32];
    v.push(pow_vector(
        "pow-199-meets-8",
        "The spec's known answer: solution 199 for the nonce 32 × 0x2a gives 12 zero bits, so it \
         meets 8. `hashed` is what SHA-256 takes.",
        nonce,
        199,
        8,
    ));
    v.push(pow_vector(
        "pow-29698-meets-16",
        "Solution 29,698 gives 17 zero bits: it meets 16 and 17.",
        nonce,
        29_698,
        17,
    ));
    v.push(pow_vector(
        "pow-29698-short-of-18",
        "The same solution falls short of 18 bits.",
        nonce,
        29_698,
        18,
    ));
    v.push(pow_solve_vector(
        "pow-solve-8",
        "The reference tries 0, 1, 2, …: the first solution for 8 bits is 199.",
        nonce,
        8,
    ));
    v.push(pow_solve_vector(
        "pow-solve-16",
        "The first solution for 16 bits is 29,698.",
        nonce,
        16,
    ));
    v.push(pow_solve_vector(
        "pow-solve-0",
        "With 0 bits the client sends 0.",
        nonce,
        0,
    ));
    v.push(pow_solve_vector(
        "pow-solve-over-max",
        "A challenge asking for more than 32 bits (MAX_BITS) has no solution the client will \
         look for: it refuses.",
        nonce,
        pow::MAX_BITS + 1,
    ));
}

fn client_vectors(v: &mut Vec<Vector>) {
    let login = Response::Challenge(spec_challenge(Purpose::Login, 0)).encode();
    let register = Response::Challenge(spec_challenge(Purpose::Register, 8)).encode();
    let session = Response::Session {
        token: "t1.opaque-token".into(),
        expires_in_ms: 86_400_000,
        list: None,
    }
    .encode();
    v.push(client_login_vector(
        "client-login",
        "log-in",
        "Person 1's client asks for a Login challenge, answers the spec's challenge with a Login \
         body, and sends the token as a bearer on its next request.",
        json!({"origin": ORIGIN, "person": 1, "challenge": hex(&login), "session": hex(&session)}),
    ));
    v.push(client_login_vector(
        "client-register-first",
        "log-in",
        "A client that never had a session registers right away: a Register challenge, then a \
         Register body with the proof of work for 8 bits.",
        json!({"origin": ORIGIN, "person": 1, "register_first": true, "challenge": hex(&register)}),
    ));
    v.push(client_login_vector(
        "client-refuses-other-origin",
        "the-challenge",
        "A client configured with https://sync.example.org refuses a challenge naming \
         https://sync.todomu.app: it sends nothing more.",
        json!({"origin": "https://sync.example.org", "person": 1, "challenge": hex(&login)}),
    ));
    v.push(client_login_vector(
        "client-refuses-other-purpose",
        "the-challenge",
        "A client that asked for a Login challenge refuses a Register one.",
        json!({"origin": ORIGIN, "person": 1, "challenge": hex(&register)}),
    ));
    let too_hard =
        Response::Challenge(spec_challenge(Purpose::Register, pow::MAX_BITS + 1)).encode();
    v.push(client_login_vector(
        "client-refuses-pow-over-max",
        "proof-of-work",
        "A client refuses a challenge asking for 33 bits of proof of work.",
        json!({"origin": ORIGIN, "person": 1, "register_first": true, "challenge": hex(&too_hard)}),
    ));

    // A guest whose share URL names list A.
    let creator = crate::env::identity(1).user_id();
    let url = share_url(
        "https://todomu.app/s",
        &link_a(),
        &link_secret(),
        &list_a(),
        &creator,
    )
    .to_string();
    let challenge = Response::Challenge(spec_challenge(Purpose::LinkAccess, 8)).encode();
    let session_for = |l: ListId| {
        Response::Session {
            token: "t2.opaque-token".into(),
            expires_in_ms: 86_400_000,
            list: Some(l),
        }
        .encode()
    };
    v.push(client_login_vector(
        "client-guest-login",
        "a-guests-login",
        "A guest (a test share link for list A) answers a LinkAccess challenge with its link's \
         signature and takes the session for list A.",
        json!({
            "origin": ORIGIN,
            "share_url": url,
            "guest_key": hex(&[0x0b; 32]),
            "challenge": hex(&challenge),
            "session": hex(&session_for(list_a())),
        }),
    ));
    v.push(client_login_vector(
        "client-guest-refuses-other-list",
        "a-guests-login",
        "The same guest refuses a session for list B: share links pin their list.",
        json!({
            "origin": ORIGIN,
            "share_url": url,
            "guest_key": hex(&[0x0b; 32]),
            "challenge": hex(&challenge),
            "session": hex(&session_for(list_b())),
        }),
    ));
}

fn stamp_vectors(v: &mut Vec<Vector>) {
    let (_, create, op) = a_new_list();
    v.push(Vector::new(
        "stamp-op",
        "receive-stamp",
        &at("receive-stamps"),
        "An op entry received at 2026-11-04T09:00:00Z is served as 01 ‖ hour(4, BE) ‖ entry, \
         hour = floor(ms / 3,600,000).",
        json!({"received_at_ms": NOW_MS, "entry": hex(&op)}),
        stamp_expect(&json!({"received_at_ms": NOW_MS, "entry": hex(&op)})).expect("stamps"),
    ));
    let late = NOW_MS + 3_599_999;
    v.push(Vector::new(
        "stamp-end-of-hour",
        "receive-stamp",
        &at("receive-stamps"),
        "The last millisecond of the same hour gets the same stamp; a genesis entry this time.",
        json!({"received_at_ms": late, "entry": hex(&create[0])}),
        stamp_expect(&json!({"received_at_ms": late, "entry": hex(&create[0])})).expect("stamps"),
    ));
    let served = Received::stamp(NOW_MS, &op);
    let mut v2 = served.clone();
    v2[0] = 0x02;
    let refused = [
        (
            "served-stamp-version-2",
            "A served entry whose stamp version (02) the client doesn't know is refused: its list \
             stops there.",
            v2,
        ),
        (
            "served-short-hour",
            "A served entry too short to hold its hour is refused.",
            served[..3].to_vec(),
        ),
        ("served-empty", "An empty served entry is refused.", vec![]),
    ];
    for (n, d, bytes) in refused {
        v.push(Vector::new(
            n,
            "served-entry-refused",
            &at("versions-a-client-doesnt-know"),
            d,
            json!({"served": hex(&bytes)}),
            served_refusal(&bytes),
        ));
    }
}

#[cfg(feature = "relay")]
fn relay_vectors(v: &mut Vec<Vector>) {
    let base = |purpose: &str, open_before: u64| {
        json!({
            "origin": ORIGIN,
            "rate_limits": false,
            "now_ms": NOW_MS,
            "purpose": purpose,
            "open_before": open_before,
        })
    };
    v.push(relay_challenge_vector(
        "relay-challenge-register",
        "A relay with Todomu's defaults asks 20 bits of proof of work for a registration. The \
         nonce is random and left out.",
        base("Register", 0),
    ));
    v.push(relay_challenge_vector(
        "relay-challenge-login",
        "A Login challenge asks no proof of work.",
        base("Login", 0),
    ));
    v.push(relay_challenge_vector(
        "relay-challenge-link-access",
        "A LinkAccess challenge asks 16 bits.",
        base("LinkAccess", 0),
    ));

    let (list, create, op) = a_new_list();
    let append = |entries: Vec<Vec<u8>>| {
        call(&Request::Append {
            list,
            entries,
            device: None,
        })
    };
    let fetch = |after: u64, limit: u32| call(&Request::Fetch { list, after, limit });
    // An invite for person 2, who holds no key in the list: refused when
    // the relay comes to it, after the op before it passed.
    let invite_for_2 = LogEntry::Invite {
        to: crate::env::identity(2).user_id(),
        sealed: vec![0x01; 8],
    }
    .encode();
    let input = |calls: Vec<Value>| {
        json!({
            "origin": ORIGIN,
            "rate_limits": false,
            "register_pow_bits": 0,
            "now_ms": NOW_MS,
            "person": 1,
            "calls": calls,
        })
    };
    v.push(relay_exchange_vector(
        "relay-appends-all-or-nothing",
        "appending",
        "Person 1 creates list A with a genesis (its signed announcement, no wraps), then \
         appends a placeholder op followed by an invite for person 2, who isn't in the list: \
         NoAccess, and the op didn't go in either. 501 entries are TooLarge. An empty append \
         answers the length; the op alone goes in. Fetches show the stamped entries, the length \
         and base 0; limit 0 and after ≥ len give no entries.",
        input(vec![
            append(create.clone()),
            append(vec![op.clone(), invite_for_2]),
            fetch(0, 1000),
            append(vec![vec![0x00]; 501]),
            append(vec![]),
            append(vec![op.clone()]),
            fetch(create.len() as u64, 1000),
            fetch(0, 0),
            fetch(100, 10),
        ]),
    ));
    let k1 = LinkKeys::derive(&link_secret(), &link_a()).auth_public().0;
    let put = |auth_key: [u8; 32]| {
        call(&Request::PutLink {
            list,
            link: link_a(),
            auth_key,
        })
    };
    v.push(relay_exchange_vector(
        "relay-share-link-first-write-wins",
        "67-share-links",
        "Person 1 creates list A and registers a share link's key: Done. The same again: Done. \
         Another key for the same link: Conflict.",
        input(vec![
            append(create.clone()),
            put(k1),
            put(k1),
            put([0x33; 32]),
        ]),
    ));
    v.push(relay_exchange_vector(
        "relay-entry-versions",
        "versions-the-relay-doesnt-know",
        "The relay decodes each entry, never a sealed blob. After the genesis: an entry of \
         version 02 is BadRequest, so is an entry kind it doesn't know (index 6), each for the \
         whole append; an op whose sealed blob starts with a byte nobody uses yet (7f) goes in.",
        input(vec![
            append(create),
            append(vec![vec![0x02, 0x00, 0x00]]),
            append(vec![op.clone(), vec![0x01, 0x06, 0x00]]),
            append(vec![LogEntry::Op(vec![0x7f; 8]).encode()]),
        ]),
    ));
}

/// This section's vector file, as the core generates it.
pub fn generate() -> File {
    let mut vectors: Vec<Vector> = Vec::new();
    response_vectors(&mut vectors);
    request_vectors(&mut vectors);
    refused_vectors(&mut vectors);
    signing_vectors(&mut vectors);
    pow_vectors(&mut vectors);
    client_vectors(&mut vectors);
    stamp_vectors(&mut vectors);
    vectors.push(Vector::new(
        "limits",
        "limits",
        &at("611-limits"),
        "The constants that show in encodings, and Todomu's relay's defaults (a session lasts \
         24 hours, a challenge 2 minutes). Clients must not rely on the defaults staying the \
         same.",
        json!({}),
        limits(),
    ));
    #[cfg(feature = "relay")]
    relay_vectors(&mut vectors);
    File {
        format: FORMAT,
        section: "6-relay.md".to_owned(),
        title: "The relay".to_owned(),
        vectors,
    }
}

/// Checks every vector of `file` against the core, from the JSON alone:
/// one line per failure, naming its vector.
pub fn check(file: &File) -> Vec<String> {
    check_each(file, |v| match v.kind.as_str() {
        "response-body" => Some(check_response(v)),
        "response-unreadable" => Some(check_unreadable(v)),
        "error-codes" => Some(check_error_codes(v)),
        "request-http" => Some(check_request(v)),
        "request-refused" => Some(check_refused(v)),
        "auth-signature" => Some(check_signature(v)),
        "auth-verify" => Some(check_verify(v)),
        "pow" => Some(check_pow(v)),
        "pow-solve" => Some(check_pow_solve(v)),
        "client-login" => Some(check_client_login(v)),
        "receive-stamp" => Some(check_stamp(v)),
        "served-entry-refused" => Some(check_served_refused(v)),
        "limits" => Some(check_limits(v)),
        #[cfg(feature = "relay")]
        "relay-challenge" => Some(check_relay_challenge(v)),
        #[cfg(feature = "relay")]
        "relay-exchange" => Some(check_relay_exchange(v)),
        _ => None,
    })
}
