//! What the examples share: signing in from a recovery phrase, and syncing
//! with a relay over HTTP (reqwest). The library makes no HTTP calls
//! itself: it hands each request to [`sync`] here, which sends it.
//!
//! Configuration, from the environment:
//!
//! - `TODOMU_ORIGIN`: the relay, e.g. `http://127.0.0.1:8787` for a local
//!   one. Required.
//! - `TODOMU_PHRASE_FILE`: a file holding the account's 24-word recovery
//!   phrase; or `TODOMU_PHRASE`, the phrase itself. Required. The phrase
//!   is the account's key: keep it out of shell history and logs.
//! - `TODOMU_DB`: a SQLite file to keep this device in. Without it the
//!   example is a new device each time it runs, kept in memory only.
//! - `TODOMU_TIME_ZONE`: an IANA zone, `UTC` if unset.

#![allow(dead_code)] // each example uses a different part

use std::path::Path;
use todomu::{Client, HttpCall, SyncReport, SyncStep, SystemEnv};

/// An example's result: errors as text.
pub type Result<T> = std::result::Result<T, String>;

/// Any error as text.
pub fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// The relay's origin, from `TODOMU_ORIGIN`.
pub fn origin() -> Result<String> {
    std::env::var("TODOMU_ORIGIN").map_err(|_| "set TODOMU_ORIGIN to the relay's origin".into())
}

/// The recovery phrase, from `TODOMU_PHRASE_FILE` or `TODOMU_PHRASE`.
/// Never printed.
fn phrase() -> Result<String> {
    if let Ok(path) = std::env::var("TODOMU_PHRASE_FILE") {
        return std::fs::read_to_string(&path)
            .map(|s| s.trim().to_string())
            .map_err(|e| format!("reading TODOMU_PHRASE_FILE: {e}"));
    }
    std::env::var("TODOMU_PHRASE")
        .map(|s| s.trim().to_string())
        .map_err(|_| "set TODOMU_PHRASE_FILE (or TODOMU_PHRASE) to the recovery phrase".into())
}

/// Signs in as the account whose recovery phrase is configured: a device
/// of it, in memory or in `TODOMU_DB`. Nothing is synced yet.
pub fn sign_in() -> Result<Client<SystemEnv>> {
    let id = todomu::restore_identity(&phrase()?).map_err(err)?;
    let zone = std::env::var("TODOMU_TIME_ZONE").unwrap_or_else(|_| "UTC".into());
    match std::env::var("TODOMU_DB") {
        Ok(path) => {
            Client::open(SystemEnv, Path::new(&path), &id.identity_seed, &zone).map_err(err)
        }
        Err(_) => {
            let device = todomu::new_device_id().map_err(err)?;
            Client::new(SystemEnv, &device, &id.identity_seed, &zone).map_err(err)
        }
    }
}

/// Syncs until two rounds in a row move nothing: a round can end by
/// writing something (such as the op version this device reads) for the
/// next one.
pub fn sync(c: &mut Client<SystemEnv>, origin: &str) -> Result<()> {
    let http = reqwest::blocking::Client::new();
    let mut quiet = 0;
    for _ in 0..12 {
        let r = round(c, origin, &http)?;
        if let Some(p) = &r.problem {
            return Err(format!("sync problem: {p:?}"));
        }
        if !r.list_problems.is_empty() {
            return Err(format!("list problems: {:?}", r.list_problems));
        }
        if r.pushed == 0 && r.received == 0 {
            quiet += 1;
            if quiet == 2 {
                return Ok(());
            }
        } else {
            quiet = 0;
        }
    }
    Err("sync didn't settle after 12 rounds".into())
}

/// One sync round: the client decides each request, this sends it.
fn round(
    c: &mut Client<SystemEnv>,
    origin: &str,
    http: &reqwest::blocking::Client,
) -> Result<SyncReport> {
    let mut step = c.sync_start(origin).map_err(err)?;
    loop {
        match step {
            SyncStep::Done { report } => return Ok(report),
            SyncStep::Send { request } => {
                step = match send(http, &request)? {
                    Some((status, body)) => c.sync_response(status, &body),
                    None => c.sync_network_error(),
                };
            }
        }
    }
}

/// Sends one request; `None` when no answer came back.
fn send(http: &reqwest::blocking::Client, r: &HttpCall) -> Result<Option<(u16, Vec<u8>)>> {
    // An app with attachments sends a stored chunk as the body
    // (`chunk_body`) or keeps the answer as one (`keep_body_as`); these
    // examples have none.
    if r.chunk_body.is_some() || r.keep_body_as.is_some() {
        return Err("attachments aren't handled in these examples".into());
    }
    let method = reqwest::Method::from_bytes(r.method.as_bytes()).map_err(err)?;
    let mut req = http.request(method, &r.url).body(r.body.clone());
    for h in &r.headers {
        req = req.header(&h.name, &h.value);
    }
    let Ok(res) = req.send() else {
        return Ok(None);
    };
    let status = res.status().as_u16();
    match res.bytes() {
        Ok(body) => Ok(Some((status, body.to_vec()))),
        Err(_) => Ok(None),
    }
}

/// The list named `name` (case ignored), or my Inbox ("Quick List") for
/// `None`.
pub fn find_list(c: &mut Client<SystemEnv>, name: Option<&str>) -> Result<String> {
    match name {
        None => c.inbox().map_err(err),
        Some(n) => c
            .lists()
            .into_iter()
            .find(|l| l.name.eq_ignore_ascii_case(n))
            .map(|l| l.id)
            .ok_or_else(|| format!("no list named {n:?}")),
    }
}
