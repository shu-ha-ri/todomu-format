//! Vectors for [The log](../../../docs/spec/4-log.md).
//!
//! Kinds (the README lists their fields):
//!
//! * `received`: a stored entry (receive stamp, 4.2) and what it decodes to.
//! * `log-entry`: a log entry's framing (4.3), every kind, and junk.
//! * `envelope-open`: a sealed op envelope opened with a list key and a
//!   signer directory (4.4), or why it doesn't open.
//! * `log-chain`: the chain over stored entries (4.7.1).
//! * `log-judge`: a whole log judged by one reader (4.6–4.8): the verdict
//!   on each entry, the problems it notices and the judged state.
//! * `log-compare`: a reader that read a log, then is served a shorter or
//!   different one (4.7.3, 4.7.4).
//!
//! The crypto crate takes its randomness (nonces, keys, wrap ephemerals)
//! from the OS, so entries holding a sealed blob or a wrap come out
//! different each time they are made. To keep the file stable, a vector
//! already in the checked-in file is kept as it is when it still checks out
//! and its non-random parts are what the generator makes now (`stable`).

use crate::env::{Dev, NOW_MS, device_of, fixed_env, identity};
use crate::{FORMAT, File, Vector, bytes_at, check_each, dir, hex, str_at, unhex};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use todomu_crypto as crypto;
use todomu_crypto::{
    Identity, IdentitySeed, KeyChangeReason, ListKey, ListKeyring, PublicIdentity, RecoverySecret,
};
use todomu_hlc::Hlc;
use todomu_model::{DeviceId, ListId, Role, ShareLinkId, UserId};
use todomu_sync::{
    Grantee, ListField, ListProblem, LogEntry, LogHead, OP_CONTEXT, OP_ENCODING_V1, OP_ENCODING_V2,
    Op, OpKind, Received, RejectReason, SNAPSHOT_CONTEXT, TaskField, Workspace,
};

const FILE: &str = "4-log.json";
const HOUR_MS: u64 = 3_600_000;

// ---- spec anchors ----

const S_STAMP: &str = "4-log.md#42-stored-entries-and-receive-stamps";
const S_POSTCARD: &str = "4-log.md#431-postcard-in-brief";
const S_KINDS: &str = "4-log.md#432-kinds-of-entry";
const S_OP: &str = "4-log.md#433-op-tag-0";
const S_GRANT_ENTRY: &str = "4-log.md#435-keygrant-tag-2";
const S_UNDECODABLE: &str = "4-log.md#438-entries-a-reader-cant-decode";
const S_SIZES: &str = "4-log.md#439-sizes";
const S_BLOB: &str = "4-log.md#441-the-sealed-blob";
const S_INNER: &str = "4-log.md#443-the-signed-inner-envelope";
const S_EXAMPLE: &str = "4-log.md#444-example";
const S_STATEMENTS: &str = "4-log.md#451-statement-numbers";
const S_STARTS: &str = "4-log.md#461-what-a-reader-starts-with";
const S_KEYEPOCH: &str = "4-log.md#463-keyepoch";
const S_MOVED: &str = "4-log.md#466-invite-and-moved";
const S_JUDGE_OP: &str = "4-log.md#467-op";
const S_SKIPPED: &str = "4-log.md#468-skipped-entries-and-late-keys";
const S_REASONS: &str = "4-log.md#469-every-reason-an-entry-is-refused";
const S_CHAIN: &str = "4-log.md#471-the-chain";
const S_HEADS: &str = "4-log.md#472-heads-in-ops";
const S_CHECKS: &str = "4-log.md#473-what-a-device-checks";
const S_COMPARE: &str = "4-log.md#474-compare-rewind-send-again";
const S_SNAP_BEFORE: &str = "4-log.md#484-checking-a-snapshot-in-a-log-read-from-before";
const S_SNAP_START: &str = "4-log.md#485-starting-from-a-snapshot";

// ---- generate ----

/// This section's vector file, as the core generates it.
pub fn generate() -> File {
    let mut vectors = Vec::new();
    vectors.extend(received_vectors());
    vectors.extend(entry_vectors());
    vectors.extend(envelope_vectors());
    vectors.extend(chain_vectors());
    vectors.extend(judge_vectors());
    vectors.extend(snapshot_vectors());
    vectors.extend(compare_vectors());
    stable(File {
        format: FORMAT,
        section: "4-log.md".to_owned(),
        title: "The log".to_owned(),
        vectors,
    })
}

/// Checks every vector of `file` against the core, from the JSON alone:
/// one line per failure, naming its vector.
pub fn check(file: &File) -> Vec<String> {
    check_each(file, check_one)
}

fn check_one(v: &Vector) -> Option<Result<(), String>> {
    let got = match v.kind.as_str() {
        "received" => run_received(&v.input),
        "log-entry" => run_entry(&v.input),
        "envelope-open" => run_envelope(&v.input),
        "log-chain" => run_chain(&v.input),
        "log-judge" => run_judge(&v.input),
        "log-compare" => run_compare(&v.input),
        _ => return None,
    };
    Some(got.and_then(|got| {
        if got == v.expect {
            Ok(())
        } else {
            Err(format!("expected {}, got {got}", v.expect))
        }
    }))
}

/// The fresh vectors, except that a vector already in the checked-in file
/// is kept as it is when it still checks out and differs from the fresh
/// one only in its random bytes (see the module's doc).
fn stable(fresh: File) -> File {
    let old: Option<File> = std::fs::read_to_string(dir().join(FILE))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok());
    let Some(old) = old else {
        return fresh;
    };
    let vectors = fresh
        .vectors
        .into_iter()
        .map(|v| {
            old.vectors
                .iter()
                .find(|o| {
                    o.name == v.name
                        && o.kind == v.kind
                        && mask(&o.input) == mask(&v.input)
                        && mask(&o.expect) == mask(&v.expect)
                        && matches!(check_one(o), Some(Ok(())))
                })
                .map_or_else(
                    || v.clone(),
                    |o| Vector {
                        input: o.input.clone(),
                        expect: o.expect.clone(),
                        ..v.clone()
                    },
                )
        })
        .collect();
    File { vectors, ..fresh }
}

/// A JSON value with every long hex string replaced by its length: what
/// stays the same however the OS's randomness fell.
fn mask(v: &Value) -> Value {
    match v {
        Value::String(s) if s.len() >= 32 && unhex(s).is_some() => json!(s.len()),
        Value::Array(a) => Value::Array(a.iter().map(mask).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, v)| (k.clone(), mask(v))).collect()),
        other => other.clone(),
    }
}

// ---- rendering what the core makes of things ----

fn err_name(e: &impl std::fmt::Debug) -> String {
    let s = format!("{e:?}");
    s.split(['(', ' ']).next().unwrap_or_default().to_owned()
}

/// A refusal as the vectors write it: the reason's name from 4.6.9, with
/// what it carries in brackets.
fn reason(r: &RejectReason) -> String {
    use RejectReason as R;
    match r {
        R::BadAnnouncement(e) => format!("BadAnnouncement({})", err_name(e)),
        R::BadGrant(e) => format!("BadGrant({})", err_name(e)),
        R::BadOwners(e) => format!("BadOwners({})", err_name(e)),
        R::BadEnvelope(e) => format!("BadEnvelope({})", err_name(e)),
        R::BadMove(e) => format!("BadMove({})", err_name(e)),
        R::Decode(e) => format!("Decode({})", err_name(e)),
        R::EpochOutOfOrder { expected, got } => {
            format!("EpochOutOfOrder(expected={expected},got={got})")
        }
        R::OwnersOutOfOrder { expected, got } => {
            format!("OwnersOutOfOrder(expected={expected},got={got})")
        }
        R::UnknownEpoch(e) => format!("UnknownEpoch({e})"),
        R::StaleEpoch { epoch, current } => format!("StaleEpoch(epoch={epoch},current={current})"),
        R::BadSnapshot(why) => format!("BadSnapshot({why})"),
        other => format!("{other:?}"),
    }
}

fn problem(p: &ListProblem) -> String {
    match p {
        ListProblem::RolledBack { had, len } => format!("RolledBack(had={had},len={len})"),
        ListProblem::Forked { position, len } => format!("Forked(position={position},len={len})"),
        ListProblem::Malformed { position } => format!("Malformed(position={position})"),
        ListProblem::Refused(e) => format!("Refused({e:?})"),
    }
}

fn role(r: Role) -> &'static str {
    match r {
        Role::Owner => "owner",
        Role::Editor => "editor",
        Role::Viewer => "viewer",
    }
}

fn entry_json(e: &LogEntry) -> Value {
    let pairs = |v: &[(UserId, Vec<u8>)]| -> Vec<Value> {
        v.iter()
            .map(|(u, w)| json!([hex(u.as_bytes()), hex(w)]))
            .collect()
    };
    match e {
        LogEntry::Op(blob) => json!({ "kind": "Op", "blob": hex(blob) }),
        LogEntry::Snapshot(s) => json!({ "kind": "Snapshot", "snapshot": hex(s) }),
        LogEntry::KeyEpoch {
            announcement,
            member_wraps,
            link_wraps,
        } => json!({
            "kind": "KeyEpoch",
            "announcement": hex(announcement),
            "member_wraps": pairs(member_wraps),
            "link_wraps": link_wraps
                .iter()
                .map(|(l, w)| json!([hex(l.as_bytes()), hex(w)]))
                .collect::<Vec<_>>(),
        }),
        LogEntry::KeyGrant {
            to,
            wraps,
            signer,
            signature,
        } => json!({
            "kind": "KeyGrant",
            "to": match to {
                Grantee::Member(u) => json!({ "member": hex(u.as_bytes()) }),
                Grantee::Link(l) => json!({ "link": hex(l.as_bytes()) }),
            },
            "wraps": wraps.iter().map(|(e, w)| json!([e, hex(w)])).collect::<Vec<_>>(),
            "signer_sign": hex(&signer.sign),
            "signer_agree": hex(&signer.agree),
            "signature": hex(signature),
        }),
        LogEntry::Owners(s) => json!({ "kind": "Owners", "statement": hex(s) }),
        LogEntry::Invite { to, sealed } => {
            json!({ "kind": "Invite", "to": hex(to.as_bytes()), "sealed": hex(sealed) })
        }
        LogEntry::Moved(s) => json!({ "kind": "Moved", "statement": hex(s) }),
    }
}

// ---- reading inputs ----

fn arr32(b: &[u8]) -> Result<[u8; 32], String> {
    b.try_into().map_err(|_| "not 32 bytes".to_owned())
}

fn list_at(v: &Value, key: &str) -> Result<ListId, String> {
    let b: [u8; 16] = bytes_at(v, key)?
        .try_into()
        .map_err(|_| format!("`{key}` isn't 16 bytes"))?;
    Ok(ListId::from_random_bytes(b))
}

fn hex_list(v: &Value, key: &str) -> Result<Vec<Vec<u8>>, String> {
    v.get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("`{key}` isn't a list"))?
        .iter()
        .map(|e| {
            e.as_str()
                .and_then(unhex)
                .ok_or_else(|| format!("`{key}` holds non-hex"))
        })
        .collect()
}

fn u64_at(v: &Value, key: &str) -> Result<u64, String> {
    v.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("`{key}` isn't a number"))
}

// ---- running each kind ----

fn run_received(input: &Value) -> Result<Value, String> {
    Ok(match Received::decode(&bytes_at(input, "bytes")?) {
        Ok(r) => json!({
            "hour": r.hour,
            "latest_ms": r.latest_ms(),
            "entry": entry_json(&r.entry),
        }),
        Err(e) => json!({ "error": format!("{e:?}") }),
    })
}

fn run_entry(input: &Value) -> Result<Value, String> {
    Ok(match LogEntry::decode(&bytes_at(input, "bytes")?) {
        Ok(e) => json!({ "entry": entry_json(&e) }),
        Err(e) => json!({ "error": format!("{e:?}") }),
    })
}

/// A signer directory of members only.
struct Directory(Vec<(UserId, PublicIdentity)>);

impl crypto::SignerDirectory for Directory {
    fn member(&self, user: &UserId) -> Option<PublicIdentity> {
        self.0.iter().find(|(u, _)| u == user).map(|(_, p)| *p)
    }
    fn link(&self, _: &ShareLinkId) -> Option<crypto::LinkAuthPublic> {
        None
    }
}

fn run_envelope(input: &Value) -> Result<Value, String> {
    let list = list_at(input, "list")?;
    let context = str_at(input, "context")?;
    let keys = input
        .get("keys")
        .and_then(Value::as_array)
        .ok_or("`keys` isn't a list")?
        .iter()
        .map(|k| {
            let epoch = u32::try_from(u64_at(k, "epoch")?).map_err(|e| e.to_string())?;
            Ok(ListKey::from_bytes(epoch, arr32(&bytes_at(k, "key")?)?))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let ring = ListKeyring::from_keys(keys).map_err(|e| format!("{e:?}"))?;
    let members = input
        .get("members")
        .and_then(Value::as_array)
        .ok_or("`members` isn't a list")?
        .iter()
        .map(|m| {
            Ok((
                UserId(arr32(&bytes_at(m, "user")?)?),
                PublicIdentity {
                    sign: arr32(&bytes_at(m, "sign")?)?,
                    agree: arr32(&bytes_at(m, "agree")?)?,
                },
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let blob = bytes_at(input, "blob")?;
    Ok(
        match crypto::open_op(&ring, &list, context.as_bytes(), &blob, &Directory(members)) {
            Ok(op) => json!({
                "author": match op.author {
                    crypto::Author::Member(u) => json!({ "member": hex(u.as_bytes()) }),
                    crypto::Author::Guest { link_id, guest_key } => json!({
                        "guest": { "link": hex(link_id.as_bytes()), "key": hex(&guest_key) }
                    }),
                },
                "epoch": op.epoch,
                "payload": hex(&op.payload),
            }),
            Err(e) => json!({ "error": err_name(&e) }),
        },
    )
}

fn run_chain(input: &Value) -> Result<Value, String> {
    let list = list_at(input, "list")?;
    let mut head = LogHead::start(&list);
    let mut heads = vec![hex(&head.hash)];
    for e in hex_list(input, "entries")? {
        head = head.next(&e);
        heads.push(hex(&head.hash));
    }
    Ok(json!({ "heads": heads }))
}

/// The reader a `log-judge` or `log-compare` vector names: a member's
/// device with that identity seed, following the list as made by `creator`.
fn reader(input: &Value) -> Result<(Dev, ListId), String> {
    let list = list_at(input, "list")?;
    let creator = UserId(arr32(&bytes_at(input, "creator")?)?);
    let seed = arr32(&bytes_at(input, "reader")?)?;
    let mut d: Dev = Workspace::new(
        DeviceId::from_random_bytes([0xEE; 16]),
        fixed_env(0xEE),
        Identity::from_seed(IdentitySeed::from_bytes(seed)),
    );
    d.join_list(list, creator);
    Ok((d, list))
}

/// The judged state: what every reader of the same entries agrees on.
fn state(d: &Dev, list: ListId) -> Value {
    let replica = d.confirmed(list);
    let mut titles: Vec<String> = replica
        .map(|r| {
            r.snapshot()
                .tasks
                .into_iter()
                .filter(|t| t.list_id == list)
                .map(|t| t.title)
                .collect()
        })
        .unwrap_or_default();
    titles.sort();
    let members: Vec<Value> = d
        .admin(list)
        .map(|a| {
            a.members()
                .map(|m| json!({ "user": hex(m.user.as_bytes()), "role": role(m.role) }))
                .collect()
        })
        .unwrap_or_default();
    let owners = d.key_owners(list);
    json!({
        "name": replica.and_then(|r| r.list_name(list)),
        "titles": titles,
        "members": members,
        "key_owners": owners
            .map(|o| o.owners.iter().map(|u| hex(u.as_bytes())).collect::<Vec<_>>())
            .unwrap_or_default(),
        "owners_version": owners.map_or(0, |o| o.version),
        "keys": d.key_epochs(list),
        "read_everything": d.fully_readable(list),
    })
}

fn run_judge(input: &Value) -> Result<Value, String> {
    let (mut d, list) = reader(input)?;
    let start = usize::try_from(u64_at(input, "start")?).map_err(|e| e.to_string())?;
    if start > 0 && !d.restart_from(list, start) {
        return Err("couldn't start there".into());
    }
    let entries = hex_list(input, "entries")?;
    let malformed = match d.receive_bytes(list, &entries) {
        Ok(()) => Value::Null,
        Err(ListProblem::Malformed { position }) => json!(position),
        Err(p) => return Err(format!("{p:?}")),
    };
    let held = d.key_epochs(list);
    let refused: BTreeMap<usize, String> = d
        .rejections(list)
        .iter()
        .map(|r| (r.position, reason(&r.reason)))
        .collect();
    let verdicts: Vec<String> = if malformed.is_null() {
        entries
            .iter()
            .enumerate()
            .map(|(i, e)| {
                if let Some(r) = refused.get(&(start + i)) {
                    return format!("refused {r}");
                }
                match Received::decode(e).map(|r| r.entry) {
                    Ok(LogEntry::Invite { .. }) => "ignored",
                    Ok(LogEntry::Op(blob)) => match crypto::sealed_epoch(&blob) {
                        Ok(epoch) if held.contains(&epoch) => "accepted",
                        _ => "skipped",
                    },
                    _ => "accepted",
                }
                .to_owned()
            })
            .collect()
    } else {
        Vec::new()
    };
    let problems: Vec<String> = d
        .take_list_problems()
        .iter()
        .filter(|(l, _)| *l == list)
        .map(|(_, p)| problem(p))
        .collect();
    Ok(json!({
        "malformed": malformed,
        "verdicts": verdicts,
        "problems": problems,
        "state": state(&d, list),
    }))
}

fn run_compare(input: &Value) -> Result<Value, String> {
    let (mut d, list) = reader(input)?;
    d.receive_bytes(list, &hex_list(input, "entries")?)
        .map_err(|p| format!("{p:?}"))?;
    let len = u64_at(input, "served_len")?;
    let served = hex_list(input, "served")?;
    d.rolled_back(list, len);
    if let Some(after) = d.verify_from(list) {
        let from = usize::try_from(after).map_err(|e| e.to_string())?;
        d.verify_entries(list, after, served.get(from..).unwrap_or(&[]), len);
    }
    let problems: Vec<String> = d
        .take_list_problems()
        .iter()
        .filter(|(l, _)| *l == list)
        .map(|(_, p)| problem(p))
        .collect();
    let head = d.log_head(list).ok_or("no head")?;
    Ok(json!({
        "problems": problems,
        "cursor": d.cursor(list),
        "head": { "len": head.len, "hash": hex(&head.hash) },
        "titles": state(&d, list)["titles"],
    }))
}

// ---- building logs from devices ----

type Log = Vec<Vec<u8>>;

fn user(person: u8) -> UserId {
    identity(person).user_id()
}

fn stamp(log: &mut Log, now_ms: u64, entry: &LogEntry) {
    log.push(Received::stamp(now_ms, &entry.encode()));
}

/// Uploads `d`'s entries for `list` to `log`, stamped by `d`'s clock.
fn up(d: &mut Dev, list: ListId, log: &mut Log) {
    let now = d.env().now_ms;
    let out = d.outbox().to_vec();
    for o in out.iter().filter(|o| o.list == list) {
        stamp(log, now, &o.entry);
    }
    d.acknowledge(out.len());
}

/// Reads what `d` hasn't read of `log`.
fn down(d: &mut Dev, list: ListId, log: &Log) {
    let from = d.cursor(list);
    if from < log.len() {
        d.receive_bytes(list, &log[from..]).expect("entries decode");
    }
    d.caught_up(list, false);
}

fn sync(d: &mut Dev, list: ListId, log: &mut Log) {
    up(d, list, log);
    down(d, list, log);
}

/// Syncs everyone until two rounds in a row send nothing.
fn settle(devs: &mut [&mut Dev], list: ListId, log: &mut Log) {
    let mut quiet = 0;
    for _ in 0..20 {
        let before = log.len();
        for d in devs.iter_mut() {
            sync(d, list, log);
        }
        quiet = if log.len() == before { quiet + 1 } else { 0 };
        if quiet == 2 {
            return;
        }
    }
    panic!("the log never went quiet");
}

/// Alice (person 1) made "Home" with a task, added Bob (person 2) as an
/// editor; Bob added a task and Alice renamed hers.
struct Shared {
    alice: Dev,
    bob: Dev,
    list: ListId,
    milk: todomu_model::TaskId,
    log: Log,
}

fn shared() -> Shared {
    let mut alice = device_of(1, 0);
    let mut bob = device_of(2, 0);
    let list = alice.create_list("Home").expect("a list");
    let milk = alice.add_task(list, None, "Milk").expect("a task");
    alice
        .add_member(list, *identity(2).public(), Role::Editor)
        .expect("Bob added");
    let mut log = Log::new();
    sync(&mut alice, list, &mut log);
    bob.join_list(list, user(1));
    settle(&mut [&mut alice, &mut bob], list, &mut log);
    bob.add_task(list, None, "Bread").expect("a task");
    settle(&mut [&mut alice, &mut bob], list, &mut log);
    alice.set_title(milk, "Oat milk").expect("renamed");
    settle(&mut [&mut alice, &mut bob], list, &mut log);
    Shared {
        alice,
        bob,
        list,
        milk,
        log,
    }
}

fn hexes(log: &[Vec<u8>]) -> Vec<String> {
    log.iter().map(|e| hex(e)).collect()
}

fn judge_input(list: ListId, creator: u8, reader: u8, start: usize, log: &[Vec<u8>]) -> Value {
    json!({
        "list": hex(list.as_bytes()),
        "creator": hex(user(creator).as_bytes()),
        "reader": hex(&[reader; 32]),
        "start": start,
        "entries": hexes(log),
    })
}

/// A `log-judge` vector, its expectation from the core, and a check that
/// the core said what the vector is meant to show.
fn judged(
    name: &str,
    spec: &str,
    description: &str,
    input: Value,
    intent: impl FnOnce(&Value),
) -> Vector {
    let expect = run_judge(&input).expect("the core judges it");
    intent(&expect);
    Vector::new(name, "log-judge", spec, description, input, expect)
}

fn verdicts(expect: &Value) -> Vec<String> {
    expect["verdicts"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn has_verdict(expect: &Value, at: usize, want: &str) {
    let v = verdicts(expect);
    assert_eq!(v.get(at).map(String::as_str), Some(want), "{v:?}");
}

fn refusals(expect: &Value) -> Vec<String> {
    verdicts(expect)
        .into_iter()
        .filter(|v| v.starts_with("refused"))
        .collect()
}

fn titles(expect: &Value) -> Vec<String> {
    expect["state"]["titles"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

// ---- received ----

fn received_vectors() -> Vec<Vector> {
    let entry = LogEntry::Op(vec![1, 2, 3]).encode();
    let at_0959 = Received::stamp(NOW_MS + 59 * 60 * 1000, &entry);
    let mut bad_version = at_0959.clone();
    bad_version[0] = 0x02;
    let mut out = vec![
        (
            "stamped-at-0959",
            "An op entry stored at 09:59 UTC: the stamp is the hour since the epoch; its ops' clocks are capped at 10:10 (`latest_ms`).",
            at_0959,
        ),
        (
            "stamp-of-unknown-version",
            "A stored entry whose stamp version isn't 0x01 is refused.",
            bad_version,
        ),
        (
            "stamp-too-short",
            "A stored entry shorter than 5 bytes is refused.",
            entry[..4].to_vec(),
        ),
        (
            "stamp-short-of-unknown-version",
            "A stored entry both short and of another version (`02 00`): the version is checked first.",
            vec![0x02, 0x00],
        ),
        (
            "stamp-empty",
            "An empty stored entry has no version to name: it is malformed.",
            Vec::new(),
        ),
    ];
    out.drain(..)
        .map(|(name, description, bytes)| {
            let input = json!({ "bytes": hex(&bytes) });
            let expect = run_received(&input).expect("runs");
            Vector::new(name, "received", S_STAMP, description, input, expect)
        })
        .collect()
}

// ---- log entries ----

fn entry_vectors() -> Vec<Vector> {
    let member = UserId([3; 32]);
    let link = ShareLinkId::from_random_bytes([4; 16]);
    let grant = LogEntry::KeyGrant {
        to: Grantee::Link(link),
        wraps: vec![(0, vec![7; 3]), (1, vec![8; 3])],
        signer: *identity(1).public(),
        signature: [0xAB; 64],
    }
    .encode();
    let op = LogEntry::Op(vec![1, 2, 3]).encode();
    // The grant with a 63-byte signature: its length varint, then 63 bytes.
    let mut short_sig = grant[..grant.len() - 65].to_vec();
    short_sig.push(63);
    short_sig.extend_from_slice(&[0xAB; 63]);
    let mut trailing = op.clone();
    trailing.extend_from_slice(&[0xFF, 0x00]);
    // The blob's length, 3, as a two-byte varint.
    let mut long_varint = op[..2].to_vec();
    long_varint.extend_from_slice(&[0x83, 0x00]);
    long_varint.extend_from_slice(&op[3..]);
    let cases: Vec<(&str, &str, &str, Vec<u8>)> = vec![
        (
            "entry-op",
            S_OP,
            "An `Op` entry: tag 0, the blob's length and the blob.",
            op.clone(),
        ),
        (
            "entry-snapshot",
            S_OP,
            "A snapshot rides as an `Op` whose blob starts with 0xFE (the spec's example `01 00 04 fe 07 07 07`).",
            LogEntry::Snapshot(vec![7; 3]).encode(),
        ),
        (
            "entry-key-epoch",
            S_KINDS,
            "A `KeyEpoch` (tag 1): announcement bytes, member wraps by `UserId` (32 bytes, no length), link wraps by `ShareLinkId` (0x10 and 16 bytes).",
            LogEntry::KeyEpoch {
                announcement: vec![9; 4],
                member_wraps: vec![(member, vec![5; 3])],
                link_wraps: vec![(link, vec![6; 3])],
            }
            .encode(),
        ),
        (
            "entry-key-grant",
            S_GRANT_ENTRY,
            "A `KeyGrant` (tag 2) to a link: wraps by epoch, the signer's two keys and a 64-byte signature.",
            grant,
        ),
        (
            "entry-owners",
            S_KINDS,
            "An `Owners` entry (tag 3): the statement's bytes.",
            LogEntry::Owners(vec![1; 5]).encode(),
        ),
        (
            "entry-invite",
            S_KINDS,
            "An `Invite` entry (tag 4): to whom, and the sealed invitation.",
            LogEntry::Invite {
                to: member,
                sealed: vec![2; 5],
            }
            .encode(),
        ),
        (
            "entry-moved",
            S_KINDS,
            "A `Moved` entry (tag 5): the signed move's bytes.",
            LogEntry::Moved(vec![3; 5]).encode(),
        ),
        (
            "entry-trailing-bytes",
            S_POSTCARD,
            "Bytes after the end of the entry are ignored: this decodes as `entry-op` does.",
            trailing,
        ),
        (
            "entry-long-varint",
            S_POSTCARD,
            "A length written as a longer varint than needed (`83 00` for 3).",
            long_varint,
        ),
        (
            "entry-grant-signature-63-bytes",
            S_GRANT_ENTRY,
            "A `KeyGrant` whose signature is 63 bytes long doesn't decode.",
            short_sig,
        ),
        (
            "entry-unknown-tag",
            S_UNDECODABLE,
            "Tag 6 is no kind of entry this version knows: the entry doesn't decode.",
            vec![0x01, 0x06, 0x00],
        ),
        (
            "entry-unknown-version",
            S_UNDECODABLE,
            "An entry whose version isn't 0x01 doesn't decode.",
            vec![0x02, 0x00, 0x00],
        ),
        (
            "entry-empty",
            S_UNDECODABLE,
            "An empty entry doesn't decode.",
            vec![],
        ),
    ];
    cases
        .into_iter()
        .map(|(name, spec, description, bytes)| {
            let input = json!({ "bytes": hex(&bytes) });
            let expect = run_entry(&input).expect("runs");
            Vector::new(name, "log-entry", spec, description, input, expect)
        })
        .collect()
}

// ---- sealed envelopes ----

/// The spec's example (4.4.4), sealed by the crypto crate's known-answer
/// test with a fixed nonce.
const EXAMPLE_BLOB: &str = "010000000733333333333333333333333333333333333333333333333393fbcef14726116a2876b170a5cbb71ff015717f3d0852ac930b116ad9abaa42a372b0fa410addb397a886e7c55fcc6f29334b62891608300511f4f37a85c11e163b5aeab44eddc43739f73dd51fe15084076a7298fca71fff347cb8cce30afdf46a2c9d9a70a0510ac876757ec978f8747a536747f084bdd9f87a7b5a4768c3766918e74cd641349aeae9660db054a707c7330836f0e3cbb86ce3f830de7b2820883214935bed862ee554457a2f21ca111bcdc3eaf1a1194d3eb9befb8e8d6bf1701aa2dafdeb5d72f91da422e512327a9f1328ce87e5741b242f6c0f903a302e96f5257384d2b06825cade68dc857ce20af0e4af04cd287d55f6d5385edd622b7c018c321217330dad97f8fdba33aa";
const EXAMPLE_LIST: &str = "11111111111141119111111111111111";

fn envelope_vectors() -> Vec<Vector> {
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = i as u8;
    }
    let author = Identity::from_seed(IdentitySeed::from_bytes(seed));
    let blob = unhex(EXAMPLE_BLOB).expect("hex");
    let member = |user: UserId, p: &PublicIdentity| json!({ "user": hex(user.as_bytes()), "sign": hex(&p.sign), "agree": hex(&p.agree) });
    let author_entry = member(author.user_id(), author.public());
    let key7 = json!([{ "epoch": 7, "key": hex(&[0x22; 32]) }]);
    let base = json!({
        "list": EXAMPLE_LIST,
        "context": "todomu/v1/list-log-op",
        "keys": key7,
        "members": [author_entry],
        "blob": EXAMPLE_BLOB,
    });
    let with = |changes: Value| {
        let mut v = base.clone();
        for (k, x) in changes.as_object().expect("an object") {
            v[k] = x.clone();
        }
        v
    };
    let mut tampered = blob.clone();
    tampered[100] ^= 0x01;
    let mut other_list = unhex(EXAMPLE_LIST).expect("hex");
    other_list[0] ^= 0x01;
    let mut unknown_version = blob.clone();
    unknown_version[0] = 0xFE;
    let cases: Vec<(&str, &str, &str, Value)> = vec![
        (
            "envelope-example",
            S_EXAMPLE,
            "The spec's example: the identity of seed 00 01 … 1f sealed `hello` under epoch 7 (key 22 × 32, nonce 33 × 24). It opens to that member, epoch 7 and the payload.",
            base.clone(),
        ),
        (
            "envelope-wrong-context",
            S_BLOB,
            "The same blob opened as a snapshot's state (another context): the AAD differs, so it doesn't open.",
            with(json!({ "context": "todomu/v1/list-snapshot" })),
        ),
        (
            "envelope-wrong-list",
            S_BLOB,
            "The same blob opened for another list: it doesn't open.",
            with(json!({ "list": hex(&other_list) })),
        ),
        (
            "envelope-tampered-byte",
            S_BLOB,
            "One bit of the ciphertext flipped: it doesn't open, and says nothing about why.",
            with(json!({ "blob": hex(&tampered) })),
        ),
        (
            "envelope-key-not-held",
            S_BLOB,
            "The reader holds only epoch 8's key: the blob names epoch 7.",
            with(json!({ "keys": [{ "epoch": 8, "key": hex(&[0x22; 32]) }] })),
        ),
        (
            "envelope-signer-not-in-directory",
            S_INNER,
            "It opens, but its author isn't a member in the reader's signer directory.",
            with(json!({ "members": [] })),
        ),
        (
            "envelope-wrong-signer-keys",
            S_INNER,
            "The directory gives the author's `UserId` someone else's keys (person 2's), which don't give that `UserId`: `BadSignature`. (A judging reader's own directory leaves such a member out, so there the op is `UnknownSigner`.)",
            with(json!({ "members": [member(author.user_id(), identity(2).public())] })),
        ),
        (
            "envelope-unknown-version",
            S_BLOB,
            "A blob whose first byte isn't 0x01 (here 0xFE, a snapshot's mark) is refused before anything else.",
            with(json!({ "blob": hex(&unknown_version) })),
        ),
        (
            "envelope-too-short",
            S_BLOB,
            "A blob of 44 bytes, one short of the 45 every blob has, is malformed.",
            with(json!({ "blob": hex(&blob[..44]) })),
        ),
    ];
    cases
        .into_iter()
        .map(|(name, spec, description, input)| {
            let expect = run_envelope(&input).expect("runs");
            Vector::new(name, "envelope-open", spec, description, input, expect)
        })
        .collect()
}

// ---- chains ----

fn chain_vectors() -> Vec<Vector> {
    let first = unhex("0100000000010003616263").expect("hex");
    let second = unhex("01000000070103022a09").expect("hex");
    let mut trailing = first.clone();
    trailing.push(0xFF);
    let (a, b, list, prefix) = forked();
    let mut out = Vec::new();
    for (name, description, list_hex, entries) in [
        (
            "chain-example",
            "The spec's example: an `Op` with blob `616263` at hour 0, then `Owners` with bytes `2a09` at hour 7.",
            EXAMPLE_LIST.to_owned(),
            vec![first.clone(), second.clone()],
        ),
        (
            "chain-over-served-bytes",
            "The same, with a trailing byte after the first entry (which a reader ignores when decoding): the chain is over the bytes as served, so every head after it differs.",
            EXAMPLE_LIST.to_owned(),
            vec![trailing, second],
        ),
        (
            "chain-fork-one-side",
            "A shared log, then the entry one side of a fork was shown at its next position.",
            hex(list.as_bytes()),
            a[..=prefix].to_vec(),
        ),
        (
            "chain-fork-other-side",
            "The same shared log, then the entry the other side was shown there: the heads agree up to the fork and differ at the same length after it.",
            hex(list.as_bytes()),
            b[..=prefix].to_vec(),
        ),
    ] {
        let input = json!({ "list": list_hex, "entries": hexes(&entries) });
        let expect = run_chain(&input).expect("runs");
        out.push(Vector::new(
            name,
            "log-chain",
            S_CHAIN,
            description,
            input,
            expect,
        ));
    }
    out
}

/// A fork: after `prefix` shared entries, the relay shows Alice one log and
/// Bob another. Alice wrote "Alice's side", Bob "Bob's side" and then
/// "Bob again", which the relay also put in Alice's log.
fn forked() -> (Log, Log, ListId, usize) {
    let Shared {
        mut alice,
        mut bob,
        list,
        log,
        ..
    } = shared();
    let prefix = log.len();
    let (mut a, mut b) = (log.clone(), log);
    alice.add_task(list, None, "Alice's side").expect("a task");
    sync(&mut alice, list, &mut a);
    bob.add_task(list, None, "Bob's side").expect("a task");
    sync(&mut bob, list, &mut b);
    bob.add_task(list, None, "Bob again").expect("a task");
    up(&mut bob, list, &mut b);
    a.push(b.last().expect("Bob's op").clone());
    (a, b, list, prefix)
}

// ---- whole logs ----

fn judge_vectors() -> Vec<Vector> {
    let mut out = Vec::new();
    let Shared {
        mut alice,
        mut bob,
        list,
        log,
        ..
    } = shared();
    let n = log.len();

    let mut invited = log.clone();
    stamp(
        &mut invited,
        NOW_MS,
        &LogEntry::Invite {
            to: user(3),
            sealed: vec![0x01; 8],
        },
    );
    out.push(judged(
        "genuine-log",
        S_STARTS,
        "A log as Alice's and Bob's devices wrote it: Alice's genesis, her list and task, Bob added and granted the key, both editing; then an invite (its sealed bytes aren't a real invitation: judging never opens one). Bob reads it all: everything is accepted but the invite, which is ignored.",
        judge_input(list, 1, 2, 0, &invited),
        |e| {
            assert!(refusals(e).is_empty(), "{e}");
            has_verdict(e, n, "ignored");
            assert_eq!(titles(e), ["Bread", "Oat milk"]);
        },
    ));

    out.push(judged(
        "genesis-by-someone-else",
        S_KEYEPOCH,
        "The same log, read by someone told the list is person 3's: the genesis isn't signed by the expected creator, and nothing after it can be accepted.",
        judge_input(list, 3, 2, 0, &log),
        |e| {
            has_verdict(e, 0, "refused BadGenesis");
            assert!(titles(e).is_empty());
        },
    ));

    // Key entries from who may not write them, and ones that are wrong.
    let other = ListId::from_random_bytes([0x77; 16]);
    let (a, b) = (identity(1), identity(2));
    let next_key = ListKey::from_bytes(1, [0x55; 32]);
    let epoch = |by: &Identity, list: &ListId, key: &ListKey| LogEntry::KeyEpoch {
        announcement: crypto::announce_key(
            by,
            list,
            key,
            KeyChangeReason::Scheduled,
            &[user(1), user(2)],
            &[],
        )
        .and_then(|s| s.to_bytes())
        .expect("an announcement"),
        member_wraps: vec![],
        link_wraps: vec![],
    };
    let grant = |by: &Identity, signature: Option<[u8; 64]>| {
        let to = Grantee::Member(user(3));
        LogEntry::KeyGrant {
            signature: signature
                .unwrap_or_else(|| crypto::sign_key_grant(by, &list, &to, &[]).expect("signed")),
            to,
            wraps: vec![],
            signer: *by.public(),
        }
    };
    let owners = |by: &Identity, list: &ListId, version: u32, who: &[UserId]| {
        LogEntry::Owners(
            crypto::sign_owners(by, list, version, who)
                .and_then(|s| s.to_bytes())
                .expect("a statement"),
        )
    };
    let mut keys = log.clone();
    for e in [
        epoch(&b, &list, &next_key),
        grant(&b, None),
        owners(&b, &list, 1, &[user(2)]),
        epoch(&a, &list, &ListKey::from_bytes(3, [0x55; 32])),
        epoch(&a, &other, &next_key),
        owners(&a, &other, 1, &[user(1)]),
        LogEntry::KeyEpoch {
            announcement: vec![0x01, 0xAA],
            member_wraps: vec![],
            link_wraps: vec![],
        },
        LogEntry::Owners(vec![0x01, 0xAA]),
        grant(&a, Some([0; 64])),
    ] {
        stamp(&mut keys, NOW_MS, &e);
    }
    out.push(judged(
        "key-entries-refused",
        S_REASONS,
        "After the genuine log: a rotation, a grant and an owner statement by Bob, an editor (not a key owner); Alice's rotation to epoch 3 when 1 is next; her announcement and statement for another list; an announcement and a statement that don't parse; her grant with a zero signature. All refused; the state is unchanged.",
        judge_input(list, 1, 2, 0, &keys),
        |e| {
            let want = [
                "refused UnauthorisedAnnouncement",
                "refused UnauthorisedGrant",
                "refused UnauthorisedOwners",
                "refused EpochOutOfOrder(expected=1,got=3)",
                "refused WrongList",
                "refused WrongList",
                "refused BadAnnouncement(Malformed)",
                "refused BadOwners(Malformed)",
                "refused BadGrant(BadSignature)",
            ];
            assert_eq!(verdicts(e)[n..], want, "{e}");
        },
    ));

    let mut statements = log.clone();
    for e in [
        owners(&a, &list, 1, &[user(1), user(2)]),
        owners(&a, &list, 1, &[user(1), user(2)]),
        owners(&a, &list, 3, &[user(1)]),
        grant(&b, None),
    ] {
        stamp(&mut statements, NOW_MS, &e);
    }
    out.push(judged(
        "owner-statements",
        S_STATEMENTS,
        "Alice's owner statement 1 naming her and Bob is accepted, and Bob is a key owner; the same statement again (a replay) and statement 3 are refused, not the next number; Bob's grant now counts.",
        judge_input(list, 1, 2, 0, &statements),
        |e| {
            assert_eq!(
                verdicts(e)[n..],
                [
                    "accepted",
                    "refused OwnersOutOfOrder(expected=2,got=1)",
                    "refused OwnersOutOfOrder(expected=2,got=3)",
                    "accepted"
                ],
                "{e}"
            );
        },
    ));

    let mut no_genesis = Log::new();
    stamp(&mut no_genesis, NOW_MS, &owners(&a, &list, 1, &[user(1)]));
    no_genesis.extend(log.iter().cloned());
    out.push(judged(
        "no-genesis-at-position-0",
        S_REASONS,
        "The genuine log with an owner statement put before it: the statement has no genesis to go by, the genesis is no longer at position 0, and so nothing in the log is ever accepted.",
        judge_input(list, 1, 2, 0, &no_genesis),
        |e| {
            has_verdict(e, 0, "refused NoGenesis");
            has_verdict(e, 1, "refused BadGenesis");
            assert!(titles(e).is_empty());
        },
    ));

    let mut junk = log[..3].to_vec();
    junk.push(Received::stamp(NOW_MS, &[0x01, 0x06, 0x00]));
    junk.extend(log[3..].iter().cloned());
    out.push(judged(
        "undecodable-entry-stops-the-list",
        S_UNDECODABLE,
        "An entry of an unknown kind at position 3: the reader reads nothing of this list, neither before nor after it, and reports where.",
        judge_input(list, 1, 2, 0, &junk),
        |e| assert_eq!(e["malformed"], json!(3)),
    ));

    // A viewer's change.
    let mut carol = device_of(3, 0);
    let mut viewer_log = log.clone();
    alice
        .add_member(list, *identity(3).public(), Role::Viewer)
        .expect("Carol added");
    sync(&mut alice, list, &mut viewer_log);
    carol.join_list(list, user(1));
    settle(
        &mut [&mut alice, &mut bob, &mut carol],
        list,
        &mut viewer_log,
    );
    let before = viewer_log.len();
    carol
        .forge_write(
            list,
            OpKind::UpdateList {
                fields: vec![ListField::Name("Carol's".into())],
            },
        )
        .expect("written");
    up(&mut carol, list, &mut viewer_log);
    out.push(judged(
        "viewer-may-not-rename",
        S_JUDGE_OP,
        "Carol, a viewer, renames the list (an app that skipped its own checks). Her op opens and verifies, but her role doesn't allow it.",
        judge_input(list, 1, 2, 0, &viewer_log),
        |e| {
            has_verdict(e, before, "refused NotPermitted");
            assert_eq!(e["state"]["name"], json!("Home"));
        },
    ));

    // The size rules: the core takes an op over 64 KiB.
    let Shared {
        mut alice,
        list,
        milk,
        log: mut big,
        ..
    } = shared();
    alice
        .set_notes(milk, Some("n".repeat(65_000)))
        .expect("notes");
    let at = big.len();
    up(&mut alice, list, &mut big);
    assert!(big[at].len() > 65_536, "an entry over 64 KiB");
    out.push(judged(
        "op-over-64-kib",
        S_SIZES,
        "Alice writes 65,000 bytes of notes: the op's entry is over 64 KiB (what older relays took) but within 256 KiB. A reader judges it like any other: sizes are the relay's to refuse.",
        judge_input(list, 1, 2, 0, &big),
        |e| {
            has_verdict(e, at, "accepted");
            assert_eq!(e["problems"], json!([]));
        },
    ));

    out.extend(stale_vectors());
    out.extend(fork_vectors());
    out.extend(hand_vectors());
    out.extend(move_vectors());
    out
}

/// Offline edits that land after a rotation.
fn stale_vectors() -> Vec<Vector> {
    let Shared {
        mut alice,
        mut bob,
        list,
        mut log,
        ..
    } = shared();
    let mut carol = device_of(3, 0);
    alice
        .add_member(list, *identity(3).public(), Role::Editor)
        .expect("Carol added");
    sync(&mut alice, list, &mut log);
    carol.join_list(list, user(1));
    settle(&mut [&mut alice, &mut bob, &mut carol], list, &mut log);
    carol.add_task(list, None, "Carol offline").expect("a task");
    bob.add_task(list, None, "Bob offline").expect("a task");
    alice.remove_member(list, user(3)).expect("removed");
    // The removal, then (key upkeep, once it read it) the rotation.
    sync(&mut alice, list, &mut log);
    sync(&mut alice, list, &mut log);
    up(&mut bob, list, &mut log);
    up(&mut carol, list, &mut log);
    settle(&mut [&mut alice, &mut bob], list, &mut log);
    vec![judged(
        "stale-epoch-after-a-rotation",
        S_JUDGE_OP,
        "Alice removes Carol, which rotates the key to epoch 1. Ops Bob and Carol sealed offline under epoch 0 land after it: both refused as stale. Bob's device seals his again under epoch 1 and it is accepted; Carol's is gone.",
        judge_input(list, 1, 2, 0, &log),
        |e| {
            let r = refusals(e);
            assert_eq!(
                r,
                [
                    "refused StaleEpoch(epoch=0,current=1)",
                    "refused StaleEpoch(epoch=0,current=1)"
                ],
                "{e}"
            );
            assert!(titles(e).contains(&"Bob offline".to_owned()));
            assert!(!titles(e).contains(&"Carol offline".to_owned()));
        },
    )]
}

fn fork_vectors() -> Vec<Vector> {
    let mut out = Vec::new();
    let (a, _, list, prefix) = forked();
    out.push(judged(
        "fork-shown-by-a-head",
        S_CHECKS,
        "The relay forked the log after the shared part: Alice's side has her op, Bob's his. Bob's next op, which the relay also shows Alice, carries his head: the same length as hers there, another hash. A reader on Alice's side accepts it and reports the fork.",
        judge_input(list, 1, 1, 0, &a),
        |e| {
            assert_eq!(
                e["problems"],
                json!([format!(
                    "Forked(position={},len={})",
                    prefix + 1,
                    prefix + 1
                )])
            );
        },
    ));

    // Withholding: Alice isn't shown Bob's op; his next one says he had it.
    let Shared {
        mut bob, list, log, ..
    } = shared();
    let prefix = log.len();
    let mut real = log.clone();
    bob.add_task(list, None, "Hidden").expect("a task");
    sync(&mut bob, list, &mut real);
    bob.add_task(list, None, "After").expect("a task");
    up(&mut bob, list, &mut real);
    let mut shown = log;
    shown.push(real.last().expect("Bob's op").clone());
    out.push(judged(
        "withheld-entry-shown-by-a-head",
        S_CHECKS,
        "The relay leaves Bob's op out of what it shows Alice. His next op carries a head one longer than the log before it: its author read entries that aren't there. Reported as a fork at that position.",
        judge_input(list, 1, 1, 0, &shown),
        |e| {
            assert_eq!(
                e["problems"],
                json!([format!("Forked(position={prefix},len={})", prefix + 1)])
            );
            assert!(!titles(e).contains(&"Hidden".to_owned()));
        },
    ));
    out
}

/// A log made by hand from core functions: Alice's genesis under a known
/// key (epoch 0, `30` × 32), then her list's create ops sealed under it.
struct Hand {
    list: ListId,
    task: todomu_model::TaskId,
    ring: ListKeyring,
    key: ListKey,
    log: Log,
    device: DeviceId,
}

fn hand() -> Hand {
    let mut w = device_of(1, 0);
    let list = w.create_list("Hand").expect("a list");
    let task = w.add_task(list, None, "Milk").expect("a task");
    let ops = w.pending_ops(list);
    let key = ListKey::from_bytes(0, [0x30; 32]);
    let ring = ListKeyring::from_key(key.clone());
    let alice = identity(1);
    let announcement = crypto::announce_key(
        &alice,
        &list,
        &key,
        KeyChangeReason::ListCreated,
        &[user(1)],
        &[],
    )
    .and_then(|s| s.to_bytes())
    .expect("the genesis");
    let wrap = crypto::wrap_list_key_for_member(&key, &list, alice.public()).expect("a wrap");
    let mut log = Log::new();
    stamp(
        &mut log,
        NOW_MS,
        &LogEntry::KeyEpoch {
            announcement,
            member_wraps: vec![(user(1), wrap)],
            link_wraps: vec![],
        },
    );
    for op in &ops {
        let version = if op.fits_v1() {
            OP_ENCODING_V1
        } else {
            OP_ENCODING_V2
        };
        let payload = op.encode_as(version, None);
        stamp(
            &mut log,
            NOW_MS,
            &sealed(&alice, &ring, list, OP_CONTEXT, &payload),
        );
    }
    Hand {
        list,
        task,
        ring,
        key,
        log,
        device: w.device(),
    }
}

fn sealed(
    by: &Identity,
    ring: &ListKeyring,
    list: ListId,
    context: &[u8],
    payload: &[u8],
) -> LogEntry {
    LogEntry::Op(crypto::seal_member_op(by, ring, &list, context, payload).expect("sealed"))
}

fn retitle(h: &Hand, wall_ms: u64, title: &str) -> Op {
    Op {
        hlc: Hlc {
            wall_ms,
            counter: 0,
            device: h.device,
        },
        list: h.list,
        kind: OpKind::UpdateTask {
            task: h.task,
            fields: vec![TaskField::Title(title.to_owned())],
        },
    }
}

fn hand_vectors() -> Vec<Vector> {
    let mut out = Vec::new();
    let alice = identity(1);

    // Ops that don't decode, and envelopes that don't open.
    let mut h = hand();
    let n = h.log.len();
    let not_yet = retitle(&h, NOW_MS + 3000, "Not by Bob");
    let other_context = retitle(&h, NOW_MS + 4000, "Not an op");
    for e in [
        sealed(&alice, &h.ring, h.list, OP_CONTEXT, &[0xFF, 1, 2, 3]),
        sealed(&identity(2), &h.ring, h.list, OP_CONTEXT, &not_yet.encode()),
        sealed(
            &alice,
            &h.ring,
            h.list,
            SNAPSHOT_CONTEXT,
            &other_context.encode(),
        ),
    ] {
        stamp(&mut h.log, NOW_MS, &e);
    }
    out.push(judged(
        "ops-that-dont-decode-or-open",
        S_JUDGE_OP,
        "After Alice's genesis and list, sealed under the current key: a payload that isn't an op; an op signed by Bob, who isn't a member; an op Alice sealed for a snapshot's context.",
        judge_input(h.list, 1, 1, 0, &h.log),
        |e| {
            assert_eq!(
                verdicts(e)[n..],
                [
                    "refused Decode(UnsupportedVersion)",
                    "refused BadEnvelope(UnknownSigner)",
                    "refused BadEnvelope(DecryptionFailed)"
                ],
                "{e}"
            );
            assert_eq!(titles(e), ["Milk"]);
        },
    ));

    // Heads that don't parse.
    let mut h = hand();
    let n = h.log.len();
    let ignored = retitle(&h, NOW_MS + 1000, "Milk, head ignored");
    let mut bad_head_v1 = ignored.encode();
    bad_head_v1.extend_from_slice(&[0x01, 0x05]);
    let never = retitle(&h, NOW_MS + 2000, "Never");
    let mut bad_head_v2 = never.encode_v2(Some(LogHead::seeded(1, [0xAB; 32])));
    let mut mark = vec![0x58, 0x20];
    mark.extend_from_slice(&[0xAB; 32]);
    let at = bad_head_v2
        .windows(mark.len())
        .position(|w| w == mark.as_slice())
        .expect("the head's hash in the CBOR");
    // A 31-byte hash: the byte string's length, and one byte less.
    bad_head_v2[at + 1] = 0x1F;
    bad_head_v2.remove(at + 2);
    for payload in [bad_head_v1, bad_head_v2] {
        stamp(
            &mut h.log,
            NOW_MS,
            &sealed(&alice, &h.ring, h.list, OP_CONTEXT, &payload),
        );
    }
    out.push(judged(
        "heads-that-dont-parse",
        S_HEADS,
        "A 0x01 op followed by a head that doesn't parse (`01 05`): the head is ignored and the op counts. A 0x02 op whose head (key 5) holds a 31-byte hash: the op doesn't decode.",
        judge_input(h.list, 1, 1, 0, &h.log),
        |e| {
            assert_eq!(verdicts(e)[n..], ["accepted", "refused Decode(Malformed)"], "{e}");
            assert_eq!(titles(e), ["Milk, head ignored"]);
        },
    ));

    // An op under an epoch the log never announced.
    let mut h = hand();
    let n = h.log.len();
    let ahead = ListKeyring::from_key(ListKey::from_bytes(1, [0x31; 32]));
    let op = retitle(&h, NOW_MS + 1000, "From another log");
    stamp(
        &mut h.log,
        NOW_MS,
        &sealed(&alice, &ahead, h.list, OP_CONTEXT, &op.encode()),
    );
    out.push(judged(
        "unknown-epoch",
        S_CHECKS,
        "An op sealed under epoch 1, which this log never announced: its author saw a rotation this log doesn't have. Refused, and fork evidence at its own position.",
        judge_input(h.list, 1, 1, 0, &h.log),
        |e| {
            has_verdict(e, n, "refused UnknownEpoch(1)");
            assert_eq!(e["problems"], json!([format!("Forked(position={n},len={n})")]));
        },
    ));

    // The clock cap.
    let mut h = hand();
    let future = retitle(&h, NOW_MS + 30 * 24 * HOUR_MS, "From the future");
    let later = retitle(&h, NOW_MS + 2 * HOUR_MS, "Later");
    stamp(
        &mut h.log,
        NOW_MS,
        &sealed(&alice, &h.ring, h.list, OP_CONTEXT, &future.encode()),
    );
    stamp(
        &mut h.log,
        NOW_MS + 2 * HOUR_MS,
        &sealed(&alice, &h.ring, h.list, OP_CONTEXT, &later.encode()),
    );
    out.push(judged(
        "clock-capped-by-the-stamp",
        S_STAMP,
        "A title written with a clock 30 days ahead, received at 09:00, then another written at 11:00 and received then. The first's clock is capped at 10:10 by its stamp, so the second wins.",
        judge_input(h.list, 1, 1, 0, &h.log),
        |e| assert_eq!(titles(e), ["Later"]),
    ));

    // Skipped for want of a key, then judged again once it comes.
    let h = hand();
    out.push(judged(
        "skipped-without-the-key",
        S_SKIPPED,
        "Bob reads Alice's log, but the genesis wrapped the key for Alice only: he accepts the genesis and skips every op. He hasn't read everything.",
        judge_input(h.list, 1, 2, 0, &h.log),
        |e| {
            assert!(verdicts(e)[1..].iter().all(|v| v == "skipped"), "{e}");
            assert_eq!(e["state"]["read_everything"], json!(false));
        },
    ));
    let mut late = h.log.clone();
    let to = Grantee::Member(user(2));
    let wraps = vec![(
        0,
        crypto::wrap_list_key_for_member(&h.key, &h.list, identity(2).public()).expect("a wrap"),
    )];
    stamp(
        &mut late,
        NOW_MS,
        &LogEntry::KeyGrant {
            signature: crypto::sign_key_grant(&alice, &h.list, &to, &wraps).expect("signed"),
            to,
            wraps,
            signer: *alice.public(),
        },
    );
    out.push(judged(
        "late-key-judges-again",
        S_SKIPPED,
        "The same log with Alice's grant of epoch 0 to Bob at its end: the key comes after the ops it opens. Bob judges the log again with it; every op is accepted, as if the key had been there from the start.",
        judge_input(h.list, 1, 2, 0, &late),
        |e| {
            assert!(refusals(e).is_empty() && !verdicts(e).contains(&"skipped".to_owned()), "{e}");
            assert_eq!(titles(e), ["Milk"]);
        },
    ));
    out
}

fn move_vectors() -> Vec<Vector> {
    let Shared {
        mut alice,
        mut bob,
        list,
        mut log,
        ..
    } = shared();
    let secret = RecoverySecret::from_bytes([0x52; 32]);
    bob.set_recovery_pin(&crypto::RecoveryPin::sign(&identity(2), &secret))
        .expect("pinned");
    settle(&mut [&mut alice, &mut bob], list, &mut log);
    let n = log.len();
    let new = |b: u8| {
        let s = RecoverySecret::from_bytes([b; 32]);
        (Identity::from_seed(s.identity_seed()), s)
    };
    let (first, first_secret) = new(0x61);
    let (second, second_secret) = new(0x62);
    let wrong = RecoverySecret::from_bytes([0x53; 32]);
    let bob_public = identity(2).public().to_owned();
    for m in [
        crypto::Moved::sign(&bob_public, &wrong, &first, &first_secret),
        crypto::Moved::sign(&bob_public, &secret, &first, &first_secret),
        crypto::Moved::sign(&bob_public, &secret, &second, &second_secret),
        crypto::Moved::sign(identity(1).public(), &wrong, &second, &second_secret),
    ] {
        stamp(&mut log, NOW_MS, &LogEntry::Moved(m.to_bytes()));
    }
    stamp(&mut log, NOW_MS, &LogEntry::Moved(vec![0x01, 0xAA]));
    vec![judged(
        "moves",
        S_MOVED,
        "Bob pinned a recovery key in the list. Then: a move of Bob not signed by that key; his move to a new identity, which counts (the new identity is an editor in his place); a second move of Bob; a move of Alice, who pinned nothing; bytes that aren't a move.",
        judge_input(list, 1, 1, 0, &log),
        |e| {
            assert_eq!(
                verdicts(e)[n..],
                [
                    "refused BadMove(BadSignature)",
                    "accepted",
                    "refused MovedAlready",
                    "refused UnpinnedMove",
                    "refused BadMove(Malformed)"
                ],
                "{e}"
            );
            let members = e["state"]["members"].to_string();
            assert!(members.contains(&hex(first.user_id().as_bytes())));
            assert!(!members.contains(&hex(user(2).as_bytes())));
        },
    )]
}

// ---- snapshots ----

/// A snapshot body, as postcard (4.8.1), to change one field of.
#[derive(Serialize, Deserialize)]
enum FramingWire {
    Epoch {
        position: u64,
        announcement: Vec<u8>,
    },
    Owners {
        position: u64,
        statement: Vec<u8>,
    },
    Moved {
        position: u64,
        statement: Vec<u8>,
        pin: Option<Vec<u8>>,
    },
}

#[derive(Serialize, Deserialize)]
struct BodyWire {
    framing: Vec<FramingWire>,
    epoch: u32,
    member_wraps: Vec<(UserId, Vec<u8>)>,
    link_wraps: Vec<(ShareLinkId, Vec<u8>)>,
    sealed: Vec<u8>,
}

/// `snapshot` with its body changed by `change` and its head signed again
/// by `by`, over `chain`.
fn resigned(
    snapshot: &[u8],
    list: ListId,
    by: &Identity,
    chain: Option<[u8; 32]>,
    change: impl FnOnce(&mut BodyWire),
) -> LogEntry {
    let (head, body) = crypto::SignedSnapshotHead::split(snapshot).expect("a snapshot");
    let mut wire: BodyWire = postcard::from_bytes(body).expect("a body");
    change(&mut wire);
    let body = postcard::to_allocvec(&wire).expect("encodes");
    let h = head.head;
    let mut bytes = crypto::sign_snapshot(
        by,
        &list,
        h.position,
        chain.unwrap_or(h.chain),
        crypto::chunk_hash(&body),
    )
    .to_bytes();
    bytes.extend_from_slice(&body);
    LogEntry::Snapshot(bytes)
}

fn snapshot_vectors() -> Vec<Vector> {
    let Shared {
        mut alice,
        mut bob,
        list,
        mut log,
        ..
    } = shared();
    alice
        .add_member(list, *identity(3).public(), Role::Editor)
        .expect("Carol added");
    settle(&mut [&mut alice, &mut bob], list, &mut log);
    alice.remove_member(list, user(3)).expect("Carol removed");
    settle(&mut [&mut alice, &mut bob], list, &mut log);
    let at = log.len();
    let entry = alice.snapshot_entry(list).expect("Alice's snapshot");
    let LogEntry::Snapshot(snapshot) = &entry else {
        panic!("a snapshot");
    };
    let snapshot = snapshot.clone();
    stamp(&mut log, NOW_MS, &entry);
    settle(&mut [&mut alice, &mut bob], list, &mut log);
    bob.add_task(list, None, "After the snapshot")
        .expect("a task");
    settle(&mut [&mut alice, &mut bob], list, &mut log);
    let with_at = |e: &LogEntry| {
        let mut l = log.clone();
        l[at] = Received::stamp(NOW_MS, &e.encode());
        l
    };

    let mut out = Vec::new();
    let mut twice = log.clone();
    stamp(&mut twice, NOW_MS, &entry);
    let whole = judged(
        "snapshot-in-a-log-read-from-before",
        S_SNAP_BEFORE,
        "Alice's snapshot at its position, in a log Bob reads from the start: it checks out (writer a key owner, same key history, same chain) and changes nothing. The same snapshot again at the end is out of place.",
        judge_input(list, 1, 2, 0, &twice),
        |e| {
            has_verdict(e, at, "accepted");
            assert_eq!(
                verdicts(e).last().map(String::as_str),
                Some("refused BadSnapshot(snapshot out of place)")
            );
        },
    );
    let whole_state = whole.expect["state"].clone();
    out.push(whole);
    out.push(judged(
        "snapshot-start",
        S_SNAP_START,
        "Bob's new device starts at the snapshot (the relay dropped what came before): it judges the key history again from the genesis, opens the state with its wrap and reaches the same state as reading the whole log.",
        judge_input(list, 1, 2, at, &log[at..]),
        |e| {
            assert!(refusals(e).is_empty(), "{e}");
            assert_eq!(e["state"], whole_state);
        },
    ));
    out.push(judged(
        "snapshot-start-bad-genesis",
        S_SNAP_START,
        "The same, by a reader told the list is person 3's: the history's genesis isn't by the expected creator.",
        judge_input(list, 3, 2, at, &log[at..]),
        |e| has_verdict(e, 0, "refused BadSnapshot(bad genesis)"),
    ));
    // The key history judged again (4.8.5, step 2): each rule's name.
    let empty = resigned(&snapshot, list, &identity(1), None, |b| b.framing.clear());
    out.push(judged(
        "snapshot-start-empty-key-history",
        S_SNAP_START,
        "Alice's snapshot with an empty key history (signed again): there is no genesis.",
        judge_input(list, 1, 2, at, &with_at(&empty)[at..]),
        |e| has_verdict(e, 0, "refused BadSnapshot(key history without a genesis)"),
    ));
    let at_itself = resigned(&snapshot, list, &identity(1), None, |b| {
        if let Some(FramingWire::Epoch { position, .. }) = b.framing.last_mut() {
            *position = at as u64;
        }
    });
    out.push(judged(
        "snapshot-start-key-history-out-of-order",
        S_SNAP_START,
        "Alice's snapshot whose last key history item (the rotation) claims the snapshot's own position (signed again): every item must sit before the snapshot.",
        judge_input(list, 1, 2, at, &with_at(&at_itself)[at..]),
        |e| has_verdict(e, 0, "refused BadSnapshot(key history out of order)"),
    ));
    let twice = resigned(&snapshot, list, &identity(1), None, |b| {
        let Some(FramingWire::Epoch { announcement, .. }) = b.framing.first() else {
            panic!("the history starts with the genesis");
        };
        let again = FramingWire::Epoch {
            position: 1,
            announcement: announcement.clone(),
        };
        b.framing.insert(1, again);
    });
    out.push(judged(
        "snapshot-start-announcement-not-allowed",
        S_SNAP_START,
        "Alice's snapshot whose key history holds the genesis again at position 1 (signed again): epoch 0 isn't the next epoch.",
        judge_input(list, 1, 2, at, &with_at(&twice)[at..]),
        |e| has_verdict(e, 0, "refused BadSnapshot(announcement not allowed)"),
    ));
    let by_bob = resigned(&snapshot, list, &identity(2), None, |_| {});
    out.push(judged(
        "snapshot-start-not-a-key-owner",
        S_SNAP_START,
        "The snapshot's head signed by Bob, an editor, instead: the history makes only Alice a key owner.",
        judge_input(list, 1, 2, at, &with_at(&by_bob)[at..]),
        |e| has_verdict(e, 0, "refused UnauthorisedSnapshot"),
    ));
    let old_key = resigned(&snapshot, list, &identity(1), None, |b| b.epoch = 0);
    out.push(judged(
        "snapshot-start-not-the-current-key",
        S_SNAP_START,
        "Alice's snapshot with its `epoch` set to 0 (and signed again): the history's last epoch is 1.",
        judge_input(list, 1, 2, at, &with_at(&old_key)[at..]),
        |e| has_verdict(e, 0, "refused BadSnapshot(not the current key)"),
    ));
    let mut tampered = snapshot.clone();
    *tampered.last_mut().expect("bytes") ^= 0x01;
    out.push(judged(
        "snapshot-start-body-tampered",
        S_SNAP_START,
        "One bit of the snapshot's body flipped: its SHA-256 isn't the head's `body`.",
        judge_input(
            list,
            1,
            2,
            at,
            &with_at(&LogEntry::Snapshot(tampered))[at..],
        ),
        |e| {
            has_verdict(
                e,
                0,
                "refused BadSnapshot(snapshot body doesn't match its head)",
            )
        },
    ));
    out.push(judged(
        "snapshot-start-no-base",
        S_SNAP_START,
        "A reader whose log starts one entry before the snapshot, with no checkpoint: that first entry isn't a snapshot, so nothing can be judged.",
        judge_input(list, 1, 2, at - 1, &log[at - 1..]),
        |e| has_verdict(e, 0, "refused NoBase"),
    ));
    let shorter = resigned(&snapshot, list, &identity(1), None, |b| {
        b.framing.pop();
    });
    out.push(judged(
        "snapshot-key-history-differs",
        S_SNAP_BEFORE,
        "Alice's snapshot without the last item of its key history (signed again): a reader of the whole log finds it isn't the history it built. (The op after it carries a head over the genuine snapshot, so it shows a fork.)",
        judge_input(list, 1, 2, 0, &with_at(&shorter)),
        |e| has_verdict(e, at, "refused BadSnapshot(key history differs)"),
    ));
    let elsewhere = resigned(
        &snapshot,
        list,
        &identity(1),
        Some(LogHead::start(&list).hash),
        |_| {},
    );
    out.push(judged(
        "snapshot-log-differs",
        S_SNAP_BEFORE,
        "Alice's snapshot signed over another chain than the reader's before it (here, the empty log's): refused, and fork evidence at its position. (The op after it carries a head over the genuine snapshot, so it shows a fork too.)",
        judge_input(list, 1, 2, 0, &with_at(&elsewhere)),
        |e| {
            has_verdict(e, at, "refused BadSnapshot(log differs)");
            assert_eq!(e["problems"][0], json!(format!("Forked(position={at},len={at})")));
        },
    ));
    out
}

// ---- comparing ----

fn compare_vectors() -> Vec<Vector> {
    let mut out = Vec::new();
    let Shared { list, log, .. } = shared();
    let n = log.len();
    let input = json!({
        "list": hex(list.as_bytes()),
        "creator": hex(user(1).as_bytes()),
        "reader": hex(&[2; 32]),
        "entries": hexes(&log),
        "served_len": n - 2,
        "served": hexes(&log[..n - 2]),
    });
    let expect = run_compare(&input).expect("runs");
    assert_eq!(
        expect["problems"],
        json!([format!("RolledBack(had={n},len={})", n - 2)])
    );
    out.push(Vector::new(
        "rollback",
        "log-compare",
        S_CHECKS,
        "Bob read the whole log; the relay then says it has two entries fewer and serves the rest unchanged. A rollback: he compares, everything matches, and he rewinds to the relay's length.",
        input,
        expect,
    ));

    let (a, b, list, prefix) = forked();
    let input = json!({
        "list": hex(list.as_bytes()),
        "creator": hex(user(1).as_bytes()),
        "reader": hex(&[1; 32]),
        "entries": hexes(&a),
        "served_len": prefix + 1,
        "served": hexes(&b[..=prefix]),
    });
    let expect = run_compare(&input).expect("runs");
    let problems = expect["problems"].as_array().expect("a list");
    assert_eq!(
        problems[problems.len() - 2..],
        [
            json!(format!("RolledBack(had={},len={})", a.len(), prefix + 1)),
            json!(format!("Forked(position={prefix},len={})", a.len()))
        ]
    );
    assert_eq!(expect["cursor"], json!(prefix));
    out.push(Vector::new(
        "compare-finds-a-difference",
        "log-compare",
        S_COMPARE,
        "Alice read her side of a fork (Bob's head in his last op already showed it). The relay then serves a shorter log, Bob's side: a rollback. She compares from the start; the first entry that differs is a fork, and she rewinds there.",
        input,
        expect,
    ));
    out
}
