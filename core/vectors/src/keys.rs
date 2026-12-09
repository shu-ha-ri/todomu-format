//! Vectors for [Keys and people](../../../docs/spec/5-keys.md).
//!
//! Every input is fixed (people are `env::identity(n)`, recovery secrets
//! are 32 equal bytes), except where the core draws from the operating
//! system: the ephemeral keys and nonces of wraps, sealed invites, pairing
//! blobs and sealed helper parts, and the coefficients and split id of a
//! helper split. The crypto crate takes no seeded stream, so those bytes
//! are in the vector's input. To keep the file the same from one run to
//! the next, `generate` takes them from the file already written whenever
//! the vector still holds against the core with them, and draws fresh ones
//! only for a vector that is new or no longer holds.
//!
//! Every vector is checked when it is made, so an expectation written here
//! that the core doesn't meet stops the generator.

use crate::env::{fixed_env, identity, seed_of};
use crate::{FORMAT, File, Vector, bytes_at, check_each, dir, hex, str_at};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use todomu_crypto as c;
use todomu_model::{DeviceId, ListId, ListKind, Profile, Role, ShareLinkId, UserId};
use todomu_sync::Workspace;
use uuid::Uuid;

const FILE: &str = "5-keys.json";
const BASE: &str = "https://todomu.app";

const S_PRIMITIVES: &str = "5-keys.md#51-primitives";
const S_PHRASE: &str = "5-keys.md#the-recovery-phrase";
const S_SEED_KEYS: &str = "5-keys.md#keys-from-the-seed";
const S_INBOX: &str = "5-keys.md#my-inbox";
const S_PAIRING: &str = "5-keys.md#pairing-a-second-device";
const S_ANNOUNCE: &str = "5-keys.md#key-announcements";
const S_WRAP1: &str = "5-keys.md#member-wraps-version-0x01";
const S_WRAP2: &str = "5-keys.md#55-hybrid-wraps-version-0x02";
const S_OWNERS: &str = "5-keys.md#key-owners";
const S_GRANTS: &str = "5-keys.md#key-grants";
const S_SHARE: &str = "5-keys.md#56-share-links";
const S_LINK_KEYS: &str = "5-keys.md#link-keys";
const S_LINK_WRAPS: &str = "5-keys.md#link-wraps";
const S_CONTACT: &str = "5-keys.md#contact-links";
const S_INVITE: &str = "5-keys.md#the-sealed-invite";
const S_RECOVERY_KEY: &str = "5-keys.md#512-replacing-an-identity";
const S_PIN: &str = "5-keys.md#pinning-the-recovery-key";
const S_MOVE: &str = "5-keys.md#the-move";
const S_JUDGE_MOVE: &str = "5-keys.md#judging-a-move";
const S_PARTS: &str = "5-keys.md#parts";
const S_HELP: &str = "5-keys.md#asking-for-help";

// ---- fixed inputs ----

fn list() -> ListId {
    ListId::from_random_bytes([0x11; 16])
}

fn other_list() -> ListId {
    ListId::from_random_bytes([0x12; 16])
}

fn link_id() -> ShareLinkId {
    ShareLinkId::from_random_bytes([0x44; 16])
}

fn other_link_id() -> ShareLinkId {
    ShareLinkId::from_random_bytes([0x45; 16])
}

const LINK_SECRET: [u8; 32] = [0x33; 32];
const LIST_KEY: [u8; 32] = [0x22; 32];
const EPOCH: u32 = 3;
const CONTACT_SECRET: [u8; 16] = [0x55; 16];
const PAIRING_REQUEST: [u8; 48] = {
    let mut b = [0x71; 48];
    let mut i = 0;
    while i < 16 {
        b[i] = 0x70;
        i += 1;
    }
    b
};
const HELP_REQUEST: [u8; 48] = {
    let mut b = [0x81; 48];
    let mut i = 0;
    while i < 16 {
        b[i] = 0x80;
        i += 1;
    }
    b
};

fn list_key() -> c::ListKey {
    c::ListKey::from_bytes(EPOCH, LIST_KEY)
}

/// The first secret of 32 bytes of `from`, `from + 1`, … that a new
/// identity may draw: its two checksums differ.
fn recovery_secret(from: u8) -> c::RecoverySecret {
    (from..=u8::MAX)
        .map(|b| c::RecoverySecret::from_bytes([b; 32]))
        .find(|s| {
            matches!(
                c::parse_recovery_phrase(&s.phrase().join(" ")),
                Ok(c::Recovered::Secret(_))
            )
        })
        .expect("most secrets will do")
}

fn identity_of(secret: &c::RecoverySecret) -> c::Identity {
    c::Identity::from_seed(secret.identity_seed())
}

/// 32 bytes whose two phrase checksums are the same (1 in 256): a seed
/// with no seed phrase, and a value a new recovery secret must never be.
fn colliding_data() -> [u8; 32] {
    (0..=u16::MAX)
        .map(|i| {
            let mut d = [0u8; 32];
            d[..2].copy_from_slice(&i.to_be_bytes());
            d
        })
        .find(|d| c::seed_phrase(&c::IdentitySeed::from_bytes(*d)).is_none())
        .expect("one in 256 collides")
}

fn flip(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut b = bytes.to_vec();
    b[at] ^= 0x01;
    b
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Unpadded base64url, for links the core would never write.
fn b64(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(char::from(B64[(n >> (18 - 6 * i)) as usize & 63]));
        }
    }
    out
}

// ---- reading inputs ----

fn arr<const N: usize>(v: &Value, key: &str) -> Result<[u8; N], String> {
    bytes_at(v, key)?
        .try_into()
        .map_err(|_| format!("`{key}` isn't {N} bytes"))
}

fn list_at(v: &Value, key: &str) -> Result<ListId, String> {
    Ok(ListId(Uuid::from_bytes(arr(v, key)?)))
}

fn link_at(v: &Value, key: &str) -> Result<ShareLinkId, String> {
    Ok(ShareLinkId(Uuid::from_bytes(arr(v, key)?)))
}

fn u32_at(v: &Value, key: &str) -> Result<u32, String> {
    v.get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| format!("`{key}` isn't a u32"))
}

fn hex_list(v: &Value, key: &str) -> Result<Vec<Vec<u8>>, String> {
    v.get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("`{key}` isn't a list"))?
        .iter()
        .map(|x| {
            x.as_str()
                .and_then(crate::unhex)
                .ok_or_else(|| format!("`{key}` holds something that isn't hex"))
        })
        .collect()
}

fn identity_at(v: &Value, key: &str) -> Result<c::Identity, String> {
    Ok(c::Identity::from_seed(c::IdentitySeed::from_bytes(arr(
        v, key,
    )?)))
}

fn refused(e: impl std::fmt::Display) -> Value {
    json!({ "refused": e.to_string() })
}

// ---- running each kind: what the core makes of an input ----

/// What the core makes of a vector's input: the `expect` it should have.
/// `Err` is a vector that can't be read; a refusal is `{"refused": why}`.
type Run = fn(&Value) -> Result<Value, String>;

fn run_phrase_encode(i: &Value) -> Result<Value, String> {
    let data = arr(i, "data")?;
    let phrase = match str_at(i, "kind")? {
        "recovery" => Some(c::RecoverySecret::from_bytes(data).phrase().join(" ")),
        "seed" => c::seed_phrase(&c::IdentitySeed::from_bytes(data)).map(|w| w.join(" ")),
        k => return Err(format!("unknown phrase kind `{k}`")),
    };
    Ok(json!({ "phrase": phrase }))
}

fn run_phrase_read(i: &Value) -> Result<Value, String> {
    let text = str_at(i, "text")?;
    Ok(match c::parse_recovery_phrase(text) {
        Ok(r) => {
            let (kind, data) = match &r {
                c::Recovered::Secret(s) => ("recovery", hex(s.expose_bytes())),
                c::Recovered::Seed(s) => ("seed", hex(s.expose_bytes())),
            };
            json!({ "kind": kind, "data": data, "seed": hex(r.identity_seed().expose_bytes()) })
        }
        Err(e) => json!({
            "refused": e.to_string(),
            "first_unknown_word": c::first_unknown_word(text).map(|(at, _)| at),
        }),
    })
}

fn run_identity_keys(i: &Value) -> Result<Value, String> {
    let id = identity_at(i, "seed")?;
    Ok(json!({
        "sign": hex(&id.public().sign),
        "agree": hex(&id.public().agree),
        "user_id": hex(id.user_id().as_bytes()),
        "kem_ek": hex(id.kem_public().as_bytes()),
        "signed_kem_key": hex(&id.kem_key_statement().to_bytes()),
    }))
}

fn run_recovery_secret(i: &Value) -> Result<Value, String> {
    let secret = c::RecoverySecret::from_bytes(arr(i, "recovery_secret")?);
    let seed = secret.identity_seed();
    Ok(json!({
        "seed": hex(seed.expose_bytes()),
        "user_id": hex(c::Identity::from_seed(seed).user_id().as_bytes()),
        "recovery_key": hex(&secret.recovery_key().public()),
    }))
}

fn run_signed_kem_key(i: &Value) -> Result<Value, String> {
    let bytes = bytes_at(i, "bytes")?;
    Ok(
        match c::SignedKemKey::from_bytes(&bytes).and_then(|k| k.verify().map(|()| k)) {
            Ok(k) => json!({ "user_id": hex(k.user_id().as_bytes()) }),
            Err(e) => refused(e),
        },
    )
}

fn run_inbox(i: &Value) -> Result<Value, String> {
    let inbox = c::derive_inbox(&c::IdentitySeed::from_bytes(arr(i, "seed")?));
    Ok(json!({
        "list_id": hex(inbox.list.as_bytes()),
        "epoch": inbox.key.epoch(),
        "key": hex(inbox.key.expose_bytes()),
    }))
}

fn run_link_keys(i: &Value) -> Result<Value, String> {
    let secret = c::ShareLinkSecret::from_bytes(arr(i, "secret")?);
    let link = link_at(i, "link_id")?;
    let public = c::LinkKeys::derive(&secret, &link).public();
    Ok(json!({
        "auth": hex(&public.auth.0),
        "agree": hex(&public.agree),
        "kem_ek": hex(c::link_kem_public(&secret, &link).as_bytes()),
    }))
}

fn run_key_commitment(i: &Value) -> Result<Value, String> {
    let key = c::ListKey::from_bytes(u32_at(i, "epoch")?, arr(i, "key")?);
    Ok(json!({ "commitment": hex(&c::key_commitment(&list_at(i, "list_id")?, &key)) }))
}

fn run_member_wrap(i: &Value) -> Result<Value, String> {
    let me = identity_at(i, "seed")?;
    let got = c::unwrap_list_key_as_member(
        &me,
        &list_at(i, "list_id")?,
        u32_at(i, "epoch")?,
        &bytes_at(i, "wrap")?,
    );
    Ok(match got {
        Ok(k) => json!({ "key": hex(k.expose_bytes()) }),
        Err(e) => refused(e),
    })
}

fn run_link_wrap(i: &Value) -> Result<Value, String> {
    let got = c::unwrap_list_key_from_link(
        &c::ShareLinkSecret::from_bytes(arr(i, "secret")?),
        &link_at(i, "link_id")?,
        &list_at(i, "list_id")?,
        u32_at(i, "epoch")?,
        &bytes_at(i, "wrap")?,
    );
    Ok(match got {
        Ok(k) => json!({ "key": hex(k.expose_bytes()) }),
        Err(e) => refused(e),
    })
}

fn run_share_url(i: &Value) -> Result<Value, String> {
    Ok(match c::parse_share_url(str_at(i, "url")?) {
        Ok(s) => json!({
            "link_id": hex(s.link.as_bytes()),
            "secret": hex(s.secret.expose_bytes()),
            "list_id": hex(s.list.as_bytes()),
            "creator": hex(s.creator.as_bytes()),
        }),
        Err(e) => refused(e),
    })
}

fn run_announcement(i: &Value) -> Result<Value, String> {
    let bytes = bytes_at(i, "bytes")?;
    let key = match i.get("key") {
        Some(_) => Some(arr::<32>(i, "key")?),
        None => None,
    };
    let signed =
        match c::SignedKeyAnnouncement::from_bytes(&bytes).and_then(|s| s.verify().map(|()| s)) {
            Ok(s) => s,
            Err(e) => return Ok(refused(e)),
        };
    let a = &signed.announcement;
    let mut out = json!({
        "list_id": hex(a.list_id.as_bytes()),
        "epoch": a.epoch,
        "commitment": hex(&a.commitment),
        "reason": a.reason as u8,
        "signer_user_id": hex(signed.signer_id().as_bytes()),
        "recipients": a.recipients.iter().map(|u| hex(u.as_bytes())).collect::<Vec<_>>(),
        "links": a.links.iter().map(|l| hex(l.as_bytes())).collect::<Vec<_>>(),
    });
    if let Some(key) = key {
        out["commits"] =
            json!(signed.commits_to(&a.list_id, &c::ListKey::from_bytes(a.epoch, key)));
    }
    Ok(out)
}

fn run_key_grant(i: &Value) -> Result<Value, String> {
    let target = i.get("target").ok_or("no `target`")?;
    let target = match (target.get("member"), target.get("link")) {
        (Some(_), None) => c::GrantTarget::Member(UserId(arr(target, "member")?)),
        (None, Some(_)) => c::GrantTarget::Link(link_at(target, "link")?),
        _ => return Err("`target` is a member or a link".into()),
    };
    let wraps = i
        .get("wraps")
        .and_then(Value::as_array)
        .ok_or("`wraps` isn't a list")?
        .iter()
        .map(|w| Ok((u32_at(w, "epoch")?, bytes_at(w, "wrap")?)))
        .collect::<Result<Vec<_>, String>>()?;
    let signer = c::PublicIdentity {
        sign: arr(i, "signer_sign")?,
        agree: arr(i, "signer_agree")?,
    };
    let got = c::verify_key_grant(
        &signer,
        &list_at(i, "list_id")?,
        &target,
        &wraps,
        &arr(i, "signature")?,
    );
    Ok(match got {
        Ok(()) => json!({ "signer_user_id": hex(signer.user_id().as_bytes()) }),
        Err(e) => refused(e),
    })
}

fn run_owners(i: &Value) -> Result<Value, String> {
    let bytes = bytes_at(i, "bytes")?;
    Ok(
        match c::SignedOwners::from_bytes(&bytes).and_then(|s| s.verify().map(|()| s)) {
            Ok(s) => json!({
                "list_id": hex(s.statement.list_id.as_bytes()),
                "number": s.statement.version,
                "signer_user_id": hex(s.signer_id().as_bytes()),
                "owners": s.statement.owners.iter().map(|u| hex(u.as_bytes())).collect::<Vec<_>>(),
            }),
            Err(e) => refused(e),
        },
    )
}

fn run_pairing_link(i: &Value) -> Result<Value, String> {
    Ok(match c::parse_pairing_link(str_at(i, "url")?) {
        Ok(t) => json!({ "channel": hex(&t.channel), "public": hex(&t.public) }),
        Err(e) => refused(e),
    })
}

/// Opens a pairing blob and reads its payload as §5.3 lays it out. The
/// payload's reader is the client's (`pairing_result`), which this crate
/// doesn't reach, so the layout is read here.
fn run_pairing_open(i: &Value) -> Result<Value, String> {
    let request = c::PairingRequest::from_bytes(&bytes_at(i, "request")?)
        .map_err(|e| format!("`request`: {e}"))?;
    let payload = match request.open(&bytes_at(i, "blob")?) {
        Ok(p) => p,
        Err(e) => return Ok(refused(e)),
    };
    let (Some(seed), Some(&n)) = (payload.get(..32), payload.get(32)) else {
        return Ok(refused("payload too short"));
    };
    if n != 0 && n != 32 {
        return Ok(refused("the secret's length is neither 0 nor 32"));
    }
    let Some(secret) = payload.get(33..33 + usize::from(n)) else {
        return Ok(refused("payload too short"));
    };
    let Ok(origin) = std::str::from_utf8(&payload[33 + usize::from(n)..]) else {
        return Ok(refused("the origin isn't UTF-8"));
    };
    Ok(json!({
        "seed": hex(seed),
        "recovery_secret": (n == 32).then(|| hex(secret)),
        "origin": origin,
    }))
}

fn run_contact_link(i: &Value) -> Result<Value, String> {
    Ok(match c::parse_contact_url(str_at(i, "url")?) {
        Ok(l) => json!({
            "sign": hex(&l.identity.sign),
            "agree": hex(&l.identity.agree),
            "secret": hex(l.secret.expose_bytes()),
            "link_id": hex(&l.secret.link_id()),
        }),
        Err(e) => refused(e),
    })
}

fn run_invite(i: &Value) -> Result<Value, String> {
    let me = identity_at(i, "seed")?;
    let sealed = bytes_at(i, "sealed")?;
    let secret = c::ContactSecret::from_bytes(arr(i, "contact_secret")?);
    let inv = match c::open_invite(&me, &list_at(i, "list_id")?, &sealed) {
        Ok(inv) => inv,
        Err(e) => return Ok(refused(e)),
    };
    Ok(json!({
        "creator": hex(inv.creator.as_bytes()),
        "inviter_user_id": hex(inv.inviter.user_id().as_bytes()),
        "role": match inv.role { Role::Owner => 1, Role::Editor => 2, Role::Viewer => 3 },
        "kind": inv.kind.number(),
        "list_name": inv.list_name,
        "profile": inv.profile.as_ref().map(|p| json!({
            "name": p.name,
            "avatar": p.avatar,
            "colour": p.color,
        })),
        "through": inv.through(&secret),
        "invite_id": hex(&c::invite_id(&sealed)),
    }))
}

fn run_recovery_pin(i: &Value) -> Result<Value, String> {
    let bytes = bytes_at(i, "bytes")?;
    Ok(
        match c::RecoveryPin::from_bytes(&bytes).and_then(|p| p.verify().map(|()| p)) {
            Ok(p) => {
                json!({ "user_id": hex(p.user_id().as_bytes()), "recovery": hex(&p.recovery) })
            }
            Err(e) => refused(e),
        },
    )
}

fn run_move(i: &Value) -> Result<Value, String> {
    let bytes = bytes_at(i, "bytes")?;
    let pinned = arr(i, "pinned_recovery")?;
    Ok(
        match c::Moved::from_bytes(&bytes).and_then(|m| m.verify(&pinned).map(|()| m)) {
            Ok(m) => json!({
                "old_user_id": hex(m.old_id().as_bytes()),
                "new_user_id": hex(m.new_id().as_bytes()),
                "new_recovery": hex(&m.new_recovery),
            }),
            Err(e) => refused(e),
        },
    )
}

fn run_helper_combine(i: &Value) -> Result<Value, String> {
    let parts = match hex_list(i, "parts")?
        .iter()
        .map(|p| c::HelperPart::from_bytes(p))
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(p) => p,
        Err(e) => return Ok(refused(e)),
    };
    Ok(match c::combine_parts(&parts) {
        Ok((secret, owner)) => json!({
            "recovery_secret": hex(secret.expose_bytes()),
            "owner": hex(owner.as_bytes()),
        }),
        Err(e) => refused(e),
    })
}

fn run_help_open(i: &Value) -> Result<Value, String> {
    let request = c::HelpRequest::from_bytes(&bytes_at(i, "request")?)
        .map_err(|e| format!("`request`: {e}"))?;
    Ok(match request.open(&bytes_at(i, "blob")?) {
        Ok(part) => json!({ "part": hex(&part.to_bytes()) }),
        Err(e) => refused(e),
    })
}

fn runner(kind: &str) -> Option<Run> {
    Some(match kind {
        "phrase-encode" => run_phrase_encode,
        "phrase-read" => run_phrase_read,
        "identity-keys" => run_identity_keys,
        "recovery-secret" => run_recovery_secret,
        "signed-kem-key" => run_signed_kem_key,
        "inbox" => run_inbox,
        "link-keys" => run_link_keys,
        "key-commitment" => run_key_commitment,
        "member-wrap-open" => run_member_wrap,
        "link-wrap-open" => run_link_wrap,
        "share-url-parse" => run_share_url,
        "key-announcement" => run_announcement,
        "key-grant" => run_key_grant,
        "owners-statement" => run_owners,
        "pairing-link" => run_pairing_link,
        "pairing-open" => run_pairing_open,
        "contact-link" => run_contact_link,
        "invite-open" => run_invite,
        "recovery-pin" => run_recovery_pin,
        "move" => run_move,
        "helper-combine" => run_helper_combine,
        "help-open" => run_help_open,
        _ => return None,
    })
}

/// Whether what the core made (`have`) is what the vector expects. A
/// refusal matches a refusal whatever the reason's words; any other field
/// beside `refused` (the first unknown word) must match too.
fn judge(expect: &Value, have: &Value) -> Result<(), String> {
    match (expect.get("refused"), have.get("refused")) {
        (Some(_), Some(_)) => {
            let extra = expect.as_object().into_iter().flatten();
            for (k, want) in extra.filter(|(k, _)| *k != "refused") {
                if have.get(k) != Some(want) {
                    return Err(format!(
                        "refused, but `{k}` is {:?}, not {want}",
                        have.get(k)
                    ));
                }
            }
            Ok(())
        }
        (Some(_), None) => Err(format!("accepted what must be refused, as {have}")),
        (None, Some(why)) => Err(format!("refused: {why}")),
        (None, None) if have == expect => Ok(()),
        (None, None) => Err(format!("expected {expect}, the core makes {have}")),
    }
}

fn one(v: &Vector) -> Option<Result<(), String>> {
    let run = runner(&v.kind)?;
    Some(run(&v.input).and_then(|have| judge(&v.expect, &have)))
}

/// Checks every vector of `file` against the core, from the JSON alone:
/// one line per failure, naming its vector.
pub fn check(file: &File) -> Vec<String> {
    check_each(file, one)
}

// ---- generating ----

struct Gen {
    /// The inputs of the file already written, by vector name.
    prev: BTreeMap<String, Value>,
    out: Vec<Vector>,
}

impl Gen {
    fn new() -> Self {
        let prev = std::fs::read_to_string(dir().join(FILE))
            .ok()
            .and_then(|t| serde_json::from_str::<File>(&t).ok())
            .map(|f| f.vectors.into_iter().map(|v| (v.name, v.input)).collect())
            .unwrap_or_default();
        Self {
            prev,
            out: Vec::new(),
        }
    }

    /// Adds a vector, which must hold against the core.
    fn add(
        &mut self,
        name: &str,
        kind: &str,
        spec: &str,
        description: &str,
        input: Value,
        expect: Value,
    ) {
        let v = Vector::new(name, kind, spec, description, input, expect);
        match one(&v) {
            Some(Ok(())) => self.out.push(v),
            Some(Err(why)) => panic!("{name}: {why}"),
            None => panic!("{name}: no runner for `{kind}`"),
        }
    }

    /// Adds a vector whose expectation is what the core makes of `input`.
    fn add_core(&mut self, name: &str, kind: &str, spec: &str, description: &str, input: Value) {
        let expect = runner(kind).expect("a known kind")(&input).expect("a readable input");
        assert!(expect.get("refused").is_none(), "{name}: refused: {expect}");
        self.add(name, kind, spec, description, input, expect);
    }

    /// Random bytes for field `field` of vector `name`: those in the file,
    /// if `input(bytes)` still gives `expect` with them, else `fresh()`.
    fn random(
        &self,
        name: &str,
        field: &str,
        kind: &str,
        input: impl Fn(&[u8]) -> Value,
        expect: &Value,
        fresh: impl FnOnce() -> Vec<u8>,
    ) -> Vec<u8> {
        let run = runner(kind).expect("a known kind");
        self.prev
            .get(name)
            .and_then(|i| bytes_at(i, field).ok())
            .filter(|b| run(&input(b)).is_ok_and(|have| judge(expect, &have).is_ok()))
            .unwrap_or_else(fresh)
    }

    /// As [`random`](Self::random), for a list of byte strings.
    fn random_list(
        &self,
        name: &str,
        field: &str,
        kind: &str,
        input: impl Fn(&[Vec<u8>]) -> Value,
        expect: &Value,
        fresh: impl FnOnce() -> Vec<Vec<u8>>,
    ) -> Vec<Vec<u8>> {
        let run = runner(kind).expect("a known kind");
        self.prev
            .get(name)
            .and_then(|i| hex_list(i, field).ok())
            .filter(|b| run(&input(b)).is_ok_and(|have| judge(expect, &have).is_ok()))
            .unwrap_or_else(fresh)
    }
}

fn hexes(list: &[Vec<u8>]) -> Vec<String> {
    list.iter().map(|b| hex(b)).collect()
}

/// This section's vector file, as the core generates it.
pub fn generate() -> File {
    let mut g = Gen::new();
    phrases(&mut g);
    identities(&mut g);
    wraps(&mut g);
    links(&mut g);
    announcements(&mut g);
    pairing(&mut g);
    invites(&mut g);
    recovery(&mut g);
    File {
        format: FORMAT,
        section: "5-keys.md".to_owned(),
        title: "Keys and people".to_owned(),
        vectors: g.out,
    }
}

fn phrases(g: &mut Gen) {
    let secret = recovery_secret(0x5a);
    let words = secret.phrase();
    let phrase = words.join(" ");
    let seed = (1..=u8::MAX)
        .map(seed_of)
        .find(|s| c::seed_phrase(s).is_some())
        .expect("most seeds have a phrase");
    let seed_words = c::seed_phrase(&seed).expect("found above").join(" ");
    let colliding = colliding_data();

    g.add_core(
        "phrase-of-a-recovery-secret",
        "phrase-encode",
        S_PHRASE,
        "The 24 words of a recovery secret: 32 bytes and the checksum SHA-256(\"todomu/v1/recovery-phrase\\0\" ‖ data)[0], 11 bits a word, most significant first.",
        json!({ "kind": "recovery", "data": hex(secret.expose_bytes()) }),
    );
    g.add_core(
        "phrase-of-a-seed",
        "phrase-encode",
        S_PHRASE,
        "The seed phrase of an identity made before recovery phrases: the seed itself, with the checksum of \"todomu/v1/seed-phrase\\0\".",
        json!({ "kind": "seed", "data": hex(seed.expose_bytes()) }),
    );
    g.add(
        "a-seed-whose-checksums-agree-has-no-phrase",
        "phrase-encode",
        S_PHRASE,
        "A seed whose two checksums are the same byte has no seed phrase: its words would read as both kinds.",
        json!({ "kind": "seed", "data": hex(&colliding) }),
        json!({ "phrase": null }),
    );
    g.add(
        "read-a-recovery-phrase",
        "phrase-read",
        S_PHRASE,
        "A recovery phrase reads back as a recovery secret; the identity's seed is HKDF(secret, ∅, \"todomu/v1/identity-from-recovery\").",
        json!({ "text": phrase }),
        json!({
            "kind": "recovery",
            "data": hex(secret.expose_bytes()),
            "seed": hex(secret.identity_seed().expose_bytes()),
        }),
    );
    let typed = words
        .iter()
        .enumerate()
        .map(|(i, w)| {
            let short: String = w.chars().take(4).collect();
            format!("{}.{}", i + 1, short.to_uppercase())
        })
        .collect::<Vec<_>>()
        .join(",\n");
    g.add(
        "read-a-phrase-as-typed",
        "phrase-read",
        S_PHRASE,
        "The same phrase typed numbered, upper-case, split by punctuation and line breaks, each word cut to its first four letters: it reads the same.",
        json!({ "text": typed }),
        json!({
            "kind": "recovery",
            "data": hex(secret.expose_bytes()),
            "seed": hex(secret.identity_seed().expose_bytes()),
        }),
    );
    g.add(
        "read-a-seed-phrase",
        "phrase-read",
        S_PHRASE,
        "A seed phrase reads back as the seed itself, not as a recovery secret.",
        json!({ "text": seed_words }),
        json!({ "kind": "seed", "data": hex(seed.expose_bytes()), "seed": hex(seed.expose_bytes()) }),
    );
    let both = c::RecoverySecret::from_bytes(colliding).phrase().join(" ");
    g.add(
        "a-secret-whose-checksums-agree-reads-as-a-seed",
        "phrase-read",
        S_PHRASE,
        "Spelled as a recovery phrase, data whose two checksums agree reads back as a seed: the seed phrase's checksum is tried first. This is why a new recovery secret is drawn again until they differ.",
        json!({ "text": both }),
        json!({ "kind": "seed", "data": hex(&colliding), "seed": hex(&colliding) }),
    );
    g.add(
        "a-phrase-of-23-words-is-refused",
        "phrase-read",
        S_PHRASE,
        "A phrase must have exactly 24 words.",
        json!({ "text": words[..23].join(" ") }),
        json!({ "refused": "23 words", "first_unknown_word": null }),
    );
    // A word of 5 letters or more, cut to 3: a start too short to count.
    let (at, short) = words
        .iter()
        .enumerate()
        .filter(|(_, w)| w.len() >= 5)
        .map(|(i, w)| (i, w[..3].to_owned()))
        .find(|(_, s)| c::first_unknown_word(s).is_some())
        .expect("some word's first three letters aren't a word");
    let mut cut = words.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>();
    cut[at] = short;
    g.add(
        "a-three-letter-start-is-refused",
        "phrase-read",
        S_PHRASE,
        "A start of a word counts only with 4 or more letters; the reader names the first unknown word's position, counting from 1.",
        json!({ "text": cut.join(" ") }),
        json!({ "refused": "a word's first three letters", "first_unknown_word": at + 1 }),
    );
    let mut unknown = words.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>();
    unknown[16] = "zzzz".to_owned();
    g.add(
        "an-unknown-word-is-refused",
        "phrase-read",
        S_PHRASE,
        "A piece that is no word and no word's start refuses the phrase; the 17th word here.",
        json!({ "text": unknown.join(" ") }),
        json!({ "refused": "not a word", "first_unknown_word": 17 }),
    );
    let swapped = (1..24)
        .filter(|&j| words[0] != words[j])
        .map(|j| {
            let mut w = words.clone();
            w.swap(0, j);
            w.join(" ")
        })
        .find(|t| c::parse_recovery_phrase(t).is_err())
        .expect("a swap breaks the checksum");
    g.add(
        "swapped-words-are-refused",
        "phrase-read",
        S_PHRASE,
        "Two words swapped: every word is known, but the checksum fits neither kind.",
        json!({ "text": swapped }),
        json!({ "refused": "the checksum fits neither kind", "first_unknown_word": null }),
    );
}

fn identities(g: &mut Gen) {
    g.add_core(
        "keys-from-a-seed",
        "identity-keys",
        S_SEED_KEYS,
        "Person 1's keys from their seed (32 bytes of 0x01): Ed25519 from HKDF(seed, ∅, \"todomu/v1/identity/sign\"), X25519 from \"…/agree\", ML-KEM-768 from \"…/kem\"; the user id; the signed ML-KEM key (1313 bytes).",
        json!({ "seed": hex(seed_of(1).expose_bytes()) }),
    );
    let secret = recovery_secret(0x5a);
    g.add_core(
        "seed-and-recovery-key-from-a-recovery-secret",
        "recovery-secret",
        S_RECOVERY_KEY,
        "From a recovery secret: the seed, HKDF(secret, ∅, \"todomu/v1/identity-from-recovery\"), its user id, and the recovery key's public half, Ed25519 from HKDF(secret, ∅, \"todomu/v1/recovery-authority\").",
        json!({ "recovery_secret": hex(secret.expose_bytes()) }),
    );
    let kem = identity(1).kem_key_statement().to_bytes();
    g.add_core(
        "a-signed-kem-key-reads",
        "signed-kem-key",
        S_SEED_KEYS,
        "Person 1's signed ML-KEM key: 0x01 ‖ sign ‖ agree ‖ ek(1184) ‖ Ed25519 signature; its user id is the one sign ‖ agree give.",
        json!({ "bytes": hex(&kem) }),
    );
    g.add(
        "a-signed-kem-key-with-a-bad-signature-is-refused",
        "signed-kem-key",
        S_SEED_KEYS,
        "The same statement with one bit of the signature flipped.",
        json!({ "bytes": hex(&flip(&kem, kem.len() - 1)) }),
        json!({ "refused": "bad signature" }),
    );
    g.add(
        "a-signed-kem-key-one-byte-short-is-refused",
        "signed-kem-key",
        S_SEED_KEYS,
        "A signed ML-KEM key must be exactly 1313 bytes.",
        json!({ "bytes": hex(&kem[..kem.len() - 1]) }),
        json!({ "refused": "1312 bytes" }),
    );
    g.add_core(
        "the-inbox-from-a-seed",
        "inbox",
        S_INBOX,
        "Person 1's Inbox: its id is HKDF(seed, ∅, \"todomu/v1/inbox/id\")[0..16] with the UUIDv4 bits set, its epoch-0 key HKDF(seed, ∅, \"todomu/v1/inbox/key\").",
        json!({ "seed": hex(seed_of(1).expose_bytes()) }),
    );
    g.add_core(
        "a-links-keys",
        "link-keys",
        S_LINK_KEYS,
        "A share link's public keys from its secret, salted with the link id: Ed25519 auth key (\"todomu/v1/link-auth\"), X25519 (\"todomu/v1/link-agree\"), ML-KEM-768 (\"todomu/v1/link-kem\").",
        json!({ "secret": hex(&LINK_SECRET), "link_id": hex(link_id().as_bytes()) }),
    );
    g.add_core(
        "a-key-commitment",
        "key-commitment",
        S_ANNOUNCE,
        "The commitment to a list key: HKDF(key, list_id, \"todomu/v1/key-commitment\" ‖ epoch(4)).",
        json!({ "list_id": hex(list().as_bytes()), "epoch": EPOCH, "key": hex(&LIST_KEY) }),
    );
}

fn wraps(g: &mut Gen) {
    let me = identity(2);
    let wrap_input = |seed: u8, list: ListId, epoch: u32, w: &[u8]| {
        json!({
            "seed": hex(seed_of(seed).expose_bytes()),
            "list_id": hex(list.as_bytes()),
            "epoch": epoch,
            "wrap": hex(w),
        })
    };
    let key = json!({ "key": hex(&LIST_KEY) });

    let v1 = g.random(
        "member-wrap-v1",
        "wrap",
        "member-wrap-open",
        |w| wrap_input(2, list(), EPOCH, w),
        &key,
        || c::wrap_list_key_for_member(&list_key(), &list(), me.public()).expect("wraps"),
    );
    g.add(
        "member-wrap-v1",
        "member-wrap-open",
        S_WRAP1,
        "A list key (epoch 3) wrapped to person 2 in version 0x01 (105 bytes); they open it with the X25519 key from their seed.",
        wrap_input(2, list(), EPOCH, &v1),
        key.clone(),
    );
    let v2 = g.random(
        "member-wrap-v2",
        "wrap",
        "member-wrap-open",
        |w| wrap_input(2, list(), EPOCH, w),
        &key,
        || {
            c::wrap_list_key_for_member_hybrid(&list_key(), &list(), me.public(), me.kem_public())
                .expect("wraps")
        },
    );
    g.add(
        "member-wrap-v2",
        "member-wrap-open",
        S_WRAP2,
        "The same key in a hybrid wrap, version 0x02 (1193 bytes): X25519 and ML-KEM-768, both from person 2's seed.",
        wrap_input(2, list(), EPOCH, &v2),
        key,
    );
    g.add(
        "a-member-wrap-at-the-wrong-epoch-is-refused",
        "member-wrap-open",
        S_WRAP1,
        "The epoch isn't in the wrap but is bound in its KDF: read at epoch 4, the 0x01 wrap above fails.",
        wrap_input(2, list(), EPOCH + 1, &v1),
        json!({ "refused": "wrong epoch" }),
    );
    g.add(
        "a-member-wrap-for-another-list-is-refused",
        "member-wrap-open",
        S_WRAP1,
        "Read for another list id, the 0x01 wrap above fails.",
        wrap_input(2, other_list(), EPOCH, &v1),
        json!({ "refused": "wrong list" }),
    );
    g.add(
        "a-member-wrap-for-someone-else-is-refused",
        "member-wrap-open",
        S_WRAP1,
        "Person 3 can't open a wrap made to person 2.",
        wrap_input(3, list(), EPOCH, &v1),
        json!({ "refused": "wrong recipient" }),
    );
    let mut v3 = v1.clone();
    v3[0] = 0x03;
    g.add(
        "a-member-wrap-of-an-unknown-version-is-refused",
        "member-wrap-open",
        S_WRAP1,
        "A reader looks at the first byte and refuses every version but 0x01 and 0x02.",
        wrap_input(2, list(), EPOCH, &v3),
        json!({ "refused": "version 0x03" }),
    );
    g.add(
        "a-hybrid-wrap-with-a-tampered-kem-ciphertext-is-refused",
        "member-wrap-open",
        S_WRAP2,
        "One bit of the ML-KEM ciphertext flipped: implicit rejection gives a random secret, and the AEAD fails.",
        wrap_input(2, list(), EPOCH, &flip(&v2, 100)),
        json!({ "refused": "tampered" }),
    );

    // Link wraps.
    let secret = c::ShareLinkSecret::from_bytes(LINK_SECRET);
    let link_input = |link: ShareLinkId, w: &[u8]| {
        json!({
            "secret": hex(&LINK_SECRET),
            "link_id": hex(link.as_bytes()),
            "list_id": hex(list().as_bytes()),
            "epoch": EPOCH,
            "wrap": hex(w),
        })
    };
    let key = json!({ "key": hex(&LIST_KEY) });
    let l1 = g.random(
        "link-wrap-v1",
        "wrap",
        "link-wrap-open",
        |w| link_input(link_id(), w),
        &key,
        || {
            let public = c::LinkKeys::derive(&secret, &link_id()).public();
            c::wrap_list_key_for_link_public(&public, &link_id(), &list_key(), &list())
                .expect("wraps")
        },
    );
    g.add(
        "link-wrap-v1",
        "link-wrap-open",
        S_LINK_WRAPS,
        "A list key wrapped to a share link's public keys, version 0x01 (105 bytes, info \"todomu/v1/link-wrap\" ‖ link_id ‖ list_id ‖ epoch); a guest opens it with the link's secret.",
        link_input(link_id(), &l1),
        key.clone(),
    );
    let l2 = g.random(
        "link-wrap-v2",
        "wrap",
        "link-wrap-open",
        |w| link_input(link_id(), w),
        &key,
        || {
            let public = c::LinkKeys::derive(&secret, &link_id()).public();
            let kem = c::link_kem_public(&secret, &link_id());
            c::wrap_list_key_for_link_hybrid(&public, &kem, &link_id(), &list_key(), &list())
                .expect("wraps")
        },
    );
    g.add(
        "link-wrap-v2",
        "link-wrap-open",
        S_LINK_WRAPS,
        "The hybrid link wrap, version 0x02 (1193 bytes, info \"todomu/v1/link-wrap-hybrid\" ‖ …), which guests must read.",
        link_input(link_id(), &l2),
        key,
    );
    g.add(
        "a-link-wrap-read-as-another-link-is-refused",
        "link-wrap-open",
        S_LINK_WRAPS,
        "The same secret under another link id gives other keys and another KDF input: the 0x01 link wrap above fails.",
        link_input(other_link_id(), &l1),
        json!({ "refused": "wrong link" }),
    );

    // Grants of the wraps above.
    let grant = |target: Value, wraps: &[(u32, Vec<u8>)], signature: &[u8; 64], list: ListId| {
        json!({
            "list_id": hex(list.as_bytes()),
            "target": target,
            "wraps": wraps.iter().map(|(e, w)| json!({ "epoch": e, "wrap": hex(w) })).collect::<Vec<_>>(),
            "signer_sign": hex(&identity(1).public().sign),
            "signer_agree": hex(&identity(1).public().agree),
            "signature": hex(signature),
        })
    };
    let owner = json!({ "signer_user_id": hex(identity(1).user_id().as_bytes()) });
    let to_member = c::GrantTarget::Member(me.user_id());
    let member_wraps = vec![(EPOCH, v1)];
    let sig = c::sign_key_grant(&identity(1), &list(), &to_member, &member_wraps).expect("signs");
    let member_target = json!({ "member": hex(me.user_id().as_bytes()) });
    g.add(
        "a-key-grant-to-a-member",
        "key-grant",
        S_GRANTS,
        "Person 1 grants person 2 epoch 3: Ed25519 over \"todomu/v1/key-grant\\0\" ‖ 0x01 ‖ list_id ‖ 0x01 ‖ user_id ‖ n ‖ (epoch ‖ wrap_len ‖ wrap)….",
        grant(member_target.clone(), &member_wraps, &sig, list()),
        owner.clone(),
    );
    let to_link = c::GrantTarget::Link(link_id());
    let link_wraps = vec![(EPOCH, l1)];
    let link_sig = c::sign_key_grant(&identity(1), &list(), &to_link, &link_wraps).expect("signs");
    g.add(
        "a-key-grant-to-a-link",
        "key-grant",
        S_GRANTS,
        "A grant to a share link: the target is 0x02 ‖ link_id(16).",
        grant(
            json!({ "link": hex(link_id().as_bytes()) }),
            &link_wraps,
            &link_sig,
            list(),
        ),
        owner,
    );
    let moved = vec![(EPOCH + 1, member_wraps[0].1.clone())];
    g.add(
        "a-key-grant-with-a-changed-epoch-is-refused",
        "key-grant",
        S_GRANTS,
        "The member grant above with its wrap's epoch changed: the epochs are signed.",
        grant(member_target, &moved, &sig, list()),
        json!({ "refused": "bad signature" }),
    );
}

fn links(g: &mut Gen) {
    let secret = c::ShareLinkSecret::from_bytes(LINK_SECRET);
    let creator = identity(1).user_id();
    let url = c::share_url(BASE, &link_id(), &secret, &list(), &creator).to_string();
    let parsed = json!({
        "link_id": hex(link_id().as_bytes()),
        "secret": hex(&LINK_SECRET),
        "list_id": hex(list().as_bytes()),
        "creator": hex(creator.as_bytes()),
    });
    g.add(
        "a-share-url",
        "share-url-parse",
        S_SHARE,
        "A share URL as the reference writes it: the link id in the path, and a 107-character fragment, base64url of secret(32) ‖ list_id(16) ‖ creator(32).",
        json!({ "url": url }),
        parsed.clone(),
    );
    let (_, fragment) = url.split_once('#').expect("has a fragment");
    let hyphenated = format!(
        "https://example.org/x/l/{}/?ref=mail#{fragment}",
        link_id().0.hyphenated()
    );
    g.add(
        "a-share-url-hyphenated-with-a-query-and-a-slash",
        "share-url-parse",
        S_SHARE,
        "The link id hyphenated, a query string and one trailing slash after it, another host: all accepted.",
        json!({ "url": hyphenated }),
        parsed.clone(),
    );
    let upper = link_id().0.hyphenated().to_string().to_uppercase();
    g.add(
        "a-share-url-with-a-braced-upper-case-id",
        "share-url-parse",
        S_SHARE,
        "The link id braced, its hex digits upper case: { hyphenated }, 38 characters.",
        json!({ "url": format!("{BASE}/l/{{{upper}}}#{fragment}") }),
        parsed.clone(),
    );
    g.add(
        "a-share-url-with-a-urn-id",
        "share-url-parse",
        S_SHARE,
        "The link id as a URN: \"urn:uuid:\" and the hyphenated form, 45 characters.",
        json!({ "url": format!("{BASE}/l/{}#{fragment}", link_id().0.urn()) }),
        parsed,
    );
    g.add(
        "a-share-url-with-an-upper-case-urn-prefix-is-refused",
        "share-url-parse",
        S_SHARE,
        "\"URN:UUID:\" in upper case: only the lower-case prefix is read.",
        json!({ "url": format!("{BASE}/l/URN:UUID:{}#{fragment}", link_id().0.hyphenated()) }),
        json!({ "refused": "upper-case urn prefix" }),
    );
    g.add(
        "a-share-url-with-a-percent-encoded-brace-is-refused",
        "share-url-parse",
        S_SHARE,
        "The braced form with its braces percent-encoded (%7B, %7D): nothing is percent-decoded.",
        json!({ "url": format!("{BASE}/l/%7B{}%7D#{fragment}", link_id().0.hyphenated()) }),
        json!({ "refused": "percent-encoded" }),
    );
    g.add(
        "a-share-url-with-two-trailing-slashes-is-refused",
        "share-url-parse",
        S_SHARE,
        "Two slashes after the link id: only one is removed, and the path after the id is refused.",
        json!({ "url": format!("{BASE}/l/{}//#{fragment}", link_id().0.simple()) }),
        json!({ "refused": "more path" }),
    );
    let without = url.split_once('#').expect("has a fragment").0.to_owned();
    g.add(
        "a-share-url-without-its-fragment-is-refused",
        "share-url-parse",
        S_SHARE,
        "The fragment is required.",
        json!({ "url": without }),
        json!({ "refused": "no fragment" }),
    );
    g.add(
        "a-share-url-with-a-short-fragment-is-refused",
        "share-url-parse",
        S_SHARE,
        "A fragment of 106 characters.",
        json!({ "url": &url[..url.len() - 1] }),
        json!({ "refused": "106 characters" }),
    );
    let last = url.as_bytes()[url.len() - 1];
    let at = B64.iter().position(|&b| b == last).expect("base64url");
    let loose = format!("{}{}", &url[..url.len() - 1], char::from(B64[at | 1]));
    g.add(
        "a-share-url-with-non-zero-trailing-bits-is-refused",
        "share-url-parse",
        S_SHARE,
        "The last character changed so that the two bits past the 80 bytes aren't zero: base64url here is canonical.",
        json!({ "url": loose }),
        json!({ "refused": "non-canonical base64url" }),
    );

    // Contact links.
    let person = identity(2);
    let contact = c::ContactSecret::from_bytes(CONTACT_SECRET);
    let url = c::contact_url(BASE, person.public(), &contact).to_string();
    g.add(
        "a-contact-link",
        "contact-link",
        S_CONTACT,
        "Person 2's contact link: base64url(sign ‖ agree ‖ secret(16)), 107 characters; its link id is HMAC-SHA256(secret, \"todomu/v1/contact-link-id\")[0..16].",
        json!({ "url": url }),
        json!({
            "sign": hex(&person.public().sign),
            "agree": hex(&person.public().agree),
            "secret": hex(&CONTACT_SECRET),
            "link_id": hex(&contact.link_id()),
        }),
    );
    let mut raw = person.public().sign.to_vec();
    raw.extend_from_slice(&[0; 32]);
    raw.extend_from_slice(&CONTACT_SECRET);
    g.add(
        "a-contact-link-with-a-low-order-key-is-refused",
        "contact-link",
        S_CONTACT,
        "The X25519 key all zeros, a low-order point: the keys must be valid.",
        json!({ "url": format!("{BASE}/contact#{}", b64(&raw)) }),
        json!({ "refused": "low-order X25519 key" }),
    );
    let (_, fragment) = url.split_once('#').expect("has a fragment");
    g.add(
        "a-contact-link-is-read-after-its-last-hash-and-trimmed",
        "contact-link",
        S_CONTACT,
        "Another host and path, two #s, and white space around: what follows the last # is read, trimmed; nothing before it is checked.",
        json!({ "url": format!(" https://example.org/x#y#{fragment}\n") }),
        json!({
            "sign": hex(&person.public().sign),
            "agree": hex(&person.public().agree),
            "secret": hex(&CONTACT_SECRET),
            "link_id": hex(&contact.link_id()),
        }),
    );

    // Ed25519 point encodings (5.1), through the key a contact link holds.
    // y = p + 3, little-endian: 3 is a y on the curve, of large order, and
    // p + 3 < 2^255 is its non-canonical encoding.
    let mut non_canonical = [0xff; 32];
    non_canonical[0] = 0xed + 3;
    non_canonical[31] = 0x7f;
    let mut raw = non_canonical.to_vec();
    raw.extend_from_slice(&person.public().agree);
    raw.extend_from_slice(&CONTACT_SECRET);
    g.add(
        "a-non-canonical-ed25519-key-is-accepted",
        "contact-link",
        S_PRIMITIVES,
        "A contact link whose Ed25519 key encodes y = p + 3 (f0 ff … ff 7f): y is taken modulo p, so it decodes to the point with y = 3, which isn't of small order. RFC 8032 would refuse it; Todomu accepts it.",
        json!({ "url": format!("{BASE}/contact#{}", b64(&raw)) }),
        json!({
            "sign": hex(&non_canonical),
            "agree": hex(&person.public().agree),
            "secret": hex(&CONTACT_SECRET),
            "link_id": hex(&contact.link_id()),
        }),
    );
    let mut negative_zero = [0u8; 32];
    negative_zero[0] = 1;
    negative_zero[31] = 0x80;
    let mut raw = negative_zero.to_vec();
    raw.extend_from_slice(&person.public().agree);
    raw.extend_from_slice(&CONTACT_SECRET);
    g.add(
        "a-negative-zero-ed25519-key-is-refused",
        "contact-link",
        S_PRIMITIVES,
        "An Ed25519 key with y = 1 and the sign bit set (x = -0): it decodes, as the neutral point, which is of small order.",
        json!({ "url": format!("{BASE}/contact#{}", b64(&raw)) }),
        json!({ "refused": "small order" }),
    );
}

fn announcements(g: &mut Gen) {
    let owner = identity(1);
    let mut recipients = vec![identity(1).user_id(), identity(2).user_id()];
    recipients.sort();
    let signed = c::announce_key(
        &owner,
        &list(),
        &c::ListKey::from_bytes(0, LIST_KEY),
        c::KeyChangeReason::ListCreated,
        &recipients,
        &[link_id()],
    )
    .expect("announces")
    .to_bytes()
    .expect("encodes");
    let read = |commits: bool| {
        json!({
            "list_id": hex(list().as_bytes()),
            "epoch": 0,
            "commitment": hex(&c::key_commitment(&list(), &c::ListKey::from_bytes(0, LIST_KEY))),
            "reason": 1,
            "signer_user_id": hex(owner.user_id().as_bytes()),
            "recipients": recipients.iter().map(|u| hex(u.as_bytes())).collect::<Vec<_>>(),
            "links": [hex(link_id().as_bytes())],
            "commits": commits,
        })
    };
    g.add(
        "a-genesis-announcement",
        "key-announcement",
        S_ANNOUNCE,
        "Person 1 announces epoch 0 of a list (reason 1) to persons 1 and 2 and one link, sorted: 126 + 32·2 + 16 + 64 bytes. It commits to the key given.",
        json!({ "bytes": hex(&signed), "key": hex(&LIST_KEY) }),
        read(true),
    );
    g.add(
        "an-announcement-doesnt-commit-to-another-key",
        "key-announcement",
        S_ANNOUNCE,
        "The same announcement against another key: it reads, but doesn't commit to that key, so a wrap of it never counts.",
        json!({ "bytes": hex(&signed), "key": hex(&[0x23; 32]) }),
        read(false),
    );
    // Offsets: version 1, list 16, epoch 4, commitment 32 → reason at 53;
    // signer 64 and n 4 → the first recipient at 122.
    let mut reason = signed.clone();
    reason[53] = 5;
    g.add(
        "an-announcement-of-an-unknown-reason-is-refused",
        "key-announcement",
        S_ANNOUNCE,
        "Reason 5: only 1 to 4 exist.",
        json!({ "bytes": hex(&reason) }),
        json!({ "refused": "reason 5" }),
    );
    let mut unsorted = signed.clone();
    unsorted[122..154].copy_from_slice(&signed[154..186]);
    unsorted[154..186].copy_from_slice(&signed[122..154]);
    g.add(
        "an-announcement-with-unsorted-recipients-is-refused",
        "key-announcement",
        S_ANNOUNCE,
        "The two recipients swapped, so they aren't in ascending order. (The signature no longer verifies either; a reader refuses it on either count.)",
        json!({ "bytes": hex(&unsorted) }),
        json!({ "refused": "recipients not sorted" }),
    );
    let mut trailing = signed.clone();
    trailing.push(0);
    g.add(
        "an-announcement-with-a-trailing-byte-is-refused",
        "key-announcement",
        S_ANNOUNCE,
        "One byte past the signature.",
        json!({ "bytes": hex(&trailing) }),
        json!({ "refused": "trailing bytes" }),
    );

    // Owner statements.
    let statement = c::sign_owners(&owner, &list(), 1, &recipients)
        .expect("signs")
        .to_bytes()
        .expect("encodes");
    g.add(
        "an-owner-statement",
        "owners-statement",
        S_OWNERS,
        "Person 1's first owner statement (number 1) naming persons 1 and 2: 153 + 32·2 bytes.",
        json!({ "bytes": hex(&statement) }),
        json!({
            "list_id": hex(list().as_bytes()),
            "number": 1,
            "signer_user_id": hex(owner.user_id().as_bytes()),
            "owners": recipients.iter().map(|u| hex(u.as_bytes())).collect::<Vec<_>>(),
        }),
    );
    let mut bumped = statement.clone();
    bumped[20] = 2;
    g.add(
        "an-owner-statement-with-a-changed-number-is-refused",
        "owners-statement",
        S_OWNERS,
        "The statement above renumbered 2: the number is signed, so a statement can't be replayed later.",
        json!({ "bytes": hex(&bumped) }),
        json!({ "refused": "bad signature" }),
    );
}

fn pairing(g: &mut Gen) {
    let request = c::PairingRequest::from_bytes(&PAIRING_REQUEST).expect("48 bytes");
    let link = request.link(BASE);
    g.add(
        "a-pairing-link",
        "pairing-link",
        S_PAIRING,
        "The new device's link: <base>/pair#base64url(channel(16) ‖ X25519 public key(32)), 64 characters after the #. Its stored request is channel ‖ secret.",
        json!({ "url": link }),
        json!({ "channel": hex(&request.channel()), "public": hex(&request.public()) }),
    );
    let mut low = request.channel().to_vec();
    low.extend_from_slice(&[0; 32]);
    g.add(
        "a-pairing-link-with-a-low-order-key-is-refused",
        "pairing-link",
        S_PAIRING,
        "The key all zeros isn't contributory.",
        json!({ "url": format!("{BASE}/pair#{}", b64(&low)) }),
        json!({ "refused": "low-order key" }),
    );
    let help_path = link.replace("/pair#", "/help#");
    g.add(
        "a-pairing-link-on-another-path-is-refused",
        "pairing-link",
        S_PAIRING,
        "The same fragment on a path that doesn't end in /pair.",
        json!({ "url": help_path }),
        json!({ "refused": "not /pair" }),
    );
    g.add(
        "a-pairing-link-with-a-query-is-refused",
        "pairing-link",
        S_PAIRING,
        "A query after /pair: the text before the # must end in /pair, and a query isn't cut off.",
        json!({ "url": link.replace("/pair#", "/pair?from=qr#") }),
        json!({ "refused": "a query" }),
    );
    g.add(
        "a-pairing-link-with-slashes-and-white-space",
        "pairing-link",
        S_PAIRING,
        "White space around the link and two slashes after /pair: the text is trimmed and every trailing / is removed before the path is checked.",
        json!({ "url": format!(" {}\n", link.replace("/pair#", "/pair//#")) }),
        json!({ "channel": hex(&request.channel()), "public": hex(&request.public()) }),
    );
    let (_, fragment) = link.split_once('#').expect("has a fragment");
    g.add(
        "a-pairing-fragment-alone-is-refused",
        "pairing-link",
        S_PAIRING,
        "The 64 characters without the URL: a pairing link needs its # and its path.",
        json!({ "url": fragment }),
        json!({ "refused": "no #" }),
    );

    let target = c::parse_pairing_link(&link).expect("a pairing link");
    let secret = recovery_secret(0x5a);
    let me = identity_of(&secret);
    let ws = Workspace::new(
        DeviceId::from_random_bytes([0x5a; 16]),
        fixed_env(5),
        me.clone(),
    );
    let origin = "https://relay.todomu.app";
    let extra = |n: u8, secret: &[u8]| {
        let mut e = vec![n];
        e.extend_from_slice(secret);
        e.extend_from_slice(origin.as_bytes());
        e
    };
    let input = |blob: &[u8]| json!({ "request": hex(&PAIRING_REQUEST), "blob": hex(blob) });
    let full = json!({
        "seed": hex(me.seed().expose_bytes()),
        "recovery_secret": hex(secret.expose_bytes()),
        "origin": origin,
    });
    let blob = g.random(
        "pairing-with-a-recovery-secret",
        "blob",
        "pairing-open",
        input,
        &full,
        || {
            ws.seal_identity_for(&target, &extra(32, secret.expose_bytes()))
                .expect("seals")
        },
    );
    g.add(
        "pairing-with-a-recovery-secret",
        "pairing-open",
        S_PAIRING,
        "The blob a device that holds the identity seals to the link above: payload seed(32) ‖ 32 ‖ recovery secret(32) ‖ server origin. The seed is the one the secret gives.",
        input(&blob),
        full,
    );
    let bare =
        json!({ "seed": hex(me.seed().expose_bytes()), "recovery_secret": null, "origin": origin });
    let blob = g.random(
        "pairing-without-a-recovery-secret",
        "blob",
        "pairing-open",
        input,
        &bare,
        || {
            ws.seal_identity_for(&target, &extra(0, &[]))
                .expect("seals")
        },
    );
    g.add(
        "pairing-without-a-recovery-secret",
        "pairing-open",
        S_PAIRING,
        "An identity without a recovery secret sends n = 0: seed(32) ‖ 0 ‖ server origin.",
        input(&blob),
        bare,
    );
    let empty = json!({
        "seed": hex(me.seed().expose_bytes()),
        "recovery_secret": null,
        "origin": "",
    });
    let blob = g.random(
        "a-pairing-payload-with-an-empty-origin",
        "blob",
        "pairing-open",
        input,
        &empty,
        || ws.seal_identity_for(&target, &[0]).expect("seals"),
    );
    g.add(
        "a-pairing-payload-with-an-empty-origin",
        "pairing-open",
        S_PAIRING,
        "seed(32) ‖ 0 and nothing after: the origin may be empty.",
        input(&blob),
        empty,
    );
    let stranger = recovery_secret(0x6a);
    let mismatched = json!({
        "seed": hex(me.seed().expose_bytes()),
        "recovery_secret": hex(stranger.expose_bytes()),
        "origin": origin,
    });
    let blob = g.random(
        "a-pairing-payload-whose-secret-doesnt-make-the-seed",
        "blob",
        "pairing-open",
        input,
        &mismatched,
        || {
            ws.seal_identity_for(&target, &extra(32, stranger.expose_bytes()))
                .expect("seals")
        },
    );
    g.add(
        "a-pairing-payload-whose-secret-doesnt-make-the-seed",
        "pairing-open",
        S_PAIRING,
        "A recovery secret that makes another seed than the one beside it: the payload is read all the same. Its uses check it later.",
        input(&blob),
        mismatched,
    );
    // Kept only if it still opens: what it opens to is refused.
    let blob = g
        .prev
        .get("a-pairing-payload-with-a-bad-length-is-refused")
        .and_then(|i| bytes_at(i, "blob").ok())
        .filter(|b| request.open(b).is_ok_and(|p| p.get(32) == Some(&5)))
        .unwrap_or_else(|| {
            ws.seal_identity_for(&target, &extra(5, &secret.expose_bytes()[..5]))
                .expect("seals")
        });
    g.add(
        "a-pairing-payload-with-a-bad-length-is-refused",
        "pairing-open",
        S_PAIRING,
        "A blob that opens, but whose payload gives the secret's length as 5: only 0 and 32 are read.",
        input(&blob),
        json!({ "refused": "n is 5" }),
    );
}

fn invites(g: &mut Gen) {
    let inviter = identity(1);
    let invitee = identity(2);
    let creator = inviter.user_id();
    let contact = c::ContactSecret::from_bytes(CONTACT_SECRET);
    let anna = Profile {
        name: "Anna".into(),
        avatar: Some("fox".into()),
        color: "green".into(),
    };

    struct Case<'a> {
        name: &'a str,
        description: &'a str,
        list_name: &'a str,
        profile: Option<Profile>,
        role: Role,
        kind: ListKind,
        /// The contact secret the invitee checks the tag with.
        checked_with: [u8; 16],
        /// What the invitee reads.
        expect_name: String,
        expect_profile: Value,
    }
    let shown = |p: &Profile| json!({ "name": p.name, "avatar": p.avatar, "colour": p.color });
    let long = format!("{}é", "a".repeat(1023));
    let cases = [
        Case {
            name: "an-invite-to-a-list-of-tasks",
            description: "Person 1 invites person 2 as an owner (role 1) through person 2's contact link, with a profile; a list of tasks has no kind byte (kind 0). The tag matches the link's secret.",
            list_name: "Groceries",
            profile: Some(anna.clone()),
            role: Role::Owner,
            kind: ListKind::Tasks,
            checked_with: CONTACT_SECRET,
            expect_name: "Groceries".into(),
            expect_profile: shown(&anna),
        },
        Case {
            name: "an-invite-to-a-vault-checked-with-another-link",
            description: "An editor (role 2) of a vault (kind byte 1), no profile. Checked with another contact secret, the tag doesn't match: the invite opens, but came through no link of that secret.",
            list_name: "Papers",
            profile: None,
            role: Role::Editor,
            kind: ListKind::Vault,
            checked_with: [0x56; 16],
            expect_name: "Papers".into(),
            expect_profile: Value::Null,
        },
        Case {
            name: "an-invite-to-a-helper-list",
            description: "A viewer (role 3) of a recovery helper's list (kind byte 2), with an empty name.",
            list_name: "",
            profile: Some(anna.clone()),
            role: Role::Viewer,
            kind: ListKind::Helper,
            checked_with: CONTACT_SECRET,
            expect_name: String::new(),
            expect_profile: shown(&anna),
        },
        Case {
            name: "the-sealer-turns-control-characters-into-spaces",
            description: "Sealed with the list name \"Trip\\nto\\tRome\": the sealer turns each control character into a space.",
            list_name: "Trip\nto\tRome",
            profile: None,
            role: Role::Editor,
            kind: ListKind::Tasks,
            checked_with: CONTACT_SECRET,
            expect_name: "Trip to Rome".into(),
            expect_profile: Value::Null,
        },
        Case {
            name: "the-sealer-turns-only-cc-into-spaces",
            description: "Sealed with the list name \"a\\u{85}b\\u{7f}c\\u{200b}d\\u{2028}e\\u{feff}f\": U+0085 and U+007F are control characters (general category Cc) and become spaces; U+200B and U+FEFF (Cf) and U+2028 (Zl) stay.",
            list_name: "a\u{85}b\u{7f}c\u{200b}d\u{2028}e\u{feff}f",
            profile: None,
            role: Role::Editor,
            kind: ListKind::Tasks,
            checked_with: CONTACT_SECRET,
            expect_name: "a b c\u{200b}d\u{2028}e\u{feff}f".into(),
            expect_profile: Value::Null,
        },
        Case {
            name: "the-sealer-cuts-a-long-name-at-a-character",
            description: "Sealed with a name of 1023 × \"a\" and \"é\" (1025 bytes): cut to at most 1024 bytes at a character, so the \"é\" goes whole.",
            list_name: &long,
            profile: None,
            role: Role::Editor,
            kind: ListKind::Tasks,
            checked_with: CONTACT_SECRET,
            expect_name: "a".repeat(1023),
            expect_profile: Value::Null,
        },
        Case {
            name: "the-sealer-drops-an-invalid-avatar",
            description: "Sealed with the avatar \"Fox!\", not a lower-case id: the profile goes without it.",
            list_name: "Groceries",
            profile: Some(Profile {
                avatar: Some("Fox!".into()),
                ..anna.clone()
            }),
            role: Role::Editor,
            kind: ListKind::Tasks,
            checked_with: CONTACT_SECRET,
            expect_name: "Groceries".into(),
            expect_profile: json!({ "name": "Anna", "avatar": null, "colour": "green" }),
        },
        Case {
            name: "the-sealer-drops-an-invalid-profile",
            description: "Sealed with an empty colour: without the avatar the profile still isn't valid, so it is left out (profile 0x00).",
            list_name: "Groceries",
            profile: Some(Profile {
                color: String::new(),
                ..anna.clone()
            }),
            role: Role::Editor,
            kind: ListKind::Tasks,
            checked_with: CONTACT_SECRET,
            expect_name: "Groceries".into(),
            expect_profile: Value::Null,
        },
    ];
    let input = |sealed: &[u8], seed: u8, list: ListId, checked_with: &[u8; 16]| {
        json!({
            "seed": hex(seed_of(seed).expose_bytes()),
            "list_id": hex(list.as_bytes()),
            "contact_secret": hex(checked_with),
            "sealed": hex(sealed),
        })
    };
    let mut first = Vec::new();
    for case in &cases {
        let role = match case.role {
            Role::Owner => 1,
            Role::Editor => 2,
            Role::Viewer => 3,
        };
        let expect = |sealed: &[u8]| {
            json!({
                "creator": hex(creator.as_bytes()),
                "inviter_user_id": hex(inviter.user_id().as_bytes()),
                "role": role,
                "kind": case.kind.number(),
                "list_name": case.expect_name,
                "profile": case.expect_profile,
                "through": case.checked_with == CONTACT_SECRET,
                "invite_id": hex(&c::invite_id(sealed)),
            })
        };
        let kept = g
            .prev
            .get(case.name)
            .and_then(|i| bytes_at(i, "sealed").ok())
            .filter(|s| {
                run_invite(&input(s, 2, list(), &case.checked_with))
                    .is_ok_and(|have| judge(&expect(s), &have).is_ok())
            });
        let sealed = kept.unwrap_or_else(|| {
            c::seal_invite(
                &inviter,
                invitee.public(),
                &contact,
                &c::InviteDetails {
                    list: &list(),
                    creator: &creator,
                    list_name: case.list_name,
                    profile: case.profile.as_ref(),
                    role: case.role,
                    kind: case.kind,
                },
            )
            .expect("seals")
        });
        g.add(
            case.name,
            "invite-open",
            S_INVITE,
            case.description,
            input(&sealed, 2, list(), &case.checked_with),
            expect(&sealed),
        );
        if first.is_empty() {
            first = sealed;
        }
    }
    g.add(
        "an-invite-opened-in-another-lists-log-is-refused",
        "invite-open",
        S_INVITE,
        "The first invite above, found in another list's log: the AAD names the list, so it doesn't open.",
        input(&first, 2, other_list(), &CONTACT_SECRET),
        json!({ "refused": "another list" }),
    );
    g.add(
        "an-invite-for-someone-else-is-refused",
        "invite-open",
        S_INVITE,
        "Person 3 can't open an invite sealed to person 2.",
        input(&first, 3, list(), &CONTACT_SECRET),
        json!({ "refused": "someone else's" }),
    );
    g.add(
        "a-tampered-invite-is-refused",
        "invite-open",
        S_INVITE,
        "One bit of the ciphertext flipped.",
        input(&flip(&first, 80), 2, list(), &CONTACT_SECRET),
        json!({ "refused": "tampered" }),
    );
    let mut long = first.clone();
    long.resize(c::MAX_SEALED_INVITE + 1, 0);
    g.add(
        "an-invite-over-4096-bytes-is-refused",
        "invite-open",
        S_INVITE,
        "The first invite padded with zeros to 4097 bytes: longer than any sealed invite may be.",
        input(&long, 2, list(), &CONTACT_SECRET),
        json!({ "refused": "4097 bytes" }),
    );
}

fn recovery(g: &mut Gen) {
    let old_secret = recovery_secret(0x5a);
    let new_secret = recovery_secret(0x6a);
    let old = identity_of(&old_secret);
    let new = identity_of(&new_secret);

    let pin = c::RecoveryPin::sign(&old, &old_secret).to_bytes();
    g.add(
        "a-recovery-pin",
        "recovery-pin",
        S_PIN,
        "An identity's recovery pin, 225 bytes: 0x01 ‖ sign ‖ agree ‖ recovery key ‖ the identity's signature ‖ the recovery key's signature, both over \"todomu/v1/recovery-pin\\0\" ‖ body.",
        json!({ "bytes": hex(&pin) }),
        json!({
            "user_id": hex(old.user_id().as_bytes()),
            "recovery": hex(&old_secret.recovery_key().public()),
        }),
    );
    g.add(
        "a-recovery-pin-without-the-recovery-keys-signature-is-refused",
        "recovery-pin",
        S_PIN,
        "The pin above with one bit of the recovery key's signature flipped: both signatures must verify.",
        json!({ "bytes": hex(&flip(&pin, 200)) }),
        json!({ "refused": "bad signature" }),
    );

    let moved = c::Moved::sign(old.public(), &old_secret, &new, &new_secret).to_bytes();
    let old_pin = old_secret.recovery_key().public();
    g.add(
        "a-move",
        "move",
        S_MOVE,
        "The old identity moves to a new one, 289 bytes: 0x01 ‖ old sign ‖ old agree ‖ new sign ‖ new agree ‖ new recovery key, signed by the old recovery key and by the new identity. Checked against the old identity's pinned recovery key.",
        json!({ "bytes": hex(&moved), "pinned_recovery": hex(&old_pin) }),
        json!({
            "old_user_id": hex(old.user_id().as_bytes()),
            "new_user_id": hex(new.user_id().as_bytes()),
            "new_recovery": hex(&new_secret.recovery_key().public()),
        }),
    );
    g.add(
        "a-move-against-another-pinned-key-is-refused",
        "move",
        S_JUDGE_MOVE,
        "The same move judged against another pinned recovery key (the new identity's): a move counts only against the key the log pinned.",
        json!({ "bytes": hex(&moved), "pinned_recovery": hex(&new_secret.recovery_key().public()) }),
        json!({ "refused": "not the pinned key" }),
    );
    let to_itself = c::Moved::sign(old.public(), &old_secret, &old, &old_secret).to_bytes();
    g.add(
        "a-move-to-itself-is-refused",
        "move",
        S_JUDGE_MOVE,
        "A move whose new identity is the old one, properly signed: refused.",
        json!({ "bytes": hex(&to_itself), "pinned_recovery": hex(&old_pin) }),
        json!({ "refused": "moves to itself" }),
    );

    // Helper parts.
    let owner = old.user_id();
    let whole = json!({ "recovery_secret": hex(old_secret.expose_bytes()), "owner": hex(owner.as_bytes()) });
    let combine = |parts: &[Vec<u8>]| json!({ "parts": hexes(parts) });
    let of_three = g.random_list(
        "helpers-2-of-3",
        "parts",
        "helper-combine",
        combine,
        &whole,
        || {
            let parts = c::split_secret(&old_secret, owner, 3).expect("splits");
            vec![parts[0].to_bytes().to_vec(), parts[2].to_bytes().to_vec()]
        },
    );
    g.add(
        "helpers-2-of-3",
        "helper-combine",
        S_PARTS,
        "Parts x = 1 and x = 3 of a split among 3 helpers (k = 2), 84 bytes each: Lagrange at 0 over GF(2⁸) gives the secret back, and it makes the owner's user id.",
        combine(&of_three),
        whole.clone(),
    );
    let of_five = g.random_list(
        "helpers-3-of-5",
        "parts",
        "helper-combine",
        combine,
        &whole,
        || {
            let parts = c::split_secret(&old_secret, owner, 5).expect("splits");
            vec![
                parts[1].to_bytes().to_vec(),
                parts[3].to_bytes().to_vec(),
                parts[4].to_bytes().to_vec(),
            ]
        },
    );
    g.add(
        "helpers-3-of-5",
        "helper-combine",
        S_PARTS,
        "Parts x = 2, 4 and 5 of a split among 5 helpers (k = 3).",
        combine(&of_five),
        whole.clone(),
    );
    g.add(
        "one-part-of-three-is-refused",
        "helper-combine",
        S_PARTS,
        "One part where k = 2 are needed.",
        combine(&of_three[..1]),
        json!({ "refused": "fewer than k" }),
    );
    g.add(
        "the-same-part-twice-is-refused",
        "helper-combine",
        S_PARTS,
        "Part x = 1 twice: no x may come twice.",
        combine(&[of_three[0].clone(), of_three[0].clone()]),
        json!({ "refused": "x twice" }),
    );
    g.add(
        "parts-of-different-splits-are-refused",
        "helper-combine",
        S_PARTS,
        "Part x = 1 of the split among 3 and part x = 2 of the split among 5: parts of different splits never combine.",
        combine(&[of_three[0].clone(), of_five[0].clone()]),
        json!({ "refused": "different splits" }),
    );
    let mut wrong_k = of_three[0].clone();
    wrong_k[49] = 3;
    g.add(
        "a-part-with-the-wrong-threshold-is-refused",
        "helper-combine",
        S_PARTS,
        "Part x = 1 of 3 claiming k = 3: k must be the threshold for n.",
        combine(&[wrong_k, of_three[1].clone()]),
        json!({ "refused": "k isn't the threshold for n" }),
    );
    g.add(
        "parts-that-dont-make-their-owner-are-refused",
        "helper-combine",
        S_PARTS,
        "The 2-of-3 parts with one bit of a y flipped: they combine to some other secret, which doesn't make the owner's user id.",
        combine(&[of_three[0].clone(), flip(&of_three[1], 60)]),
        json!({ "refused": "not the owner's secret" }),
    );

    let extra = g.random_list(
        "more-than-k-parts-the-first-k-count",
        "parts",
        "helper-combine",
        combine,
        &whole,
        || {
            let parts = c::split_secret(&old_secret, owner, 3).expect("splits");
            vec![
                parts[0].to_bytes().to_vec(),
                parts[2].to_bytes().to_vec(),
                flip(&parts[1].to_bytes(), 60),
            ]
        },
    );
    g.add(
        "more-than-k-parts-the-first-k-count",
        "helper-combine",
        S_PARTS,
        "Three parts of a split among 3 (k = 2): x = 1, x = 3, then x = 2 with one bit of its y flipped. Only the first k are interpolated, so the wrong one isn't used.",
        combine(&extra),
        whole.clone(),
    );
    g.add(
        "a-wrong-part-among-the-first-k-is-refused",
        "helper-combine",
        S_PARTS,
        "The same three parts with the wrong x = 2 first: the first k are x = 2 and x = 1, which don't make the owner, and no other choice of k parts is tried.",
        combine(&[extra[2].clone(), extra[0].clone(), extra[1].clone()]),
        json!({ "refused": "the first k don't make the owner" }),
    );

    // A part sealed to a help request.
    let request = c::HelpRequest::from_bytes(&HELP_REQUEST).expect("48 bytes");
    let target = c::parse_help_link(&request.link(BASE)).expect("a help link");
    let part = json!({ "part": hex(&of_three[0]) });
    let input = |blob: &[u8]| json!({ "request": hex(&HELP_REQUEST), "blob": hex(blob) });
    let blob = g.random("a-sealed-part", "blob", "help-open", input, &part, || {
        let p = c::HelperPart::from_bytes(&of_three[0]).expect("a part");
        c::seal_part(&target, &p).expect("seals")
    });
    g.add(
        "a-sealed-part",
        "help-open",
        S_HELP,
        "A helper's part sealed to a help request (stored as request_id(16) ‖ X25519 secret(32)): 157 bytes, opened with the request's secret.",
        input(&blob),
        part,
    );
    g.add(
        "a-sealed-part-one-byte-short-is-refused",
        "help-open",
        S_HELP,
        "A sealed part must be exactly 157 bytes.",
        input(&blob[..blob.len() - 1]),
        json!({ "refused": "156 bytes" }),
    );
}
