//! Vectors for [Ops](../../../docs/spec/3-ops.md).
//!
//! Kinds (the list id is never in an op: a runner decodes with any one):
//!
//! - `op-encode`: `input.op` is an op as JSON (below); `expect["0x02"]` is
//!   its bytes in `0x02`, and `expect["0x01"]` its bytes in `0x01`, or
//!   `null` when `0x01` can't carry it. A runner writes the op in both
//!   encodings and compares, and reads each back to the same op.
//! - `op-decode`: `input.bytes` is an op; `expect.op` is what a reader makes
//!   of it, and `expect.written` the bytes it writes when it writes that op
//!   again in the same encoding with the head it read.
//! - `op-refuse`: `input.bytes` is an op a reader must refuse whole;
//!   `expect.error` is `Malformed`, `UnsupportedVersion` (with
//!   `expect.version`, the first byte) or `Critical` (with `expect.key`, the
//!   `crit` number it doesn't know).
//! - `extension-names`: `input.names`, `expect.valid`: whether each is an
//!   extension field's name.
//! - `extension-arrival`: `input.before` is ops (hex) already applied to a
//!   list, in log order; `expect.permitted` is whether `input.op`'s
//!   extension writes keep its task, list or document within the limits.
//!   An op that isn't is refused whole.
//!
//! An op as JSON: `name` (the core's `OpKind`, for reading only), `hlc`
//! (`wall_ms`, `counter`, `device` hex), `kind` (number), `id` (only for
//! kinds 2 and up: the id's CBOR in diagnostic notation), `parent` (hex,
//! only when there is one), `fields` and `head` (`{len, hash}` or `null`).
//! Each field is `{key, id?, value, field?, kept?}`: `id` and `value` in
//! CBOR diagnostic notation (RFC 8949 §8: `h'…'` for bytes, JSON-escaped
//! text, `, ` between items and `: ` in maps), `field` the core's name for
//! a field the reader knows, `kept: true` for one it keeps without knowing
//! it. An op of a record kind the reader doesn't know has `kept: true` too.

use crate::{FORMAT, File, Vector, bytes_at, check_each, hex, str_at};
use chrono::{NaiveDate, Weekday};
use serde_json::{Value, json};
use todomu_model::recurrence::{
    MonthDay, OnMissed, RecurrenceAnchor, RecurrenceEnd, RecurrenceRule,
};
use todomu_model::*;
use todomu_sync::{
    DecodeError, DocumentField, ListField, LogHead, Op, OpKind, RawField, Replica, TaskField,
    extension_name, extensions_fit,
};

const SPEC: &str = "3-ops.md";

fn at(anchor: &str) -> String {
    format!("{SPEC}#{anchor}")
}

/// This section's vector file, as the core generates it.
pub fn generate() -> File {
    let mut vectors = Vec::new();
    vectors.extend(encode_vectors());
    vectors.extend(decode_vectors());
    vectors.extend(refuse_vectors());
    vectors.extend(extension_vectors());
    File {
        format: FORMAT,
        section: SPEC.to_owned(),
        title: "Ops".to_owned(),
        vectors,
    }
}

/// Checks every vector of `file` against the core, from the JSON alone:
/// one line per failure, naming its vector.
pub fn check(file: &File) -> Vec<String> {
    check_each(file, |v| match v.kind.as_str() {
        "op-encode" => Some(check_encode(v)),
        "op-decode" => Some(check_decode(v)),
        "op-refuse" => Some(check_refuse(v)),
        "extension-names" => Some(check_names(v)),
        "extension-arrival" => Some(check_arrival(v)),
        _ => None,
    })
}

// ---- Fixed inputs ----

fn list() -> ListId {
    ListId::from_random_bytes([1; 16])
}

fn device() -> DeviceId {
    DeviceId::from_random_bytes([2; 16])
}

fn hlc(wall_ms: u64, counter: u32) -> Hlc {
    Hlc {
        wall_ms,
        counter,
        device: device(),
    }
}

fn task(n: u8) -> TaskId {
    TaskId::from_random_bytes([n; 16])
}

fn user(n: u8) -> UserId {
    crate::env::identity(n).user_id()
}

fn keys(n: u8) -> MemberKeys {
    let p = *crate::env::identity(n).public();
    MemberKeys {
        sign: p.sign,
        agree: p.agree,
    }
}

fn frac(s: &str) -> FractionalIndex {
    FractionalIndex::parse(s).expect("a valid key")
}

fn date(y: i32, m: u32, d: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(y, m, d).expect("a valid date")
}

fn op(kind: OpKind) -> Op {
    Op {
        hlc: hlc(1000, 1),
        list: list(),
        kind,
    }
}

fn head(len: u64, b: u8) -> Option<LogHead> {
    Some(LogHead::seeded(len, [b; 32]))
}

fn update_task(fields: Vec<TaskField>) -> Op {
    op(OpKind::UpdateTask {
        task: task(3),
        fields,
    })
}

fn update_list(fields: Vec<ListField>) -> Op {
    op(OpKind::UpdateList { fields })
}

fn profile() -> Profile {
    Profile {
        name: "Ann".into(),
        avatar: Some("fox".into()),
        color: "teal".into(),
    }
}

fn attachment() -> Attachment {
    Attachment {
        name: "scan.pdf".into(),
        media_type: "application/pdf".into(),
        size: 70_000,
        file_id: [0x0f; 16],
        key: [0x10; 32],
        chunks: vec![[0x11; 32]],
        thumbnail: Some(vec![]),
        places: vec![
            Place::Relay,
            Place::Link {
                url: "https://example.com/f".into(),
            },
        ],
    }
}

// ---- A small CBOR reader (diagnostic notation) and writer, for
// describing ops and for making the bytes a reader must refuse ----

#[derive(Clone, Debug, PartialEq)]
enum Cbor {
    Uint(u64),
    Neg(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
    Null,
}

/// An item's major type and argument at `*at`, moving `*at` past its head.
/// Major type 7 gives its additional information.
fn head_at(b: &[u8], at: &mut usize) -> Option<(u8, u64)> {
    let ib = *b.get(*at)?;
    *at += 1;
    let (major, info) = (ib >> 5, ib & 0x1f);
    let width = match info {
        _ if major == 7 => 0,
        0..=23 => 0,
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        _ => return None,
    };
    if width == 0 {
        return Some((major, u64::from(info)));
    }
    let raw = b.get(*at..*at + width)?;
    *at += width;
    Some((
        major,
        raw.iter().fold(0u64, |a, &x| (a << 8) | u64::from(x)),
    ))
}

/// The item at `*at`, moving `*at` past it. Definite lengths only.
fn parse(b: &[u8], at: &mut usize) -> Option<Cbor> {
    let (major, n) = head_at(b, at)?;
    Some(match major {
        0 => Cbor::Uint(n),
        1 => Cbor::Neg(n),
        2 | 3 => {
            let len = usize::try_from(n).ok()?;
            let raw = b.get(*at..*at + len)?.to_vec();
            *at += len;
            if major == 2 {
                Cbor::Bytes(raw)
            } else {
                Cbor::Text(String::from_utf8(raw).ok()?)
            }
        }
        4 => Cbor::Array((0..n).map(|_| parse(b, at)).collect::<Option<_>>()?),
        5 => Cbor::Map(
            (0..n)
                .map(|_| Some((parse(b, at)?, parse(b, at)?)))
                .collect::<Option<_>>()?,
        ),
        7 => match n {
            20 => Cbor::Bool(false),
            21 => Cbor::Bool(true),
            22 => Cbor::Null,
            _ => return None,
        },
        _ => return None,
    })
}

/// An item in RFC 8949 §8 diagnostic notation.
fn diag(c: &Cbor) -> String {
    match c {
        Cbor::Uint(n) => n.to_string(),
        Cbor::Neg(n) => (-1 - i128::from(*n)).to_string(),
        Cbor::Bytes(b) => format!("h'{}'", hex(b)),
        Cbor::Text(s) => serde_json::to_string(s).expect("text always serializes"),
        Cbor::Array(items) => format!(
            "[{}]",
            items.iter().map(diag).collect::<Vec<_>>().join(", ")
        ),
        Cbor::Map(pairs) => format!(
            "{{{}}}",
            pairs
                .iter()
                .map(|(k, v)| format!("{}: {}", diag(k), diag(v)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Cbor::Bool(b) => b.to_string(),
        Cbor::Null => "null".to_owned(),
    }
}

/// An item's head in its shortest form.
fn hd(major: u8, n: u64) -> Vec<u8> {
    let m = major << 5;
    match n {
        0..=23 => vec![m | n as u8],
        24..=0xff => vec![m | 24, n as u8],
        0x100..=0xffff => [vec![m | 25], (n as u16).to_be_bytes().to_vec()].concat(),
        0x1_0000..=0xffff_ffff => [vec![m | 26], (n as u32).to_be_bytes().to_vec()].concat(),
        _ => [vec![m | 27], n.to_be_bytes().to_vec()].concat(),
    }
}

fn c_uint(n: u64) -> Vec<u8> {
    hd(0, n)
}

fn c_text(s: &str) -> Vec<u8> {
    [hd(3, s.len() as u64), s.as_bytes().to_vec()].concat()
}

fn c_bytes(b: &[u8]) -> Vec<u8> {
    [hd(2, b.len() as u64), b.to_vec()].concat()
}

fn c_array(items: &[Vec<u8>]) -> Vec<u8> {
    [hd(4, items.len() as u64), items.concat()].concat()
}

const C_TRUE: u8 = 0xf5;

/// The raw items of the array `bytes`.
fn raw_items(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut at = 0;
    let Some((4, n)) = head_at(bytes, &mut at) else {
        return Vec::new();
    };
    (0..n)
        .filter_map(|_| {
            let start = at;
            parse(bytes, &mut at)?;
            Some(bytes[start..at].to_vec())
        })
        .collect()
}

/// An `0x02` op's map as (key bytes, value bytes) pairs, as they came.
fn split(v2: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let b = &v2[1..];
    let mut at = 0;
    let Some((5, n)) = head_at(b, &mut at) else {
        return Vec::new();
    };
    (0..n)
        .filter_map(|_| {
            let k = at;
            parse(b, &mut at)?;
            let v = at;
            parse(b, &mut at)?;
            Some((b[k..v].to_vec(), b[v..at].to_vec()))
        })
        .collect()
}

/// `0x02` and a map of `parts`, in the order given.
fn join(parts: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![0x02];
    out.extend(hd(5, parts.len() as u64));
    for (k, v) in parts {
        out.extend(k);
        out.extend(v);
    }
    out
}

/// `v2` with its key `key` set to `value` (in key order), or taken out.
fn with_part(v2: &[u8], key: u64, value: Option<Vec<u8>>) -> Vec<u8> {
    let k = c_uint(key);
    let mut parts: Vec<_> = split(v2).into_iter().filter(|(pk, _)| *pk != k).collect();
    if let Some(v) = value {
        parts.push((k, v));
        parts.sort();
    }
    join(&parts)
}

/// `v2` with its fields replaced by `entries`.
fn with_entries(v2: &[u8], entries: &[Vec<u8>]) -> Vec<u8> {
    with_part(v2, 4, Some(c_array(entries)))
}

/// `[key, value]` or `[key, id, value]`.
fn c_entry(key: Vec<u8>, id: Option<Vec<u8>>, value: Vec<u8>) -> Vec<u8> {
    match id {
        Some(id) => c_array(&[key, id, value]),
        None => c_array(&[key, value]),
    }
}

// ---- What a reader makes of an op ----

fn variant(debug: &str) -> String {
    debug
        .split(|c: char| !c.is_alphanumeric())
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// Each field's name in the core, or `None` for one kept as it came.
fn field_names(op: &Op) -> Vec<Option<String>> {
    fn names<T: std::fmt::Debug>(fields: &[T], kept: impl Fn(&T) -> bool) -> Vec<Option<String>> {
        fields
            .iter()
            .map(|f| (!kept(f)).then(|| variant(&format!("{f:?}"))))
            .collect()
    }
    match &op.kind {
        OpKind::CreateList { fields } | OpKind::UpdateList { fields } => {
            names(fields, |f| matches!(f, ListField::Unknown { .. }))
        }
        OpKind::CreateTask { fields, .. } | OpKind::UpdateTask { fields, .. } => {
            names(fields, |f| matches!(f, TaskField::Unknown { .. }))
        }
        OpKind::CreateDocument { fields, .. } | OpKind::UpdateDocument { fields, .. } => {
            names(fields, |f| matches!(f, DocumentField::Unknown { .. }))
        }
        OpKind::Record { fields, .. } => vec![None; fields.len()],
    }
}

/// The op as JSON (the module doc), from the core's `0x02` bytes of it.
fn describe(op: &Op, head: Option<LogHead>) -> Value {
    let bytes = op.encode_v2(head);
    let mut at = 1;
    let Some(Cbor::Map(pairs)) = parse(&bytes, &mut at) else {
        return json!("the core's 0x02 bytes don't parse");
    };
    let mut out = serde_json::Map::new();
    out.insert("name".into(), json!(variant(&format!("{:?}", op.kind))));
    let names = field_names(op);
    for (k, v) in &pairs {
        let Cbor::Uint(k) = k else {
            return json!("a map key isn't a uint");
        };
        match (k, v) {
            (0, Cbor::Array(h)) => match h.as_slice() {
                [Cbor::Uint(w), Cbor::Uint(c), Cbor::Bytes(d)] => {
                    out.insert(
                        "hlc".into(),
                        json!({"wall_ms": w, "counter": c, "device": hex(d)}),
                    );
                }
                _ => return json!("bad hlc"),
            },
            (1, Cbor::Uint(kind)) => {
                out.insert("kind".into(), json!(kind));
            }
            (2, id) => {
                out.insert("id".into(), json!(diag(id)));
            }
            (3, Cbor::Bytes(p)) => {
                out.insert("parent".into(), json!(hex(p)));
            }
            (4, Cbor::Array(entries)) => {
                let fields: Vec<Value> = entries
                    .iter()
                    .zip(names.iter().chain(std::iter::repeat(&None)))
                    .map(|(e, name)| {
                        let mut f = serde_json::Map::new();
                        let items = match e {
                            Cbor::Array(items) => items.as_slice(),
                            _ => &[],
                        };
                        match items {
                            [key, value] => {
                                f.insert("key".into(), json!(diag(key).parse::<u64>().ok()));
                                f.insert("value".into(), json!(diag(value)));
                            }
                            [key, id, value] => {
                                f.insert("key".into(), json!(diag(key).parse::<u64>().ok()));
                                f.insert("id".into(), json!(diag(id)));
                                f.insert("value".into(), json!(diag(value)));
                            }
                            _ => return json!("bad entry"),
                        }
                        match name {
                            Some(n) => f.insert("field".into(), json!(n)),
                            None => f.insert("kept".into(), json!(true)),
                        };
                        Value::Object(f)
                    })
                    .collect();
                out.insert("fields".into(), Value::Array(fields));
            }
            _ => {}
        }
    }
    out.insert(
        "head".into(),
        match head {
            Some(h) => json!({"len": h.len, "hash": hex(&h.hash)}),
            None => Value::Null,
        },
    );
    if matches!(op.kind, OpKind::Record { .. }) {
        out.insert("kept".into(), json!(true));
    }
    Value::Object(out)
}

fn error_json(e: &DecodeError) -> Value {
    match e {
        DecodeError::Malformed => json!({"error": "Malformed"}),
        DecodeError::UnsupportedVersion(v) => json!({"error": "UnsupportedVersion", "version": v}),
        DecodeError::Critical(c) => json!({"error": "Critical", "key": c}),
    }
}

// ---- Vectors ----

fn encode(name: &str, spec: &str, description: &str, op: &Op, head: Option<LogHead>) -> Vector {
    let v1 = if op.fits_v1() {
        json!(hex(&op.encode_with_head(head)))
    } else {
        Value::Null
    };
    Vector::new(
        name,
        "op-encode",
        &at(spec),
        description,
        json!({ "op": describe(op, head) }),
        json!({ "0x02": hex(&op.encode_v2(head)), "0x01": v1 }),
    )
}

fn decode(name: &str, spec: &str, description: &str, bytes: &[u8]) -> Vector {
    let (op, head) = Op::decode_with_head(list(), bytes).expect("a vector the core reads");
    Vector::new(
        name,
        "op-decode",
        &at(spec),
        description,
        json!({ "bytes": hex(bytes) }),
        json!({ "op": describe(&op, head), "written": hex(&op.encode_as(bytes[0], head)) }),
    )
}

fn refuse(name: &str, spec: &str, description: &str, bytes: &[u8]) -> Vector {
    let e = Op::decode_with_head(list(), bytes).expect_err("a vector the core refuses");
    Vector::new(
        name,
        "op-refuse",
        &at(spec),
        description,
        json!({ "bytes": hex(bytes) }),
        error_json(&e),
    )
}

fn encode_vectors() -> Vec<Vector> {
    use ListField as L;
    use TaskField as T;
    let link = ShareLinkId::from_random_bytes([5; 16]);
    vec![
        encode(
            "create-list",
            "list-fields-listfield-kinds-0-and-1",
            "Kind 0 with the list's first fields and its first member: no id, no parent. With no head, `0x01` ends in `more` = `00`.",
            &op(OpKind::CreateList {
                fields: vec![
                    L::Name("Groceries".into()),
                    L::SortKey(frac("V")),
                    L::Archived(false),
                    L::Personal(false),
                    L::Icon(ListAppearance::DEFAULT_ICON.into()),
                    L::Color(Some(ListAppearance::COLORS[1].into())),
                    L::Member {
                        user: user(1),
                        member: Some(Member {
                            user: user(1),
                            keys: keys(1),
                            role: Role::Owner,
                            display_name: Some("Ann".into()),
                        }),
                    },
                    L::ShareLink {
                        id: link,
                        link: Some(ShareLink {
                            id: link,
                            created_by: user(1),
                            label: Some("Trip".into()),
                            revoked: false,
                            auth_key: [6; 32],
                            agree_key: [7; 32],
                        }),
                    },
                ],
            }),
            None,
        ),
        encode(
            "update-list-personal-fields",
            "value-shapes",
            "Kind 1 with a head, and the personal list's per-id fields. An empty `Layout` is `[]` (`80`), never `h''`; `Color` `None` is `null`; a contact link's secret is the id and its value an array.",
            &update_list(vec![
                L::Followed {
                    list: ListId::from_random_bytes([8; 16]),
                    creator: Some(user(2)),
                },
                L::Followed {
                    list: ListId::from_random_bytes([9; 16]),
                    creator: None,
                },
                L::Layout(vec![]),
                L::Profile {
                    user: user(2),
                    profile: None,
                },
                L::MyProfile(profile()),
                L::ContactLink {
                    secret: [0x0c; 16],
                    name: "Book club".into(),
                    made: date(2026, 11, 4),
                    stopped: false,
                },
                L::Declined {
                    list: ListId::from_random_bytes([8; 16]),
                    creator: user(2),
                    invite: 7,
                },
                L::RecoveryPin(vec![1, 2, 3]),
                L::Color(None),
                L::Deleted(false),
            ]),
            head(12, 0xab),
        ),
        encode(
            "update-list-fields-written-alone-mixed",
            "fields-written-alone",
            "Fields a writer puts alone in their own ops, here mixed in one. A writer doesn't write this, but a reader MUST read any mix, in either encoding.",
            &update_list(vec![
                L::KemKey(vec![0x0d; 4]),
                L::DeviceWraps {
                    device: device(),
                    version: 2,
                },
                L::AllDayReminderTime(Some(480)),
                L::Person {
                    user: user(2),
                    keys: keys(2),
                    profile: Some(profile()),
                },
                L::Forgotten {
                    user: user(2),
                    forgotten: false,
                },
                L::OpsVersion {
                    user: user(1),
                    version: 2,
                },
                L::DeviceOps {
                    device: device(),
                    version: 2,
                },
                L::HelperPart(vec![0x0e; 4]),
                L::HelpSent {
                    user: user(1),
                    at: crate::env::NOW_MS,
                },
                L::TodayPlace {
                    task: task(3),
                    place: Some(frac("V")),
                },
                L::TodayPlace {
                    task: task(4),
                    place: None,
                },
            ]),
            None,
        ),
        encode(
            "create-task-with-parent",
            "task-fields-taskfield-kinds-2-and-3",
            "Kind 2 with a parent (key 3) and a head: `0x01` has the head after the op (`more` = `01 ‖ varint(len) ‖ hash`). Dates, a zoned time, a weekly series, reminders, an assignee.",
            &op(OpKind::CreateTask {
                task: task(3),
                parent: Some(task(4)),
                fields: vec![
                    T::Title("Call the dentist".into()),
                    T::Notes(Some("Zahnärztin, 2nd floor".into())),
                    T::SortKey(frac("V")),
                    T::State(TaskState::Open),
                    T::PlannedFor(Some(When::Date(date(2026, 11, 28)))),
                    T::Deadline(Some(When::Zoned {
                        at: date(2026, 12, 1).and_hms_opt(15, 0, 0).expect("a time"),
                        tz: Tz::Europe__Berlin,
                    })),
                    T::Recurrence(Some(Recurrence {
                        rule: RecurrenceRule::Weekly {
                            interval: 2,
                            weekdays: vec![Weekday::Mon, Weekday::Thu],
                        },
                        start: date(2026, 11, 2),
                        anchor: RecurrenceAnchor::FromSchedule,
                        on_missed: OnMissed::SkipToNext,
                        ends: Some(RecurrenceEnd::Count(10)),
                    })),
                    T::Occurrence(Some(date(2026, 11, 5))),
                    T::Reminders(vec![
                        ReminderRule {
                            base: ReminderBase::PlannedFor,
                            offset: ReminderOffset::AtTime,
                        },
                        ReminderRule {
                            base: ReminderBase::Deadline,
                            offset: ReminderOffset::Before { minutes: 30 },
                        },
                    ]),
                    T::Assignee(Some(Assignee::Member(user(1)))),
                    T::Deleted(false),
                ],
            }),
            head(3, 0x33),
        ),
        encode(
            "create-task-without-parent",
            "the-op-map",
            "Kind 2 with no parent: no key 3 in `0x02`, `None` (`00`) in `0x01`.",
            &op(OpKind::CreateTask {
                task: task(3),
                parent: None,
                fields: vec![T::Title("Milk".into())],
            }),
            None,
        ),
        encode(
            "update-task-parent-with-sort-key",
            "fields-written-alone",
            "`Parent` (11) with nothing but a `SortKey`, as `0x01` needs it.",
            &update_task(vec![T::Parent(Some(task(4))), T::SortKey(frac("Vk"))]),
            head(9, 0x99),
        ),
        encode(
            "update-task-let-go-monthly",
            "value-shapes",
            "Choices that hold something: `LetGo` with its HLC, a floating time with a fraction of a second, a monthly series on the last Friday with an end date, a guest assignee; `None` as `null`.",
            &update_task(vec![
                T::State(TaskState::LetGo { at: hlc(900, 0) }),
                T::PlannedFor(Some(When::Floating(
                    date(2026, 11, 28)
                        .and_hms_milli_opt(8, 0, 0, 500)
                        .expect("a time"),
                ))),
                T::Deadline(None),
                T::Recurrence(Some(Recurrence {
                    rule: RecurrenceRule::Monthly {
                        interval: 1,
                        day: MonthDay::Nth {
                            n: -1,
                            weekday: Weekday::Fri,
                        },
                    },
                    start: date(2026, 1, 1),
                    anchor: RecurrenceAnchor::FromCompletion,
                    on_missed: OnMissed::SkipToNext,
                    ends: Some(RecurrenceEnd::Until(date(2027, 12, 31))),
                })),
                T::Notes(None),
                T::Assignee(Some(Assignee::Guest(link))),
                T::DeletedWith(vec![task(5), task(6)]),
            ]),
            None,
        ),
        encode(
            "update-task-attachment",
            "value-shapes",
            "An `Attachment` (13), alone: its id, then `[name, media_type, size, file_id, key, chunks, thumbnail, places]`. An empty thumbnail is `[]`; `file_id` is a plain 16-byte array in `0x01`, not a UUID.",
            &update_task(vec![T::Attachment {
                id: AttachmentId::from_random_bytes([0x0a; 16]),
                attachment: Some(attachment()),
            }]),
            None,
        ),
        encode(
            "update-task-comment",
            "task-fields-taskfield-kinds-2-and-3",
            "A `Comment` (16), alone: its id, then `[author, text]` with the author a member.",
            &update_task(vec![T::Comment {
                id: CommentId::from_random_bytes([0x0b; 16]),
                comment: Some(Comment {
                    author: CommentAuthor::Member(user(1)),
                    text: "On it".into(),
                }),
            }]),
            None,
        ),
        encode(
            "update-task-tags",
            "entries",
            "Two `Tag` (14) writes in an op of tags alone: per-id entries whose id is text.",
            &update_task(vec![
                T::Tag {
                    name: "errand".into(),
                    on: true,
                },
                T::Tag {
                    name: "home".into(),
                    on: false,
                },
            ]),
            None,
        ),
        encode(
            "update-task-extension",
            "extension-fields",
            "Extension fields (17) on a task: one set to `3`, one deleted with `null`. `0x01` can't carry them.",
            &update_task(vec![
                T::Title("Run".into()),
                T::Extension {
                    name: "example.app/energy".into(),
                    value: Some(c_uint(3)),
                },
                T::Extension {
                    name: "example.app/mood".into(),
                    value: None,
                },
            ]),
            None,
        ),
        encode(
            "create-document",
            "document-fields-documentfield-kinds-4-and-5-0x02-only",
            "Kind 4 with every kind of document field, an extension too. `0x02` only.",
            &op(OpKind::CreateDocument {
                document: DocumentId::from_random_bytes([0x0d; 16]),
                fields: vec![
                    DocumentField::Title("Lease".into()),
                    DocumentField::Kind(2),
                    DocumentField::Notes(Some("Flat".into())),
                    DocumentField::SortKey(frac("V")),
                    DocumentField::Date {
                        which: 0,
                        date: Some(date(2026, 10, 1)),
                    },
                    DocumentField::File {
                        id: AttachmentId::from_random_bytes([0x0a; 16]),
                        attachment: Some(attachment()),
                    },
                    DocumentField::Tag {
                        name: "home".into(),
                        on: true,
                    },
                    DocumentField::Link {
                        task: task(3),
                        on: true,
                    },
                    DocumentField::Deleted(false),
                    DocumentField::Extension {
                        name: "example.app/energy".into(),
                        value: Some(c_text("low")),
                    },
                    DocumentField::FileText {
                        id: AttachmentId::from_random_bytes([0x0a; 16]),
                        text: Some("Rent 900".into()),
                    },
                ],
            }),
            None,
        ),
        encode(
            "update-document",
            "document-fields-documentfield-kinds-4-and-5-0x02-only",
            "Kind 5 with a head: a file removed, a date cleared, an extension deleted, each `null`.",
            &op(OpKind::UpdateDocument {
                document: DocumentId::from_random_bytes([0x0d; 16]),
                fields: vec![
                    DocumentField::File {
                        id: AttachmentId::from_random_bytes([0x0a; 16]),
                        attachment: None,
                    },
                    DocumentField::Date {
                        which: 1,
                        date: None,
                    },
                    DocumentField::Extension {
                        name: "example.app/energy".into(),
                        value: None,
                    },
                ],
            }),
            head(4, 0x44),
        ),
        encode(
            "create-list-of-a-kind",
            "list-fields-listfield-kinds-0-and-1",
            "A vault's create op: `Kind` (25) and my `OpsVersion` 2. `Kind` makes it `0x02` only.",
            &op(OpKind::CreateList {
                fields: vec![
                    L::Name("Papers".into()),
                    L::Kind(1),
                    L::OpsVersion {
                        user: user(1),
                        version: 2,
                    },
                ],
            }),
            None,
        ),
        encode(
            "update-list-saved-view-and-extension",
            "value-shapes",
            "A saved view (26): its 10 items, its extensions a map; another deleted with `null`; a list extension field (22). `0x02` only.",
            &update_list(vec![
                L::View {
                    id: ViewId::from_random_bytes([0x1a; 16]),
                    view: Some(SavedView {
                        name: "Errands".into(),
                        sort_key: frac("V"),
                        lists: vec![list()],
                        tags: vec!["errand".into()],
                        dates: 1,
                        flagged_only: true,
                        state: 0,
                        sort: 2,
                        group: 0,
                        extensions: [("example.app/zoom".to_owned(), c_uint(2))]
                            .into_iter()
                            .collect(),
                    }),
                },
                L::View {
                    id: ViewId::from_random_bytes([0x1b; 16]),
                    view: None,
                },
                L::Extension {
                    name: "example.app/theme".into(),
                    value: Some(c_text("dark")),
                },
            ]),
            None,
        ),
    ]
}

/// The spec's worked example (3.8): "Milk" and a flag on task `0303…`.
fn milk_and_flag() -> Op {
    update_task(vec![
        TaskField::Title("Milk".into()),
        TaskField::Flagged(true),
    ])
}

fn milk() -> Op {
    update_task(vec![TaskField::Title("Milk".into())])
}

/// `depth` arrays, one inside the other, the innermost empty.
fn nested(depth: usize) -> Vec<u8> {
    let mut out = vec![0x81; depth - 1];
    out.push(0x80);
    out
}

fn record_42() -> Op {
    op(OpKind::Record {
        kind: 42,
        id: c_text("p1"),
        fields: vec![
            RawField {
                key: 0,
                id: None,
                value: c_text("Anna"),
            },
            RawField {
                key: 1,
                id: Some(c_uint(1)),
                value: vec![C_TRUE],
            },
        ],
    })
}

fn decode_vectors() -> Vec<Vector> {
    let spec_v1 = Op {
        hlc: Hlc {
            wall_ms: 1,
            counter: 2,
            device: DeviceId::from_random_bytes([4; 16]),
        },
        list: list(),
        kind: OpKind::UpdateTask {
            task: task(2),
            fields: vec![TaskField::Title("x".into())],
        },
    };
    let v1 = spec_v1.encode();
    // wall_ms 1 as a two-byte varint: 0x81 0x00 instead of 0x01.
    let long = [&[0x01, 0x81, 0x00][..], &v1[2..]].concat();
    let unknown = update_task(vec![
        TaskField::Title("Milk".into()),
        TaskField::Unknown {
            key: 40,
            id: Some(c_text("a")),
            value: [vec![0xa1, 0x01], c_array(&[vec![C_TRUE]])].concat(),
        },
    ])
    .encode_v2(None);
    let milk_v2 = milk().encode_v2(None);
    let v1_date = update_task(vec![TaskField::PlannedFor(Some(When::Date(date(
        2026, 1, 5,
    ))))])
    .encode();
    let at = v1_date
        .windows(11)
        .position(|w| w == b"\x0a2026-01-05")
        .expect("the date's text");
    let v1_short_date = [&v1_date[..at], &b"\x082026-1-5"[..], &v1_date[at + 11..]].concat();
    // The same op with the date's text replaced (shorter than 128 bytes).
    let v1_date_as = |text: &str| {
        let len = u8::try_from(text.len()).expect("a short text");
        [
            &v1_date[..at],
            &[len][..],
            text.as_bytes(),
            &v1_date[at + 11..],
        ]
        .concat()
    };
    let v1_extension = update_task(vec![TaskField::Extension {
        name: "example.app/energy".into(),
        value: Some(vec![0x01]),
    }])
    .encode();
    vec![
        decode(
            "spec-update-with-head",
            "an-update-in-0x02-with-a-head",
            "The worked example: \"Milk\" and a flag at HLC 1000.1, head length 5, hash `09` × 32. Written back byte for byte.",
            &milk_and_flag().encode_v2(head(5, 0x09)),
        ),
        decode(
            "spec-v1-update-before-heads",
            "an-update-in-0x01",
            "The worked `0x01` example, from an app before heads: no `more` at all, so no head. A reader writing it again adds `more` = `00`.",
            &v1,
        ),
        decode(
            "v1-head-that-doesnt-parse-is-no-head",
            "35-encoding-0x01-postcard",
            "A `0x01` op followed by `more` bytes that don't parse (`01 ff`): the op counts, with no head.",
            &[v1.clone(), vec![0x01, 0xff]].concat(),
        ),
        decode(
            "v1-bytes-after-more-ignored",
            "35-encoding-0x01-postcard",
            "A `0x01` op with a head, then two bytes more: they are ignored, so fields may be appended to `more`.",
            &[spec_v1.encode_with_head(head(5, 0x09)), vec![0x07, 0x08]].concat(),
        ),
        decode(
            "v1-date-spelling-not-checked",
            "35-encoding-0x01-postcard",
            "A `0x01` `PlannedFor` on `\"2026-1-5\"`: the reference reads `0x01` dates with chrono's parser and doesn't check the spelling, so it reads 5 January 2026, and writes `\"2026-01-05\"` again.",
            &v1_short_date,
        ),
        decode(
            "v1-date-signed-year-any-digits",
            "dates-and-times",
            "A `0x01` `PlannedFor` on `\"+0000000002026-01-05\"`: after a sign chrono reads a year of any number of digits, so this is 5 January 2026, written `\"2026-01-05\"` again.",
            &v1_date_as("+0000000002026-01-05"),
        ),
        refuse(
            "v1-date-unsigned-year-of-five-digits",
            "dates-and-times",
            "A `0x01` `PlannedFor` on `\"02026-01-05\"`: without a sign chrono reads at most four year digits, so the fifth is where `-` should be.",
            &v1_date_as("02026-01-05"),
        ),
        decode(
            "v1-extension-field-read",
            "35-encoding-0x01-postcard",
            "A `0x01` op holding `TaskField::Extension` (17), which a writer MUST NOT write in `0x01`: the reference reads it anyway, as its postcard layout says.",
            &v1_extension,
        ),
        decode(
            "v1-longer-varint-accepted",
            "35-encoding-0x01-postcard",
            "`wall_ms` 1 written as the two-byte varint `81 00`: the reference reads it as 1. A writer writes the shortest form.",
            &long,
        ),
        decode(
            "spec-unknown-field-kept",
            "fields-it-doesnt-know",
            "The worked example: task field 40 with id `\"a\"` and value `{1: [true]}` is kept as it came and written back byte for byte.",
            &unknown,
        ),
        decode(
            "spec-unknown-record-kind-kept",
            "records-of-a-kind-it-doesnt-know",
            "The worked example: kind 42 with id `\"p1\"`, kept as a record and written back byte for byte.",
            &record_42().encode_v2(None),
        ),
        decode(
            "unknown-op-map-key-ignored",
            "the-op-map",
            "Op map key 7, which no reader knows yet, holding `true`: ignored, and gone once the op is written again.",
            &with_part(&milk_v2, 7, Some(vec![C_TRUE])),
        ),
        decode(
            "crit-naming-a-known-field-reads",
            "crit",
            "`crit` [15]: task key 15 (`Flagged`) is one the reader knows, so it reads the op. The core never writes `crit`, so it is gone once written again.",
            &with_part(&milk_v2, 6, Some(c_array(&[c_uint(15)]))),
        ),
        decode(
            "crit-naming-a-known-kind-reads",
            "crit",
            "`crit` [1004]: record kind 4 (documents) is one the reader knows, so it reads the op.",
            &with_part(&milk_v2, 6, Some(c_array(&[c_uint(1004)]))),
        ),
        decode(
            "deepest-nesting-accepted",
            "the-deterministic-form",
            "A kept field whose value is 30 arrays one inside the other: its innermost item sits inside 32 arrays and maps, counting the op map, and is read.",
            &with_entries(&milk_v2, &[c_entry(c_uint(40), None, nested(30))]),
        ),
    ]
}

fn refuse_vectors() -> Vec<Vector> {
    let milk_v2 = milk().encode_v2(None);
    let title = |value: Vec<u8>| with_entries(&milk_v2, &[c_entry(c_uint(0), None, value)]);
    let task_entry =
        |key: u64, value: Vec<u8>| with_entries(&milk_v2, &[c_entry(c_uint(key), None, value)]);
    let list_v2 = update_list(vec![ListField::Name("x".into())]).encode_v2(None);
    let parts = split(&milk_v2);
    let swapped: Vec<_> = [1, 0, 2, 3]
        .iter()
        .filter_map(|&i| parts.get(i).cloned())
        .collect();
    let fields = parts
        .iter()
        .find(|(k, _)| *k == c_uint(4))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let indefinite = [vec![0x9f], raw_items(&fields).concat(), vec![0xff]].concat();
    let v1 = milk().encode();
    let hlc_len = postcard::to_allocvec(&milk().hlc).expect("an hlc").len();
    let mut v1_kind = v1.clone();
    v1_kind[1 + hlc_len] = 7;
    let mut v1_field = v1.clone();
    // The field's variant number: after kind, task (17 bytes), count.
    v1_field[1 + hlc_len + 1 + 17 + 1] = 40;
    let record = record_42().encode_v2(None);
    let dir = "the-deterministic-form";
    let strict = "strict-reading-one-encoding-per-value";
    vec![
        refuse(
            "empty-op",
            "31-the-version-byte",
            "An op of no bytes is `Malformed`.",
            &[],
        ),
        refuse(
            "version-0x03",
            "31-the-version-byte",
            "A first byte other than `0x01` or `0x02` (here `0x03`, then a `0x02` body).",
            &[&[0x03][..], &milk_v2[1..]].concat(),
        ),
        refuse(
            "spec-crit-unknown-field",
            "crit",
            "The worked example: an update with no fields and `crit` [40]; task key 40 is above the reader's highest (17).",
            &with_part(
                &update_task(vec![]).encode_v2(None),
                6,
                Some(c_array(&[c_uint(40)])),
            ),
        ),
        refuse(
            "crit-unknown-record-kind",
            "crit",
            "Kind 42 with `crit` [1042]: the reader doesn't know record kind 42, so it refuses the op instead of keeping it.",
            &with_part(&record, 6, Some(c_array(&[c_uint(1042)]))),
        ),
        refuse(
            "crit-field-of-an-unknown-kind",
            "crit",
            "Kind 42 with `crit` [0]: a reader that doesn't know the op's kind refuses it for any field key.",
            &with_part(&record, 6, Some(c_array(&[c_uint(0)]))),
        ),
        refuse(
            "map-keys-out-of-order",
            dir,
            "The op map with key 1 before key 0.",
            &join(&swapped),
        ),
        refuse(
            "duplicate-map-key",
            dir,
            "The op map with key 2 twice (same value): keys must be unique.",
            &join(&[
                parts[0].clone(),
                parts[1].clone(),
                parts[2].clone(),
                parts[2].clone(),
                parts[3].clone(),
            ]),
        ),
        refuse(
            "integer-not-in-shortest-form",
            dir,
            "The kind, 3, written as `18 03` instead of `03`.",
            &with_part(&milk_v2, 1, Some(vec![0x18, 0x03])),
        ),
        refuse(
            "indefinite-length-array",
            dir,
            "The fields array of indefinite length (`9f … ff`).",
            &with_part(&milk_v2, 4, Some(indefinite)),
        ),
        refuse(
            "float",
            dir,
            "A title written as the half float 1.0 (`f9 3c00`).",
            &title(vec![0xf9, 0x3c, 0x00]),
        ),
        refuse(
            "tag",
            dir,
            "A title inside tag 32 (`d8 20`).",
            &title([vec![0xd8, 0x20], c_text("Milk")].concat()),
        ),
        refuse(
            "text-not-utf8",
            dir,
            "A title of the bytes `4d ff`, which aren't UTF-8.",
            &title(vec![0x62, 0x4d, 0xff]),
        ),
        refuse(
            "nesting-too-deep",
            dir,
            "As `deepest-nesting-accepted`, one array deeper: the innermost item sits inside 33.",
            &with_entries(&milk_v2, &[c_entry(c_uint(40), None, nested(31))]),
        ),
        refuse(
            "bytes-after-the-map",
            dir,
            "A valid op followed by one more byte (`00`).",
            &[milk_v2.clone(), vec![0x00]].concat(),
        ),
        refuse(
            "empty-bytes-as-h-empty",
            "value-shapes",
            "An empty `Layout` (list key 8) written as `h''` (`40`) instead of `[]` (`80`).",
            &with_entries(&list_v2, &[c_entry(c_uint(8), None, vec![0x40])]),
        ),
        refuse(
            "bool-as-integer",
            strict,
            "`Flagged` (15) written as `1` instead of `true`.",
            &task_entry(15, c_uint(1)),
        ),
        refuse(
            "bare-choice-as-array",
            strict,
            "`State` `Open` written as `[0]` instead of `0`.",
            &task_entry(3, c_array(&[c_uint(0)])),
        ),
        refuse(
            "u8-holding-256",
            strict,
            "`DeviceOps` (list key 24) with version 256, which doesn't fit its `u8`.",
            &with_entries(
                &list_v2,
                &[c_entry(
                    c_uint(24),
                    Some(c_bytes(device().0.as_bytes())),
                    c_uint(256),
                )],
            ),
        ),
        refuse(
            "sort-key-not-a-fractional-index",
            strict,
            "`SortKey` (2) `\"V0\"`: a key may not end in `0`.",
            &task_entry(2, c_text("V0")),
        ),
        decode(
            "unknown-time-zone-kept",
            strict,
            "`PlannedFor` (4) zoned to `\"Mars/Olympus\"`, a zone the reader's tz database doesn't have: the op is read and the field kept as an unknown field, written back byte for byte (2.8.5).",
            &task_entry(
                4,
                c_array(&[
                    c_uint(2),
                    c_text("2026-11-28T08:00:00"),
                    c_text("Mars/Olympus"),
                ]),
            ),
        ),
        refuse(
            "time-fraction-not-as-written",
            strict,
            "`PlannedFor` floating at `\"2026-11-28T08:00:00.5\"`: the core writes half a second as `.500`, so this spelling isn't read.",
            &task_entry(4, c_array(&[c_uint(1), c_text("2026-11-28T08:00:00.5")])),
        ),
        decode(
            "date-year-past-9999",
            strict,
            "`PlannedFor` (4) on `\"+10000-01-01\"`: a year past 9999 has its sign and is read.",
            &task_entry(4, c_array(&[c_uint(0), c_text("+10000-01-01")])),
        ),
        decode(
            "date-year-before-0",
            strict,
            "`PlannedFor` (4) on `\"-0001-01-01\"`: a year before 0 has its sign and at least four digits.",
            &task_entry(4, c_array(&[c_uint(0), c_text("-0001-01-01")])),
        ),
        refuse(
            "date-year-past-9999-without-sign",
            strict,
            "`PlannedFor` (4) on `\"10000-01-01\"`: a year past 9999 needs its sign.",
            &task_entry(4, c_array(&[c_uint(0), c_text("10000-01-01")])),
        ),
        refuse(
            "date-sign-on-a-four-digit-year",
            strict,
            "`PlannedFor` (4) on `\"+2026-11-28\"`: a year from 0 to 9999 is written without a sign.",
            &task_entry(4, c_array(&[c_uint(0), c_text("+2026-11-28")])),
        ),
        refuse(
            "date-past-the-calendar",
            strict,
            "`PlannedFor` (4) on `\"+262143-01-01\"`: the last date is `+262142-12-31`.",
            &task_entry(4, c_array(&[c_uint(0), c_text("+262143-01-01")])),
        ),
        decode(
            "time-leap-second",
            strict,
            "`PlannedFor` (4) floating at `\"2026-12-31T23:59:60\"`: second 60, a leap second, is read and written back.",
            &task_entry(4, c_array(&[c_uint(1), c_text("2026-12-31T23:59:60")])),
        ),
        decode(
            "time-zone-wrong-case-kept",
            strict,
            "`PlannedFor` (4) zoned to `\"europe/berlin\"`: names match exactly, so this isn't `Europe/Berlin`. The field is kept as an unknown field (2.8.5).",
            &task_entry(
                4,
                c_array(&[
                    c_uint(2),
                    c_text("2026-11-28T08:00:00"),
                    c_text("europe/berlin"),
                ]),
            ),
        ),
        decode(
            "time-zone-offset-kept",
            strict,
            "`PlannedFor` (4) zoned to `\"+05:00\"`: an offset isn't a zone name, so the field is kept as an unknown field (2.8.5).",
            &task_entry(
                4,
                c_array(&[c_uint(2), c_text("2026-11-28T08:00:00"), c_text("+05:00")]),
            ),
        ),
        decode(
            "time-zone-link-wrong-case-kept",
            strict,
            "`PlannedFor` (4) zoned to `\"US/EASTERN\"`: the link `US/Eastern` in the wrong case. Names match exactly, links too, so the field is kept as an unknown field (2.8.5), though a host such as `Intl` takes it.",
            &task_entry(
                4,
                c_array(&[
                    c_uint(2),
                    c_text("2026-11-28T08:00:00"),
                    c_text("US/EASTERN"),
                ]),
            ),
        ),
        decode(
            "time-zone-backzone-kept",
            strict,
            "`PlannedFor` (4) zoned to `\"Asia/Hanoi\"`, a zone only in the tz database's `backzone` file, which the reference leaves out: kept as an unknown field (2.8.5).",
            &task_entry(
                4,
                c_array(&[
                    c_uint(2),
                    c_text("2026-11-28T08:00:00"),
                    c_text("Asia/Hanoi"),
                ]),
            ),
        ),
        decode(
            "time-zone-link-as-written",
            strict,
            "`PlannedFor` (4) zoned to `\"Asia/Calcutta\"`, a link in the tz database's `backward` file: read, and written back as that name, not `Asia/Kolkata` (2.8.5).",
            &task_entry(
                4,
                c_array(&[
                    c_uint(2),
                    c_text("2026-11-28T08:00:00"),
                    c_text("Asia/Calcutta"),
                ]),
            ),
        ),
        refuse(
            "task-id-of-15-bytes",
            strict,
            "The task id (key 2) of 15 bytes.",
            &with_part(&milk_v2, 2, Some(c_bytes(&[3; 15]))),
        ),
        refuse(
            "known-field-with-an-id",
            "entries",
            "`Title` (0), a field a task has once, written as a 3-item entry `[0, \"a\", \"Milk\"]`.",
            &with_entries(
                &milk_v2,
                &[c_entry(c_uint(0), Some(c_text("a")), c_text("Milk"))],
            ),
        ),
        refuse(
            "entry-of-one-item",
            "entries",
            "An entry `[40]`: even a field the reader keeps needs 2 or 3 items.",
            &with_entries(&milk_v2, &[c_array(&[c_uint(40)])]),
        ),
        refuse(
            "entry-of-four-items",
            "entries",
            "An entry `[40, 1, 2, 3]`.",
            &with_entries(
                &milk_v2,
                &[c_array(&[c_uint(40), c_uint(1), c_uint(2), c_uint(3)])],
            ),
        ),
        refuse(
            "field-key-above-u32",
            "entries",
            "An entry whose key is 2³² (`1b 0000000100000000`): it doesn't fit 32 bits.",
            &with_entries(&milk_v2, &[c_entry(c_uint(1 << 32), None, vec![C_TRUE])]),
        ),
        refuse(
            "field-key-negative",
            "entries",
            "An entry whose key is -1 (`20`): not an unsigned integer.",
            &with_entries(&milk_v2, &[c_entry(vec![0x20], None, vec![C_TRUE])]),
        ),
        refuse(
            "op-map-key-not-a-uint",
            "the-op-map",
            "The op map with a text key `\"x\"` after key 4: map keys must be unsigned integers.",
            &join(&[split(&milk_v2), vec![(c_text("x"), vec![C_TRUE])]].concat()),
        ),
        refuse(
            "kind-above-u32",
            "the-op-map",
            "Kind 2³², with an id: a kind is at most 2³²−1.",
            &with_part(&milk_v2, 1, Some(c_uint(1 << 32))),
        ),
        refuse(
            "record-kind-without-id",
            "the-op-map",
            "Kind 42 with no key 2: kinds 2 and up must have an id.",
            &with_part(&record, 2, None),
        ),
        refuse(
            "list-op-with-id",
            "the-op-map",
            "Kind 1 (`UpdateList`) with key 2.",
            &with_part(&list_v2, 2, Some(c_bytes(task(3).as_bytes()))),
        ),
        refuse(
            "update-with-parent",
            "the-op-map",
            "Kind 3 (`UpdateTask`) with key 3: only kind 2 has a parent.",
            &with_part(&milk_v2, 3, Some(c_bytes(task(4).as_bytes()))),
        ),
        refuse(
            "no-fields-key",
            "the-op-map",
            "An op with no key 4: it must be there, even if empty.",
            &with_part(&milk_v2, 4, None),
        ),
        refuse(
            "v1-unknown-kind",
            "35-encoding-0x01-postcard",
            "A `0x01` op whose kind variant is 7, which isn't one: postcard can't skip it.",
            &v1_kind,
        ),
        refuse(
            "v1-unknown-field",
            "35-encoding-0x01-postcard",
            "A `0x01` update whose field variant is 40: a reader refuses the whole op.",
            &v1_field,
        ),
        refuse(
            "v1-cut-short",
            "35-encoding-0x01-postcard",
            "A `0x01` op missing its last byte.",
            &v1[..v1.len() - 1],
        ),
    ]
}

// ---- Extension fields ----

/// A task op of extension writes (`None` deletes), on task `0303…`.
fn extension_op(create: bool, counter: u32, writes: &[(String, Option<Vec<u8>>)]) -> Vec<u8> {
    let fields = writes
        .iter()
        .map(|(name, value)| TaskField::Extension {
            name: name.clone(),
            value: value.clone(),
        })
        .collect();
    let kind = if create {
        OpKind::CreateTask {
            task: task(3),
            parent: None,
            fields,
        }
    } else {
        OpKind::UpdateTask {
            task: task(3),
            fields,
        }
    };
    Op {
        hlc: hlc(1000, counter),
        list: list(),
        kind,
    }
    .encode_v2(None)
}

fn arrival(name: &str, description: &str, before: &[Vec<u8>], op: &[u8]) -> Vector {
    let permitted = permitted(before, op).expect("ops the core reads");
    Vector::new(
        name,
        "extension-arrival",
        &at("extension-fields"),
        description,
        json!({
            "before": before.iter().map(|b| hex(b)).collect::<Vec<_>>(),
            "op": hex(op),
        }),
        json!({ "permitted": permitted }),
    )
}

/// Whether `op`'s extension writes fit on top of `before` (applied in
/// order), as the log judges an op when it arrives.
fn permitted(before: &[Vec<u8>], op: &[u8]) -> Result<bool, String> {
    let mut r = Replica::new();
    for b in before {
        r.apply(&Op::decode(list(), b).map_err(|e| format!("before: {e}"))?);
    }
    let op = Op::decode(list(), op).map_err(|e| format!("op: {e}"))?;
    let (now, writes) = match &op.kind {
        OpKind::CreateTask { task, fields, .. } | OpKind::UpdateTask { task, fields } => (
            r.task_extensions(op.list, *task),
            fields
                .iter()
                .filter_map(|f| match f {
                    TaskField::Extension { name, value } => Some((name.clone(), value.clone())),
                    _ => None,
                })
                .collect::<Vec<_>>(),
        ),
        OpKind::CreateList { fields } | OpKind::UpdateList { fields } => (
            r.list_extensions(op.list),
            fields
                .iter()
                .filter_map(|f| match f {
                    ListField::Extension { name, value } => Some((name.clone(), value.clone())),
                    _ => None,
                })
                .collect(),
        ),
        OpKind::CreateDocument { document, fields }
        | OpKind::UpdateDocument { document, fields } => (
            r.document_extensions(op.list, *document),
            fields
                .iter()
                .filter_map(|f| match f {
                    DocumentField::Extension { name, value } => Some((name.clone(), value.clone())),
                    _ => None,
                })
                .collect(),
        ),
        OpKind::Record { .. } => return Ok(true),
    };
    Ok(writes.is_empty() || extensions_fit(&now, &writes))
}

fn ext(n: usize) -> String {
    format!("example.app/f{n:02}")
}

fn extension_vectors() -> Vec<Vector> {
    let names = [
        "example.app/energy",
        "a/b",
        "a_b-c.d/0_9",
        "Example.app/energy",
        "example.app",
        "a/b/c",
        "/energy",
        "example.app/",
        "exa mple/x",
        "é/x",
    ];
    let long_ok = format!("{}/{}", "d".repeat(63), "f".repeat(64));
    let long_bad = format!("{long_ok}f");
    let names: Vec<String> = names
        .iter()
        .map(|s| (*s).to_owned())
        .chain([long_ok, long_bad])
        .collect();
    let valid: Vec<bool> = names.iter().map(|n| extension_name(n)).collect();
    let set = |n: &str, v: Vec<u8>| (n.to_owned(), Some(v));
    let create = extension_op(true, 1, &[]);
    let full: Vec<_> = (0..32).map(|i| set(&ext(i), c_uint(i as u64))).collect();
    let created_full = extension_op(true, 1, &full);
    let big = |len: usize| c_bytes(&vec![0x2a; len]);
    let heavy: Vec<_> = (0..4).map(|i| set(&ext(i), big(4000))).collect();
    let held: usize = heavy
        .iter()
        .map(|(n, v)| n.len() + v.as_ref().map_or(0, Vec::len))
        .sum();
    let created_heavy = extension_op(true, 1, &heavy);
    vec![
        Vector::new(
            "extension-names",
            "extension-names",
            &at("extension-fields"),
            "Names: `domain/field`, one `/`, each side of `a`–`z`, `0`–`9`, `.`, `-`, `_`, at most 128 bytes (the last two: 128 and 129 bytes).",
            json!({ "names": names }),
            json!({ "valid": valid }),
        ),
        arrival(
            "value-of-4096-bytes-passes",
            "A value of exactly 4096 bytes of CBOR (a byte string of 4093) on a new task: within the limit.",
            std::slice::from_ref(&create),
            &extension_op(false, 2, &[set("example.app/blob", big(4093))]),
        ),
        arrival(
            "value-of-4097-bytes-refused",
            "A value of 4097 bytes of CBOR: the op is refused whole, though it holds nothing else.",
            std::slice::from_ref(&create),
            &extension_op(false, 2, &[set("example.app/blob", big(4094))]),
        ),
        arrival(
            "a-33rd-name-refused",
            "A task with 32 live names gets a 33rd.",
            std::slice::from_ref(&created_full),
            &extension_op(false, 2, &[set(&ext(32), c_uint(32))]),
        ),
        arrival(
            "swapping-a-name-at-32-passes",
            "A task with 32 live names: one op deletes one and adds another, so it still has 32.",
            std::slice::from_ref(&created_full),
            &extension_op(false, 2, &[(ext(0), None), set(&ext(32), c_uint(32))]),
        ),
        arrival(
            "over-16384-bytes-refused",
            &format!(
                "A task whose names and values hold {held} bytes gets one more name of {} bytes with a value of {}: {} in all.",
                ext(4).len(),
                big(302).len(),
                held + ext(4).len() + big(302).len()
            ),
            std::slice::from_ref(&created_heavy),
            &extension_op(false, 2, &[set(&ext(4), big(302))]),
        ),
        arrival(
            "bad-name-refused",
            "A write that sets a value under a bad name (`Example.app/x`).",
            std::slice::from_ref(&create),
            &extension_op(false, 2, &[set("Example.app/x", c_uint(1))]),
        ),
        arrival(
            "null-under-a-bad-name-passes",
            "A `null` under a bad name is ignored, not refused.",
            std::slice::from_ref(&create),
            &extension_op(false, 2, &[("Example.app/x".to_owned(), None)]),
        ),
        arrival(
            "v1-value-not-one-cbor-item-passes",
            "A `0x01` op whose extension values aren't one CBOR item in the deterministic form: `ff` (a break, no item) and `18 01` (1 in a longer form). The reference keeps the bytes as they came, and only their length counts.",
            &[create],
            &update_task(vec![
                TaskField::Extension {
                    name: "example.app/a".into(),
                    value: Some(vec![0xff]),
                },
                TaskField::Extension {
                    name: "example.app/b".into(),
                    value: Some(vec![0x18, 0x01]),
                },
            ])
            .encode(),
        ),
    ]
}

// ---- Checks, from the JSON alone ----

fn decoded(bytes: &[u8]) -> Result<(Op, Option<LogHead>), String> {
    let (op, head) =
        Op::decode_with_head(list(), bytes).map_err(|e| format!("the core refuses it: {e}"))?;
    if Op::decode(list(), bytes).as_ref() != Ok(&op) {
        return Err("decode and decode_with_head disagree".into());
    }
    Ok((op, head))
}

fn check_encode(v: &Vector) -> Result<(), String> {
    let v2 = bytes_at(&v.expect, "0x02")?;
    let (op, head) = decoded(&v2)?;
    if describe(&op, head) != v.input["op"] {
        return Err(format!("0x02 reads as {}", describe(&op, head)));
    }
    if op.encode_v2(head) != v2 {
        return Err("the op isn't written as these 0x02 bytes".into());
    }
    match &v.expect["0x01"] {
        Value::Null if op.fits_v1() => Err("0x01 can carry this op".into()),
        Value::Null => Ok(()),
        _ => {
            let v1 = bytes_at(&v.expect, "0x01")?;
            if decoded(&v1)? != (op.clone(), head) {
                return Err("0x01 reads as another op".into());
            }
            if !op.fits_v1() || op.encode_with_head(head) != v1 {
                return Err("the op isn't written as these 0x01 bytes".into());
            }
            Ok(())
        }
    }
}

fn check_decode(v: &Vector) -> Result<(), String> {
    let bytes = bytes_at(&v.input, "bytes")?;
    let (op, head) = decoded(&bytes)?;
    if describe(&op, head) != v.expect["op"] {
        return Err(format!("reads as {}", describe(&op, head)));
    }
    if hex(&op.encode_as(bytes[0], head)) != str_at(&v.expect, "written")? {
        return Err("written again as other bytes".into());
    }
    Ok(())
}

fn check_refuse(v: &Vector) -> Result<(), String> {
    let bytes = bytes_at(&v.input, "bytes")?;
    for got in [
        Op::decode_with_head(list(), &bytes).map(|_| ()),
        Op::decode(list(), &bytes).map(|_| ()),
    ] {
        match got {
            Ok(()) => return Err("the core reads it".into()),
            Err(e) if error_json(&e) != v.expect => return Err(format!("refused as {e}")),
            Err(_) => {}
        }
    }
    Ok(())
}

fn check_names(v: &Vector) -> Result<(), String> {
    let names = v.input["names"]
        .as_array()
        .ok_or("`names` isn't an array")?;
    let valid = v.expect["valid"]
        .as_array()
        .ok_or("`valid` isn't an array")?;
    if names.len() != valid.len() {
        return Err("`names` and `valid` differ in length".into());
    }
    for (n, ok) in names.iter().zip(valid) {
        let n = n.as_str().ok_or("a name isn't a string")?;
        if Some(extension_name(n)) != ok.as_bool() {
            return Err(format!("{n:?}: the core says {}", extension_name(n)));
        }
    }
    Ok(())
}

fn check_arrival(v: &Vector) -> Result<(), String> {
    let before = v.input["before"]
        .as_array()
        .ok_or("`before` isn't an array")?
        .iter()
        .map(|b| {
            b.as_str()
                .and_then(crate::unhex)
                .ok_or("a `before` op isn't hex")
        })
        .collect::<Result<Vec<_>, _>>()?;
    let op = bytes_at(&v.input, "op")?;
    let got = permitted(&before, &op)?;
    if Some(got) != v.expect["permitted"].as_bool() {
        return Err(format!("the core says permitted: {got}"));
    }
    Ok(())
}
