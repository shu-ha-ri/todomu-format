//! Vectors for [IDs, clocks and merging](../../../docs/spec/2-merge.md).
//!
//! Kinds (fields of `input` → `expect`):
//!
//! * `hlc-order`: `clocks` → `sorted`, the same clocks in clock order.
//! * `hlc-send`: `last` (the device's stored clock, its device is the
//!   device's own), `physical_ms` → `hlc`, the clock issued for a new op.
//! * `hlc-receive`: `last`, `remote`, `physical_ms` → `observed` (whether
//!   `last` may move), `last` afterwards, and `next`, the clock the device
//!   then issues at `physical_ms`.
//! * `hlc-cap`: `hour` (the relay's receive stamp), `hlc` → `hlc` as the
//!   reader uses it.
//! * `merge`: `list`, `ops` (op bytes in log order), optionally `hours`
//!   (each op's receive hour: cap first) and `log_order` → `tasks` (the
//!   shown tasks of `list` by id, each with the fields the vector pins),
//!   optionally `list`, `personal` and `ignored_links`. Unless `log_order`
//!   is true, every order of the ops and every repeat gives `expect`.
//! * `sort-key-between`: `lower`, `upper` (key or null) → `key`, or
//!   `error`. `sort-key-jittered`: also `entropy` → `key`.
//!   `sort-key-valid`: `keys` → `valid`, one bool per key.
//! * `recurrence-complete`: `recurrence`, `planned_for`, `occurrence`,
//!   `now`, `tz`, optionally `subtask` (`planned_for`, `done`) →
//!   `finish: true`, or the task's new `planned_for` and `occurrence` and
//!   the sub-task's `reset` and `planned_for`.
//! * `when-resolve`: `when`, `tz` (the device's zone) → `utc` (RFC 3339)
//!   and `local_date`.
//!
//! A clock is `{wall_ms, counter, device}`, the device as hex. Recurrence
//! rules, `When`s and dates are in serde's JSON form of the core's types
//! (`{"Weekly": {"interval": 1, "weekdays": ["Mon"]}}`, `{"Date":
//! "2026-11-02"}`, `{"Zoned": {"at": "2026-03-29T02:30:00", "tz":
//! "Europe/Berlin"}}`).

use crate::env::{NOW_MS, identity};
use crate::{FORMAT, File, Vector, bytes_at, check_each, hex, str_at};
use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use todomu_hlc::{DEFAULT_MAX_DRIFT_MS, HlcClock};
use todomu_model::{
    Comment, CommentAuthor, DeviceId, FractionalIndex, Hlc, ListId, OrderingError, Snapshot, Task,
    TaskId, TaskState, UserId, When, plan_completion,
};
use todomu_model::{CompletionPlan, Tz};
use todomu_recurrence::{
    MonthDay, OnMissed, Recurrence, RecurrenceAnchor, RecurrenceEnd, RecurrenceRule,
};
use todomu_sync::{ListField, Op, OpKind, Received, Replica, TaskField, latest_ms};
use uuid::Uuid;

const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 24 * HOUR_MS;

/// This section's vector file, as the core generates it.
pub fn generate() -> File {
    let mut vectors = Vec::new();
    vectors.extend(hlc_vectors());
    vectors.extend(merge_vectors());
    vectors.extend(parent_vectors());
    vectors.extend(sort_key_vectors());
    vectors.extend(recurrence_vectors());
    vectors.extend(when_vectors());
    File {
        format: FORMAT,
        section: "2-merge.md".to_owned(),
        title: "IDs, clocks and merging".to_owned(),
        vectors,
    }
}

/// Checks every vector of `file` against the core, from the JSON alone:
/// one line per failure, naming its vector.
pub fn check(file: &File) -> Vec<String> {
    check_each(file, |v| {
        let r = match v.kind.as_str() {
            "hlc-order" => check_hlc_order(v),
            "hlc-send" => check_hlc_send(v),
            "hlc-receive" => check_hlc_receive(v),
            "hlc-cap" => check_hlc_cap(v),
            "merge" => check_merge(v),
            "sort-key-between" => check_between(v),
            "sort-key-jittered" => check_jittered(v),
            "sort-key-valid" => check_valid(v),
            "recurrence-complete" => check_complete(v),
            "when-resolve" => check_when(v),
            _ => return None,
        };
        Some(r)
    })
}

// ---- Shared JSON forms ----

fn device(person: u8, n: u8) -> DeviceId {
    let mut id = [0u8; 16];
    id[0] = person;
    id[1] = n;
    DeviceId::from_random_bytes(id)
}

fn hlc(wall_ms: u64, counter: u32, device: DeviceId) -> Hlc {
    Hlc {
        wall_ms,
        counter,
        device,
    }
}

fn hlc_json(h: &Hlc) -> Value {
    json!({
        "wall_ms": h.wall_ms,
        "counter": h.counter,
        "device": hex(h.device.0.as_bytes()),
    })
}

fn hlc_at(v: &Value, key: &str) -> Result<Hlc, String> {
    let h = v.get(key).ok_or_else(|| format!("no `{key}`"))?;
    let wall_ms = h
        .get("wall_ms")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("`{key}.wall_ms` isn't a number"))?;
    let counter = h
        .get("counter")
        .and_then(Value::as_u64)
        .and_then(|c| u32::try_from(c).ok())
        .ok_or_else(|| format!("`{key}.counter` isn't a u32"))?;
    let device: [u8; 16] = bytes_at(h, "device")?
        .try_into()
        .map_err(|_| format!("`{key}.device` isn't 16 bytes"))?;
    Ok(hlc(wall_ms, counter, DeviceId(Uuid::from_bytes(device))))
}

fn u64_at(v: &Value, key: &str) -> Result<u64, String> {
    v.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("`{key}` isn't a number"))
}

fn serde_at<T: DeserializeOwned>(v: &Value, key: &str) -> Result<T, String> {
    serde_json::from_value(v.get(key).cloned().unwrap_or(Value::Null))
        .map_err(|e| format!("`{key}`: {e}"))
}

fn to_json<T: Serialize>(t: &T) -> Value {
    serde_json::to_value(t).expect("the core's types serialize")
}

fn id_hex(id: &Uuid) -> String {
    hex(id.as_bytes())
}

/// `got` against `want`, as a failure naming both.
fn same(what: &str, got: &Value, want: &Value) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(format!("{what}: got {got}, want {want}"))
    }
}

// ---- 2.2 The clock ----

fn hlc_vectors() -> Vec<Vector> {
    let (a, b) = (device(1, 0), device(2, 0));
    let mut out = Vec::new();

    let sorted = [
        hlc(1000, 0, a),
        hlc(1000, 0, b),
        hlc(1000, 1, a),
        hlc(1001, 0, a),
    ];
    let shuffled = [sorted[3], sorted[1], sorted[2], sorted[0]];
    out.push(Vector::new(
        "hlc-order-wall-counter-device",
        "hlc-order",
        "2-merge.md#221-parts-and-order",
        "Clocks sort by wall time, then counter, then device id as bytes: the spec's example, given shuffled.",
        json!({ "clocks": shuffled.iter().map(hlc_json).collect::<Vec<_>>() }),
        json!({ "sorted": sorted.iter().map(hlc_json).collect::<Vec<_>>() }),
    ));

    let send = |name: &str, description: &str, last: Hlc, physical_ms: u64| {
        let next = HlcClock::resume(last).now(physical_ms);
        Vector::new(
            name,
            "hlc-send",
            "2-merge.md#222-issuing-a-clock-send",
            description,
            json!({ "last": hlc_json(&last), "physical_ms": physical_ms }),
            json!({ "hlc": hlc_json(&next) }),
        )
    };
    out.push(send(
        "hlc-send-new-device",
        "A new device starts from (0, 0, own id); its first clock is its physical time with counter 0.",
        Hlc::zero(a),
        NOW_MS,
    ));
    out.push(send(
        "hlc-send-physical-clock-behind",
        "When the physical clock is behind `last` (it went back, or `last` came from another device), the wall time stays and the counter goes up.",
        hlc(NOW_MS + 5_000, 3, a),
        NOW_MS,
    ));
    out.push(send(
        "hlc-send-counter-overflow",
        "A counter that would pass u32::MAX takes the next millisecond with counter 0.",
        hlc(NOW_MS, u32::MAX, a),
        NOW_MS,
    ));

    let receive = |name: &str, description: &str, last: Hlc, remote: Hlc, physical_ms: u64| {
        let mut clock = HlcClock::resume(last);
        let observed = clock.observe(remote, physical_ms).is_ok();
        let after = clock.last();
        let next = clock.now(physical_ms);
        Vector::new(
            name,
            "hlc-receive",
            "2-merge.md#223-observing-a-clock-receive",
            description,
            json!({
                "last": hlc_json(&last),
                "remote": hlc_json(&remote),
                "physical_ms": physical_ms,
            }),
            json!({
                "observed": observed,
                "last": hlc_json(&after),
                "next": hlc_json(&next),
            }),
        )
    };
    out.push(receive(
        "hlc-receive-pulls-forward",
        "A remote clock ahead of `last` (within 24 h) becomes `last`, with the device's own id; the next clock issued sorts after the remote one.",
        hlc(NOW_MS, 2, a),
        hlc(NOW_MS + 60_000, 7, b),
        NOW_MS,
    ));
    out.push(receive(
        "hlc-receive-exactly-24-h-ahead",
        "A remote clock exactly 24 h (86 400 000 ms) ahead of physical time is still observed.",
        hlc(NOW_MS, 0, a),
        hlc(NOW_MS + DEFAULT_MAX_DRIFT_MS, 0, b),
        NOW_MS,
    ));
    out.push(receive(
        "hlc-receive-more-than-24-h-ahead",
        "A remote clock 1 ms more than 24 h ahead is not observed: `last` stays, so the next clock comes from `last` and physical time.",
        hlc(NOW_MS, 4, a),
        hlc(NOW_MS + DEFAULT_MAX_DRIFT_MS + 1, 0, b),
        NOW_MS,
    ));
    out.push(receive(
        "hlc-receive-device-plays-no-part",
        "A remote clock with the same wall time and counter as `last` changes nothing, whatever its device id.",
        hlc(NOW_MS, 9, a),
        hlc(NOW_MS, 9, b),
        NOW_MS,
    ));

    // The spec's example: a month ahead, received in hour 491 000.
    let hour = 491_000;
    let far = hlc(1_770_192_000_000, 3, b);
    let mut capped = far;
    capped.wall_ms = capped.wall_ms.min(latest_ms(hour));
    out.push(Vector::new(
        "hlc-cap-spec-example",
        "hlc-cap",
        "2-merge.md#224-the-receive-cap-field-pinning",
        "An op received in hour 491 000 (2026-01-05 08:00 UTC) can claim at most 09:10 UTC: only `wall_ms` is capped, counter and device stay.",
        json!({ "hour": hour, "hlc": hlc_json(&far) }),
        json!({ "hlc": hlc_json(&capped) }),
    ));
    out
}

fn check_hlc_order(v: &Vector) -> Result<(), String> {
    let clocks = v
        .input
        .get("clocks")
        .and_then(Value::as_array)
        .ok_or("`clocks` isn't a list")?;
    let mut parsed = clocks
        .iter()
        .map(|c| hlc_at(&json!({ "c": c }), "c"))
        .collect::<Result<Vec<_>, _>>()?;
    parsed.sort();
    let got: Vec<Value> = parsed.iter().map(hlc_json).collect();
    same("sorted", &json!(got), &v.expect["sorted"])
}

fn check_hlc_send(v: &Vector) -> Result<(), String> {
    let last = hlc_at(&v.input, "last")?;
    let next = HlcClock::resume(last).now(u64_at(&v.input, "physical_ms")?);
    same("hlc", &hlc_json(&next), &v.expect["hlc"])
}

fn check_hlc_receive(v: &Vector) -> Result<(), String> {
    let physical = u64_at(&v.input, "physical_ms")?;
    let mut clock = HlcClock::resume(hlc_at(&v.input, "last")?);
    let observed = clock.observe(hlc_at(&v.input, "remote")?, physical).is_ok();
    same("observed", &json!(observed), &v.expect["observed"])?;
    same("last", &hlc_json(&clock.last()), &v.expect["last"])?;
    same("next", &hlc_json(&clock.now(physical)), &v.expect["next"])
}

fn check_hlc_cap(v: &Vector) -> Result<(), String> {
    let hour = u32::try_from(u64_at(&v.input, "hour")?).map_err(|_| "`hour` isn't a u32")?;
    let mut h = hlc_at(&v.input, "hlc")?;
    h.wall_ms = h.wall_ms.min(latest_ms(hour));
    same("hlc", &hlc_json(&h), &v.expect["hlc"])
}

// ---- 2.3–2.5 Merging ----

/// What a `merge` vector's `expect` pins.
#[derive(Default)]
struct Shape {
    task_fields: Vec<String>,
    list_fields: Vec<String>,
    personal_fields: Vec<String>,
    ignored_links: bool,
}

impl Shape {
    fn tasks(fields: &[&str]) -> Self {
        Self {
            task_fields: fields.iter().map(|f| (*f).to_owned()).collect(),
            ..Self::default()
        }
    }

    fn list(mut self, fields: &[&str]) -> Self {
        self.list_fields = fields.iter().map(|f| (*f).to_owned()).collect();
        self
    }

    fn personal(mut self, fields: &[&str]) -> Self {
        self.personal_fields = fields.iter().map(|f| (*f).to_owned()).collect();
        self
    }

    fn ignored_links(mut self) -> Self {
        self.ignored_links = true;
        self
    }

    /// The shape of an `expect` as written.
    fn of(expect: &Value) -> Self {
        let keys = |v: Option<&Value>| -> Vec<String> {
            v.and_then(Value::as_object)
                .map(|o| o.keys().cloned().collect())
                .unwrap_or_default()
        };
        let mut task_fields: Vec<String> = Vec::new();
        for t in expect["tasks"].as_array().into_iter().flatten() {
            for k in keys(Some(t)) {
                if k != "id" && !task_fields.contains(&k) {
                    task_fields.push(k);
                }
            }
        }
        Self {
            task_fields,
            list_fields: keys(expect.get("list")),
            personal_fields: keys(expect.get("personal")),
            ignored_links: expect.get("ignored_links").is_some(),
        }
    }
}

fn state_json(s: &TaskState) -> Value {
    match s {
        TaskState::Open => json!("open"),
        TaskState::Done { at } => json!({ "done": hlc_json(at) }),
        TaskState::LetGo { at } => json!({ "let_go": hlc_json(at) }),
    }
}

fn task_field(t: &Task, field: &str) -> Value {
    let id = |t: Option<TaskId>| json!(t.map(|t| id_hex(&t.0)));
    match field {
        "title" => json!(t.title),
        "notes" => json!(t.notes),
        "sort_key" => json!(t.sort_key.as_str()),
        "state" => state_json(&t.state),
        "parent" => id(t.parent),
        "via" => id(t.via),
        "flagged" => json!(t.flagged),
        "planned_for" => to_json(&t.planned_for),
        "recurrence" => to_json(&t.recurrence),
        "occurrence" => to_json(&t.occurrence),
        "created_at" => hlc_json(&t.created_at),
        "last_touched" => hlc_json(&t.last_touched),
        "tags" => json!(t.tags.iter().map(|g| &g.name).collect::<Vec<_>>()),
        "comments" => json!(
            t.comments
                .iter()
                .map(|c| json!({
                    "id": id_hex(&c.id.0),
                    "text": c.text,
                    "written": hlc_json(&c.written),
                    "edited": c.edited.as_ref().map(hlc_json),
                }))
                .collect::<Vec<_>>()
        ),
        other => json!(format!("unknown field `{other}`")),
    }
}

fn list_field(replica: &Replica, snapshot: &Snapshot, list: ListId, field: &str) -> Value {
    let shown = snapshot.list(list);
    match field {
        "shown" => json!(shown.is_some()),
        "name" => json!(shown.map(|l| &l.name)),
        "icon" => json!(shown.map(|l| &l.appearance.icon)),
        "color" => json!(shown.and_then(|l| l.appearance.color.as_ref())),
        "archived" => json!(shown.map(|l| l.archived)),
        "kind" => json!(replica.list_kind(list)),
        "ops_versions" => Value::Object(
            replica
                .ops_versions(list)
                .iter()
                .map(|(u, v)| (hex(u.as_bytes()), json!(v)))
                .collect(),
        ),
        other => json!(format!("unknown field `{other}`")),
    }
}

fn personal_field(replica: &Replica, field: &str) -> Value {
    let p = replica.personal();
    match field {
        "contact_links" => Value::Object(
            p.contact_links
                .iter()
                .map(|(s, l)| (hex(s), json!({ "name": l.name, "stopped": l.stopped })))
                .collect(),
        ),
        "declined" => Value::Object(
            p.declined
                .iter()
                .map(|(l, d)| (id_hex(&l.0), json!(d.invite)))
                .collect(),
        ),
        "device_ops" => Value::Object(
            p.device_ops
                .iter()
                .map(|(d, v)| (id_hex(&d.0), json!(v)))
                .collect(),
        ),
        other => json!(format!("unknown field `{other}`")),
    }
}

/// What a reader shows of `list` after merging, in `shape`.
fn render(replica: &Replica, list: ListId, shape: &Shape) -> Value {
    let snapshot = replica.snapshot();
    let mut tasks: Vec<&Task> = snapshot
        .tasks
        .iter()
        .filter(|t| t.list_id == list)
        .collect();
    tasks.sort_by_key(|t| t.id);
    let tasks: Vec<Value> = tasks
        .iter()
        .map(|t| {
            let mut o = Map::new();
            o.insert("id".to_owned(), json!(id_hex(&t.id.0)));
            for f in &shape.task_fields {
                o.insert(f.clone(), task_field(t, f));
            }
            Value::Object(o)
        })
        .collect();
    let mut out = Map::new();
    out.insert("tasks".to_owned(), Value::Array(tasks));
    if !shape.list_fields.is_empty() {
        let o: Map<String, Value> = shape
            .list_fields
            .iter()
            .map(|f| (f.clone(), list_field(replica, &snapshot, list, f)))
            .collect();
        out.insert("list".to_owned(), Value::Object(o));
    }
    if !shape.personal_fields.is_empty() {
        let o: Map<String, Value> = shape
            .personal_fields
            .iter()
            .map(|f| (f.clone(), personal_field(replica, f)))
            .collect();
        out.insert("personal".to_owned(), Value::Object(o));
    }
    if shape.ignored_links {
        let ids: Vec<String> = replica
            .ignored_links(list)
            .iter()
            .map(|t| id_hex(&t.0))
            .collect();
        out.insert("ignored_links".to_owned(), json!(ids));
    }
    Value::Object(out)
}

/// The orders a `merge` vector is checked in: as given, reversed, every
/// rotation, and twice over (duplicates); only as given for `log_order`.
fn orders(n: usize, log_order: bool) -> Vec<Vec<usize>> {
    let given: Vec<usize> = (0..n).collect();
    if log_order {
        return vec![given];
    }
    let mut out = vec![given.clone(), given.iter().rev().copied().collect()];
    for r in 1..n {
        out.push((0..n).map(|i| (i + r) % n).collect());
    }
    out.push(given.iter().chain(&given).copied().collect());
    out.push(given.iter().rev().chain(&given).copied().collect());
    out
}

/// Decodes `ops` in `list` and caps each by its receive hour, as a reader
/// does before judging or merging.
fn decode_ops(list: ListId, ops: &[Vec<u8>], hours: Option<&[u32]>) -> Result<Vec<Op>, String> {
    ops.iter()
        .enumerate()
        .map(|(i, bytes)| {
            let mut op = Op::decode(list, bytes).map_err(|e| format!("op {i}: {e}"))?;
            if let Some(hours) = hours {
                let hour = hours.get(i).ok_or("fewer `hours` than `ops`")?;
                op.hlc.wall_ms = op.hlc.wall_ms.min(latest_ms(*hour));
            }
            Ok(op)
        })
        .collect()
}

fn merged(ops: &[Op], order: &[usize]) -> Replica {
    let mut replica = Replica::new();
    for &i in order {
        replica.apply(&ops[i]);
    }
    replica
}

/// One list's ops as a vector is built: each with the hour the relay
/// received it.
struct Log {
    list: ListId,
    ops: Vec<(Op, u32)>,
    capped: bool,
}

impl Log {
    fn new(list: ListId) -> Self {
        Self {
            list,
            ops: Vec::new(),
            capped: false,
        }
    }

    fn op(&mut self, hlc: Hlc, kind: OpKind) -> &mut Self {
        let hour = Received::hour_of(hlc.wall_ms);
        self.received(hlc, kind, hour)
    }

    /// An op the relay stamped with `hour`.
    fn received(&mut self, hlc: Hlc, kind: OpKind, hour: u32) -> &mut Self {
        self.capped |= latest_ms(hour) < hlc.wall_ms;
        self.ops.push((
            Op {
                hlc,
                list: self.list,
                kind,
            },
            hour,
        ));
        self
    }

    fn create_list(&mut self, at: Hlc, fields: Vec<ListField>) -> &mut Self {
        self.op(at, OpKind::CreateList { fields })
    }

    fn update_list(&mut self, at: Hlc, fields: Vec<ListField>) -> &mut Self {
        self.op(at, OpKind::UpdateList { fields })
    }

    fn create(
        &mut self,
        at: Hlc,
        task: TaskId,
        parent: Option<TaskId>,
        fields: Vec<TaskField>,
    ) -> &mut Self {
        self.op(
            at,
            OpKind::CreateTask {
                task,
                parent,
                fields,
            },
        )
    }

    fn update(&mut self, at: Hlc, task: TaskId, fields: Vec<TaskField>) -> &mut Self {
        self.op(at, OpKind::UpdateTask { task, fields })
    }

    /// The `merge` vector: `expect` is what the core makes of the ops in
    /// the order given; unless `log_order`, every order must agree.
    fn vector(
        &self,
        name: &str,
        spec: &str,
        description: &str,
        shape: &Shape,
        log_order: bool,
    ) -> Vector {
        let bytes: Vec<Vec<u8>> = self.ops.iter().map(|(op, _)| op.encode_v2(None)).collect();
        let hours: Vec<u32> = self.ops.iter().map(|(_, h)| *h).collect();
        let ops = decode_ops(self.list, &bytes, self.capped.then_some(&hours[..]))
            .expect("the core decodes its own ops");
        let mut expect = None;
        for order in orders(ops.len(), log_order) {
            let got = render(&merged(&ops, &order), self.list, shape);
            match &expect {
                None => expect = Some(got),
                Some(e) => assert_eq!(e, &got, "{name}: order {order:?} differs"),
            }
        }
        let mut input = Map::new();
        input.insert("list".to_owned(), json!(id_hex(&self.list.0)));
        input.insert(
            "ops".to_owned(),
            json!(bytes.iter().map(|b| hex(b)).collect::<Vec<_>>()),
        );
        if self.capped {
            input.insert("hours".to_owned(), json!(hours));
        }
        if log_order {
            input.insert("log_order".to_owned(), json!(true));
        }
        Vector::new(
            name,
            "merge",
            spec,
            description,
            Value::Object(input),
            expect.expect("a vector has ops"),
        )
    }
}

fn check_merge(v: &Vector) -> Result<(), String> {
    let list: [u8; 16] = bytes_at(&v.input, "list")?
        .try_into()
        .map_err(|_| "`list` isn't 16 bytes")?;
    let list = ListId(Uuid::from_bytes(list));
    let ops: Vec<Vec<u8>> = v
        .input
        .get("ops")
        .and_then(Value::as_array)
        .ok_or("`ops` isn't a list")?
        .iter()
        .map(|o| bytes_at(&json!({ "op": o }), "op"))
        .collect::<Result<_, _>>()?;
    let hours: Option<Vec<u32>> = match v.input.get("hours") {
        None => None,
        Some(h) => Some(serde_json::from_value(h.clone()).map_err(|e| format!("`hours`: {e}"))?),
    };
    let log_order = v.input.get("log_order").and_then(Value::as_bool) == Some(true);
    let ops = decode_ops(list, &ops, hours.as_deref())?;
    let shape = Shape::of(&v.expect);
    for order in orders(ops.len(), log_order) {
        let got = render(&merged(&ops, &order), list, &shape);
        same(&format!("order {order:?}"), &got, &v.expect)?;
    }
    Ok(())
}

fn task_id(n: u8) -> TaskId {
    TaskId::from_random_bytes([n; 16])
}

fn list_id(n: u8) -> ListId {
    ListId::from_random_bytes([n; 16])
}

fn user(person: u8) -> UserId {
    identity(person).user_id()
}

fn key(k: &str) -> FractionalIndex {
    FractionalIndex::parse(k).expect("a valid key")
}

fn comment(person: u8, text: &str) -> Option<Comment> {
    Some(Comment {
        author: CommentAuthor::Member(user(person)),
        text: text.to_owned(),
    })
}

fn date(y: i32, m: u32, d: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(y, m, d).expect("a real date")
}

fn merge_vectors() -> Vec<Vector> {
    let (a, b) = (device(1, 0), device(2, 0));
    let at = |ms: u64, dev: DeviceId| hlc(NOW_MS + ms, 0, dev);
    let home = list_id(0xa1);
    let t1 = task_id(1);
    let t2 = task_id(2);
    let mut out = Vec::new();
    let new_log = || {
        let mut log = Log::new(home);
        log.create_list(at(0, a), vec![ListField::Name("Home".into())]);
        log
    };

    let mut log = new_log();
    log.create(
        at(1, a),
        t1,
        None,
        vec![TaskField::Title("Buy milk".into())],
    )
    .update(
        at(10, a),
        t1,
        vec![
            TaskField::Title("Buy oat milk".into()),
            TaskField::Notes(Some("the barista one".into())),
        ],
    )
    .update(
        at(20, b),
        t1,
        vec![TaskField::Title("Buy milk, 2 l".into())],
    )
    .update(at(30, a), t1, vec![TaskField::Flagged(true)])
    .update(at(30, b), t1, vec![TaskField::Flagged(false)]);
    out.push(log.vector(
        "merge-last-writer-wins-per-field",
        "2-merge.md#23-the-merge-rule",
        "Per field the larger clock wins: the newer title replaces the one written with the notes, and the notes stay. Two flags at the same wall time and counter go by device id.",
        &Shape::tasks(&["title", "notes", "flagged", "last_touched"]),
        false,
    ));

    let mut log = new_log();
    log.create(
        at(1, a),
        t1,
        None,
        vec![
            TaskField::Title("first".into()),
            TaskField::Title("second".into()),
        ],
    );
    out.push(log.vector(
        "merge-equal-clocks-in-one-op",
        "2-merge.md#225-equal-clocks",
        "Two writes to one field inside one op share its clock: the later field wins.",
        &Shape::tasks(&["title"]),
        false,
    ));

    // Device b runs 3 and 4 hours fast; the relay gets both edits in the
    // hour of NOW_MS, so the cap makes their clocks equal.
    let hour = Received::hour_of(NOW_MS);
    for (name, titles, description) in [
        (
            "merge-equal-clocks-after-cap-go-by-log-order",
            ["first", "second"],
            "Two ops of one device with counter 0, made 3 and 4 hours ahead and received in one hour: capped, their clocks are equal, and the one later in the log (`second`) wins. Only in this order.",
        ),
        (
            "merge-equal-clocks-after-cap-reversed",
            ["second", "first"],
            "The same two ops the other way round in the log: now `first` is the later one and wins.",
        ),
    ] {
        let mut log = new_log();
        log.create(at(1, a), t1, None, vec![TaskField::Title("Milk".into())]);
        let walls = if titles[0] == "first" { [3, 4] } else { [4, 3] };
        for (title, h) in titles.iter().zip(walls) {
            log.received(
                at(h * HOUR_MS, b),
                OpKind::UpdateTask {
                    task: t1,
                    fields: vec![TaskField::Title((*title).into())],
                },
                hour,
            );
        }
        out.push(log.vector(
            name,
            "2-merge.md#225-equal-clocks",
            description,
            &Shape::tasks(&["title", "last_touched"]),
            true,
        ));
    }

    let mut log = new_log();
    let far = at(30 * DAY_MS, b);
    log.received(
        far,
        OpKind::CreateTask {
            task: t1,
            parent: None,
            fields: vec![
                TaskField::Title("Bob's title".into()),
                TaskField::State(TaskState::Done { at: far }),
            ],
        },
        hour,
    )
    .update(
        at(2 * HOUR_MS, a),
        t1,
        vec![TaskField::Title("Alice's title".into())],
    );
    out.push(log.vector(
        "merge-cap-far-future-clock",
        "2-merge.md#224-the-receive-cap-field-pinning",
        "A create claiming a clock 30 days ahead, received now, is capped to the end of this hour plus 10 minutes: its creation time is capped, and an honest edit two hours later wins the title. The clock inside its `Done` state is a value and stays as written.",
        &Shape::tasks(&["title", "state", "created_at", "last_touched"]),
        false,
    ));

    let mut log = new_log();
    let (p1, p2, x) = (task_id(1), task_id(2), task_id(3));
    log.create(at(1, a), p1, None, vec![TaskField::Title("Trip".into())])
        .create(at(2, a), p2, None, vec![TaskField::Title("Move".into())])
        .create(
            at(20, a),
            x,
            Some(p1),
            vec![TaskField::Title("late create".into())],
        )
        .create(
            at(10, b),
            x,
            Some(p2),
            vec![TaskField::Title("early create".into())],
        );
    out.push(log.vector(
        "merge-earliest-create-sets-identity",
        "2-merge.md#231-records",
        "Two creates for one task: the earliest gives its creation clock and the parent it is born under; the fields of both are ordinary writes, so the later title wins.",
        &Shape::tasks(&["title", "parent", "created_at"]),
        false,
    ));

    let mut log = new_log();
    let ghost = task_id(5);
    log.update(at(20, b), t1, vec![TaskField::Title("Buy oat milk".into())])
        .update(at(21, b), ghost, vec![TaskField::Title("ghost".into())])
        .create(
            at(10, a),
            t1,
            None,
            vec![TaskField::Title("Buy milk".into())],
        );
    out.push(log.vector(
        "merge-updates-before-the-create",
        "2-merge.md#231-records",
        "An update merged before its create still counts once the create arrives; a task that only has updates is not shown.",
        &Shape::tasks(&["title"]),
        false,
    ));

    let mut log = new_log();
    log.create(
        at(1, a),
        t1,
        None,
        vec![TaskField::Title("restored".into())],
    )
    .update(at(10, a), t1, vec![TaskField::Deleted(true)])
    .update(at(20, b), t1, vec![TaskField::Deleted(false)])
    .create(at(2, a), t2, None, vec![TaskField::Title("deleted".into())])
    .update(at(10, b), t2, vec![TaskField::Deleted(false)])
    .update(at(20, a), t2, vec![TaskField::Deleted(true)]);
    out.push(log.vector(
        "merge-delete-and-restore",
        "2-merge.md#243-deletes-and-tombstones",
        "A delete is a write: a newer `Deleted(false)` brings task 1 back; task 2's restore is older than its delete, so it stays deleted.",
        &Shape::tasks(&["title"]),
        false,
    ));

    let mut log = new_log();
    let cid = |n: u8| todomu_model::CommentId::from_random_bytes([n; 16]);
    let note = |id: u8, c: Option<Comment>| {
        vec![TaskField::Comment {
            id: cid(id),
            comment: c,
        }]
    };
    log.create(at(1, a), t1, None, vec![TaskField::Title("Trip".into())])
        .update(at(10, a), t1, note(1, comment(1, "Hi")))
        .update(at(20, a), t1, note(1, comment(1, "Hey")))
        .update(at(30, a), t1, note(1, comment(1, "Hi all")))
        .update(at(12, b), t1, note(2, comment(2, "Bye")))
        .update(at(15, a), t1, note(2, None))
        .update(at(40, b), t1, note(2, comment(2, "Back?")))
        .update(at(11, a), t1, note(3, comment(1, " padded ")))
        .update(at(5, b), t1, note(4, comment(2, "First")));
    out.push(log.vector(
        "merge-comments-first-write-and-final-delete",
        "2-merge.md#244-comments",
        "Comment 1's time is its first write and its text the newest; comment 2 was deleted, and a later write doesn't bring it back; comment 3's text isn't trimmed, so its write is ignored. Shown by written clock.",
        &Shape::tasks(&["comments"]),
        false,
    ));

    let mut log = new_log();
    let daily = |interval| {
        Some(Recurrence {
            rule: RecurrenceRule::Daily { interval },
            start: date(2026, 11, 2),
            anchor: RecurrenceAnchor::FromSchedule,
            on_missed: OnMissed::SkipToNext,
            ends: None,
        })
    };
    for (n, t) in [(1, t1), (2, t2)] {
        log.create(
            at(n, a),
            t,
            None,
            vec![
                TaskField::Title("Water plants".into()),
                TaskField::PlannedFor(Some(When::Date(date(2026, 11, 4)))),
                TaskField::Recurrence(daily(0)),
                TaskField::Occurrence(Some(date(2026, 11, 3))),
            ],
        );
    }
    log.update(at(10, b), t2, vec![TaskField::Recurrence(daily(2))]);
    out.push(log.vector(
        "merge-invalid-recurrence-reads-as-none",
        "2-merge.md#241-tasks",
        "A rule with interval 0 is read as no rule, and the occurrence as none while there is no valid rule. The register keeps its value: task 2's later valid rule shows the occurrence again.",
        &Shape::tasks(&["recurrence", "occurrence", "planned_for"]),
        false,
    ));

    let mut log = Log::new(home);
    log.create_list(
        at(0, a),
        vec![
            ListField::Name("Home".into()),
            ListField::Icon("house-door".into()),
        ],
    )
    .update_list(at(10, b), vec![ListField::Name("House".into())])
    .update_list(at(20, a), vec![ListField::Icon("Not An Icon".into())])
    .update_list(at(15, a), vec![ListField::Color(Some("blue".into()))])
    .update_list(at(5, b), vec![ListField::Archived(true)]);
    out.push(log.vector(
        "merge-list-fields",
        "2-merge.md#245-lists",
        "A list's fields are registers each: the newer name wins, the icon write that isn't a valid id is ignored, colour and archived merge apart.",
        &Shape::tasks(&[]).list(&["shown", "name", "icon", "color", "archived"]),
        false,
    ));

    let mut log = new_log();
    let (u1, u2) = (user(1), user(2));
    log.update_list(
        at(10, a),
        vec![ListField::OpsVersion {
            user: u1,
            version: 2,
        }],
    )
    .update_list(
        at(20, a),
        vec![ListField::OpsVersion {
            user: u1,
            version: 1,
        }],
    )
    .update_list(
        at(5, b),
        vec![ListField::OpsVersion {
            user: u2,
            version: 1,
        }],
    );
    out.push(log.vector(
        "merge-ops-version-is-the-largest",
        "2-merge.md#245-lists",
        "Ops versions keep the largest version per user whatever the clock: a newer write of a smaller version changes nothing.",
        &Shape::tasks(&[]).list(&["ops_versions"]),
        false,
    ));

    let mut log = Log::new(home);
    log.create_list(
        at(0, a),
        vec![ListField::Name("Home".into()), ListField::Kind(0)],
    )
    .update_list(at(10, a), vec![ListField::Kind(1)]);
    out.push(log.vector(
        "merge-kind-only-from-the-create",
        "2-merge.md#245-lists",
        "Only the create op says what a list holds. The log refuses an update op that holds `Kind` (2.4.7); the reference's merge also ignores `Kind` in an update, so the list stays a task list.",
        &Shape::tasks(&[]).list(&["shown", "kind"]),
        false,
    ));

    let mut log = Log::new(list_id(0xa2));
    let secret = [0x5c; 16];
    let other = list_id(0xb2);
    let link = |name: &str, stopped| ListField::ContactLink {
        secret,
        name: name.into(),
        made: date(2026, 11, 1),
        stopped,
    };
    let declined = |invite| ListField::Declined {
        list: other,
        creator: u2,
        invite,
    };
    log.create_list(at(0, a), vec![ListField::Personal(true)])
        .update_list(at(10, a), vec![link("Pub", true)])
        .update_list(at(20, b), vec![link("Pub quiz", false)])
        .update_list(at(25, b), vec![declined(7)])
        .update_list(at(30, a), vec![declined(4), declined(9)])
        .update_list(
            at(12, a),
            vec![ListField::DeviceOps {
                device: a,
                version: 2,
            }],
        )
        .update_list(
            at(40, a),
            vec![ListField::DeviceOps {
                device: a,
                version: 1,
            }],
        );
    out.push(log.vector(
        "merge-personal-list-fields",
        "2-merge.md#245-lists",
        "In my personal list: a contact link takes the newest name but stays stopped once any write stopped it; of two declines with equal clocks (one op) the earlier stays; device ops keep the largest version. The list itself is not shown.",
        &Shape::tasks(&[])
            .list(&["shown"])
            .personal(&["contact_links", "declined", "device_ops"]),
        false,
    ));
    out
}

fn parent_vectors() -> Vec<Vector> {
    let (a, b) = (device(1, 0), device(2, 0));
    let at = |ms: u64, dev: DeviceId| hlc(NOW_MS + ms, 0, dev);
    let home = list_id(0xa1);
    let t = task_id;
    let move_to =
        |p: Option<TaskId>, k: &str| vec![TaskField::Parent(p), TaskField::SortKey(key(k))];
    let shape = Shape::tasks(&["parent", "via"]).ignored_links();
    let new_log = |n: u8| {
        let mut log = Log::new(home);
        log.create_list(at(0, a), vec![ListField::Name("Home".into())]);
        for i in 1..=n {
            log.create(
                at(u64::from(i), a),
                t(i),
                None,
                vec![TaskField::Title(format!("{i}"))],
            );
        }
        log
    };
    let mut out = Vec::new();

    let mut log = new_log(3);
    log.update(at(10, a), t(1), move_to(Some(t(2)), "V"))
        .update(at(11, b), t(3), move_to(Some(t(1)), "V"))
        .update(at(12, a), t(2), move_to(Some(t(3)), "V"));
    out.push(log.vector(
        "parents-loop-oldest-link-ignored",
        "2-merge.md#252-the-reading-rule",
        "The spec's example: 1 under 2 at clock 10, 3 under 1 at 11, 2 under 3 at 12 make a loop; 1's link is the oldest and is ignored, so 3 is under 1 and 2 under 1 through 3.",
        &shape,
        false,
    ));

    let mut log = new_log(2);
    let hour = Received::hour_of(NOW_MS);
    log.received(
        at(3 * HOUR_MS, b),
        OpKind::UpdateTask {
            task: t(2),
            fields: move_to(Some(t(1)), "V"),
        },
        hour,
    )
    .received(
        at(4 * HOUR_MS, b),
        OpKind::UpdateTask {
            task: t(1),
            fields: move_to(Some(t(2)), "V"),
        },
        hour,
    );
    out.push(log.vector(
        "parents-loop-equal-ages-ignore-the-smaller-id",
        "2-merge.md#252-the-reading-rule",
        "Two parent writes of one device, capped to equal clocks, make a loop of equal ages: the link on the smaller task id (1) is ignored, so 2 is under 1.",
        &shape,
        false,
    ));

    let mut log = new_log(1);
    let unknown = t(9);
    log.update(at(10, a), t(1), move_to(Some(t(1)), "V"))
        .create(
            at(2, a),
            t(2),
            Some(unknown),
            vec![TaskField::Title("2".into())],
        )
        .create(at(3, a), t(3), None, vec![TaskField::Title("3".into())])
        .update(at(11, a), t(3), move_to(Some(unknown), "V"))
        .create(
            at(4, a),
            t(4),
            Some(t(1)),
            vec![TaskField::Title("4".into())],
        )
        .update(at(12, b), t(4), move_to(None, "W"));
    out.push(log.vector(
        "parents-self-unknown-and-cleared-links",
        "2-merge.md#252-the-reading-rule",
        "A link to itself is no link (1). Linked to a task never created here: gone if born so (2), top-level if moved there (3). `Parent(None)` overrides the born parent (4).",
        &shape,
        false,
    ));

    for restore in [false, true] {
        let mut log = new_log(1);
        log.create(
            at(2, a),
            t(2),
            Some(t(1)),
            vec![TaskField::Title("2".into())],
        )
        .create(at(3, a), t(3), None, vec![TaskField::Title("3".into())])
        .update(at(10, b), t(3), move_to(Some(t(1)), "W"))
        .create(at(4, a), t(4), None, vec![TaskField::Title("4".into())])
        .update(at(11, b), t(4), move_to(Some(t(1)), "X"))
        .create(
            at(5, a),
            t(5),
            Some(t(2)),
            vec![TaskField::Title("5".into())],
        )
        .create(at(6, a), t(6), None, vec![TaskField::Title("6".into())])
        .update(at(12, b), t(6), move_to(Some(t(2)), "W"))
        .update(
            at(20, a),
            t(1),
            vec![TaskField::DeletedWith(vec![t(2), t(4)])],
        )
        .update(at(21, a), t(1), vec![TaskField::Deleted(true)]);
        let (name, description) = if restore {
            log.update(at(30, a), t(1), vec![TaskField::Deleted(false)]);
            (
                "parents-restore-brings-sub-tasks-back",
                "The same delete, then `Deleted(false)`: the sub-tasks were never written, so they are all back where they were.",
            )
        } else {
            (
                "parents-gone-with-a-deleted-parent",
                "Task 1 is deleted naming 2 and 4. Born under it (2) or named (4): gone. Moved under it and not named (3): top-level. Under a gone task: born there (5) gone, moved there (6) top-level, as 1's delete doesn't name it.",
            )
        };
        out.push(log.vector(
            name,
            "2-merge.md#252-the-reading-rule",
            description,
            &shape,
            false,
        ));
    }
    out
}

// ---- 2.6.1 Sort keys ----

fn error_name(e: &OrderingError) -> &'static str {
    match e {
        OrderingError::Invalid(_) => "invalid",
        OrderingError::BoundsNotOrdered { .. } => "bounds-not-ordered",
        OrderingError::TooLong => "too-long",
    }
}

fn parse_bound(v: &Value, key: &str) -> Result<Option<FractionalIndex>, OrderingError> {
    match v.get(key).and_then(Value::as_str) {
        None => Ok(None),
        Some(s) => FractionalIndex::parse(s).map(Some),
    }
}

fn between_json(r: Result<FractionalIndex, OrderingError>) -> Value {
    match r {
        Ok(k) => json!({ "key": k.as_str() }),
        Err(e) => json!({ "error": error_name(&e) }),
    }
}

fn between(v: &Value, entropy: Option<u16>) -> Value {
    let bounds = parse_bound(v, "lower").and_then(|l| Ok((l, parse_bound(v, "upper")?)));
    between_json(bounds.and_then(|(l, u)| match entropy {
        None => FractionalIndex::between(l.as_ref(), u.as_ref()),
        Some(e) => FractionalIndex::between_jittered(l.as_ref(), u.as_ref(), e),
    }))
}

fn sort_key_vectors() -> Vec<Vector> {
    let spec = "2-merge.md#261-fractional-indexes";
    let mut out = Vec::new();
    for (name, lower, upper, description) in [
        ("sort-key-first", None, None, "No neighbours: `V`."),
        (
            "sort-key-append",
            Some("zz"),
            None,
            "Only a lower key (append): skip the leading `z`s, add one to the next digit (missing counts as `0`).",
        ),
        (
            "sort-key-prepend",
            None,
            Some("V"),
            "Only an upper key: lower its first digit that isn't `0` by one.",
        ),
        (
            "sort-key-prepend-midpoint",
            None,
            Some("1"),
            "Only an upper key whose first non-zero digit is `1`: the midpoint.",
        ),
        (
            "sort-key-midpoint",
            Some("V"),
            Some("z"),
            "Both neighbours: the midpoint of the two fractions.",
        ),
        (
            "sort-key-midpoint-shortest",
            Some("1"),
            Some("2V"),
            "Both neighbours: the midpoint as short as possible.",
        ),
        (
            "sort-key-midpoint-deeper",
            Some("Vz"),
            Some("W"),
            "Both neighbours, adjacent first digits and a one-digit upper key: keep the lower key's digits (`V`, `z`) while they leave no room, then the digit halfway to one (`V`).",
        ),
        (
            "sort-key-equal-bounds",
            Some("V"),
            Some("V"),
            "Neighbours with the same key leave no room: an error, not a key.",
        ),
    ] {
        let input = json!({ "lower": lower, "upper": upper });
        let expect = between(&input, None);
        out.push(Vector::new(
            name,
            "sort-key-between",
            spec,
            description,
            input,
            expect,
        ));
    }
    for (name, lower, upper, entropy, description) in [
        (
            "sort-key-jittered-between",
            Some("V"),
            Some("W"),
            0xa5c3u16,
            "Between `V` and `W`, halved 16 times, keeping the upper half where bit i of the entropy is set.",
        ),
        (
            "sort-key-jittered-append",
            Some("V"),
            None,
            0x0001,
            "At an open end the jitter starts from the next one-step slot (`W` to `X` after `V`).",
        ),
        (
            "sort-key-jittered-append-after-z",
            Some("zz"),
            None,
            0x1234,
            "Only a lower key ending in `z`s: the slot is `zz1` to `zz2`, each a one-step append from the last.",
        ),
        (
            "sort-key-jittered-prepend",
            None,
            Some("V"),
            0x8001,
            "Only an upper key: the slot below the one-step key under it (`T` to `U` before `V`).",
        ),
        (
            "sort-key-jittered-first",
            None,
            None,
            0xffff,
            "No neighbours: the slot `U` to `V`, every bit set so the upper half each time.",
        ),
    ] {
        let input = json!({ "lower": lower, "upper": upper, "entropy": entropy });
        let expect = between(&input, Some(entropy));
        out.push(Vector::new(
            name,
            "sort-key-jittered",
            spec,
            description,
            input,
            expect,
        ));
    }
    let keys: Vec<String> = ["V", "0V", "zz1", "", "V0", "V-", "Vä"]
        .into_iter()
        .map(str::to_owned)
        .chain(["z".repeat(512), "z".repeat(513)])
        .collect();
    let valid: Vec<bool> = keys
        .iter()
        .map(|k| FractionalIndex::parse(k).is_ok())
        .collect();
    out.push(Vector::new(
        "sort-key-valid-keys",
        "sort-key-valid",
        spec,
        "A valid key is 1 to 512 base-62 digits not ending in `0`: empty, a trailing `0`, other characters and 513 digits are not.",
        json!({ "keys": keys }),
        json!({ "valid": valid }),
    ));
    out
}

fn check_between(v: &Vector) -> Result<(), String> {
    same("between", &between(&v.input, None), &v.expect)
}

fn check_jittered(v: &Vector) -> Result<(), String> {
    let entropy =
        u16::try_from(u64_at(&v.input, "entropy")?).map_err(|_| "`entropy` isn't a u16")?;
    same(
        "between_jittered",
        &between(&v.input, Some(entropy)),
        &v.expect,
    )
}

fn check_valid(v: &Vector) -> Result<(), String> {
    let keys = v
        .input
        .get("keys")
        .and_then(Value::as_array)
        .ok_or("`keys` isn't a list")?;
    let valid: Vec<bool> = keys
        .iter()
        .map(|k| {
            k.as_str()
                .is_some_and(|k| FractionalIndex::parse(k).is_ok())
        })
        .collect();
    same("valid", &json!(valid), &v.expect["valid"])
}

// ---- 2.8 Recurrence ----

/// When a vector's tick happens: midday on a date on the device, or an
/// exact moment.
#[derive(Clone, Copy)]
enum Now {
    Day(NaiveDate),
    At(DateTime<Utc>),
}

fn utc_at(y: i32, m: u32, d: u32, h: u32, min: u32) -> DateTime<Utc> {
    date(y, m, d)
        .and_hms_opt(h, min, 0)
        .expect("a time")
        .and_utc()
}

/// The task and its sub-task as a reader holds them, and the plan the core
/// makes for a tick at `now` on a device in `tz`.
fn complete(input: &Value) -> Result<Value, String> {
    let recurrence: Option<Recurrence> = serde_at(input, "recurrence")?;
    let planned_for: Option<When> = serde_at(input, "planned_for")?;
    let occurrence: Option<NaiveDate> = serde_at(input, "occurrence")?;
    let now: DateTime<Utc> = str_at(input, "now")?
        .parse()
        .map_err(|e| format!("`now`: {e}"))?;
    let tz: Tz = str_at(input, "tz")?
        .parse()
        .map_err(|e| format!("`tz`: {e}"))?;
    let (list, task, sub) = (list_id(0xc1), task_id(1), task_id(2));
    let dev = device(1, 0);
    let at = |n: u64| hlc(NOW_MS + n, 0, dev);
    let mut replica = Replica::new();
    let mut apply = |hlc: Hlc, kind: OpKind| {
        replica.apply(&Op { hlc, list, kind });
    };
    apply(
        at(0),
        OpKind::CreateList {
            fields: vec![ListField::Name("Home".into())],
        },
    );
    apply(
        at(1),
        OpKind::CreateTask {
            task,
            parent: None,
            fields: vec![
                TaskField::Title("task".into()),
                TaskField::PlannedFor(planned_for),
                TaskField::Recurrence(recurrence),
                TaskField::Occurrence(occurrence),
            ],
        },
    );
    let subtask = input.get("subtask").filter(|s| !s.is_null());
    if let Some(s) = subtask {
        let mut fields = vec![
            TaskField::Title("sub-task".into()),
            TaskField::PlannedFor(serde_at(s, "planned_for")?),
        ];
        if s.get("done").and_then(Value::as_bool) == Some(true) {
            fields.push(TaskField::State(TaskState::Done { at: at(2) }));
        }
        apply(
            at(2),
            OpKind::CreateTask {
                task: sub,
                parent: Some(task),
                fields,
            },
        );
    }
    let snapshot = replica.snapshot();
    let t = snapshot.task(task).ok_or("the task isn't shown")?;
    Ok(match plan_completion(&snapshot, t, now, tz) {
        CompletionPlan::Finish => json!({ "finish": true }),
        CompletionPlan::Advance {
            planned_for,
            occurrence,
            reset_subtasks,
            shift_subtasks,
        } => {
            let mut out = json!({
                "planned_for": to_json(&planned_for),
                "occurrence": to_json(&occurrence),
            });
            if subtask.is_some() {
                let shift = shift_subtasks.iter().find(|s| s.task == sub);
                out["subtask"] = json!({
                    "reset": reset_subtasks.contains(&sub),
                    "planned_for": to_json(&shift.and_then(|s| s.planned_for)),
                });
            }
            out
        }
    })
}

fn check_complete(v: &Vector) -> Result<(), String> {
    same("completion", &complete(&v.input)?, &v.expect)
}

fn recurrence_vectors() -> Vec<Vector> {
    let spec = "2-merge.md#283-completing-a-recurring-task";
    let weekly_monday = |ends| Recurrence {
        rule: RecurrenceRule::Weekly {
            interval: 1,
            weekdays: vec![chrono::Weekday::Mon],
        },
        start: date(2026, 11, 2),
        anchor: RecurrenceAnchor::FromSchedule,
        on_missed: OnMissed::SkipToNext,
        ends,
    };
    let monthly = |day, anchor| Recurrence {
        rule: RecurrenceRule::Monthly { interval: 1, day },
        start: date(2026, 1, 31),
        anchor,
        on_missed: OnMissed::SkipToNext,
        ends: None,
    };
    let berlin = "Europe/Berlin";
    let mut out = Vec::new();
    let mut push = |name: &str,
                    description: &str,
                    rec: Option<Recurrence>,
                    planned: Option<When>,
                    occurrence: Option<NaiveDate>,
                    now: Now,
                    tz: &str,
                    subtask: Option<(When, bool)>| {
        let zone: Tz = tz.parse().expect("a zone");
        let now = match now {
            // Midday on that date on the device.
            Now::Day(day) => day
                .and_hms_opt(12, 0, 0)
                .and_then(|t| t.and_local_timezone(zone).single())
                .expect("midday is one time")
                .with_timezone(&Utc),
            Now::At(at) => at,
        };
        let mut input = json!({
            "recurrence": to_json(&rec),
            "planned_for": to_json(&planned),
            "occurrence": to_json(&occurrence),
            "now": now.to_rfc3339_opts(SecondsFormat::Secs, true),
            "tz": tz,
        });
        if let Some((when, done)) = subtask {
            input["subtask"] = json!({ "planned_for": to_json(&Some(when)), "done": done });
        }
        let expect = complete(&input).expect("the core completes it");
        out.push(Vector::new(
            name,
            "recurrence-complete",
            spec,
            description,
            input,
            expect,
        ));
    };

    let nov = |d| date(2026, 11, d);
    let sub = Some((When::Date(nov(3)), true));
    for (name, today, description) in [
        (
            "complete-weekly-early",
            nov(1),
            "The worked example, ticked early on Sun 1 Nov: the next Monday after 2 Nov, 9 Nov; the done sub-task reopens and moves 7 days.",
        ),
        (
            "complete-weekly-on-time",
            nov(2),
            "The worked example, ticked on Mon 2 Nov: 9 Nov, sub-task to 10 Nov.",
        ),
        (
            "complete-weekly-late",
            nov(18),
            "The worked example, ticked late on Wed 18 Nov: it counts as the occurrence it skipped to, 23 Nov, so it moves on to 30 Nov; the sub-task moves by the whole jump of 28 days, to 1 Dec.",
        ),
    ] {
        push(
            name,
            description,
            Some(weekly_monday(None)),
            Some(When::Date(nov(2))),
            Some(nov(2)),
            Now::Day(today),
            berlin,
            sub,
        );
    }
    let daily = Recurrence {
        rule: RecurrenceRule::Daily { interval: 1 },
        start: date(2026, 10, 1),
        anchor: RecurrenceAnchor::FromSchedule,
        on_missed: OnMissed::SkipToNext,
        ends: None,
    };
    let eight = |d: NaiveDate| When::Floating(d.and_hms_opt(8, 0, 0).expect("a time"));
    push(
        "complete-daily-very-late",
        "A daily 08:00 task from 1 Oct ticked on 4 Nov moves to tomorrow, 5 Nov, still at 08:00.",
        Some(daily.clone()),
        Some(eight(date(2026, 10, 1))),
        None,
        Now::Day(nov(4)),
        berlin,
        None,
    );
    push(
        "complete-monthly-31st-in-february",
        "The 31st, monthly, ticked on 31 Jan: February is shorter, so 28 Feb.",
        Some(monthly(MonthDay::Day(31), RecurrenceAnchor::FromSchedule)),
        Some(When::Date(date(2026, 1, 31))),
        Some(date(2026, 1, 31)),
        Now::Day(date(2026, 1, 31)),
        berlin,
        None,
    );
    push(
        "complete-monthly-31st-after-february",
        "Ticked on 28 Feb, the 31st comes back in March: 31 Mar. The day comes from the rule, not from the clamped date.",
        Some(monthly(MonthDay::Day(31), RecurrenceAnchor::FromSchedule)),
        Some(When::Date(date(2026, 2, 28))),
        Some(date(2026, 2, 28)),
        Now::Day(date(2026, 2, 28)),
        berlin,
        None,
    );
    let mut fifteenth = monthly(MonthDay::Day(15), RecurrenceAnchor::FromCompletion);
    fifteenth.start = date(2026, 1, 15);
    push(
        "complete-from-completion-monthly",
        "`FromCompletion` monthly, due 15 Jan, ticked late on 31 Jan: one month after the tick, kept to the month's last day, 28 Feb. The rule's day isn't used.",
        Some(fifteenth),
        Some(When::Date(date(2026, 1, 15))),
        None,
        Now::Day(date(2026, 1, 31)),
        berlin,
        None,
    );
    push(
        "complete-until-ended",
        "Weekly on Monday until 8 Nov (inclusive): after 2 Nov there is no date, so the task is finished.",
        Some(weekly_monday(Some(RecurrenceEnd::Until(nov(8))))),
        Some(When::Date(nov(2))),
        Some(nov(2)),
        Now::Day(nov(2)),
        berlin,
        None,
    );
    push(
        "complete-count-ended",
        "Weekly on Monday, 2 times: ticking the second one (9 Nov) finishes the task.",
        Some(weekly_monday(Some(RecurrenceEnd::Count(2)))),
        Some(When::Date(nov(9))),
        Some(nov(9)),
        Now::Day(nov(9)),
        berlin,
        None,
    );
    push(
        "complete-without-a-date",
        "A rule but no `planned_for`: the task is finished.",
        Some(weekly_monday(None)),
        None,
        None,
        Now::Day(nov(2)),
        berlin,
        None,
    );
    let mut daily_nov = daily;
    daily_nov.start = nov(2);
    push(
        "complete-zoned-far-from-its-zone",
        "Daily at 23:30 Berlin, due 2 Nov, ticked from Auckland at 11:30 on 3 Nov, which is 23:30 on 2 Nov in Berlin. Today is the date in the task's zone, 2 Nov, so the tick finishes 2 Nov and the task moves to 3 Nov 23:30 Berlin, as it would from Berlin. Counting the device's 3 Nov would skip it.",
        Some(daily_nov.clone()),
        Some(When::Zoned {
            at: nov(2).and_hms_opt(23, 30, 0).expect("a time"),
            tz: Tz::Europe__Berlin,
        }),
        Some(nov(2)),
        Now::At(utc_at(2026, 11, 2, 22, 30)),
        "Pacific/Auckland",
        None,
    );
    push(
        "complete-zoned-west-of-its-zone",
        "Daily at 09:00 Berlin, due 2 Nov and not done, ticked from New York at 20:00 on 2 Nov, which is 02:00 on 3 Nov in Berlin. In Berlin 2 Nov is missed and the task shows on 3 Nov, so the tick finishes 3 Nov and the task moves to 4 Nov 09:00 Berlin. Counting the device's 2 Nov would move it to 3 Nov, where it already was.",
        Some(daily_nov),
        Some(When::Zoned {
            at: nov(2).and_hms_opt(9, 0, 0).expect("a time"),
            tz: Tz::Europe__Berlin,
        }),
        Some(nov(2)),
        Now::At(utc_at(2026, 11, 3, 1, 0)),
        "America/New_York",
        None,
    );
    out
}

// ---- 2.8.5 Times and zones ----

fn resolve(input: &Value) -> Result<Value, String> {
    let when: When = serde_at(input, "when")?;
    let tz: Tz = str_at(input, "tz")?
        .parse()
        .map_err(|e| format!("`tz`: {e}"))?;
    Ok(json!({
        "utc": when.resolve(tz).to_rfc3339_opts(SecondsFormat::Secs, true),
        "local_date": to_json(&when.local_date(tz)),
    }))
}

fn check_when(v: &Vector) -> Result<(), String> {
    same("resolve", &resolve(&v.input)?, &v.expect)
}

fn when_vectors() -> Vec<Vector> {
    let spec = "2-merge.md#285-times-zones-and-daylight-saving";
    let at = |y, m, d, h, min| date(y, m, d).and_hms_opt(h, min, 0).expect("a time");
    let mut out = Vec::new();
    for (name, when, tz, description) in [
        (
            "when-spring-forward-gap",
            When::Zoned {
                at: at(2026, 3, 29, 2, 30),
                tz: Tz::Europe__Berlin,
            },
            "Europe/Berlin",
            "02:30 on 29 March 2026 doesn't exist in Berlin: it moves forward by the gap, to 03:30 CEST (01:30 UTC).",
        ),
        (
            "when-fall-back-overlap",
            When::Zoned {
                at: at(2026, 10, 25, 2, 30),
                tz: Tz::Europe__Berlin,
            },
            "Europe/Berlin",
            "02:30 on 25 October 2026 happens twice in Berlin: the earlier, 02:30 CEST (00:30 UTC).",
        ),
        (
            "when-floating-spring-forward",
            When::Floating(at(2026, 3, 8, 2, 30)),
            "America/New_York",
            "A floating 02:30 follows the device's zone: on 8 March 2026 in New York it doesn't exist and becomes 03:30 EDT (07:30 UTC).",
        ),
        (
            "when-zoned-seen-from-another-zone",
            When::Zoned {
                at: at(2026, 11, 2, 23, 30),
                tz: Tz::Europe__Berlin,
            },
            "Pacific/Auckland",
            "A zoned time is one instant everywhere: 23:30 Berlin on 2 Nov is 22:30 UTC, and falls on 3 Nov in Auckland.",
        ),
    ] {
        let input = json!({ "when": to_json(&when), "tz": tz });
        let expect = resolve(&input).expect("the core resolves it");
        out.push(Vector::new(
            name,
            "when-resolve",
            spec,
            description,
            input,
            expect,
        ));
    }
    out
}
