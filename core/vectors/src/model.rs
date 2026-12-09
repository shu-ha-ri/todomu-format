//! Vectors for [The data model](../../../docs/spec/1-model.md).
//!
//! Each kind has one runner, `run_*`, that reads a vector's `input` from
//! its JSON, runs the core and returns what a reader makes of it. `generate`
//! builds the inputs and records the runner's answer as `expect`; `check`
//! runs the same runner on the JSON alone and compares.
//!
//! Two value shapes recur in inputs:
//!
//! - a **text** is a JSON string, or `{"repeat": s, "times": n}`: the
//!   string `s` written `n` times (so long texts stay short in the file);
//! - **bytes** are lower-case hex, or `{"repeat": hex, "times": n}`.

use crate::env::{NOW_MS, device, device_of, identity, seed_of};
use crate::{FORMAT, File, Vector, bytes_at, check_each, hex, str_at, unhex};
use serde_json::{Value, json};
use todomu_crypto::{
    FileId, FileKey, FileOpener, IdentitySeed, PublicIdentity, chunk_hash, derive_inbox, seal_file,
};
use todomu_model::{
    Attachment, AttachmentId, Comment, CommentAuthor, CommentId, DeviceId, DocumentId,
    FractionalIndex, Hlc, ListId, MemberKeys, Place, Profile, SavedView, TaskId, UserId, ViewId,
    tag_name,
};
use todomu_sync::{DocumentField, ListField, MemoryRelay, Op, OpKind, Replica, TaskField};

const SECTION: &str = "1-model.md";

// ---- value shapes ----

fn repeat(s: &str, times: usize) -> Value {
    json!({ "repeat": s, "times": times })
}

/// A text input: a string, or `{"repeat", "times"}`.
fn text_of(v: &Value) -> Result<String, String> {
    if let Some(s) = v.as_str() {
        return Ok(s.to_owned());
    }
    let s = str_at(v, "repeat")?;
    let n = v
        .get("times")
        .and_then(Value::as_u64)
        .ok_or("`times` isn't a number")?;
    Ok(s.repeat(usize::try_from(n).map_err(|e| e.to_string())?))
}

/// A bytes input: hex, or `{"repeat": hex, "times"}`.
fn bytes_of(v: &Value) -> Result<Vec<u8>, String> {
    if let Some(s) = v.as_str() {
        return unhex(s).ok_or_else(|| "not hex".to_owned());
    }
    let unit = bytes_at(v, "repeat")?;
    let n = v
        .get("times")
        .and_then(Value::as_u64)
        .ok_or("`times` isn't a number")?;
    Ok(unit.repeat(usize::try_from(n).map_err(|e| e.to_string())?))
}

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a Value, String> {
    v.get(key).ok_or_else(|| format!("no `{key}`"))
}

fn u64_at(v: &Value, key: &str) -> Result<u64, String> {
    field(v, key)?
        .as_u64()
        .ok_or_else(|| format!("`{key}` isn't a number"))
}

fn array<const N: usize>(b: &[u8]) -> Result<[u8; N], String> {
    b.try_into()
        .map_err(|_| format!("{} bytes, not {N}", b.len()))
}

fn opt_str(v: &Value) -> Result<Option<String>, String> {
    match v {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.clone())),
        _ => Err("not a string or null".to_owned()),
    }
}

// ---- a replica fed hand-made ops ----

const LIST: [u8; 16] = [0x10; 16];
const TASK: [u8; 16] = [0x20; 16];
const DOC: [u8; 16] = [0x30; 16];
const FILE: [u8; 16] = [0x40; 16];
const VIEW: [u8; 16] = [0x50; 16];

/// The `n`th write, all from one device, a millisecond apart.
fn at(n: u64) -> Hlc {
    Hlc {
        wall_ms: NOW_MS + n,
        counter: 0,
        device: DeviceId::from_random_bytes([1; 16]),
    }
}

fn apply(r: &mut Replica, n: u64, kind: OpKind) {
    r.apply(&Op {
        hlc: at(n),
        list: ListId::from_random_bytes(LIST),
        kind,
    });
}

/// A list of tasks with one task titled "Base".
fn task_replica() -> Replica {
    let mut r = Replica::new();
    apply(
        &mut r,
        1,
        OpKind::CreateList {
            fields: vec![ListField::Name("Home".into())],
        },
    );
    apply(
        &mut r,
        2,
        OpKind::CreateTask {
            task: TaskId::from_random_bytes(TASK),
            parent: None,
            fields: vec![TaskField::Title("Base".into())],
        },
    );
    r
}

fn task_write(r: &mut Replica, f: TaskField) {
    apply(
        r,
        3,
        OpKind::UpdateTask {
            task: TaskId::from_random_bytes(TASK),
            fields: vec![f],
        },
    );
}

/// A small valid file, inline: what a document holds before its text.
fn hello_file() -> Attachment {
    Attachment {
        name: "hello.txt".into(),
        media_type: "text/plain".into(),
        size: 5,
        file_id: [0x55; 16],
        key: [0x44; 32],
        chunks: vec![],
        thumbnail: None,
        places: vec![Place::Inline(b"hello".to_vec())],
    }
}

/// A vault with one document titled "Lease" that has one file.
fn vault_replica(extra: Vec<DocumentField>) -> Replica {
    let mut r = Replica::new();
    apply(
        &mut r,
        1,
        OpKind::CreateList {
            fields: vec![ListField::Name("Papers".into()), ListField::Kind(1)],
        },
    );
    let mut fields = vec![
        DocumentField::Title("Lease".into()),
        DocumentField::File {
            id: AttachmentId::from_random_bytes(FILE),
            attachment: Some(hello_file()),
        },
    ];
    fields.extend(extra);
    apply(
        &mut r,
        2,
        OpKind::CreateDocument {
            document: DocumentId::from_random_bytes(DOC),
            fields,
        },
    );
    r
}

fn document_write(r: &mut Replica, f: DocumentField) {
    apply(
        r,
        3,
        OpKind::UpdateDocument {
            document: DocumentId::from_random_bytes(DOC),
            fields: vec![f],
        },
    );
}

/// A personal list, with `base` written before the write under test.
fn personal_replica(base: Option<ListField>) -> Replica {
    let mut r = Replica::new();
    apply(
        &mut r,
        1,
        OpKind::CreateList {
            fields: vec![ListField::Personal(true)],
        },
    );
    if let Some(f) = base {
        apply(&mut r, 2, OpKind::UpdateList { fields: vec![f] });
    }
    r
}

fn list_write(r: &mut Replica, f: ListField) {
    apply(r, 3, OpKind::UpdateList { fields: vec![f] });
}

fn profile_of(v: &Value) -> Result<Profile, String> {
    Ok(Profile {
        name: str_at(v, "name")?.to_owned(),
        avatar: opt_str(field(v, "avatar")?)?,
        color: str_at(v, "color")?.to_owned(),
    })
}

fn profile_json(p: &Profile) -> Value {
    json!({ "name": p.name, "avatar": p.avatar, "color": p.color })
}

/// An attachment record from a vector: `chunks` is how many chunk hashes
/// it names (their bytes don't matter to validity), `thumbnail` bytes or
/// null, `places` each `"relay"`, `{"inline": bytes}` or `{"link": text}`.
/// The key and file id are fixed.
fn attachment_of(v: &Value) -> Result<Attachment, String> {
    let places = field(v, "places")?
        .as_array()
        .ok_or("`places` isn't a list")?
        .iter()
        .map(|p| match p {
            Value::String(s) if s == "relay" => Ok(Place::Relay),
            _ => {
                if let Some(b) = p.get("inline") {
                    Ok(Place::Inline(bytes_of(b)?))
                } else if let Some(u) = p.get("link") {
                    Ok(Place::Link { url: text_of(u)? })
                } else {
                    Err(format!("unknown place {p}"))
                }
            }
        })
        .collect::<Result<Vec<_>, String>>()?;
    let chunks = u64_at(v, "chunks")?;
    let thumbnail = match field(v, "thumbnail")? {
        Value::Null => None,
        t => Some(bytes_of(t)?),
    };
    Ok(Attachment {
        name: text_of(field(v, "name")?)?,
        media_type: text_of(field(v, "media_type")?)?,
        size: u64_at(v, "size")?,
        file_id: [0x55; 16],
        key: [0x44; 32],
        chunks: (0..chunks).map(|_| [0xcc; 32]).collect(),
        thumbnail,
        places,
    })
}

// ---- runners: input → what a reader makes of it ----

/// `tag-name`: the stored form, and whether a write of the name as given
/// stands.
fn run_tag_name(input: &Value) -> Result<Value, String> {
    let name = text_of(field(input, "name")?)?;
    let stored = tag_name(&name);
    let mut r = task_replica();
    task_write(
        &mut r,
        TaskField::Tag {
            name: name.clone(),
            on: true,
        },
    );
    let task = r
        .snapshot()
        .task(TaskId::from_random_bytes(TASK))
        .ok_or("no task")?
        .clone();
    let stands = task.tags.iter().any(|t| t.name == name);
    Ok(json!({ "stored": stored, "write_stands": stands }))
}

/// `field-write`: whether one write of a field stands once it arrives.
/// Each write comes after a fixed setup, in its own later op:
///
/// - `list-name`, `task-title`, `task-notes`, `task-attachment`: a list of
///   tasks named `Home` with one task titled `Base`;
/// - `document-title`, `file-text`: a vault with one document titled
///   `Lease` that has one small inline file (the text is for that file);
/// - `all-day-reminder-time`: a personal list where 540 (09:00) was set;
/// - `my-profile`: a personal list holding the profile `Base`, no avatar,
///   `blue`;
/// - `saved-view-name`: a personal list, the view's other parts defaults;
/// - `person`: a personal list. Its `expect` also says what the profile
///   reads as when the write stands.
///
/// It stands when the field then reads as written.
fn run_field_write(input: &Value) -> Result<Value, String> {
    let name = str_at(input, "field")?;
    let value = field(input, "value")?;
    let task = TaskId::from_random_bytes(TASK);
    let doc = DocumentId::from_random_bytes(DOC);
    let stands = match name {
        "list-name" => {
            let text = text_of(value)?;
            let mut r = task_replica();
            list_write(&mut r, ListField::Name(text.clone()));
            let snap = r.snapshot();
            let list = snap
                .list(ListId::from_random_bytes(LIST))
                .ok_or("no list")?;
            list.name == text
        }
        "task-title" | "task-notes" => {
            let text = text_of(value)?;
            let mut r = task_replica();
            task_write(
                &mut r,
                if name == "task-title" {
                    TaskField::Title(text.clone())
                } else {
                    TaskField::Notes(Some(text.clone()))
                },
            );
            let snap = r.snapshot();
            let t = snap.task(task).ok_or("no task")?;
            if name == "task-title" {
                t.title == text
            } else {
                t.notes.as_deref() == Some(text.as_str())
            }
        }
        "task-attachment" => {
            let a = attachment_of(value)?;
            let mut r = task_replica();
            let id = AttachmentId::from_random_bytes(FILE);
            task_write(
                &mut r,
                TaskField::Attachment {
                    id,
                    attachment: Some(a),
                },
            );
            let snap = r.snapshot();
            snap.task(task)
                .ok_or("no task")?
                .attachments
                .iter()
                .any(|x| x.id == id)
        }
        "document-title" => {
            let text = text_of(value)?;
            let mut r = vault_replica(vec![]);
            document_write(&mut r, DocumentField::Title(text.clone()));
            r.snapshot().document(doc).ok_or("no document")?.title == text
        }
        "file-text" => {
            let text = text_of(value)?;
            let mut r = vault_replica(vec![]);
            let id = AttachmentId::from_random_bytes(FILE);
            document_write(
                &mut r,
                DocumentField::FileText {
                    id,
                    text: Some(text.clone()),
                },
            );
            r.snapshot()
                .document(doc)
                .ok_or("no document")?
                .texts
                .get(&id)
                == Some(&text)
        }
        "all-day-reminder-time" => {
            let at = match value {
                Value::Null => None,
                n => Some(
                    n.as_u64()
                        .and_then(|n| u16::try_from(n).ok())
                        .ok_or("not a u16")?,
                ),
            };
            let mut r = personal_replica(Some(ListField::AllDayReminderTime(Some(540))));
            list_write(&mut r, ListField::AllDayReminderTime(at));
            r.personal().all_day_reminder_time() == at
        }
        "my-profile" => {
            let p = profile_of(value)?;
            let mut r = personal_replica(Some(ListField::MyProfile(Profile {
                name: "Base".into(),
                avatar: None,
                color: "blue".into(),
            })));
            list_write(&mut r, ListField::MyProfile(p.clone()));
            r.personal().profile.map(|(_, p)| p) == Some(p)
        }
        "saved-view-name" => {
            let text = text_of(value)?;
            let id = ViewId::from_random_bytes(VIEW);
            let mut r = personal_replica(None);
            list_write(
                &mut r,
                ListField::View {
                    id,
                    view: Some(SavedView {
                        name: text.clone(),
                        sort_key: FractionalIndex::first(),
                        lists: vec![],
                        tags: vec![],
                        dates: 0,
                        flagged_only: false,
                        state: 0,
                        sort: 0,
                        group: 0,
                        extensions: Default::default(),
                    }),
                },
            );
            r.personal().views().get(&id).map(|v| v.name.clone()) == Some(text)
        }
        "person" => {
            let user = UserId(array(&bytes_at(value, "user")?)?);
            let keys = MemberKeys {
                sign: array(&bytes_at(value, "sign")?)?,
                agree: array(&bytes_at(value, "agree")?)?,
            };
            let profile = match field(value, "profile")? {
                Value::Null => None,
                p => Some(profile_of(p)?),
            };
            let mut r = personal_replica(None);
            list_write(
                &mut r,
                ListField::Person {
                    user,
                    keys,
                    profile,
                },
            );
            let people = r.personal().people;
            return Ok(match people.get(&user) {
                Some((_, p)) => json!({
                    "stands": true,
                    "profile": p.profile.as_ref().map(profile_json),
                }),
                None => json!({ "stands": false }),
            });
        }
        other => return Err(format!("unknown field `{other}`")),
    };
    Ok(json!({ "stands": stands }))
}

/// `document-kind`: what a `Kind` number reads as.
fn run_document_kind(input: &Value) -> Result<Value, String> {
    let n = u8::try_from(u64_at(input, "number")?).map_err(|e| e.to_string())?;
    let r = vault_replica(vec![DocumentField::Kind(n)]);
    let snap = r.snapshot();
    let d = snap
        .document(DocumentId::from_random_bytes(DOC))
        .ok_or("no document")?;
    Ok(json!({ "kind": format!("{:?}", d.kind) }))
}

/// `comment-text`: whether an op that adds a comment with this text (and
/// changes the task's title) is taken, judged by the list's log on
/// another device of the writer.
fn run_comment_text(input: &Value) -> Result<Value, String> {
    let text = text_of(field(input, "text")?)?;
    let mut alice = device(1);
    let me = alice.user_id().ok_or("no user")?;
    let list = alice.create_list("Home").map_err(|e| format!("{e:?}"))?;
    let task = alice
        .add_task(list, None, "Buy milk")
        .map_err(|e| format!("{e:?}"))?;
    alice
        .forge_task_write(
            list,
            task,
            vec![
                TaskField::Title("Buy oat milk".into()),
                TaskField::Comment {
                    id: CommentId::from_random_bytes([0x60; 16]),
                    comment: Some(Comment {
                        author: CommentAuthor::Member(me),
                        text: text.clone(),
                    }),
                },
            ],
        )
        .map_err(|e| format!("{e:?}"))?;
    let mut relay = MemoryRelay::new();
    let out = alice.outbox().to_vec();
    for o in &out {
        relay.append(o.list, std::slice::from_ref(&o.entry), NOW_MS);
    }
    alice.acknowledge(out.len());
    let mut phone = device_of(1, 1);
    phone.join_list(list, me);
    phone.receive(list, relay.fetch(list, 0, usize::MAX));
    let snap = phone.snapshot();
    let t = snap.task(task).ok_or("the task didn't arrive")?;
    let commented = t.comments.iter().any(|c| c.text == text);
    let retitled = t.title == "Buy oat milk";
    let refused = !phone.rejections(list).is_empty();
    if commented != retitled || commented == refused {
        return Err("the op was taken in part".to_owned());
    }
    Ok(json!({ "accepted": commented }))
}

/// A `file-seal` vector lists its chunks' bytes only for a file this small;
/// the hashes pin the bytes of larger ones.
const SMALL_FILE: usize = 1024;

/// `file-seal`: a file sealed chunk by chunk.
fn run_file_seal(input: &Value) -> Result<Value, String> {
    let key = FileKey::from_bytes(array(&bytes_at(input, "key")?)?);
    let id = FileId::from_bytes(array(&bytes_at(input, "file_id")?)?);
    let plain = bytes_of(field(input, "plaintext")?)?;
    let sealed = seal_file(&key, id, &plain).map_err(|e| format!("{e:?}"))?;
    let hashes: Vec<String> = sealed
        .manifest
        .chunk_hashes
        .iter()
        .map(|h| hex(h))
        .collect();
    let lengths: Vec<usize> = sealed.chunks.iter().map(Vec::len).collect();
    let mut out = json!({ "hashes": hashes, "lengths": lengths });
    if plain.len() <= SMALL_FILE {
        out["chunks"] = sealed.chunks.iter().map(|c| hex(c)).collect();
    }
    Ok(out)
}

/// `file-chunk-open`: one chunk opened against its file's record, or
/// refused (`plaintext` null).
fn run_file_chunk_open(input: &Value) -> Result<Value, String> {
    let key = FileKey::from_bytes(array(&bytes_at(input, "key")?)?);
    let id = FileId::from_bytes(array(&bytes_at(input, "file_id")?)?);
    let size = u64_at(input, "size")?;
    let hashes = field(input, "hashes")?
        .as_array()
        .ok_or("`hashes` isn't a list")?
        .iter()
        .map(|h| {
            h.as_str()
                .and_then(unhex)
                .ok_or_else(|| "a hash isn't hex".to_owned())
                .and_then(|b| array::<32>(&b))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let index = u32::try_from(u64_at(input, "index")?).map_err(|e| e.to_string())?;
    let chunk = bytes_at(input, "chunk")?;
    let plain = FileOpener::new(&key, id, &hashes, size)
        .and_then(|o| o.open_chunk(index, &chunk))
        .ok()
        .map(|p| hex(&p));
    Ok(json!({ "plaintext": plain }))
}

/// `inbox`: my Inbox's list id and epoch-0 key from my identity seed.
fn run_inbox(input: &Value) -> Result<Value, String> {
    let seed = IdentitySeed::from_bytes(array(&bytes_at(input, "identity_seed")?)?);
    let inbox = derive_inbox(&seed);
    Ok(json!({
        "list_id": hex(inbox.list.as_bytes()),
        "key": hex(inbox.key.expose_bytes()),
    }))
}

type Runner = fn(&Value) -> Result<Value, String>;

fn runner(kind: &str) -> Option<Runner> {
    Some(match kind {
        "tag-name" => run_tag_name,
        "field-write" => run_field_write,
        "document-kind" => run_document_kind,
        "comment-text" => run_comment_text,
        "file-seal" => run_file_seal,
        "file-chunk-open" => run_file_chunk_open,
        "inbox" => run_inbox,
        _ => return None,
    })
}

// ---- the vectors ----

struct Gen(Vec<Vector>);

impl Gen {
    /// A vector whose `expect` is what the core makes of `input`.
    fn add(&mut self, name: &str, kind: &str, anchor: &str, description: &str, input: Value) {
        let run = runner(kind).expect("a known kind");
        let expect = run(&input).unwrap_or_else(|e| panic!("{name}: {e}"));
        self.0.push(Vector::new(
            name,
            kind,
            &format!("{SECTION}#{anchor}"),
            description,
            input,
            expect,
        ));
    }

    /// The same, asserting the core says what the vector means to show.
    fn want(
        &mut self,
        name: &str,
        kind: &str,
        anchor: &str,
        description: &str,
        input: Value,
        want: Value,
    ) {
        self.add(name, kind, anchor, description, input);
        let got = &self.0.last().expect("just pushed").expect;
        assert_eq!(got, &want, "{name}");
    }
}

const TAGS: &str = "17-tags";
const TASKS: &str = "14-tasks";
const LISTS: &str = "13-list-fields";
const ATTACHMENTS: &str = "110-attachments-and-their-file-records";
const CHUNKS: &str = "1101-the-file-chunk-cipher";
const DOCUMENTS: &str = "111-vaults-and-documents";
const COMMENTS: &str = "19-comments";
const PROFILE: &str = "1121-profile";
const ALL_DAY: &str = "1122-all-day-reminder-time";
const PEOPLE: &str = "1123-people-i-know";
const VIEWS: &str = "1126-saved-views";
const INBOX: &str = "113-the-inbox-quick-list";

fn tags(g: &mut Gen) {
    let cases: [(&str, Value, Value, &str); 7] = [
        (
            "tag-trimmed-and-hashes-dropped",
            json!("  #Errands  "),
            json!({ "stored": "Errands", "write_stands": false }),
            "Leading white space and `#` are dropped and the ends trimmed. The name as typed isn't in stored form, so a write of it is ignored.",
        ),
        (
            "tag-stored-form-stands",
            json!("Errands"),
            json!({ "stored": "Errands", "write_stands": true }),
            "A name already in stored form: a write of it puts the tag on the task.",
        ),
        (
            "tag-at-sign-kept",
            json!("@errands"),
            json!({ "stored": "@errands", "write_stands": true }),
            "`@` isn't special: `@errands` keeps it.",
        ),
        (
            "tag-white-space-runs",
            json!("a \t\u{a0} b"),
            json!({ "stored": "a b", "write_stands": false }),
            "Every run of white space (Unicode White_Space, a no-break space included) becomes one space; a write with the run is ignored.",
        ),
        (
            "tag-control-character",
            json!("milk\u{7}"),
            json!({ "stored": null, "write_stands": false }),
            "A control character makes it no tag name.",
        ),
        (
            "tag-hash-space-hash",
            json!("# #x"),
            json!({ "stored": "x", "write_stands": false }),
            "Leading `#`s and white space are dropped until neither leads, so `# #x` is stored as `x`; a write of `# #x` as given is ignored.",
        ),
        (
            "tag-hash-x-ignored",
            json!("#x"),
            json!({ "stored": "x", "write_stands": false }),
            "`#x` isn't in stored form, so a write of it is ignored; a writer stores `x`.",
        ),
    ];
    for (name, input, want, description) in cases {
        g.want(
            name,
            "tag-name",
            TAGS,
            description,
            json!({ "name": input }),
            want,
        );
    }
    g.want(
        "tag-50-characters",
        "tag-name",
        TAGS,
        "50 characters is the longest name; characters are Unicode scalar values, so 50 `é` (100 bytes) fit.",
        json!({ "name": repeat("é", 50) }),
        json!({ "stored": "é".repeat(50), "write_stands": true }),
    );
    g.want(
        "tag-51-characters",
        "tag-name",
        TAGS,
        "51 characters is too long: no tag name.",
        json!({ "name": repeat("x", 51) }),
        json!({ "stored": null, "write_stands": false }),
    );
}

fn stands(
    g: &mut Gen,
    name: &str,
    anchor: &str,
    description: &str,
    field: &str,
    value: Value,
    ok: bool,
) {
    g.want(
        name,
        "field-write",
        anchor,
        description,
        json!({ "field": field, "value": value }),
        json!({ "stands": ok }),
    );
}

fn no_limits(g: &mut Gen) {
    stands(
        g,
        "task-title-no-limit",
        TASKS,
        "A task title has no limit of its own: 100 000 characters stand.",
        "task-title",
        repeat("x", 100_000),
        true,
    );
    stands(
        g,
        "task-notes-no-limit",
        TASKS,
        "Nor do notes: 100 000 characters stand.",
        "task-notes",
        repeat("x", 100_000),
        true,
    );
    stands(
        g,
        "list-name-no-limit",
        LISTS,
        "A list name has no limit of its own: 100 000 characters stand.",
        "list-name",
        repeat("x", 100_000),
        true,
    );
}

fn relay_file(size: u64, chunks: u64) -> Value {
    json!({
        "name": "scan.pdf",
        "media_type": "application/pdf",
        "size": size,
        "chunks": chunks,
        "thumbnail": null,
        "places": ["relay"],
    })
}

fn attachments(g: &mut Gen) {
    let mib: u64 = 1 << 20;
    let att = |g: &mut Gen, name: &str, description: &str, value: Value, ok: bool| {
        stands(
            g,
            name,
            ATTACHMENTS,
            description,
            "task-attachment",
            value,
            ok,
        );
    };
    att(
        g,
        "attachment-relay-one-chunk",
        "A 5-byte file on the relay: one chunk hash.",
        relay_file(5, 1),
        true,
    );
    att(
        g,
        "attachment-empty-file-one-chunk",
        "An empty file still has one chunk.",
        relay_file(0, 1),
        true,
    );
    att(
        g,
        "attachment-chunks-per-started-mib",
        "1 MiB and one byte needs two chunk hashes; one is ignored.",
        relay_file(mib + 1, 1),
        false,
    );
    att(
        g,
        "attachment-relay-past-10-mib",
        "10 MiB and one byte on the relay is too big.",
        relay_file(10 * mib + 1, 11),
        false,
    );
    att(
        g,
        "attachment-links-only-1-gib",
        "Behind links only, a file may be 1 GiB; a link starts with `https://` in any case.",
        json!({
            "name": "film.mp4",
            "media_type": "video/mp4",
            "size": 1024 * mib,
            "chunks": 1024,
            "thumbnail": null,
            "places": [{ "link": "HTTPS://cloud.example.org/f" }],
        }),
        true,
    );
    att(
        g,
        "attachment-link-not-https",
        "A link that isn't `https://` is ignored.",
        json!({
            "name": "scan.pdf",
            "media_type": "application/pdf",
            "size": 5,
            "chunks": 1,
            "thumbnail": null,
            "places": [{ "link": "http://cloud.example.org/f" }],
        }),
        false,
    );
    att(
        g,
        "attachment-link-with-space",
        "A link holding a space (byte 0x20) is ignored: a link is bytes 0x21 to 0x7E.",
        json!({
            "name": "scan.pdf",
            "media_type": "application/pdf",
            "size": 5,
            "chunks": 1,
            "thumbnail": null,
            "places": [{ "link": "https://cloud.example.org/my scan" }],
        }),
        false,
    );
    let inline = |len: usize, size: usize, extra: Option<&str>| {
        let mut places = vec![json!({ "inline": repeat("61", len) })];
        if let Some(p) = extra {
            places.push(json!(p));
        }
        json!({
            "name": "note.txt",
            "media_type": "text/plain",
            "size": size,
            "chunks": 0,
            "thumbnail": null,
            "places": places,
        })
    };
    att(
        g,
        "attachment-inline-32-kib",
        "An inline file of exactly 32 KiB, its size matching, no chunks.",
        inline(32 * 1024, 32 * 1024, None),
        true,
    );
    att(
        g,
        "attachment-inline-past-32-kib",
        "An inline file one byte past 32 KiB is ignored.",
        inline(32 * 1024 + 1, 32 * 1024 + 1, None),
        false,
    );
    att(
        g,
        "attachment-inline-not-alone",
        "An inline place must be the only place.",
        inline(5, 5, Some("relay")),
        false,
    );
    att(
        g,
        "attachment-name-untrimmed",
        "A name with white space around it is ignored.",
        json!({
            "name": " scan.pdf",
            "media_type": "application/pdf",
            "size": 5,
            "chunks": 1,
            "thumbnail": null,
            "places": ["relay"],
        }),
        false,
    );
    att(
        g,
        "attachment-thumbnail-past-16-kib",
        "A thumbnail one byte past 16 KiB is ignored.",
        json!({
            "name": "photo.jpg",
            "media_type": "image/jpeg",
            "size": 5,
            "chunks": 1,
            "thumbnail": repeat("ff", 16 * 1024 + 1),
            "places": ["relay"],
        }),
        false,
    );
}

fn documents(g: &mut Gen) {
    let title = |g: &mut Gen, name: &str, description: &str, value: Value, ok: bool| {
        stands(g, name, DOCUMENTS, description, "document-title", value, ok);
    };
    title(
        g,
        "document-title-200-characters",
        "200 characters is the longest title; 200 `é` are 400 bytes and still fit.",
        repeat("é", 200),
        true,
    );
    title(
        g,
        "document-title-201-characters",
        "A title of 201 characters is ignored on arrival.",
        repeat("x", 201),
        false,
    );
    title(
        g,
        "document-title-empty",
        "An empty title is ignored on arrival.",
        json!(""),
        false,
    );
    let text = |g: &mut Gen, name: &str, description: &str, value: Value, ok: bool| {
        stands(g, name, DOCUMENTS, description, "file-text", value, ok);
    };
    text(
        g,
        "file-text-32-kib",
        "A file's text of exactly 32 KiB (32 768 bytes: 16 384 `é`) stands.",
        repeat("é", 16_384),
        true,
    );
    text(
        g,
        "file-text-past-32-kib",
        "The limit is in bytes: 16 385 `é` are only 16 385 characters but 32 770 bytes, and are ignored on arrival.",
        repeat("é", 16_385),
        false,
    );
    g.want(
        "document-kind-unknown",
        "document-kind",
        DOCUMENTS,
        "A kind number the reader doesn't know reads as other.",
        json!({ "number": 9 }),
        json!({ "kind": "Other" }),
    );
}

fn comments(g: &mut Gen) {
    let cases: [(&str, Value, bool, &str); 5] = [
        (
            "comment-line-breaks-kept",
            json!("Two bottles\n\nOat, not soy"),
            true,
            "Line breaks inside a comment are kept.",
        ),
        (
            "comment-empty",
            json!(""),
            false,
            "An empty text refuses the whole op: the title change in it doesn't happen either.",
        ),
        (
            "comment-untrimmed",
            json!("Two bottles\n"),
            false,
            "A text with white space at an end isn't trimmed: the whole op is refused.",
        ),
        (
            "comment-4000-characters",
            repeat("😀", 4000),
            true,
            "4 000 characters is the longest text; 4 000 four-byte characters (16 000 bytes) fit.",
        ),
        (
            "comment-4001-characters",
            repeat("x", 4001),
            false,
            "A text of 4 001 characters refuses the whole op.",
        ),
    ];
    for (name, text, ok, description) in cases {
        g.want(
            name,
            "comment-text",
            COMMENTS,
            description,
            json!({ "text": text }),
            json!({ "accepted": ok }),
        );
    }
}

fn personal(g: &mut Gen) {
    let at = |g: &mut Gen, name: &str, description: &str, value: Value, ok: bool| {
        stands(
            g,
            name,
            ALL_DAY,
            description,
            "all-day-reminder-time",
            value,
            ok,
        );
    };
    at(
        g,
        "all-day-time-23-59",
        "1 439 (23:59) is the latest time.",
        json!(1439),
        true,
    );
    at(
        g,
        "all-day-time-1440",
        "1 440 or more is ignored on arrival: the time before it stays.",
        json!(1440),
        false,
    );
    at(
        g,
        "all-day-time-unset",
        "None unsets it.",
        json!(null),
        true,
    );

    let profile = |g: &mut Gen, name: &str, description: &str, value: Value, ok: bool| {
        stands(g, name, PROFILE, description, "my-profile", value, ok);
    };
    profile(
        g,
        "profile-60-characters",
        "A name of 60 characters (`é`, 2 bytes each), a drawn avatar and a color.",
        json!({ "name": "é".repeat(60), "avatar": "leaf", "color": "green" }),
        true,
    );
    profile(
        g,
        "profile-61-characters",
        "A name of 61 characters: the profile is ignored.",
        json!({ "name": "x".repeat(61), "avatar": null, "color": "green" }),
        false,
    );
    profile(
        g,
        "profile-empty-name-no-avatar",
        "The name may be empty and the avatar none.",
        json!({ "name": "", "avatar": null, "color": "green" }),
        true,
    );
    profile(
        g,
        "profile-unknown-avatar-kept",
        "A well-formed avatar id the reader doesn't draw is kept (and shown as the initial).",
        json!({ "name": "Ana", "avatar": "dragon", "color": "green" }),
        true,
    );
    profile(
        g,
        "profile-avatar-upper-case",
        "Ids are lower case: `Leaf` makes the profile invalid.",
        json!({ "name": "Ana", "avatar": "Leaf", "color": "green" }),
        false,
    );
    profile(
        g,
        "profile-empty-color",
        "The color is an id, so it can't be empty.",
        json!({ "name": "Ana", "avatar": null, "color": "" }),
        false,
    );

    let view = |g: &mut Gen, name: &str, description: &str, value: Value, ok: bool| {
        stands(g, name, VIEWS, description, "saved-view-name", value, ok);
    };
    view(
        g,
        "view-name-plain",
        "A trimmed name of 1–50 characters.",
        json!("Work"),
        true,
    );
    view(
        g,
        "view-name-50-characters",
        "50 characters is the longest name.",
        repeat("é", 50),
        true,
    );
    view(
        g,
        "view-name-51-characters",
        "A name of 51 characters: the view is ignored.",
        repeat("x", 51),
        false,
    );
    view(
        g,
        "view-name-untrimmed",
        "A name with white space at an end: ignored.",
        json!(" Work"),
        false,
    );

    let keys = |p: u8| {
        let id = identity(p);
        let public: &PublicIdentity = id.public();
        (
            hex(id.user_id().as_bytes()),
            hex(&public.sign),
            hex(&public.agree),
        )
    };
    let (user2, sign2, agree2) = keys(2);
    let (user3, _, _) = keys(3);
    g.want(
        "person-keys-match",
        "field-write",
        PEOPLE,
        "Person 2's keys under person 2's user id: remembered, with the profile.",
        json!({ "field": "person", "value": {
            "user": user2, "sign": sign2, "agree": agree2,
            "profile": { "name": "Bob", "avatar": "wave", "color": "blue" },
        }}),
        json!({ "stands": true, "profile": { "name": "Bob", "avatar": "wave", "color": "blue" } }),
    );
    g.want(
        "person-keys-dont-match",
        "field-write",
        PEOPLE,
        "Person 2's keys under person 3's user id: the keys don't derive the user, so the write is ignored.",
        json!({ "field": "person", "value": {
            "user": user3, "sign": sign2, "agree": agree2, "profile": null,
        }}),
        json!({ "stands": false }),
    );
    g.want(
        "person-invalid-profile",
        "field-write",
        PEOPLE,
        "Matching keys with an invalid profile: the person is remembered, the profile reads as none.",
        json!({ "field": "person", "value": {
            "user": user2, "sign": sign2, "agree": agree2,
            "profile": { "name": "x".repeat(61), "avatar": null, "color": "blue" },
        }}),
        json!({ "stands": true, "profile": null }),
    );
}

fn file_chunks(g: &mut Gen) {
    let key = hex(&[0x44; 32]);
    let id = hex(&[0x55; 16]);
    let seal = |plain: Value| json!({ "key": key, "file_id": id, "plaintext": plain });
    g.add(
        "chunk-seal-hello",
        "file-seal",
        CHUNKS,
        "The spec's example: `hello` under key `44`×32 and file id `55`×16 is one chunk, the last, of 5 + 17 bytes.",
        seal(json!(hex(b"hello"))),
    );
    g.add(
        "chunk-seal-empty",
        "file-seal",
        CHUNKS,
        "An empty file is one empty last chunk: 17 bytes, version and tag.",
        seal(json!("")),
    );
    g.add(
        "chunk-seal-two-chunks",
        "file-seal",
        CHUNKS,
        "1 MiB and one byte is two chunks: 1 MiB (not last), then 1 byte (last).",
        seal(repeat("00", (1 << 20) + 1)),
    );

    // Opening: the `hello` chunk, then ways it must fail.
    let file_key = FileKey::from_bytes([0x44; 32]);
    let sealed =
        seal_file(&file_key, FileId::from_bytes([0x55; 16]), b"hello").expect("a small file seals");
    let chunk = sealed.chunks[0].clone();
    let hash = hex(&chunk_hash(&chunk));
    let open = |file_id: &str, size: u64, hashes: Vec<String>, index: u32, chunk: &[u8]| {
        json!({
            "key": key, "file_id": file_id, "size": size,
            "hashes": hashes, "index": index, "chunk": hex(chunk),
        })
    };
    let hello = json!({ "plaintext": hex(b"hello") });
    let refused = json!({ "plaintext": null });
    g.want(
        "chunk-open-hello",
        "file-chunk-open",
        CHUNKS,
        "The `hello` chunk opens against its hash, size and index.",
        open(&id, 5, vec![hash.clone()], 0, &chunk),
        hello,
    );
    let mut tampered = chunk.clone();
    tampered[3] ^= 0x01;
    g.want(
        "chunk-open-tampered",
        "file-chunk-open",
        CHUNKS,
        "One ciphertext bit flipped: the hash no longer matches, so it is refused before decrypting.",
        open(&id, 5, vec![hash.clone()], 0, &tampered),
        refused.clone(),
    );
    g.want(
        "chunk-open-tampered-rehashed",
        "file-chunk-open",
        CHUNKS,
        "The same flipped chunk, with a record naming its new hash: the AEAD tag fails.",
        open(&id, 5, vec![hex(&chunk_hash(&tampered))], 0, &tampered),
        refused.clone(),
    );
    let mut v2 = chunk.clone();
    v2[0] = 0x02;
    g.want(
        "chunk-open-unknown-version",
        "file-chunk-open",
        CHUNKS,
        "Version byte 0x02, with a record naming that chunk's hash: it can't be opened.",
        open(&id, 5, vec![hex(&chunk_hash(&v2))], 0, &v2),
        refused.clone(),
    );
    g.want(
        "chunk-open-wrong-size",
        "file-chunk-open",
        CHUNKS,
        "The record says 6 bytes: the last chunk must be 6 + 17 bytes, so the 22-byte chunk is refused.",
        open(&id, 6, vec![hash.clone()], 0, &chunk),
        refused.clone(),
    );
    g.want(
        "chunk-open-other-file",
        "file-chunk-open",
        CHUNKS,
        "The chunk under another file id (`56`×16): the id is in the nonce and AAD, so it fails.",
        open(&hex(&[0x56; 16]), 5, vec![hash.clone()], 0, &chunk),
        refused.clone(),
    );
    g.want(
        "chunk-open-moved",
        "file-chunk-open",
        CHUNKS,
        "The chunk sealed as chunk 0 offered as chunk 1 (the last) of a file of 1 MiB + 5 bytes: the index is in the nonce and AAD, so it fails.",
        open(&id, (1 << 20) + 5, vec![hex(&[0; 32]), hash.clone()], 1, &chunk),
        refused.clone(),
    );
    g.want(
        "chunk-open-count-mismatch",
        "file-chunk-open",
        CHUNKS,
        "A record of 5 bytes naming two chunk hashes: the count doesn't match the size, so nothing opens.",
        open(&id, 5, vec![hash.clone(), hash], 0, &chunk),
        refused,
    );
}

fn inbox(g: &mut Gen) {
    g.add(
        "inbox-of-person-1",
        "inbox",
        INBOX,
        "Person 1's Inbox: its list id and epoch-0 key, derived from the identity seed alone, so every device of theirs makes the same list.",
        json!({ "identity_seed": hex(seed_of(1).expose_bytes()) }),
    );
}

/// This section's vector file, as the core generates it.
pub fn generate() -> File {
    let mut g = Gen(Vec::new());
    tags(&mut g);
    no_limits(&mut g);
    comments(&mut g);
    attachments(&mut g);
    file_chunks(&mut g);
    documents(&mut g);
    personal(&mut g);
    inbox(&mut g);
    File {
        format: FORMAT,
        section: SECTION.to_owned(),
        title: "The data model".to_owned(),
        vectors: g.0,
    }
}

/// Checks every vector of `file` against the core, from the JSON alone:
/// one line per failure, naming its vector.
pub fn check(file: &File) -> Vec<String> {
    check_each(file, |v| {
        let run = runner(&v.kind)?;
        Some(run(&v.input).and_then(|got| {
            if got == v.expect {
                Ok(())
            } else {
                Err(format!("expected {}, the core says {got}", v.expect))
            }
        }))
    })
}
