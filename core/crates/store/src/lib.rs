//! A device's local storage (docs/adr/0010).
//!
//! Storage is a set of named records. Every value is sealed with the
//! device's [`LocalStoreKey`], derived from the identity seed that lives in
//! the platform keychain, so the database alone reveals no content and no
//! keys.
//!
//! | record | holds |
//! |---|---|
//! | `meta` | format version, user id, device id |
//! | `device` | clock and outbox (`Workspace::save_device`) |
//! | `list/<id>` | the list's local state (`Workspace::save_list`) |
//! | `base/<id>` | the checkpoint the list's log starts at, if any (`Workspace::save_checkpoint`, docs/adr/0029) |
//! | `log/<id>/<seq>` | one server log entry, as received, from the checkpoint or snapshot the log starts at |
//! | `app/<name>` | what the client layer keeps (`app/sidebar`: my groups, ADR 0015; `app/session`: the relay login) |
//!
//! A browser guest's storage ([`load_guest`]) has the same records, sealed
//! with a key from a random secret the browser keeps beside them (a guest
//! has no identity seed). Its `meta` holds the share link and the guest
//! key instead of a user id, so a reload needs neither the link in the
//! address bar nor a new guest key (docs/adr/0020).
//!
//! [`Persister`] works without I/O: after each change it returns only the
//! writes needed (a new log entry, a changed list, the records of a list
//! no longer followed deleted), and [`load`] rebuilds
//! a workspace from the records by replaying its logs. Native apps write
//! the records to a SQLite file ([`SqliteFile`]); the web app will write
//! the same records to IndexedDB.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(not(target_arch = "wasm32"))]
mod sqlite;

#[cfg(not(target_arch = "wasm32"))]
pub use sqlite::SqliteFile;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use todomu_crypto::{GuestKey, Identity, IdentitySeed, LocalStoreKey};
use todomu_model::{DeviceId, ListId, ShareLinkId, UserId};
use todomu_sync::{Env, LogEntry, Received, RestoreError, StoredList, Workspace};
use zeroize::Zeroizing;

/// The record layout version, in `meta`.
pub const FORMAT_V1: u32 = 1;

/// One stored record: a name and its sealed value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The record's name, e.g. `meta` or `list/<id>` (see the table above).
    pub name: String,
    /// The value sealed with the store key, bound to the name.
    pub value: Vec<u8>,
}

/// A change to storage: put a sealed value, or delete (`None`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Write {
    /// The record's name.
    pub name: String,
    /// The new sealed value, or `None` to delete the record.
    pub value: Option<Vec<u8>>,
}

/// Errors from loading or writing storage.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// Reading or writing the database failed.
    #[error("storage: {0}")]
    Io(String),
    /// A record is missing, can't be opened or doesn't parse.
    #[error("storage is damaged: {0}")]
    Damaged(String),
    /// `meta` doesn't open with this key or names another user; for a
    /// guest, the stored link isn't the one asked for.
    #[error("this storage belongs to another identity")]
    WrongIdentity,
    /// `meta` has a format above [`FORMAT_V1`]; carries that format.
    #[error("this storage was written by a newer version (format {0})")]
    TooNew(u32),
    /// The records open, but the workspace can't be rebuilt from them.
    #[error("can't restore: {0}")]
    Restore(#[from] RestoreError),
}

#[derive(Serialize, Deserialize)]
struct Meta {
    format: u32,
    user: UserId,
    device: DeviceId,
}

/// A guest's `meta`: the link it opened (secret included) and its key.
#[derive(Serialize, Deserialize)]
struct GuestMeta {
    format: u32,
    link: ShareLinkId,
    device: DeviceId,
    share_url: String,
    key: [u8; 32],
}

impl Drop for GuestMeta {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.share_url.zeroize();
        self.key.zeroize();
    }
}

fn list_name(l: ListId) -> String {
    format!("list/{l}")
}

fn base_name(l: ListId) -> String {
    format!("base/{l}")
}

/// Zero-padded so names sort in log order.
fn log_name(l: ListId, seq: usize) -> String {
    format!("log/{l}/{seq:012}")
}

fn app_name(name: &str) -> String {
    format!("app/{name}")
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Where a stored checkpoint sits, and the log chain there
/// (docs/adr/0028, 0029).
type BaseAt = (usize, [u8; 32]);

/// Writes queued by [`Persister::changes`], applied with
/// [`Persister::written`] once storage holds them.
#[derive(Debug, Default)]
pub struct Batch {
    /// The writes, in the order to apply them.
    pub writes: Vec<Write>,
    hashes: Vec<(String, [u8; 32])>,
    /// Each list's stored log entries after the batch, `start..end`.
    log_lens: Vec<(ListId, (usize, usize))>,
    /// The chain after each list's stored entries (docs/adr/0028).
    log_heads: Vec<(ListId, [u8; 32])>,
    /// Each list's stored checkpoint after the batch, by position.
    bases: Vec<(ListId, Option<BaseAt>)>,
    /// Records deleted.
    gone: Vec<String>,
}

impl Batch {
    /// Whether there is nothing to write.
    pub fn is_empty(&self) -> bool {
        self.writes.is_empty()
    }

    /// Deletes `list`'s stored log entries `from..to`. Last one first: cut
    /// short, what is left is still a log without a gap.
    fn forget_log(&mut self, list: ListId, from: usize, to: usize) {
        for seq in (from..to).rev() {
            self.writes.push(Write {
                name: log_name(list, seq),
                value: None,
            });
        }
    }

    fn delete(&mut self, name: String) {
        self.writes.push(Write {
            name: name.clone(),
            value: None,
        });
        self.gone.push(name);
    }
}

/// Knows what storage holds, and turns a workspace into the writes that
/// bring it up to date.
pub struct Persister {
    key: LocalStoreKey,
    /// The `meta` record, encoded.
    meta: Zeroizing<Vec<u8>>,
    /// Digest of the plaintext last written per record.
    written: HashMap<String, [u8; 32]>,
    /// Log entries stored per list: positions `start..end`.
    log_lens: BTreeMap<ListId, (usize, usize)>,
    /// The chain after each list's stored entries (docs/adr/0028): when
    /// the workspace's differs at that length, it rewound its log, and the
    /// stored one is written afresh.
    log_heads: BTreeMap<ListId, [u8; 32]>,
    /// Where each list's stored checkpoint sits. A checkpoint changes only
    /// with its position, so a save needn't encode and hash it again.
    /// With the chain there (docs/adr/0028): a device that rewound its
    /// log may take a different checkpoint at the same position.
    bases: BTreeMap<ListId, BaseAt>,
}

impl std::fmt::Debug for Persister {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Persister")
            .field("records", &self.written.len())
            .finish_non_exhaustive()
    }
}

impl Persister {
    fn seal(&self, name: &str, plain: &[u8]) -> Result<Vec<u8>, StoreError> {
        self.key
            .seal(name, plain)
            .map_err(|e| StoreError::Io(format!("sealing {name}: {e}")))
    }

    fn put(&self, batch: &mut Batch, name: String, plain: &[u8]) -> Result<(), StoreError> {
        let d = digest(plain);
        if self.written.get(&name) == Some(&d) {
            return Ok(());
        }
        batch.writes.push(Write {
            value: Some(self.seal(&name, plain)?),
            name: name.clone(),
        });
        batch.hashes.push((name, d));
        Ok(())
    }

    /// The writes that bring storage up to `ws`, plus the client's `app`
    /// records. Nothing is assumed written until [`written`](Self::written).
    pub fn changes<E: Env>(
        &self,
        ws: &Workspace<E>,
        app: &[(&str, &[u8])],
    ) -> Result<Batch, StoreError> {
        let mut b = Batch::default();
        self.put(&mut b, "meta".into(), &self.meta)?;
        self.put(&mut b, "device".into(), &ws.save_device())?;
        for list in ws.lists() {
            let local = ws.save_list(list).expect("followed list");
            self.put(&mut b, list_name(list), &local)?;
            // The checkpoint the log starts at (docs/adr/0029), written
            // before the entries it stands in for go.
            let stored = self.bases.get(&list).copied();
            let at_chain = ws.checkpoint_at(list).and_then(|at| {
                let head = ws.log_head_at(list, at as u64)?;
                Some((at, head.hash))
            });
            match at_chain {
                Some(at) if stored == Some(at) => {}
                Some(at) => {
                    let cp = ws.save_checkpoint(list).expect("a checkpoint");
                    self.put(&mut b, base_name(list), &cp)?;
                    b.bases.push((list, Some(at)));
                }
                None if stored.is_some() || self.written.contains_key(&base_name(list)) => {
                    b.delete(base_name(list));
                    b.bases.push((list, None));
                }
                None => {}
            }
            let start = ws.log_start(list);
            let log = ws.log(list);
            let end = start + log.len();
            let (s0, e0) = self.log_lens.get(&list).copied().unwrap_or((start, start));
            // The workspace rewound its log (docs/adr/0028): what is stored
            // differs from it, though it may be as long.
            let rewound = e0 > s0
                && ws.log_head_at(list, e0 as u64).map(|h| h.hash)
                    != self.log_heads.get(&list).copied();
            // A log that starts earlier or ends sooner than the stored
            // one: the list was dropped and is followed again. All of it
            // is written anew, as is a rewound one. Otherwise what a
            // checkpoint or a snapshot stands in for goes, and what's new
            // comes.
            let fresh = start < s0 || end < e0 || rewound;
            if fresh {
                b.forget_log(list, s0, e0);
            } else {
                // First one first: what is left is still a log without a
                // gap, after its checkpoint.
                for seq in s0..start.min(e0) {
                    b.writes.push(Write {
                        name: log_name(list, seq),
                        value: None,
                    });
                }
            }
            let write_from = if fresh { start } else { e0.max(start) };
            for (i, e) in log.iter().enumerate().skip(write_from - start) {
                let name = log_name(list, start + i);
                b.writes.push(Write {
                    value: Some(self.seal(&name, &e.encode())?),
                    name,
                });
            }
            if (start, end) != (s0, e0) || rewound {
                b.log_lens.push((list, (start, end)));
                if let Some(head) = ws.log_head(list) {
                    b.log_heads.push((list, head.hash));
                }
            }
        }
        // A list no longer followed leaves storage, or a restart would
        // bring its old log back if it is ever followed again.
        let followed: BTreeSet<ListId> = ws.lists().into_iter().collect();
        for (&list, &(s0, e0)) in &self.log_lens {
            if followed.contains(&list) {
                continue;
            }
            b.forget_log(list, s0, e0);
            b.log_lens.push((list, (0, 0)));
        }
        for name in self.written.keys() {
            let dropped = name
                .strip_prefix("list/")
                .or_else(|| name.strip_prefix("base/"))
                .and_then(parse_list)
                .is_some_and(|l| !followed.contains(&l));
            if dropped {
                b.writes.push(Write {
                    name: name.clone(),
                    value: None,
                });
                b.gone.push(name.clone());
            }
        }
        for (name, value) in app {
            self.put(&mut b, app_name(name), value)?;
        }
        Ok(b)
    }

    /// Records that storage now holds `batch`.
    pub fn written(&mut self, batch: Batch) {
        self.written.extend(batch.hashes);
        for name in &batch.gone {
            self.written.remove(name);
        }
        self.log_lens.extend(batch.log_lens);
        self.log_lens.retain(|_, (start, end)| end > start);
        self.log_heads.extend(batch.log_heads);
        let lens = &self.log_lens;
        self.log_heads.retain(|l, _| lens.contains_key(l));
        for (list, at) in batch.bases {
            match at {
                Some(at) => self.bases.insert(list, at),
                None => self.bases.remove(&list),
            };
        }
        let written = &self.written;
        self.bases
            .retain(|l, _| written.contains_key(&base_name(*l)));
    }
}

/// What [`load`] found.
#[derive(Debug)]
pub struct Loaded<E: Env> {
    /// The workspace, restored or fresh.
    pub workspace: Workspace<E>,
    /// Knows what storage holds, for the next [`Persister::changes`].
    pub persister: Persister,
    /// The client's `app/…` records, opened.
    pub app: BTreeMap<String, Zeroizing<Vec<u8>>>,
    /// Whether storage was empty (a fresh install).
    pub fresh: bool,
}

/// Opens storage for `seed`. Empty storage starts a fresh device with
/// `new_device`; otherwise the stored device continues, its logs replayed.
pub fn load<E: Env>(
    seed: &IdentitySeed,
    env: E,
    new_device: DeviceId,
    records: impl IntoIterator<Item = Record>,
) -> Result<Loaded<E>, StoreError> {
    let key = LocalStoreKey::derive(seed);
    let identity = Identity::from_seed(seed.clone());
    let user = identity.user_id();

    let (meta, opened) = open_all(&key, records)?;
    let Some(meta) = meta else {
        let workspace = Workspace::new(new_device, env, identity);
        let meta = encode(&Meta {
            format: FORMAT_V1,
            user,
            device: new_device,
        });
        return Ok(fresh(workspace, key, meta));
    };
    let meta_bytes = meta;
    let meta: Meta = postcard::from_bytes(&meta_bytes)
        .map_err(|_| StoreError::Damaged("meta doesn't parse".into()))?;
    if meta.format > FORMAT_V1 {
        return Err(StoreError::TooNew(meta.format));
    }
    if meta.user != user {
        return Err(StoreError::WrongIdentity);
    }
    let device = meta.device;
    let meta = encode(&meta);
    let mut parts = parts(opened, &meta)?;
    let lists = std::mem::take(&mut parts.lists);
    let workspace = Workspace::restore_stored(device, env, identity, &parts.device, lists)?;
    Ok(parts.loaded(workspace, key, meta))
}

/// Opens a browser guest's storage, sealed with a key from `secret`.
/// Empty storage starts a fresh guest of `share_url` (required then) with
/// `new_device` and a new guest key. Otherwise the stored guest
/// continues, with the link it stored: `share_url`, if given, must be a
/// link with the same id.
pub fn load_guest<E: Env>(
    secret: &[u8; 32],
    env: E,
    new_device: DeviceId,
    share_url: Option<&str>,
    records: impl IntoIterator<Item = Record>,
) -> Result<Loaded<E>, StoreError> {
    let key = LocalStoreKey::for_guest(secret);
    let wanted = share_url
        .map(|u| {
            todomu_crypto::parse_share_url(u)
                .map(|l| l.link)
                .map_err(|_| StoreError::Damaged("not a share link".into()))
        })
        .transpose()?;
    let (meta, opened) = open_all(&key, records)?;
    let Some(meta_bytes) = meta else {
        let Some(url) = share_url else {
            return Err(StoreError::Damaged("nothing stored for this link".into()));
        };
        let guest = GuestKey::generate().map_err(|e| StoreError::Io(e.to_string()))?;
        let meta = GuestMeta {
            format: FORMAT_V1,
            link: wanted.expect("parsed above"),
            device: new_device,
            share_url: url.to_string(),
            key: guest.expose_bytes(),
        };
        let workspace = Workspace::new_guest_with_key(new_device, env, url, guest)
            .map_err(|_| StoreError::Damaged("not a share link".into()))?;
        return Ok(fresh(workspace, key, encode(&meta)));
    };
    let meta: GuestMeta = postcard::from_bytes(&meta_bytes)
        .map_err(|_| StoreError::Damaged("meta doesn't parse".into()))?;
    if meta.format > FORMAT_V1 {
        return Err(StoreError::TooNew(meta.format));
    }
    if wanted.is_some_and(|l| l != meta.link) {
        return Err(StoreError::WrongIdentity);
    }
    let mut parts = parts(opened, &meta_bytes)?;
    let lists = std::mem::take(&mut parts.lists);
    let workspace = Workspace::restore_guest_stored(
        meta.device,
        env,
        &meta.share_url,
        GuestKey::from_bytes(meta.key),
        &parts.device,
        lists,
    )?;
    let meta = encode(&meta);
    Ok(parts.loaded(workspace, key, meta))
}

fn encode<T: Serialize>(v: &T) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(postcard::to_allocvec(v).expect("meta always serializes"))
}

fn fresh<E: Env>(
    workspace: Workspace<E>,
    key: LocalStoreKey,
    meta: Zeroizing<Vec<u8>>,
) -> Loaded<E> {
    Loaded {
        workspace,
        persister: Persister {
            key,
            meta,
            written: HashMap::new(),
            log_lens: BTreeMap::new(),
            log_heads: BTreeMap::new(),
            bases: BTreeMap::new(),
        },
        app: BTreeMap::new(),
        fresh: true,
    }
}

type Opened = BTreeMap<String, Zeroizing<Vec<u8>>>;
/// `meta` opened, if stored, and every other record opened.
type OpenedAll = (Option<Zeroizing<Vec<u8>>>, Opened);

/// Opens every record: `meta` (if stored) and the rest. If `meta` doesn't
/// open, the usual cause is another identity's storage, not damage.
fn open_all(
    key: &LocalStoreKey,
    records: impl IntoIterator<Item = Record>,
) -> Result<OpenedAll, StoreError> {
    let mut records: Vec<Record> = records.into_iter().collect();
    let meta = match records.iter().position(|r| r.name == "meta") {
        Some(i) => {
            let r = records.swap_remove(i);
            Some(
                key.open(&r.name, &r.value)
                    .map_err(|_| StoreError::WrongIdentity)?,
            )
        }
        None => None,
    };
    let mut opened = BTreeMap::new();
    for r in records {
        let plain = key
            .open(&r.name, &r.value)
            .map_err(|_| StoreError::Damaged(format!("record {} doesn't open", r.name)))?;
        opened.insert(r.name, plain);
    }
    if meta.is_none() && !opened.is_empty() {
        return Err(StoreError::Damaged("no meta record".into()));
    }
    Ok((meta, opened))
}

/// The stored records sorted out, for restoring a workspace.
struct Parts {
    device: Zeroizing<Vec<u8>>,
    lists: Vec<StoredList>,
    written: HashMap<String, [u8; 32]>,
    log_lens: BTreeMap<ListId, (usize, usize)>,
    app: BTreeMap<String, Zeroizing<Vec<u8>>>,
}

impl Parts {
    fn loaded<E: Env>(
        self,
        workspace: Workspace<E>,
        key: LocalStoreKey,
        meta: Zeroizing<Vec<u8>>,
    ) -> Loaded<E> {
        let log_heads = self
            .log_lens
            .iter()
            .filter_map(|(l, (_, end))| Some((*l, workspace.log_head_at(*l, *end as u64)?.hash)))
            .collect();
        let bases = workspace
            .lists()
            .into_iter()
            .filter(|l| self.written.contains_key(&base_name(*l)))
            .filter_map(|l| {
                let at = workspace.checkpoint_at(l)?;
                Some((l, (at, workspace.log_head_at(l, at as u64)?.hash)))
            })
            .collect();
        Loaded {
            workspace,
            persister: Persister {
                key,
                meta,
                written: self.written,
                log_lens: self.log_lens,
                log_heads,
                bases,
            },
            app: self.app,
            fresh: false,
        }
    }
}

fn parts(opened: Opened, meta: &[u8]) -> Result<Parts, StoreError> {
    let mut written = HashMap::new();
    written.insert("meta".to_string(), digest(meta));
    let mut device_state = None;
    let mut locals: BTreeMap<ListId, Zeroizing<Vec<u8>>> = BTreeMap::new();
    let mut bases: BTreeMap<ListId, Zeroizing<Vec<u8>>> = BTreeMap::new();
    // Each list's log from its first stored position.
    let mut logs: BTreeMap<ListId, (usize, Vec<Received>)> = BTreeMap::new();
    let mut app = BTreeMap::new();
    // BTreeMap order: each list's log entries arrive in sequence.
    for (name, plain) in opened {
        let damaged = || StoreError::Damaged(format!("record {name}"));
        let mut parts = name.splitn(3, '/');
        match (parts.next(), parts.next(), parts.next()) {
            (Some("device"), None, None) => {
                written.insert(name.clone(), digest(&plain));
                device_state = Some(plain);
            }
            (Some("list"), Some(id), None) => {
                let id = parse_list(id).ok_or_else(damaged)?;
                written.insert(name.clone(), digest(&plain));
                locals.insert(id, plain);
            }
            (Some("base"), Some(id), None) => {
                let id = parse_list(id).ok_or_else(damaged)?;
                written.insert(name.clone(), digest(&plain));
                bases.insert(id, plain);
            }
            (Some("log"), Some(id), Some(seq)) => {
                let id = parse_list(id).ok_or_else(damaged)?;
                let seq: usize = seq.parse().map_err(|_| damaged())?;
                // Past the genesis, it starts at a checkpoint or a
                // snapshot (docs/adr/0029): restoring checks which.
                let (start, log) = logs.entry(id).or_insert((seq, Vec::new()));
                if seq != *start + log.len() {
                    return Err(StoreError::Damaged(format!("list {id}: log has a gap")));
                }
                log.push(Received::decode(&plain).map_err(|_| damaged())?);
            }
            (Some("app"), Some(rest), None) => {
                written.insert(name.clone(), digest(&plain));
                app.insert(rest.to_string(), plain);
            }
            _ => return Err(damaged()),
        }
    }
    let device = device_state.ok_or_else(|| StoreError::Damaged("no device record".into()))?;
    if let Some(orphan) = logs.keys().find(|l| !locals.contains_key(l)) {
        return Err(StoreError::Damaged(format!("log without list {orphan}")));
    }
    if let Some(orphan) = bases.keys().find(|l| !locals.contains_key(l)) {
        return Err(StoreError::Damaged(format!(
            "checkpoint without list {orphan}"
        )));
    }
    // Without a checkpoint, a log starts at the genesis or at a snapshot.
    for (id, (start, log)) in &logs {
        let at_snapshot = matches!(log.first().map(|r| &r.entry), Some(LogEntry::Snapshot(_)));
        if *start > 0 && !bases.contains_key(id) && !at_snapshot {
            return Err(StoreError::Damaged(format!("list {id}: log has a gap")));
        }
    }
    let log_lens = logs
        .iter()
        .map(|(l, (start, v))| (*l, (*start, start + v.len())))
        .collect();
    let lists = locals
        .into_iter()
        .map(|(id, local)| {
            let (start, log) = logs.remove(&id).unwrap_or_default();
            StoredList {
                id,
                local,
                checkpoint: bases.remove(&id),
                start,
                log,
            }
        })
        .collect();
    Ok(Parts {
        device,
        lists,
        written,
        log_lens,
        app,
    })
}

fn parse_list(s: &str) -> Option<ListId> {
    let u = uuid::Uuid::try_parse(s).ok()?;
    (u.hyphenated().to_string() == s).then_some(ListId(u))
}
