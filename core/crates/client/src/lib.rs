//! The app-facing API of the Rust core.
//!
//! Most users want the `todomu` crate, which re-exports this one as the
//! library's main entry and says which parts of it are the public API.
//!
//! Both bindings wrap this crate and add nothing: `todomu-ffi` (UniFFI,
//! for the Swift and Kotlin apps) and `todomu-wasm` (wasm-bindgen, for
//! the web app). Keeping one surface here means the three apps can't drift
//! apart, and the bindings stay mechanical.
//!
//! The surface is deliberately plain: ids, dates and time zones are
//! strings (formats in [`text`]), results are plain records
//! ([`ListItem`], [`TaskItem`], …), and every failure is a
//! [`ClientError`].
//!
//! Sync with the relay is sans-I/O ([`Client::sync_start`]): the core
//! produces each HTTP request and the app sends it.
//!
//! Storage ([`Client::open`], [`Client::open_records`]) saves after every
//! change, sealed with a key derived from the identity seed (ADR 0010).
//!
//! Reminders ([`Client::reminder_plan`]) are planned here from local data;
//! the app registers them with the OS.
//!
//! Sharing (`sharing`): members and roles, invitation links, share links
//! for browser guests, and the guest client itself.
//!
//! Invitations (`invitations`): my contact links, and the invitations
//! that came through them (docs/adr/0022).
//!
//! Groups (`sidebar`): my own arrangement of my lists, kept on this device.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

// With the `uniffi` feature (todomu-ffi turns it on, nothing else does)
// this crate is the UniFFI component the Swift and Kotlin bindings are
// generated from: the records derive the UniFFI traits where they are
// declared, and `ffi` has the exported calls.
#[cfg(feature = "uniffi")]
uniffi::setup_scaffolding!("todomu");
#[cfg(feature = "uniffi")]
mod ffi;

mod attachments;
mod comments;
mod convert;
mod documents;
mod guest;
mod helpers;
mod import;
mod invitations;
mod letter;
mod moving;
mod outside;
mod pairing;
mod records;
mod recovery;
mod search;
mod session;
mod share;
mod sharing;
mod sidebar;
mod subtasks;
mod sync;
mod tags;
pub mod text;
mod typed;
mod views;
mod web_push;

mod editor;
mod export;
mod rrule;

// The re-exports marked `#[doc(hidden)]` are the apps' shell (the task
// editors' rules, scanned letters, typed dates, the share sheet, the
// sidebar's groups, web push, Siri and Shortcuts): the bindings use them,
// but they aren't part of the library's API and may change in any
// release. The `todomu` crate's docs say what is public.
#[doc(hidden)]
pub use editor::*;
pub use export::{
    ExportFile, ExportFormat, ExportLeftOut, ExportReason, IMPORTED_QUICK_LIST, todomu_file_import,
};
pub use helpers::{help_poll, help_result, new_help_request, parse_help_link, resume_help_request};
pub use import::*;
#[doc(hidden)]
pub use letter::{LetterDate, LetterDatePurpose, LetterReading, LetterTask, read_letter};
pub use pairing::{pairing_poll, pairing_result, pairing_start};
pub use records::*;
pub use recovery::{new_identity, recovery_phrase, restore_identity};
pub use search::{SNIPPET_MAX, SearchField, SearchHit, SearchKind, SearchRange};
#[doc(hidden)]
pub use share::{MAX_SHARED_TITLE, SharedTask, shared_task};
#[doc(hidden)]
pub use sidebar::{GroupItem, SidebarLists};
pub use tags::{MAX_TAG_SUGGESTIONS, TagItem};
#[doc(hidden)]
pub use text::link_kind;
pub use todomu_sync::Env;
#[cfg(not(target_arch = "wasm32"))]
pub use todomu_sync::SystemEnv;
#[doc(hidden)]
pub use typed::{TypedKind, TypedPart, TypedTask, typed_task};
#[doc(hidden)]
pub use web_push::{web_push_key_request, web_push_key_result};

use chrono::{DateTime, NaiveDate, NaiveTime, Timelike, Utc};
use std::collections::BTreeMap;
use text::*;
use todomu_crypto::{Identity, IdentitySeed};
use todomu_model::{
    DeviceId, ListAppearance, ReminderOffset, ReminderRule, Snapshot, Task, TaskState, Tz,
    ViewSettings,
};
use todomu_reminders::ReminderSettings;
#[cfg(not(target_arch = "wasm32"))]
use todomu_store::SqliteFile;
use todomu_store::{Persister, Record, Write};
use todomu_sync::{SyncEngine, Workspace};

/// The name my Inbox is created with and kept under in its log
/// (docs/adr/0027).
pub const INBOX_NAME: &str = "Inbox";

/// The name the apps show for my Inbox: "Quick List" (docs/adr/0045).
/// Every list name the core hands out has it; the log keeps
/// [`INBOX_NAME`].
pub const INBOX_LABEL: &str = "Quick List";

/// A list's name as the apps show it: [`INBOX_LABEL`] for my Inbox.
fn shown_name(l: &todomu_model::List, inbox: Option<todomu_model::ListId>) -> String {
    if Some(l.id) == inbox {
        INBOX_LABEL.to_string()
    } else {
        l.name.clone()
    }
}

/// The core's version, so an app can log which core it runs.
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// The icons a list can have (Bootstrap Icons names), in the order the
/// picker shows them. The first is the default.
pub fn list_icons() -> Vec<String> {
    ListAppearance::ICONS.map(String::from).to_vec()
}

/// The colors a list's circle can have: the color themes' names.
pub fn list_colors() -> Vec<String> {
    ListAppearance::COLORS.map(String::from).to_vec()
}

/// A new identity seed from the OS random source. This is the one secret
/// the app must keep (in the Keychain or Block Store); everything else is
/// derived from it.
pub fn new_identity_seed() -> Result<Vec<u8>, ClientError> {
    let seed = IdentitySeed::generate().map_err(|e| ClientError::Internal {
        reason: e.to_string(),
    })?;
    Ok(seed.expose_bytes().to_vec())
}

/// A new device id. Generate it once per install and keep it.
pub fn new_device_id() -> Result<String, ClientError> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|e| ClientError::Internal {
        reason: e.to_string(),
    })?;
    Ok(DeviceId::from_random_bytes(b).0.to_string())
}

/// Up to `count` dates of a series after `after` (`YYYY-MM-DD`), for
/// showing "next: …" while someone edits how a task repeats.
pub fn recurrence_dates(
    recurrence: &Recurrence,
    after: &str,
    count: u32,
) -> Result<Vec<String>, ClientError> {
    let rec = convert::model_recurrence(recurrence)?;
    let count = usize::try_from(count).unwrap_or(usize::MAX).min(1000);
    Ok(rec
        .dates_after(parse_date(after)?, count)
        .into_iter()
        .map(date_text)
        .collect())
}

/// The user id an identity seed belongs to (64 hex digits). Deterministic,
/// so all three bindings must print the same id for the same seed.
pub fn user_id_for_seed(seed: &[u8]) -> Result<String, ClientError> {
    Ok(user_id_text(&identity(seed)?.user_id()))
}

fn seed(seed: &[u8]) -> Result<IdentitySeed, ClientError> {
    let bytes: [u8; 32] = seed
        .try_into()
        .map_err(|_| ClientError::invalid("an identity seed is 32 bytes"))?;
    Ok(IdentitySeed::from_bytes(bytes))
}

fn identity(s: &[u8]) -> Result<Identity, ClientError> {
    Ok(Identity::from_seed(seed(s)?))
}

/// What storage held: the workspace, and what the client layer keeps.
type Loaded<E> = (
    Workspace<E>,
    Persister,
    Tz,
    sidebar::Layout,
    invitations::Reported,
    moving::MoveState,
    session::Login,
    helpers::Seen,
);

/// Where a client keeps its state.
enum Persistence {
    /// Nothing is saved ([`Client::new`]).
    None,
    /// A SQLite file the core writes itself (native apps).
    #[cfg(not(target_arch = "wasm32"))]
    File {
        file: SqliteFile,
        persister: Persister,
    },
    /// Writes queued for the app to store (the web app, in IndexedDB).
    Records {
        persister: Persister,
        queued: Vec<Write>,
    },
}

impl std::fmt::Debug for Persistence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Persistence::None => "None",
            #[cfg(not(target_arch = "wasm32"))]
            Persistence::File { .. } => "File",
            Persistence::Records { .. } => "Records",
        })
    }
}

/// One device's view of its user's lists and tasks.
#[derive(Debug)]
pub struct Client<E: Env> {
    ws: Workspace<E>,
    tz: Tz,
    settings: ViewSettings,
    reminder_settings: ReminderSettings,
    layout: sidebar::Layout,
    /// The invitations this device has told the app about.
    reported: invitations::Reported,
    engine: Option<SyncEngine>,
    /// This device's push token, handed to every sync engine.
    push: Option<todomu_protocol::PushToken>,
    /// Web push changes made before a sync engine existed (docs/adr/0024),
    /// handed to the first one.
    web_push: Vec<(String, todomu_sync::WebPushAction)>,
    /// The login as stored, until a sync engine for its relay takes it
    /// up (issue #64; a guest's too, docs/adr/0020), and the relays that
    /// know this identity (issue #98).
    login: session::Login,
    /// A guest whose last sync round the relay refused its link.
    link_refused: bool,
    /// A move to a new identity under way, or done (docs/adr/0025).
    move_state: moving::MoveState,
    /// The newest help notice this device has shown (docs/adr/0053).
    help_seen: helpers::Seen,
    /// Attachments being sealed (docs/adr/0026), by upload id. Not saved:
    /// one cut off by the app quitting is cancelled, and its chunks go
    /// with the next `take_chunk_deletions`.
    uploads: BTreeMap<String, attachments::Upload>,
    /// The newest ticks' undos (#103), by token. Not saved.
    tick_undos: TickUndos,
    /// The comments known when the sync round began (docs/adr/0040), to
    /// tell which ones it brought. Not saved.
    comments_before: Option<comments::Known>,
    /// The search index (docs/adr/0049), in memory only. Not saved.
    search: search::Index,
    persist: Persistence,
}

/// How many ticks [`Client::undo_complete`] can still undo: the apps show
/// at most 3 Undo toasts at once.
pub const MAX_TICK_UNDOS: usize = 16;

#[derive(Debug, Default)]
struct TickUndos {
    serial: u64,
    kept: std::collections::VecDeque<(String, todomu_sync::TickUndo)>,
}

impl<E: Env> Client<E> {
    /// Opens the core for a signed-in user on this device. `time_zone` is
    /// the device's IANA zone (such as `Europe/Berlin`); update it with
    /// [`Client::set_time_zone`] when the device changes zone.
    pub fn new(
        env: E,
        device_id: &str,
        identity_seed: &[u8],
        time_zone: &str,
    ) -> Result<Self, ClientError> {
        let device = uuid::Uuid::try_parse(device_id)
            .map_err(|_| ClientError::invalid(format!("not a device id: {device_id:?}")))?;
        let mut env = env;
        let help_seen = helpers::Seen(env.now_ms());
        let mut c = Self {
            ws: Workspace::new(DeviceId(device), env, identity(identity_seed)?),
            tz: parse_time_zone(time_zone)?,
            settings: ViewSettings::default(),
            reminder_settings: ReminderSettings::default(),
            layout: sidebar::Layout::default(),
            reported: invitations::Reported::default(),
            engine: None,
            push: None,
            web_push: Vec::new(),
            login: session::Login::default(),
            link_refused: false,
            uploads: Default::default(),
            tick_undos: Default::default(),
            comments_before: None,
            search: Default::default(),
            move_state: moving::MoveState::default(),
            help_seen,
            persist: Persistence::None,
        };
        c.make_inbox();
        Ok(c)
    }

    /// Makes my Inbox if this device doesn't have it yet (docs/adr/0027):
    /// whenever a client opens with an identity, which covers a new
    /// identity, a paired device and a restore. Best effort: `inbox`
    /// tries again.
    fn make_inbox(&mut self) {
        if self.ws.user_id().is_some() {
            let _ = self.ws.ensure_inbox(INBOX_NAME);
        }
    }

    fn loaded(
        env: E,
        identity_seed: &[u8],
        time_zone: &str,
        records: Vec<Record>,
    ) -> Result<Loaded<E>, ClientError> {
        let tz = parse_time_zone(time_zone)?;
        let seed = seed(identity_seed)?;
        let mut env = env;
        let now = env.now_ms();
        let mut b = [0u8; 16];
        getrandom::getrandom(&mut b).map_err(|e| ClientError::Internal {
            reason: e.to_string(),
        })?;
        let loaded = todomu_store::load(&seed, env, DeviceId::from_random_bytes(b), records)?;
        let layout = match loaded.app.get(sidebar::RECORD) {
            Some(bytes) => sidebar::Layout::decode(bytes)?,
            None => sidebar::Layout::default(),
        };
        let reported = match loaded.app.get(invitations::RECORD) {
            Some(bytes) => invitations::Reported::decode(bytes)?,
            None => invitations::Reported::default(),
        };
        let move_state = loaded
            .app
            .get(moving::RECORD)
            .map(|b| moving::MoveState::decode(b))
            .unwrap_or_default();
        let login = session::stored(&loaded.app);
        // A device with no record yet counts what came before as seen.
        let help_seen = loaded
            .app
            .get(helpers::RECORD)
            .and_then(|b| helpers::Seen::decode(b))
            .unwrap_or(helpers::Seen(now));
        let mut workspace = loaded.workspace;
        attachments::restore(&mut workspace, &loaded.app);
        Ok((
            workspace,
            loaded.persister,
            tz,
            layout,
            reported,
            move_state,
            login,
            help_seen,
        ))
    }

    /// Opens the device's database at `path`, creating it on first use, and
    /// saves every change to it from then on. The device id is created and
    /// kept in the database. Set the platform's file protection on the
    /// directory (iOS: `completeUntilFirstUserAuthentication`).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn open(
        env: E,
        path: &std::path::Path,
        identity_seed: &[u8],
        time_zone: &str,
    ) -> Result<Self, ClientError> {
        let file = SqliteFile::open(path)?;
        let (ws, persister, tz, layout, reported, move_state, login, help_seen) =
            Self::loaded(env, identity_seed, time_zone, file.load()?)?;
        let mut c = Self {
            ws,
            tz,
            settings: ViewSettings::default(),
            reminder_settings: ReminderSettings::default(),
            layout,
            reported,
            engine: None,
            push: None,
            web_push: Vec::new(),
            login,
            link_refused: false,
            uploads: Default::default(),
            tick_undos: Default::default(),
            comments_before: None,
            search: Default::default(),
            move_state,
            help_seen,
            persist: Persistence::File { file, persister },
        };
        c.make_inbox();
        c.save()?;
        Ok(c)
    }

    /// Opens a device from records the app stored (the web app, from
    /// IndexedDB). Changes are queued; collect them with
    /// [`Client::take_writes`] and store them in order.
    pub fn open_records(
        env: E,
        identity_seed: &[u8],
        time_zone: &str,
        records: Vec<StoredRecord>,
    ) -> Result<Self, ClientError> {
        let records = records
            .into_iter()
            .map(|r| Record {
                name: r.name,
                value: r.value,
            })
            .collect();
        let (ws, persister, tz, layout, reported, move_state, login, help_seen) =
            Self::loaded(env, identity_seed, time_zone, records)?;
        let mut c = Self {
            ws,
            tz,
            settings: ViewSettings::default(),
            reminder_settings: ReminderSettings::default(),
            layout,
            reported,
            engine: None,
            push: None,
            web_push: Vec::new(),
            login,
            link_refused: false,
            uploads: Default::default(),
            tick_undos: Default::default(),
            comments_before: None,
            search: Default::default(),
            move_state,
            help_seen,
            persist: Persistence::Records {
                persister,
                queued: Vec::new(),
            },
        };
        c.make_inbox();
        c.save()?;
        Ok(c)
    }

    /// The writes queued since the last call, oldest first (only for a
    /// client opened with [`Client::open_records`]). Store them all, in
    /// one transaction if the storage has them; if that fails, reopen.
    pub fn take_writes(&mut self) -> Vec<StoredWrite> {
        let Persistence::Records { queued, .. } = &mut self.persist else {
            return Vec::new();
        };
        // Only the last write per record matters.
        let mut last: BTreeMap<String, Option<Vec<u8>>> = BTreeMap::new();
        for w in queued.drain(..) {
            last.insert(w.name, w.value);
        }
        last.into_iter()
            .map(|(name, value)| StoredWrite { name, value })
            .collect()
    }

    /// This device's id (kept in storage for a stored client).
    pub fn device_id(&self) -> String {
        self.ws.device().0.to_string()
    }

    /// Saves what changed since the last save.
    fn save(&mut self) -> Result<(), ClientError> {
        let layout = self.layout.encode();
        let reported = self.reported.encode();
        let session = self.session_record();
        let moving = self.move_state.encode();
        let files = self.ws.files().encode();
        let help_seen = self.help_seen.encode();
        let mut app: Vec<(&str, &[u8])> = vec![
            (sidebar::RECORD, &layout),
            (invitations::RECORD, &reported),
            (session::RECORD, &session),
            (attachments::RECORD, &files),
        ];
        if self.ws.guest_link().is_none() {
            app.push((moving::RECORD, &moving));
            app.push((helpers::RECORD, &help_seen));
        }
        let app = app.as_slice();
        match &mut self.persist {
            Persistence::None => Ok(()),
            #[cfg(not(target_arch = "wasm32"))]
            Persistence::File { file, persister } => {
                let batch = persister.changes(&self.ws, app)?;
                file.apply(&batch.writes)?;
                persister.written(batch);
                Ok(())
            }
            Persistence::Records { persister, queued } => {
                let batch = persister.changes(&self.ws, app)?;
                queued.extend(batch.writes.iter().cloned());
                persister.written(batch);
                Ok(())
            }
        }
    }

    /// Saves, then passes `r` through. If saving fails, the change happened
    /// in memory but not on disk: the app should reopen the client.
    fn saved<T>(&mut self, r: T) -> Result<T, ClientError> {
        self.save()?;
        Ok(r)
    }

    pub(crate) fn save_after_sync(&mut self, step: SyncStep) -> SyncStep {
        match self.save() {
            Ok(()) => step,
            Err(e) => SyncStep::Done {
                report: SyncReport {
                    problem: Some(SyncProblem {
                        kind: SyncProblemKind::Storage,
                        code: None,
                        retry_after_ms: None,
                        detail: e.to_string(),
                    }),
                    ..SyncReport::default()
                },
            },
        }
    }

    /// My user id (64 hex digits); empty for a browser guest, who has none.
    pub fn user_id(&self) -> String {
        self.ws
            .user_id()
            .map(|u| user_id_text(&u))
            .unwrap_or_default()
    }

    /// Changes the device's IANA time zone (such as `Europe/Berlin`), which
    /// local times, Today and reminders follow.
    pub fn set_time_zone(&mut self, time_zone: &str) -> Result<(), ClientError> {
        self.tz = parse_time_zone(time_zone)?;
        Ok(())
    }

    /// The device's IANA time zone, as last set.
    pub fn time_zone(&self) -> String {
        self.tz.name().to_string()
    }

    fn now(&mut self) -> DateTime<Utc> {
        let ms = self.ws.env_mut().now_ms();
        i64::try_from(ms)
            .ok()
            .and_then(DateTime::from_timestamp_millis)
            .unwrap_or(DateTime::<Utc>::MAX_UTC)
    }

    fn today_date(&mut self) -> NaiveDate {
        self.now().with_timezone(&self.tz).date_naive()
    }

    // ---- lists ----

    /// The user's lists in their order, archived ones included. My Inbox
    /// comes first (docs/adr/0027).
    pub fn lists(&self) -> Vec<ListItem> {
        let snap = self.ws.snapshot();
        let me = self.ws.user_id();
        let inbox = self.ws.inbox_id();
        self.ordered_lists(&snap)
            .into_iter()
            .map(|l| ListItem {
                id: l.id.to_string(),
                name: shown_name(l, inbox),
                open_tasks: count(
                    snap.tasks
                        .iter()
                        .filter(|t| t.list_id == l.id && t.is_open() && !t.is_subtask()),
                ),
                shared: l.members.len() > 1 || l.share_links.iter().any(|s| !s.revoked),
                archived: l.archived,
                my_role: me
                    .and_then(|u| l.members.iter().find(|m| m.user == u))
                    .map(|m| convert::role(m.role)),
                can_edit: self.ws.can_edit(l.id),
                icon: l.appearance.icon.clone(),
                color: l.appearance.color.clone(),
                inbox: Some(l.id) == inbox,
            })
            .collect()
    }

    /// The snapshot's lists of tasks in their order, my Inbox first.
    /// Vaults aren't among them (docs/adr/0047).
    fn ordered_lists<'a>(&self, snap: &'a Snapshot) -> Vec<&'a todomu_model::List> {
        let inbox = self.ws.inbox_id();
        let mut lists: Vec<_> = snap
            .lists
            .iter()
            .filter(|l| l.kind == todomu_model::ListKind::Tasks)
            .collect();
        lists.sort_by(|a, b| {
            (Some(b.id) == inbox)
                .cmp(&(Some(a.id) == inbox))
                .then_with(|| todomu_model::list_order(a, b))
        });
        lists
    }

    /// My Inbox's list id (docs/adr/0027): where tasks made outside a list
    /// go (Today, Upcoming, widgets, Siri, links). The same list on all my
    /// devices. Made if this device doesn't have it yet. A guest has none
    /// (`NotAllowed`).
    pub fn inbox(&mut self) -> Result<String, ClientError> {
        if self.ws.user_id().is_none() {
            return Err(ClientError::NotAllowed);
        }
        let had = self
            .ws
            .inbox_id()
            .is_some_and(|id| self.ws.lists().contains(&id));
        let id = self.ws.ensure_inbox(INBOX_NAME)?;
        if !had {
            self.save()?;
        }
        Ok(id.to_string())
    }

    /// `list`, refused if it is my Inbox: it can't be renamed, shared,
    /// archived, deleted or left.
    pub(crate) fn not_inbox(&self, list: &str) -> Result<todomu_model::ListId, ClientError> {
        let id = parse_list_id(list)?;
        if self.ws.is_inbox(id) {
            return Err(ClientError::InboxFixed);
        }
        Ok(id)
    }

    /// Creates a list of mine named `name`; returns its id.
    pub fn create_list(&mut self, name: &str) -> Result<String, ClientError> {
        let r = self.ws.create_list(name)?.to_string();
        self.saved(r)
    }

    /// Renames a list. Not my Inbox (`InboxFixed`).
    pub fn rename_list(&mut self, list: &str, name: &str) -> Result<(), ClientError> {
        self.ws.rename_list(self.not_inbox(list)?, name)?;
        self.save()
    }

    /// Sets the list's icon and color for everyone in it (issue #52).
    /// `color` `None`: each person's own theme color.
    ///
    /// Pass both as the app shows them: only the one that differs from
    /// [`ListItem`] is written, so someone else's change to the other, or
    /// an icon only a newer app knows, stays.
    pub fn set_list_appearance(
        &mut self,
        list: &str,
        icon: &str,
        color: Option<String>,
    ) -> Result<(), ClientError> {
        let known = ListAppearance::ICONS.contains(&icon)
            && color
                .as_deref()
                .is_none_or(|c| ListAppearance::COLORS.contains(&c));
        if !known {
            return Err(ClientError::invalid("an icon and color the app knows"));
        }
        let appearance = ListAppearance {
            icon: icon.to_string(),
            color,
        };
        self.ws
            .set_list_appearance(parse_list_id(list)?, appearance)?;
        self.save()
    }

    /// Archives or brings back a list. Not my Inbox (`InboxFixed`).
    pub fn set_list_archived(&mut self, list: &str, archived: bool) -> Result<(), ClientError> {
        self.ws.set_list_archived(self.not_inbox(list)?, archived)?;
        self.save()
    }

    /// Deletes a list. Not my Inbox (`InboxFixed`).
    pub fn delete_list(&mut self, list: &str) -> Result<(), ClientError> {
        self.ws.delete_list(self.not_inbox(list)?)?;
        self.save()
    }

    // ---- tasks ----

    /// Adds a task at the end of the list.
    pub fn add_task(&mut self, list: &str, title: &str) -> Result<String, ClientError> {
        let r = self
            .ws
            .add_task(parse_list_id(list)?, None, title)?
            .to_string();
        self.saved(r)
    }

    /// Adds a sub-task at the end of `parent`'s sub-tasks.
    pub fn add_subtask(&mut self, parent: &str, title: &str) -> Result<String, ClientError> {
        let parent = parse_task_id(parent)?;
        let list = self.task_model(parent)?.list_id;
        let r = self.ws.add_task(list, Some(parent), title)?.to_string();
        self.saved(r)
    }

    /// Changes a task's title.
    pub fn set_title(&mut self, task: &str, title: &str) -> Result<(), ClientError> {
        self.ws.set_title(parse_task_id(task)?, title)?;
        self.save()
    }

    /// Changes a task's notes; `None` clears them.
    pub fn set_notes(&mut self, task: &str, notes: Option<String>) -> Result<(), ClientError> {
        self.ws.set_notes(parse_task_id(task)?, notes)?;
        self.save()
    }

    /// Plans a task for a day or time (formats in [`text`]); `None` clears
    /// the plan.
    pub fn set_planned_for(&mut self, task: &str, when: Option<&str>) -> Result<(), ClientError> {
        let when = when.map(parse_when).transpose()?;
        self.ws.set_planned_for(parse_task_id(task)?, when)?;
        self.save()
    }

    /// Sets when a task is due (a day or a time, formats in [`text`]);
    /// `None` clears the deadline.
    pub fn set_deadline(&mut self, task: &str, when: Option<&str>) -> Result<(), ClientError> {
        let when = when.map(parse_when).transpose()?;
        self.ws.set_deadline(parse_task_id(task)?, when)?;
        self.save()
    }

    /// Flags or unflags a task (docs/adr/0039). Flagged tasks come first in
    /// Today: flagging clears the task's place there (docs/adr/0043).
    pub fn set_flagged(&mut self, task: &str, flagged: bool) -> Result<(), ClientError> {
        self.ws.set_flagged(parse_task_id(task)?, flagged)?;
        self.save()
    }

    /// A task's extension fields (docs/adr/0046): each name with its
    /// value, one CBOR item.
    pub fn task_extension_fields(
        &self,
        task: &str,
    ) -> Result<std::collections::BTreeMap<String, Vec<u8>>, ClientError> {
        Ok(self.ws.task_extensions(parse_task_id(task)?))
    }

    /// Sets (`Some`, one CBOR item in its deterministic form) or deletes
    /// (`None`) extension field `name` (`domain/field`) on a task
    /// (docs/adr/0046). [`ClientError::NeedsNewerApps`] while someone on
    /// the list runs an app that can't read it.
    pub fn set_task_extension_field(
        &mut self,
        task: &str,
        name: &str,
        value: Option<Vec<u8>>,
    ) -> Result<(), ClientError> {
        self.ws
            .set_task_extension(parse_task_id(task)?, name, value)?;
        self.save()
    }

    /// A list's extension fields (docs/adr/0046).
    pub fn list_extension_fields(
        &self,
        list: &str,
    ) -> Result<std::collections::BTreeMap<String, Vec<u8>>, ClientError> {
        Ok(self.ws.list_extensions(parse_list_id(list)?))
    }

    /// Sets or deletes extension field `name` on a list, as
    /// [`Client::set_task_extension_field`].
    pub fn set_list_extension_field(
        &mut self,
        list: &str,
        name: &str,
        value: Option<Vec<u8>>,
    ) -> Result<(), ClientError> {
        self.ws
            .set_list_extension(parse_list_id(list)?, name, value)?;
        self.save()
    }

    /// Makes a task repeat, or replaces how it repeats ("edit the series");
    /// `None` stops it repeating. The task moves to the series' first
    /// occurrence from today, keeping its time of day. Moving just one
    /// occurrence is [`Client::set_planned_for`].
    pub fn set_recurrence(
        &mut self,
        task: &str,
        recurrence: Option<Recurrence>,
    ) -> Result<(), ClientError> {
        let id = parse_task_id(task)?;
        let rec = recurrence
            .as_ref()
            .map(convert::model_recurrence)
            .transpose()?;
        let today = self.today_date();
        self.ws.set_recurrence(id, rec, today)?;
        self.save()
    }

    /// Assigns a task to a member or a share link's guests, or to nobody.
    pub fn set_assignee(
        &mut self,
        task: &str,
        assignee: Option<Assignee>,
    ) -> Result<(), ClientError> {
        let a = assignee.as_ref().map(convert::model_assignee).transpose()?;
        self.ws.set_assignee(parse_task_id(task)?, a)?;
        self.save()
    }

    /// Replaces a task's reminders (at most 8, each at most 31 days
    /// before). Re-plan afterwards.
    pub fn set_reminders(
        &mut self,
        task: &str,
        reminders: Vec<Reminder>,
    ) -> Result<(), ClientError> {
        let rules = reminders.iter().map(reminder_rule).collect();
        self.ws.set_reminders(parse_task_id(task)?, rules)?;
        self.save()
    }

    /// Moves a task to `index` among its siblings as the views show them
    /// (clamped to the end): the open tasks of `list_tasks` for a task, all
    /// of the parent's sub-tasks for a sub-task.
    pub fn move_task(&mut self, task: &str, index: u32) -> Result<(), ClientError> {
        let index = usize::try_from(index).unwrap_or(usize::MAX);
        self.ws.move_task(parse_task_id(task)?, index)?;
        self.save()
    }

    /// Moves a task to `index` in Today as [`today`](Self::today) shows
    /// it: `priority`, then `rest`, counted as one list. A task stays in its
    /// section: an index past it is clamped to its edge (docs/adr/0044). The order is mine, kept in my personal list for all my devices;
    /// a task not in Today is `InvalidInput` (docs/adr/0043, #112).
    pub fn move_today_task(&mut self, task: &str, index: u32) -> Result<(), ClientError> {
        let id = parse_task_id(task)?;
        let index = usize::try_from(index).unwrap_or(usize::MAX);
        let (now, tz) = (self.now(), self.tz);
        self.ws
            .move_today_task(id, index, now, tz, &self.settings)?;
        self.save()
    }

    /// Ticks a task off. A recurring task moves on to its next occurrence.
    pub fn complete(&mut self, task: &str) -> Result<(), ClientError> {
        let id = parse_task_id(task)?;
        let (now, tz) = (self.now(), self.tz);
        self.ws.complete(id, now, tz)?;
        self.save()
    }

    /// Ticks a task off as [`complete`](Self::complete) does and returns a
    /// token for [`undo_complete`](Self::undo_complete), for the apps'
    /// Undo toast (#103). The token lives in memory only, for the
    /// [`MAX_TICK_UNDOS`] newest ticks.
    pub fn complete_with_undo(&mut self, task: &str) -> Result<String, ClientError> {
        let id = parse_task_id(task)?;
        let (now, tz) = (self.now(), self.tz);
        let undo = self.ws.complete(id, now, tz)?;
        self.tick_undos.serial += 1;
        let token = format!("{task}/{}", self.tick_undos.serial);
        self.tick_undos.kept.push_back((token.clone(), undo));
        while self.tick_undos.kept.len() > MAX_TICK_UNDOS {
            self.tick_undos.kept.pop_front();
        }
        self.saved(token)
    }

    /// Puts a task ticked by [`complete_with_undo`](Self::complete_with_undo)
    /// back exactly as it was (#103): open again, or for a repeating task
    /// back on its old date with its sub-tasks as they were. Syncs like
    /// any edit. A token is used once; an unknown one (used, too old, or
    /// from before the app restarted) is `InvalidInput` and changes
    /// nothing.
    pub fn undo_complete(&mut self, token: &str) -> Result<(), ClientError> {
        let at = self
            .tick_undos
            .kept
            .iter()
            .position(|(t, _)| t == token)
            .ok_or_else(|| ClientError::InvalidInput {
                reason: "this tick can no longer be undone".into(),
            })?;
        let (_, undo) = self.tick_undos.kept.remove(at).expect("found above");
        self.ws.undo_complete(&undo)?;
        self.save()
    }

    /// Lets a task go: closed without being done.
    pub fn let_go(&mut self, task: &str) -> Result<(), ClientError> {
        self.ws.let_go(parse_task_id(task)?)?;
        self.save()
    }

    /// Opens a done or let-go task again.
    pub fn reopen(&mut self, task: &str) -> Result<(), ClientError> {
        self.ws.reopen(parse_task_id(task)?)?;
        self.save()
    }

    /// Deletes a task, and the sub-tasks shown under it, for everyone in
    /// the list.
    pub fn delete_task(&mut self, task: &str) -> Result<(), ClientError> {
        self.ws.delete_task(parse_task_id(task)?)?;
        self.save()
    }

    /// Deletes every task of [`list_done_tasks`](Self::list_done_tasks)
    /// with its sub-tasks (#101): for everyone in a shared list. Done
    /// sub-tasks of an open task stay. Returns the deleted tasks' ids for
    /// [`restore_tasks`](Self::restore_tasks), which undoes it.
    pub fn delete_done_tasks(&mut self, list: &str) -> Result<Vec<String>, ClientError> {
        let ids = self.ws.delete_closed_tasks(parse_list_id(list)?)?;
        self.saved(ids.iter().map(ToString::to_string).collect())
    }

    /// Brings deleted tasks of `list` back as they were, sub-tasks
    /// included: the undo of [`delete_done_tasks`](Self::delete_done_tasks)
    /// or [`delete_task`](Self::delete_task). Syncs like any edit.
    pub fn restore_tasks(&mut self, list: &str, tasks: Vec<String>) -> Result<(), ClientError> {
        let list = parse_list_id(list)?;
        let ids = tasks
            .iter()
            .map(|t| parse_task_id(t))
            .collect::<Result<Vec<_>, _>>()?;
        self.ws.restore_tasks(list, &ids)?;
        self.save()
    }

    /// Duplicates a task (#92): a new open task right after it in its
    /// list, with the same title, notes, planned date, deadline,
    /// recurrence, reminders, assignee and attachments (the same files,
    /// not copied), and new copies of its open sub-tasks. A sub-task's
    /// duplicate is a sub-task right after it, under the same parent.
    /// Returns the new task's id.
    pub fn duplicate_task(&mut self, task: &str) -> Result<String, ClientError> {
        let r = self.ws.duplicate_task(parse_task_id(task)?)?.to_string();
        self.saved(r)
    }

    /// Moves a task to the end of `list`'s tasks (#91, #92) and returns
    /// its id there, which is new: lists are encrypted apart, so a move is
    /// a copy plus a delete (docs/adr/0027). Title, notes, status, dates,
    /// recurrence, reminders, attachments and sub-tasks go with it; the
    /// assignee only if they're in `list` too. A sub-task becomes a task
    /// there. Refused (`NotAllowed`, `NoKey`, `UnknownList`) before
    /// anything changes unless I may change tasks in both lists. Within
    /// its own list, a task stays as it is (same id) and a sub-task
    /// becomes a task at the end.
    pub fn move_task_to_list(&mut self, task: &str, list: &str) -> Result<String, ClientError> {
        let r = self
            .ws
            .move_task_to_list(parse_task_id(task)?, parse_list_id(list)?)?
            .to_string();
        self.saved(r)
    }

    // ---- task links (docs/adr/0027) ----

    /// A link that opens this task for the people in its list:
    /// `https://todomu.app/task#<list>.<task>`. It holds no key or secret.
    pub fn task_link(&self, task: &str) -> Result<String, ClientError> {
        let snap = self.ws.snapshot();
        let t = snap
            .task(parse_task_id(task)?)
            .ok_or(ClientError::UnknownTask)?;
        Ok(text::task_link(TASK_LINK_BASE, &t.list_id, &t.id))
    }

    /// The list and task a task link names, and whether I can see that
    /// task (`found`). `None` for anything that isn't a task link.
    pub fn open_task_link(&self, text: &str) -> Option<TaskLinkTarget> {
        let (list, task) = parse_task_link(text)?;
        let found = self
            .ws
            .snapshot()
            .task(task)
            .is_some_and(|t| t.list_id == list);
        Some(TaskLinkTarget {
            list: list.to_string(),
            task: task.to_string(),
            found,
        })
    }

    // ---- views ----

    /// One task, as the lists show it (`UnknownTask` if there's none).
    pub fn task(&self, task: &str) -> Result<TaskItem, ClientError> {
        let snap = self.ws.snapshot();
        let t = snap
            .task(parse_task_id(task)?)
            .ok_or(ClientError::UnknownTask)?;
        Ok(task_item(&snap, t))
    }

    /// One list: open top-level tasks in order, each with its sub-tasks.
    pub fn list_tasks(&self, list: &str) -> Result<Vec<TaskItem>, ClientError> {
        let list = parse_list_id(list)?;
        let snap = self.ws.snapshot();
        snap.list(list).ok_or(ClientError::UnknownList)?;
        Ok(snap
            .list_view(list)
            .iter()
            .filter_map(|e| snap.task(e.task))
            .map(|t| task_item(&snap, t))
            .collect())
    }

    /// One list's done and let-go top-level tasks, each with its
    /// sub-tasks, the most recently closed first (#101, docs/adr/0033).
    pub fn list_done_tasks(&self, list: &str) -> Result<Vec<TaskItem>, ClientError> {
        let list = parse_list_id(list)?;
        let snap = self.ws.snapshot();
        snap.list(list).ok_or(ClientError::UnknownList)?;
        Ok(snap
            .closed_view(list)
            .iter()
            .filter_map(|&id| snap.task(id))
            .map(|t| task_item(&snap, t))
            .collect())
    }

    /// Tasks matching `query` across all lists (issue #1), best first:
    /// [`Client::search`] limited to tasks (docs/adr/0049). A sub-task is a
    /// hit of its own; a sub-task of a closed parent counts as closed.
    pub fn search_tasks(&mut self, query: &str) -> Vec<TaskItem> {
        self.search(query, &[SearchKind::Task], 0)
            .into_iter()
            .filter_map(|h| h.task)
            .collect()
    }

    /// Today (docs/adr/0044): the flagged tasks, then every other task
    /// for today, on this device's clock and zone, in my order.
    pub fn today(&mut self) -> Today {
        let (now, tz) = (self.now(), self.tz);
        let snap = self.ws.snapshot();
        // In my order (docs/adr/0043).
        let view = snap.today_placed(now, tz, &self.settings, &self.ws.today_places());
        let entries = |items: &[todomu_model::TodayItem]| {
            items
                .iter()
                .filter_map(|i| {
                    Some(TodayEntry {
                        task: task_item(&snap, snap.task(i.task)?),
                        carried_over: i.carried_over,
                        because_of_deadline: i.because_of_deadline,
                    })
                })
                .collect()
        };
        Today {
            priority: entries(&view.priority),
            rest: entries(&view.rest),
        }
    }

    /// The number for the app icon badge: everything on Today.
    pub fn badge_count(&mut self) -> u32 {
        let (now, tz) = (self.now(), self.tz);
        let n = self.ws.snapshot().badge_count(now, tz, &self.settings);
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    /// Open tasks planned from `from` to `to` inclusive (`YYYY-MM-DD`),
    /// with each future occurrence of recurring tasks.
    pub fn upcoming(&mut self, from: &str, to: &str) -> Result<Vec<UpcomingEntry>, ClientError> {
        let (from, to) = (parse_date(from)?, parse_date(to)?);
        let (now, tz) = (self.now(), self.tz);
        let snap = self.ws.snapshot();
        Ok(snap
            .upcoming(from, to, now, tz)
            .into_iter()
            .filter_map(|u| {
                Some(UpcomingEntry {
                    date: date_text(u.date),
                    task: task_item(&snap, snap.task(u.task)?),
                })
            })
            .collect())
    }

    /// Tasks that have quietly faded, for the periodic review.
    pub fn someday(&mut self) -> Vec<TaskItem> {
        let (now, tz) = (self.now(), self.tz);
        let snap = self.ws.snapshot();
        snap.someday(now, tz, &self.settings)
            .into_iter()
            .filter_map(|id| snap.task(id))
            .map(|t| task_item(&snap, t))
            .collect()
    }

    // ---- reminders ----

    /// This device's own all-day reminder time (`HH:MM`), used until one of
    /// my devices shares one (docs/adr/0031). Not synced or stored: the app
    /// keeps it and sets it on every launch. Changes nothing on my other
    /// devices; when the person picks a time, use
    /// [`change_all_day_reminder_time`](Self::change_all_day_reminder_time).
    pub fn set_all_day_reminder_time(&mut self, time: &str) -> Result<(), ClientError> {
        self.reminder_settings.all_day_at = parse_time_of_day(time)?;
        Ok(())
    }

    /// The person picked a time for all-day reminders (`HH:MM`): it becomes
    /// the one for all my devices, synced through my personal list, and
    /// this device's own too (docs/adr/0031).
    pub fn change_all_day_reminder_time(&mut self, time: &str) -> Result<(), ClientError> {
        let at = parse_time_of_day(time)?;
        let minutes = u16::try_from(at.hour() * 60 + at.minute()).expect("below a day");
        self.ws.set_all_day_reminder_time(Some(minutes))?;
        self.reminder_settings.all_day_at = at;
        self.save()
    }

    /// When all-day tasks remind (`HH:MM`): the time my devices share, else
    /// this device's own, else 09:00 (docs/adr/0031).
    pub fn all_day_reminder_time(&self) -> String {
        time_of_day_text(self.reminder_settings().all_day_at)
    }

    /// The reminder settings in effect: the shared all-day time over this
    /// device's own.
    pub(crate) fn reminder_settings(&self) -> ReminderSettings {
        let mut s = self.reminder_settings;
        if let Some(m) = self.ws.all_day_reminder_time()
            && let Some(t) = NaiveTime::from_hms_opt(u32::from(m / 60), u32::from(m % 60), 0)
        {
            s.all_day_at = t;
        }
        s
    }

    /// The notifications to register with the OS for the next
    /// `horizon_hours`, at most `max_count` of them (iOS keeps 64).
    ///
    /// Replace everything registered before with this plan: notification
    /// ids are stable, so nothing fires twice. Plan again whenever the app
    /// opens, after every change and sync, when the time zone changes, and
    /// before `complete_until_ms`. A reminder whose minute has passed is
    /// never in the plan. One in the current minute is, and the app shows it
    /// at once unless it has already (it may come up in several plans
    /// during that minute).
    pub fn reminder_plan(&mut self, horizon_hours: u32, max_count: u32) -> ReminderPlan {
        let (now, tz) = (self.now(), self.tz);
        let until = now
            .checked_add_signed(chrono::TimeDelta::hours(i64::from(horizon_hours)))
            .unwrap_or(DateTime::<Utc>::MAX_UTC);
        let snap = self.ws.snapshot();
        let inbox = self.ws.inbox_id();
        let plan = todomu_reminders::reminder_plan(
            &snap,
            self.ws.user_id(),
            now,
            tz,
            until,
            usize::try_from(max_count).unwrap_or(usize::MAX),
            &self.reminder_settings(),
        );
        ReminderPlan {
            notifications: plan
                .notifications
                .into_iter()
                .map(|n| ReminderNotification {
                    id: n.id,
                    at_ms: n.at.timestamp_millis(),
                    items: n
                        .firings
                        .iter()
                        .filter_map(|f| {
                            Some(ReminderItem {
                                key: f.key(),
                                task: task_item(&snap, snap.task(f.task)?),
                                list_name: shown_name(snap.list(f.list)?, inbox),
                                due: when_text(&f.base),
                                reminder: reminder(&f.rule),
                            })
                        })
                        .collect(),
                })
                .collect(),
            complete_until_ms: plan.complete_until.timestamp_millis(),
        }
    }

    fn task_model(&self, id: todomu_model::TaskId) -> Result<Task, ClientError> {
        self.ws
            .snapshot()
            .task(id)
            .cloned()
            .ok_or(ClientError::UnknownTask)
    }
}

fn count<T>(it: impl Iterator<Item = T>) -> u32 {
    u32::try_from(it.count()).unwrap_or(u32::MAX)
}

fn status(s: &TaskState) -> TaskStatus {
    match s {
        TaskState::Open => TaskStatus::Open,
        TaskState::Done { .. } => TaskStatus::Done,
        TaskState::LetGo { .. } => TaskStatus::LetGo,
    }
}

fn task_item(snap: &Snapshot, t: &Task) -> TaskItem {
    let parent = t.parent.and_then(|p| snap.task(p));
    TaskItem {
        id: t.id.to_string(),
        list_id: t.list_id.to_string(),
        parent_id: parent.map(|p| p.id.to_string()),
        parent_title: parent.map(|p| p.title.clone()),
        can_promote: parent.is_some() && t.is_open(),
        title: t.title.clone(),
        notes: t.notes.clone(),
        status: status(&t.state),
        planned_for: t.planned_for.as_ref().map(when_text),
        deadline: t.deadline.as_ref().map(when_text),
        recurrence: t.recurrence.as_ref().map(convert::recurrence),
        assignee: t.assignee.as_ref().map(convert::assignee),
        reminders: t.reminders.iter().map(reminder).collect(),
        // Empty for a sub-task: the snapshot shows one level, so nothing
        // has a sub-task as its parent (docs/adr/0023).
        subtasks: snap.subtasks(t.id).into_iter().map(subtask_item).collect(),
        attachment_count: count(t.attachments.iter()),
        tags: tag_names(t),
        flagged: t.flagged,
        comment_count: count(t.comments.iter()),
    }
}

/// A task's tags as the apps show them (docs/adr/0038).
fn tag_names(t: &Task) -> Vec<String> {
    t.tags.iter().map(|g| g.name.clone()).collect()
}

fn subtask_item(s: &Task) -> SubtaskItem {
    SubtaskItem {
        id: s.id.to_string(),
        title: s.title.clone(),
        done: !s.is_open(),
        status: status(&s.state),
        planned_for: s.planned_for.as_ref().map(when_text),
        deadline: s.deadline.as_ref().map(when_text),
        assignee: s.assignee.as_ref().map(convert::assignee),
        has_notes: s.notes.is_some(),
        notes: s.notes.clone(),
        repeats: s.recurrence.is_some(),
        has_reminders: !s.reminders.is_empty(),
        can_promote: s.is_open(),
        tags: tag_names(s),
        flagged: s.flagged,
    }
}

fn reminder(r: &ReminderRule) -> Reminder {
    Reminder {
        base: match r.base {
            todomu_model::ReminderBase::PlannedFor => ReminderBase::PlannedFor,
            todomu_model::ReminderBase::Deadline => ReminderBase::Deadline,
        },
        minutes_before: r.offset.minutes(),
    }
}

fn reminder_rule(r: &Reminder) -> ReminderRule {
    ReminderRule {
        base: match r.base {
            ReminderBase::PlannedFor => todomu_model::ReminderBase::PlannedFor,
            ReminderBase::Deadline => todomu_model::ReminderBase::Deadline,
        },
        offset: ReminderOffset::from_minutes(r.minutes_before),
    }
}
