//! Todomu's reference library: read and write Todomu task lists from Rust.
//!
//! Todomu keeps task lists end-to-end encrypted. Each list is a log of
//! signed, sealed changes, kept by everyone it is shared with; a relay
//! passes the logs between devices and can read none of them. This crate
//! is the reference implementation of that format, the same code the
//! Todomu apps run. The format itself is specified in `docs/spec/` in this
//! library's repository (CC BY 4.0), with test vectors in
//! `docs/spec/vectors/` that this code passes (`todomu-vectors`).
//!
//! # Sans-I/O
//!
//! The library does no I/O of its own. It decides every HTTP request and
//! hands it to you; you send it with your own HTTP stack and pass the
//! answer back. A sync round is a loop:
//!
//! 1. [`Client::sync_start`] with the relay's origin gives a [`SyncStep`].
//! 2. [`SyncStep::Send`] holds an [`HttpCall`]: send it, then pass the
//!    status and body to [`Client::sync_response`] (or call
//!    [`Client::sync_network_error`] if no answer came back). That gives
//!    the next step.
//! 3. [`SyncStep::Done`] ends the round with a [`SyncReport`].
//!
//! The clock and randomness come from an [`Env`] ([`SystemEnv`] on native
//! platforms). Storage is yours to choose: [`Client::new`] keeps
//! everything in memory, [`Client::open`] keeps a SQLite file, and
//! [`Client::open_records`] hands you sealed records to store wherever you
//! like ([`Client::take_writes`]).
//!
//! # Quick start
//!
//! ```no_run
//! use todomu::{Client, HttpCall, SyncStep, SystemEnv};
//!
//! # fn send(_: &HttpCall) -> Result<(u16, Vec<u8>), String> { unimplemented!() }
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let phrase = String::new();
//! // Sign in with the 24-word recovery phrase of an existing account.
//! let id = todomu::restore_identity(&phrase)?;
//! let device = todomu::new_device_id()?;
//! let mut c = Client::new(SystemEnv, &device, &id.identity_seed, "Europe/Berlin")?;
//!
//! // One sync round: send what the client asks for, hand back the answer.
//! let mut step = c.sync_start("https://sync.todomu.app")?;
//! let report = loop {
//!     match step {
//!         SyncStep::Done { report } => break report,
//!         SyncStep::Send { request } => {
//!             step = match send(&request) {
//!                 Ok((status, body)) => c.sync_response(status, &body),
//!                 Err(_) => c.sync_network_error(),
//!             }
//!         }
//!     }
//! };
//! assert!(report.problem.is_none());
//!
//! for list in c.lists() {
//!     println!("{}", list.name);
//!     for task in c.list_tasks(&list.id)? {
//!         println!("  {}", task.title);
//!     }
//! }
//! let inbox = c.inbox()?;
//! c.add_task(&inbox, "Call the dentist")?;
//! # Ok(())
//! # }
//! ```
//!
//! Two things every client must do:
//!
//! - **Sync until it settles.** A round can end by writing something for
//!   the next one (such as the op version this device reads), so sync
//!   until two rounds in a row move nothing ([`SyncReport::pushed`] and
//!   [`SyncReport::received`] both 0).
//! - **Pin the recovery key of a new identity.** After
//!   [`new_identity`], call [`Client::set_recovery_secret`] before the
//!   first sync, as the apps do: the relay keeps the recovery key, and it
//!   makes the personal list that holds settings and saved views.
//!
//! The examples in `examples/` are complete programs against a relay:
//! `read_lists` (sign in with a recovery phrase, sync, print the lists),
//! `add_task` and `extension_field` (a field of your own on a task,
//! docs/adr/0046).
//!
//! # The public API
//!
//! The crate root is the client, `todomu-client` re-exported: what an app
//! needs to read and write lists. That is public and follows semver
//! (0.x for now: a minor version may break it, a patch may not):
//!
//! - identities and recovery phrases ([`new_identity`],
//!   [`restore_identity`], [`recovery_phrase`]), pairing a device
//!   ([`pairing_start`]), moving to a new identity, recovery helpers;
//! - sync ([`Client::sync_start`], [`Client::watch_request`]) and storage;
//! - lists, tasks, sub-tasks, tags, dates and times (as text, formats in
//!   [`text`]), recurrence, reminders, comments, flags, Today and saved
//!   views, search;
//! - extension fields ([`Client::set_task_extension_field`]);
//! - sharing: members and roles, invitations, contact links, share links
//!   and browser guests;
//! - attachments and the Vault's documents;
//! - export ([`Client::export`]) and import ([`ImportData`]).
//!
//! Not public: what only the Todomu apps' own screens use. The task
//! editors' rules, reading scanned letters, dates typed in a title, the
//! share sheet, the sidebar's groups, help notices, Siri and Shortcuts,
//! web push and [`text`]'s link detection are compiled in (the apps'
//! bindings call them) but hidden from these docs (`#[doc(hidden)]`), and
//! may change in any release. The bindings themselves (`todomu-ffi` for
//! Swift and Kotlin) aren't part of the library; `todomu-wasm` is, as the
//! npm package `@todomu/core`.
//!
//! # The parts
//!
//! The crates under the client are here as modules, for those who want to
//! build their own client or check another implementation against this
//! one. Their APIs are public too, but more of them may change before 1.0:
//!
//! | Module | Crate | What it is |
//! |---|---|---|
//! | [`model`] | `todomu-model` | Lists, tasks and their rules; the derived views |
//! | [`hlc`] | `todomu-hlc` | The hybrid logical clock that orders changes |
//! | [`ordering`] | `todomu-ordering` | Fractional ordering keys |
//! | [`recurrence`] | `todomu-recurrence` | Dates, times and the recurrence engine |
//! | [`crypto`] | `todomu-crypto` | Identities, list keys, sealing, signatures |
//! | [`protocol`] | `todomu-protocol` | The relay's requests and responses, no I/O |
//! | [`sync`] | `todomu-sync` | Ops, the log, merging, the sync engine |
//! | [`store`] | `todomu-store` | A device's sealed local records |
//! | [`reminders`] | `todomu-reminders` | When reminders go off |
//!
//! # Licence
//!
//! MIT OR Apache-2.0, at your option.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[doc(inline)]
pub use todomu_client::*;

/// The hybrid logical clock that orders changes across devices
/// (`todomu-hlc`).
pub use todomu_hlc as hlc;

/// Fractional indexing: ordering keys for lists and tasks
/// (`todomu-ordering`).
pub use todomu_ordering as ordering;

/// Dates, times and the recurrence engine (`todomu-recurrence`).
pub use todomu_recurrence as recurrence;

/// Lists, tasks, their invariants and derived views (`todomu-model`).
pub use todomu_model as model;

/// End-to-end encryption: identities, list keys, sealing and key wrapping
/// (`todomu-crypto`).
pub use todomu_crypto as crypto;

/// The relay's wire contract: requests, responses and their HTTP mapping
/// (`todomu-protocol`).
pub use todomu_protocol as protocol;

/// Ops, the log, the replica that merges them, and the sync engine
/// (`todomu-sync`).
pub use todomu_sync as sync;

/// A device's local storage: sealed key/value records (`todomu-store`).
pub use todomu_store as store;

/// The reminder planner: when each reminder goes off (`todomu-reminders`).
pub use todomu_reminders as reminders;
