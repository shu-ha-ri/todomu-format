//! Sync: the op model, the replicated state, local commands and an
//! in-memory relay (brief §6.2).
//!
//! * Local-first: every command applies to the local [`Replica`] at once.
//! * Each change is an [`Op`] with an HLC; per field, the highest HLC wins.
//! * The server is a dumb ordered log ([`MemoryRelay`] stands in for it).
//!
//! * Ops are signed and sealed before upload; the server log holds only
//!   ciphertext, signed key announcements and key wraps ([`LogEntry`]).
//! * Each device processes a list's log in order and applies an op only if
//!   its author is a current member or live share link allowed to make that
//!   change (docs/adr/0007).
//!
//! * [`SyncEngine`] talks to the real relay (docs/adr/0009) without doing
//!   I/O itself: the app moves the bytes.
//!
//! On-disk storage comes in a later session.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod cbor;
mod comments;
mod copying;
mod documents;
mod files;
mod helpers;
mod invitations;
mod list_state;
mod log;
mod op;
mod persist;
mod relay;
mod remote;
mod replica;
mod snapshot;
mod tags;
mod today;
mod views;
mod workspace;

pub use comments::CommentRights;
pub use files::*;
pub use helpers::{HelpSentNotice, HelpedList, HelperList};
pub use list_state::{Admin, GuestPass, KeyOwners, OP_CONTEXT, Principal, RejectReason, Rejection};
pub use log::*;
pub use op::*;
pub use persist::{RestoreError, SAVED_STATE_V1, StoredList};
pub use relay::*;
pub use remote::*;
pub use replica::*;
pub use snapshot::{CompactionPolicy, SNAPSHOT_CONTEXT, snapshot_member_wraps};
pub use workspace::*;
