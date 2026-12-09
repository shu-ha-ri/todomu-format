//! Time values and recurring schedules.
//!
//! * [`When`]: a planned date or time (all-day, floating or pinned to a zone)
//!   and how it resolves to an instant, including daylight-saving gaps and
//!   overlaps.
//! * [`Recurrence`]: the supported RRULE subset and the engine that walks it.
//!
//! The engine works on calendar dates only. Every occurrence of a series
//! shares the time of day and zone of the task's `planned_for`, which
//! [`When::with_date`] applies. Daylight saving therefore only matters when a
//! `When` is resolved to an instant.
//!
//! Semantics are recorded in `docs/adr/0005-recurrence-semantics.md`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod engine;
mod rule;
mod when;

pub use chrono;
pub use chrono_tz::Tz;
// `engine` only adds inherent methods to `Recurrence`; nothing to re-export.
pub use rule::*;
pub use when::*;
