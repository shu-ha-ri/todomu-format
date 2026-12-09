//! The todomu data model: types (brief §5), invariants and derived views.
//!
//! No I/O, no clocks, no randomness except the ids' `random()`
//! constructors (e.g. [`TaskId::random`]). Everything that depends on "now"
//! takes it as an argument.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod attachment;
mod comment;
mod document;
mod editor;
mod ids;
mod invariants;
mod order;
mod recurring;
mod saved_view;
mod snapshot;
mod tags;
mod types;
mod views;

pub use attachment::*;
pub use comment::*;
pub use document::*;
pub use editor::*;
pub use ids::*;
pub use invariants::*;
pub use order::*;
pub use recurring::*;
pub use saved_view::*;
pub use snapshot::*;
pub use tags::*;
pub use todomu_hlc::{Hlc, HlcClock};
pub use todomu_ordering::{FractionalIndex, OrderingError};
pub use todomu_recurrence as recurrence;
pub use todomu_recurrence::{Recurrence, Tz, When};
pub use types::*;
pub use views::*;
