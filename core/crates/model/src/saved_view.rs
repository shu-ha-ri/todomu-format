//! Saved views (docs/adr/0051): a view is data in my personal list. What
//! one holds, and which tasks it shows, in a tag's view's order. Sorting
//! by title and grouping are the client's: they need its text folding and
//! its records.

use crate::views::{effective_planned_date, is_faded};
use crate::{FractionalIndex, ListId, ListKind, Snapshot, TaskId, TaskState, ViewSettings};
use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use todomu_recurrence::Tz;

/// The longest view name, in characters.
pub const VIEW_NAME_MAX_CHARS: usize = 50;
/// At most this many views (docs/adr/0051).
pub const VIEWS_MAX: usize = 100;

/// A saved view as my personal list holds it (docs/adr/0051). Its numbers
/// are kept as they came: one a newer app wrote that this app doesn't know
/// reads as the default (see the `*_rule` methods) and is written back
/// unchanged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedView {
    /// 1–50 characters, trimmed ([`view_name`]).
    pub name: String,
    /// The view's place in the sidebar.
    pub sort_key: FractionalIndex,
    /// Empty: all my lists.
    pub lists: Vec<ListId>,
    /// Empty: any. Matched ignoring case.
    pub tags: Vec<String>,
    /// A [`ViewDatesRule`] number.
    pub dates: u64,
    /// Only flagged tasks.
    pub flagged_only: bool,
    /// A [`ViewStateRule`] number.
    pub state: u64,
    /// A [`ViewSortRule`] number.
    pub sort: u64,
    /// A [`ViewGroupRule`] number.
    pub group: u64,
    /// Other apps' options (docs/adr/0046's extension fields): name and
    /// one CBOR item's bytes, kept and written back unchanged.
    pub extensions: BTreeMap<String, Vec<u8>>,
}

/// `name` as a view's name is stored: trimmed. `None` if nothing is left
/// or it is longer than [`VIEW_NAME_MAX_CHARS`].
pub fn view_name(name: &str) -> Option<String> {
    let name = name.trim();
    let n = name.chars().count();
    (1..=VIEW_NAME_MAX_CHARS)
        .contains(&n)
        .then(|| name.to_string())
}

macro_rules! rule {
    ($(#[$doc:meta])* $name:ident { $($(#[$vdoc:meta])* $variant:ident = $n:literal),+ $(,)? }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
        pub enum $name {
            #[default]
            $($(#[$vdoc])* $variant),+
        }

        impl $name {
            /// Its number in a [`SavedView`].
            pub fn number(self) -> u64 {
                match self {
                    $(Self::$variant => $n),+
                }
            }

            /// The choice numbered `n`, if this app knows it.
            pub fn from_number(n: u64) -> Option<Self> {
                match n {
                    $($n => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }
    };
}

rule!(
    /// Which dates a view shows. A task's date is the earlier of the day
    /// it's planned for, as Today counts it (carried over included), and
    /// its deadline's day.
    ViewDatesRule {
        /// Any date, or none.
        Any = 0,
        /// Its date is before today.
        Overdue = 1,
        /// Today or overdue, as Today shows.
        Today = 2,
        /// Overdue to 6 days from today.
        Next7Days = 3,
        /// Overdue to 29 days from today.
        Next30Days = 4,
        /// Neither a planned-for date nor a deadline.
        NoDate = 5,
    }
);

rule!(
    /// Open, closed (done or let go) or both.
    ViewStateRule {
        /// Open tasks only.
        Open = 0,
        /// Done and let go tasks only.
        Closed = 1,
        /// Open and closed.
        Both = 2,
    }
);

rule!(
    /// How a view sorts. Ties keep the order of `ListOrder`.
    ViewSortRule {
        /// As each list shows them, lists in sidebar order: a tag's view's
        /// order.
        ListOrder = 0,
        /// By date, undated last.
        Date = 1,
        /// By deadline, none last.
        Deadline = 2,
        /// By title, ignoring case and accents.
        Title = 3,
    }
);

rule!(
    /// How a view groups.
    ViewGroupRule {
        /// One group.
        None = 0,
        /// By list, in sidebar order.
        List = 1,
        /// Overdue, each day, no date; with state closed, by the day it
        /// was closed.
        Date = 2,
    }
);

impl SavedView {
    /// `dates` as a rule; a number this app doesn't know reads as
    /// [`ViewDatesRule::Any`].
    pub fn dates_rule(&self) -> ViewDatesRule {
        ViewDatesRule::from_number(self.dates).unwrap_or_default()
    }

    /// `state` as a rule; a number this app doesn't know reads as
    /// [`ViewStateRule::Open`].
    pub fn state_rule(&self) -> ViewStateRule {
        ViewStateRule::from_number(self.state).unwrap_or_default()
    }

    /// `sort` as a rule; a number this app doesn't know reads as
    /// [`ViewSortRule::ListOrder`].
    pub fn sort_rule(&self) -> ViewSortRule {
        ViewSortRule::from_number(self.sort).unwrap_or_default()
    }

    /// `group` as a rule; a number this app doesn't know reads as
    /// [`ViewGroupRule::None`].
    pub fn group_rule(&self) -> ViewGroupRule {
        ViewGroupRule::from_number(self.group).unwrap_or_default()
    }
}

/// A task a view shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ViewMatch {
    /// The task.
    pub task: TaskId,
    /// Its list.
    pub list: ListId,
    /// The earlier of the day it's planned for (as Today counts it) and
    /// its deadline's day, in the device's calendar.
    pub date: Option<NaiveDate>,
    /// Its deadline's day.
    pub deadline: Option<NaiveDate>,
    /// The day it was done or let go, in the device's zone.
    pub closed: Option<NaiveDate>,
}

impl Snapshot {
    /// The tasks `view` shows (docs/adr/0051), in a tag's view's order:
    /// lists in their order, then as each list shows them, a sub-task
    /// right after its parent's place. Sub-tasks count as tasks. Only lists
    /// of tasks that aren't archived: a list the view names that is gone,
    /// archived or a vault is skipped.
    pub fn saved_view(
        &self,
        view: &SavedView,
        now: DateTime<Utc>,
        tz: Tz,
        settings: &ViewSettings,
    ) -> Vec<ViewMatch> {
        let today = now.with_timezone(&tz).date_naive();
        let ranks = self.list_ranks();
        let named: BTreeSet<ListId> = view.lists.iter().copied().collect();
        let list_ok = |id: ListId| {
            self.list(id)
                .is_some_and(|l| !l.archived && l.kind == ListKind::Tasks)
                && (named.is_empty() || named.contains(&id))
        };
        let (dates, state) = (view.dates_rule(), view.state_rule());
        let mut out = Vec::new();
        for t in &self.tasks {
            let state_ok = match state {
                ViewStateRule::Open => t.is_open(),
                ViewStateRule::Closed => !t.is_open(),
                ViewStateRule::Both => true,
            };
            if !state_ok
                || !list_ok(t.list_id)
                || (view.flagged_only && !t.flagged)
                || (!view.tags.is_empty() && !view.tags.iter().any(|n| t.has_tag(n)))
            {
                continue;
            }
            let planned = effective_planned_date(t, now, tz).map(|(d, _)| d);
            let deadline = t.deadline.map(|w| w.local_date(tz));
            let date = match (planned, deadline) {
                (Some(p), Some(d)) => Some(p.min(d)),
                (p, d) => p.or(d),
            };
            // A task that faded into Someday isn't in Today, so it isn't
            // overdue here either; it only ever has days before today.
            let shown = || !is_faded(t, now, tz, settings);
            let by = |n: i64| {
                let last = today
                    .checked_add_signed(TimeDelta::days(n))
                    .unwrap_or(today);
                date.is_some_and(|d| d <= last) && shown()
            };
            let dated = match dates {
                ViewDatesRule::Any => true,
                ViewDatesRule::Overdue => date.is_some_and(|d| d < today) && shown(),
                ViewDatesRule::Today => by(0),
                ViewDatesRule::Next7Days => by(6),
                ViewDatesRule::Next30Days => by(29),
                ViewDatesRule::NoDate => date.is_none(),
            };
            if !dated {
                continue;
            }
            let closed = match t.state {
                TaskState::Open => None,
                TaskState::Done { at } | TaskState::LetGo { at } => i64::try_from(at.wall_ms)
                    .ok()
                    .and_then(DateTime::from_timestamp_millis)
                    .map(|d| d.with_timezone(&tz).date_naive()),
            };
            let key = (
                ranks.get(&t.list_id).copied().unwrap_or(usize::MAX),
                self.place(t),
                t.id,
            );
            out.push((
                key,
                ViewMatch {
                    task: t.id,
                    list: t.list_id,
                    date,
                    deadline,
                    closed,
                },
            ));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out.into_iter().map(|(_, m)| m).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_trimmed_and_bounded() {
        assert_eq!(view_name("  Work  ").as_deref(), Some("Work"));
        assert_eq!(view_name("   "), None);
        assert!(view_name(&"é".repeat(50)).is_some());
        assert_eq!(view_name(&"x".repeat(51)), None);
    }

    #[test]
    fn unknown_numbers_read_as_the_default() {
        assert_eq!(ViewDatesRule::from_number(9), None);
        assert_eq!(ViewDatesRule::from_number(5), Some(ViewDatesRule::NoDate));
        assert_eq!(ViewGroupRule::Date.number(), 2);
        let v = SavedView {
            name: "x".into(),
            sort_key: FractionalIndex::first(),
            lists: vec![],
            tags: vec![],
            dates: 77,
            flagged_only: false,
            state: 3,
            sort: 4,
            group: 1,
            extensions: BTreeMap::new(),
        };
        assert_eq!(v.dates_rule(), ViewDatesRule::Any);
        assert_eq!(v.state_rule(), ViewStateRule::Open);
        assert_eq!(v.sort_rule(), ViewSortRule::ListOrder);
        assert_eq!(v.group_rule(), ViewGroupRule::List);
    }
}
