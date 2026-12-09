//! Derived views (brief §5). Pure functions of a [`Snapshot`] and the
//! current time. Nothing here is ever stored or synced: fading, carrying
//! over and skipping missed occurrences are computed, never written
//! (brief §2.4 design rule).

use crate::{
    FractionalIndex, ListId, Snapshot, Task, TaskId, TaskState, list_order, sibling_order,
};
use chrono::{DateTime, NaiveDate, Utc};
use std::collections::{BTreeMap, HashMap};
use todomu_hlc::Hlc;
use todomu_recurrence::{RecurrenceAnchor, Tz, When};

/// User-adjustable view settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ViewSettings {
    /// Tasks untouched this long fade into Someday (anti-guilt rule 7).
    pub fade_after_days: u32,
}

impl Default for ViewSettings {
    fn default() -> Self {
        Self {
            fade_after_days: 60,
        }
    }
}

/// Today in two sections (docs/adr/0044): the flagged tasks under
/// "Priority", then everything else. No cap: every task for today shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TodayView {
    /// The flagged tasks; empty, and not shown, when none is flagged.
    pub priority: Vec<TodayItem>,
    /// Every other task for today.
    pub rest: Vec<TodayItem>,
}

impl TodayView {
    /// How many tasks, both sections together.
    pub fn len(&self) -> usize {
        self.priority.len() + self.rest.len()
    }

    /// Both sections as one list: priority, then the rest.
    pub fn all(&self) -> impl Iterator<Item = &TodayItem> {
        self.priority.iter().chain(&self.rest)
    }

    /// No task for today.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// One task on Today.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TodayItem {
    /// The task.
    pub task: TaskId,
    /// Its list.
    pub list: ListId,
    /// Planned for an earlier day and not done yet. Shown with a soft
    /// marker, never as "overdue" (anti-guilt rule 1).
    pub carried_over: bool,
    /// On Today because of a hard deadline rather than a plan.
    pub because_of_deadline: bool,
}

/// One task on one day of [`Snapshot::upcoming`]. A recurring task has one
/// item per occurrence in the range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpcomingItem {
    /// The day it is planned for.
    pub date: NaiveDate,
    /// The task.
    pub task: TaskId,
}

/// One open top-level task of [`Snapshot::list_view`], with its subtasks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListEntry {
    /// The top-level task.
    pub task: TaskId,
    /// All subtasks (checklist items) in order, including ticked ones.
    pub subtasks: Vec<TaskId>,
}

/// The occurrence a task stands for at `now`: its series slot and when it's
/// planned. `None` if it isn't planned.
///
/// For a task that doesn't repeat, the slot is simply the planned date.
/// Recurring `FromSchedule` tasks skip missed occurrences (anti-guilt rule
/// 4); everything else stays where it is and carries over. For a task
/// pinned to a zone, "missed" is judged by the date in *that* zone, so a
/// 15:00 Berlin call isn't skipped just because it's already tomorrow in
/// Auckland. Views and the reminder planner both start from this, so they
/// always agree on which occurrence is current.
pub fn current_occurrence(task: &Task, now: DateTime<Utc>, tz: Tz) -> Option<(NaiveDate, When)> {
    let planned = task.planned_for?;
    let today = today_for(&planned, now, tz);
    let slot = task.occurrence.unwrap_or_else(|| planned.date());
    if planned.date() >= today {
        return Some((slot, planned));
    }
    match &task.recurrence {
        Some(rec) if rec.anchor == RecurrenceAnchor::FromSchedule => {
            let date = rec.effective_occurrence(slot, today);
            Some((date, planned.with_date(date)))
        }
        _ => Some((slot, planned)),
    }
}

/// Today's date in the calendar `when` is written in: its own zone if
/// pinned, the device's otherwise.
pub(crate) fn today_for(when: &When, now: DateTime<Utc>, tz: Tz) -> NaiveDate {
    match *when {
        When::Zoned { tz: zone, .. } => now.with_timezone(&zone).date_naive(),
        _ => now.with_timezone(&tz).date_naive(),
    }
}

/// The date an open task should show on, in the device's calendar, and
/// whether it's carried over. `None` if it isn't planned. See
/// [`current_occurrence`].
pub fn effective_planned_date(
    task: &Task,
    now: DateTime<Utc>,
    tz: Tz,
) -> Option<(NaiveDate, bool)> {
    let (_, when) = current_occurrence(task, now, tz)?;
    Some((when.local_date(tz), when.date() < today_for(&when, now, tz)))
}

/// Whether a task has faded into Someday: open, not recurring, untouched for
/// `fade_after_days`, and nothing planned or due from today on.
pub fn is_faded(task: &Task, now: DateTime<Utc>, tz: Tz, settings: &ViewSettings) -> bool {
    let today = now.with_timezone(&tz).date_naive();
    let fade_ms = u64::from(settings.fade_after_days) * 86_400_000;
    let now_ms = u64::try_from(now.timestamp_millis()).unwrap_or(0);
    task.is_open()
        && task.recurrence.is_none()
        && now_ms.saturating_sub(task.last_touched.wall_ms) >= fade_ms
        && task.planned_for.is_none_or(|w| w.local_date(tz) < today)
        && task.deadline.is_none_or(|w| w.local_date(tz) < today)
}

impl Snapshot {
    /// Open tasks in non-archived lists: what the dated views draw from.
    /// Sub-tasks too, also of a closed parent (docs/adr/0023, decision 6):
    /// each view takes them by their own date only.
    pub(crate) fn active(&self) -> impl Iterator<Item = &Task> {
        self.tasks
            .iter()
            .filter(move |t| t.is_open() && self.list(t.list_id).is_some_and(|l| !l.archived))
    }

    /// A task's place in its list, for the order of a view's rows: a
    /// sub-task comes after its parent, in display order.
    pub(crate) fn place<'a>(&'a self, t: &'a Task) -> (&'a FractionalIndex, TaskId, Option<usize>) {
        match t.parent.and_then(|p| self.task(p)) {
            Some(p) => (
                &p.sort_key,
                p.id,
                self.subtasks(p.id).iter().position(|s| s.id == t.id),
            ),
            None => (&t.sort_key, t.id, None),
        }
    }

    pub(crate) fn list_ranks(&self) -> HashMap<ListId, usize> {
        let mut lists: Vec<_> = self.lists.iter().collect();
        lists.sort_by(|a, b| list_order(a, b));
        lists.iter().enumerate().map(|(i, l)| (l.id, i)).collect()
    }

    /// Today: open tasks planned for today or carried over from earlier,
    /// plus tasks whose deadline is today or has passed, all of them.
    /// A sub-task is here by its own date or deadline, never its parent's.
    ///
    /// Flagged tasks go under "Priority", the rest after (docs/adr/0044).
    /// Order within each: timed
    /// items by time, then planned-for-today, then due today, then carried
    /// over (most recent first); ties by list then position. With places
    /// I set, see [`today_placed`](Self::today_placed).
    pub fn today(&self, now: DateTime<Utc>, tz: Tz, settings: &ViewSettings) -> TodayView {
        self.today_placed(now, tz, settings, &BTreeMap::new())
    }

    /// [`today`](Self::today) in my own order (docs/adr/0043): `places` is
    /// where I put tasks, from my personal list. Priority: the flagged
    /// tasks I haven't placed, then the flagged ones I placed, by place
    /// (ties by id). The rest: the tasks I placed, by place, then the
    /// others. The unplaced ones come in the automatic order. A place of a
    /// task not in Today does nothing.
    pub fn today_placed(
        &self,
        now: DateTime<Utc>,
        tz: Tz,
        settings: &ViewSettings,
        places: &BTreeMap<TaskId, FractionalIndex>,
    ) -> TodayView {
        let today = now.with_timezone(&tz).date_naive();
        let ranks = self.list_ranks();
        let mut items = Vec::new();
        for task in self.active() {
            if is_faded(task, now, tz, settings) {
                continue;
            }
            let planned = effective_planned_date(task, now, tz).filter(|(d, _)| *d <= today);
            let due = task.deadline.filter(|w| w.local_date(tz) <= today);
            let (carried_over, because_of_deadline, timed_at) = match (planned, due) {
                (Some((_, false)), _) => (
                    false,
                    false,
                    task.planned_for
                        .and_then(|w| w.time().map(|_| w.resolve(tz))),
                ),
                (_, Some(d)) if d.local_date(tz) == today => {
                    (false, true, d.time().map(|_| d.resolve(tz)))
                }
                (Some((_, true)), _) => (true, false, None),
                (None, Some(_)) => (true, true, None),
                (None, None) => continue,
            };
            let carried_date = planned
                .map(|(d, _)| d)
                .or(due.map(|w| w.local_date(tz)))
                .unwrap_or(today);
            let group = match (timed_at.is_some(), carried_over, because_of_deadline) {
                (true, _, _) => 0,
                (false, false, false) => 1,
                (false, false, true) => 2,
                (false, true, _) => 3,
            };
            let item = TodayItem {
                task: task.id,
                list: task.list_id,
                carried_over,
                because_of_deadline,
            };
            let placed = places.get(&task.id).map(|p| (p, task.id));
            // Flagged first; among them a new flag (no place) first.
            let band = match (task.flagged, placed.is_some()) {
                (true, false) => 0,
                (true, true) => 1,
                (false, true) => 2,
                (false, false) => 3,
            };
            let key = (
                band,
                placed,
                group,
                timed_at,
                std::cmp::Reverse(carried_date),
                ranks.get(&task.list_id).copied().unwrap_or(usize::MAX),
                self.place(task),
            );
            items.push((key, item));
        }
        items.sort_by_key(|(key, _)| *key);
        let (priority, rest): (Vec<_>, Vec<_>) =
            items.into_iter().partition(|((band, ..), _)| *band <= 1);
        let items = |v: Vec<(_, TodayItem)>| v.into_iter().map(|(_, item)| item).collect();
        TodayView {
            priority: items(priority),
            rest: items(rest),
        }
    }

    /// The app-icon badge: today's tasks only, never the backlog
    /// (anti-guilt rule 2). Badges are off by default; this is the number
    /// when a user turns them on.
    pub fn badge_count(&self, now: DateTime<Utc>, tz: Tz, settings: &ViewSettings) -> usize {
        self.today(now, tz, settings).len()
    }

    /// Open tasks planned within `from..=to`, including future occurrences
    /// of recurring tasks, ordered by date then list then position.
    /// A sub-task is here by its own date.
    pub fn upcoming(
        &self,
        from: NaiveDate,
        to: NaiveDate,
        now: DateTime<Utc>,
        tz: Tz,
    ) -> Vec<UpcomingItem> {
        const MAX_PER_TASK: usize = 400;
        let ranks = self.list_ranks();
        let mut out = Vec::new();
        for task in self.active() {
            let Some((first, _)) = effective_planned_date(task, now, tz) else {
                continue;
            };
            let mut dates = vec![first];
            if let Some(rec) = &task.recurrence {
                let after = first.max(from.pred_opt().unwrap_or(from));
                dates.extend(
                    rec.dates_after(after, MAX_PER_TASK)
                        .into_iter()
                        .take_while(|d| *d <= to),
                );
            }
            let rank = ranks.get(&task.list_id).copied().unwrap_or(usize::MAX);
            let place = self.place(task);
            for d in dates.into_iter().filter(|d| (from..=to).contains(d)) {
                out.push((d, rank, place, task.id));
            }
        }
        out.sort();
        out.dedup_by(|a, b| a.0 == b.0 && a.3 == b.3);
        out.into_iter()
            .map(|(date, _, _, task)| UpcomingItem { date, task })
            .collect()
    }

    /// Tasks that have quietly faded (anti-guilt rule 7). The periodic review
    /// offers keep, plan or let go for each. A sub-task is here only with a
    /// date or deadline of its own: those were in Today before they faded.
    /// An undated one never appears alone.
    pub fn someday(&self, now: DateTime<Utc>, tz: Tz, settings: &ViewSettings) -> Vec<TaskId> {
        let ranks = self.list_ranks();
        let mut out: Vec<_> = self
            .active()
            .filter(|t| !t.is_subtask() || t.planned_for.is_some() || t.deadline.is_some())
            .filter(|t| is_faded(t, now, tz, settings))
            .map(|t| (ranks.get(&t.list_id), self.place(t), t.id))
            .collect();
        out.sort();
        out.into_iter().map(|(_, _, id)| id).collect()
    }

    /// One list's closed top-level tasks (done or let go), the most
    /// recently closed first; ties by id (docs/adr/0033).
    pub fn closed_view(&self, list: ListId) -> Vec<TaskId> {
        let mut closed: Vec<(Hlc, TaskId)> = self
            .tasks
            .iter()
            .filter(|t| t.list_id == list && !t.is_subtask())
            .filter_map(|t| match t.state {
                TaskState::Open => None,
                TaskState::Done { at } | TaskState::LetGo { at } => Some((at, t.id)),
            })
            .collect();
        closed.sort_by(|a, b| b.cmp(a));
        closed.into_iter().map(|(_, id)| id).collect()
    }

    /// One list: open top-level tasks in order, each with its sub-tasks.
    /// So the open sub-tasks of a closed parent are not in it.
    pub fn list_view(&self, list: ListId) -> Vec<ListEntry> {
        let mut top: Vec<&Task> = self
            .tasks
            .iter()
            .filter(|t| t.list_id == list && !t.is_subtask() && t.is_open())
            .collect();
        top.sort_by(|a, b| sibling_order(a, b));
        top.into_iter()
            .map(|t| ListEntry {
                task: t.id,
                subtasks: self.subtasks(t.id).into_iter().map(|s| s.id).collect(),
            })
            .collect()
    }
}
