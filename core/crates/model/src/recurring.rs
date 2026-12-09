//! Completing recurring tasks and editing a series. These plan the field
//! changes; the sync layer turns a plan into one op so it applies atomically.

use crate::{Snapshot, Task, TaskId, TaskState};
use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use todomu_recurrence::{Recurrence, Tz, When};

/// What completing a task should do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompletionPlan {
    /// Mark it done: it isn't recurring, or its series has ended.
    Finish,
    /// Keep it open and move it to its next occurrence. Sub-tasks that
    /// are not open reset; their order is untouched.
    Advance {
        /// The next occurrence, with the current time of day and zone.
        planned_for: When,
        /// The next occurrence's series date.
        occurrence: NaiveDate,
        /// Sub-tasks to reopen: the ones done or let go.
        reset_subtasks: Vec<TaskId>,
        /// Sub-tasks whose date and deadline move by the parent's jump
        /// (docs/adr/0023, decision 4), open ones too, in display order.
        shift_subtasks: Vec<SubtaskShift>,
    },
}

/// A sub-task's new dates after its repeating parent moved on. `None`
/// leaves that date as it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubtaskShift {
    /// The sub-task.
    pub task: TaskId,
    /// Its new planned-for value.
    pub planned_for: Option<When>,
    /// Its new deadline.
    pub deadline: Option<When>,
}

/// Plans completing `task` at `now` on a device in `tz`.
///
/// "Today" is the date in the task's own calendar: its zone if its time is
/// pinned to one, the device's otherwise. A deadline set in Berlin stays a
/// Berlin deadline when its owner travels, so a tick from Auckland counts
/// the same occurrence as one from Berlin, the one the views show
/// ([`crate::views::current_occurrence`]).
pub fn plan_completion(
    snapshot: &Snapshot,
    task: &Task,
    now: DateTime<Utc>,
    tz: Tz,
) -> CompletionPlan {
    let (Some(rec), Some(planned)) = (&task.recurrence, task.planned_for) else {
        return CompletionPlan::Finish;
    };
    let completed_on = crate::views::today_for(&planned, now, tz);
    let slot = task.occurrence.unwrap_or_else(|| planned.date());
    // A missed occurrence counts as the one it has skipped to.
    let current = if planned.date() < completed_on {
        rec.effective_occurrence(slot, completed_on)
    } else {
        slot
    };
    match rec.next_after_completion(current, completed_on) {
        None => CompletionPlan::Finish,
        Some(next) => {
            let subtasks = snapshot.subtasks(task.id);
            // How far the parent's own date moves. Not `next - current`:
            // after a late tick that would be one interval only, and the
            // sub-tasks would fall behind the parent.
            let jump = next.signed_duration_since(planned.date());
            CompletionPlan::Advance {
                planned_for: planned.with_date(next),
                occurrence: next,
                reset_subtasks: subtasks
                    .iter()
                    .filter(|s| !matches!(s.state, TaskState::Open))
                    .map(|s| s.id)
                    .collect(),
                shift_subtasks: subtasks
                    .iter()
                    .filter_map(|s| shift_subtask(s, jump))
                    .collect(),
            }
        }
    }
}

/// `subtask`'s dates moved by `jump`, so it keeps its distance to the
/// parent's date. `None` if nothing moves: no date and no deadline, or a
/// repeat of its own, which decides its dates itself.
fn shift_subtask(subtask: &Task, jump: TimeDelta) -> Option<SubtaskShift> {
    if jump.is_zero() || subtask.recurrence.is_some() {
        return None;
    }
    // The time of day and the zone stay. A date past the calendar's end
    // stays where it is.
    let moved = |when: Option<When>| {
        let when = when?;
        Some(when.with_date(when.date().checked_add_signed(jump)?))
    };
    let shift = SubtaskShift {
        task: subtask.id,
        planned_for: moved(subtask.planned_for),
        deadline: moved(subtask.deadline),
    };
    (shift.planned_for.is_some() || shift.deadline.is_some()).then_some(shift)
}

/// Where a task lands after its series is replaced by `new` ("edit the
/// series", as opposed to moving one occurrence, which only changes
/// `planned_for`). Keeps the time of day and zone of `planned_for`.
/// `None` if the new series has no occurrences left.
pub fn plan_series_edit(
    planned_for: Option<When>,
    new: &Recurrence,
    today: NaiveDate,
) -> Option<(When, NaiveDate)> {
    let first = new.first_on_or_after(new.start.max(today))?;
    let base = planned_for.unwrap_or(When::Date(first));
    Some((base.with_date(first), first))
}
