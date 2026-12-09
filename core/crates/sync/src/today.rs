//! My own order of Today (docs/adr/0043). A drag writes where tasks go,
//! as places in my personal list, so all my devices show the same order
//! and nobody I share a list with sees it.

use crate::op::ListField;
use crate::workspace::{CommandError, Env, Workspace};
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;
use todomu_model::*;

/// What a drag writes: places, by task, in Today's order.
type Plan = Vec<(TaskId, FractionalIndex)>;

impl<E: Env> Workspace<E> {
    /// Where I put tasks in Today, as my devices share it: tasks that are
    /// gone or not in Today now keep theirs.
    pub fn today_places(&self) -> BTreeMap<TaskId, FractionalIndex> {
        self.personal().today_places()
    }

    /// Today in my order (docs/adr/0043): what
    /// [`Snapshot::today_placed`] shows with my places.
    pub fn today(&self, now: DateTime<Utc>, tz: Tz, settings: &ViewSettings) -> TodayView {
        self.snapshot()
            .today_placed(now, tz, settings, &self.today_places())
    }

    /// Moves `id` to `index` in Today as [`today`](Self::today) shows it:
    /// `priority`, then `rest`, as one list, without the task itself (as
    /// [`move_task`](Self::move_task) counts). A task stays in its own
    /// section (docs/adr/0044): an index past it is clamped to its edge.
    ///
    /// Afterwards every task from the top of its section down to it has a
    /// place, in the order shown, and so has every flagged task I hadn't
    /// placed when it is flagged (those come first). As few places as that takes are written: one
    /// when there is room between the neighbours, otherwise the run that
    /// needs them anew. Places of tasks this device saw deleted are cleared
    /// in the same op; a task in a list it hasn't read yet keeps its place.
    /// One op in my personal list, for all my devices.
    pub fn move_today_task(
        &mut self,
        id: TaskId,
        index: usize,
        now: DateTime<Utc>,
        tz: Tz,
        settings: &ViewSettings,
    ) -> Result<(), CommandError> {
        let snapshot = self.snapshot();
        snapshot.task(id).ok_or(CommandError::UnknownTask)?;
        let places = self.today_places();
        let view = snapshot.today_placed(now, tz, settings, &places);
        // The task's section, and how many rows come before it.
        let (section, before) = if view.priority.iter().any(|i| i.task == id) {
            (&view.priority, 0)
        } else if view.rest.iter().any(|i| i.task == id) {
            (&view.rest, view.priority.len())
        } else {
            return Err(CommandError::NotInToday);
        };
        let mut order: Vec<TaskId> = section
            .iter()
            .map(|i| i.task)
            .filter(|t| *t != id)
            .collect();
        let at = index.saturating_sub(before).min(order.len());
        order.insert(at, id);

        // A flagged task without a place comes before every placed one, so
        // the run to place reaches down to the last of them too.
        let first_anyway =
            |t: &TaskId| !places.contains_key(t) && snapshot.task(*t).is_some_and(|t| t.flagged);
        let end = order
            .iter()
            .rposition(first_anyway)
            .map_or(at, |i| i.max(at));
        let (run, after) = order.split_at(end + 1);
        // The placed tasks after the run keep their places, in order.
        let placed_after: Vec<TaskId> = after
            .iter()
            .copied()
            .take_while(|t| places.contains_key(t))
            .collect();
        let upper = placed_after.first().map(|t| &places[t]);

        let plan = match self.fill_gaps(run, id, &places, upper) {
            Some(plan) => plan,
            None => match self.place_anew(run, None, upper) {
                Ok(plan) => plan,
                // No room before the next place: that one goes too, with
                // every placed task after it.
                Err(_) => {
                    let all: Vec<TaskId> = run.iter().chain(&placed_after).copied().collect();
                    self.place_anew(&all, None, None)?
                }
            },
        };

        let mut fields: Vec<ListField> = plan
            .into_iter()
            .map(|(task, place)| ListField::TodayPlace {
                task,
                place: Some(place),
            })
            .collect();
        fields.extend(
            places
                .keys()
                .filter(|t| snapshot.task(**t).is_none() && self.deleted_task(**t))
                .map(|&task| ListField::TodayPlace { task, place: None }),
        );
        self.write_personal_fields(fields)
    }

    /// Clears `id`'s place in Today, if it has one (a flag puts it first
    /// again, docs/adr/0043). Alone in its op.
    pub(crate) fn clear_today_place(&mut self, id: TaskId) -> Result<(), CommandError> {
        if self.today_places().contains_key(&id) {
            self.write_personal_fields(vec![ListField::TodayPlace {
                task: id,
                place: None,
            }])?;
        }
        Ok(())
    }

    /// Gives `to` the place `from` had in Today and clears `from`'s: a task
    /// moved to another list gets a new id (docs/adr/0027) and keeps its
    /// place. One op, if `from` had a place.
    pub(crate) fn carry_today_place(
        &mut self,
        from: TaskId,
        to: TaskId,
    ) -> Result<(), CommandError> {
        if let Some(place) = self.today_places().remove(&from) {
            self.write_personal_fields(vec![
                ListField::TodayPlace {
                    task: to,
                    place: Some(place),
                },
                ListField::TodayPlace {
                    task: from,
                    place: None,
                },
            ])?;
        }
        Ok(())
    }

    /// The fewest places for `run`: the tasks in it that have one keep it
    /// (they are in place order already, Today shows them so), and the
    /// others, `moved` among them, get places between their placed
    /// neighbours, the last ones below `upper`. `None` if a gap has no
    /// room (two neighbours with the same place).
    fn fill_gaps(
        &mut self,
        run: &[TaskId],
        moved: TaskId,
        places: &BTreeMap<TaskId, FractionalIndex>,
        upper: Option<&FractionalIndex>,
    ) -> Option<Plan> {
        let kept = |t: &TaskId| *t != moved && places.contains_key(t);
        let mut plan = Plan::new();
        let mut lower: Option<&FractionalIndex> = None;
        let mut gap: Vec<TaskId> = Vec::new();
        for t in run {
            if kept(t) {
                let place = &places[t];
                plan.extend(self.place_anew(&gap, lower, Some(place)).ok()?);
                gap.clear();
                lower = Some(place);
            } else {
                gap.push(*t);
            }
        }
        plan.extend(self.place_anew(&gap, lower, upper).ok()?);
        Some(plan)
    }

    /// New places for `tasks`, in order, between `lower` and `upper`.
    fn place_anew(
        &mut self,
        tasks: &[TaskId],
        lower: Option<&FractionalIndex>,
        upper: Option<&FractionalIndex>,
    ) -> Result<Plan, OrderingError> {
        let mut keys = Vec::with_capacity(tasks.len());
        self.spread(lower, upper, tasks.len(), &mut keys)?;
        Ok(tasks.iter().copied().zip(keys).collect())
    }

    /// `n` keys between `lower` and `upper`, ascending, onto `out`. At the
    /// end, one step after another, as appending to a list does; between
    /// two keys, halving, so keys grow with the log of `n`. Jittered, so
    /// two devices placing at once rarely pick the same key.
    fn spread(
        &mut self,
        lower: Option<&FractionalIndex>,
        upper: Option<&FractionalIndex>,
        n: usize,
        out: &mut Vec<FractionalIndex>,
    ) -> Result<(), OrderingError> {
        if n == 0 {
            return Ok(());
        }
        let Some(upper) = upper else {
            let mut last = lower.cloned();
            for _ in 0..n {
                let entropy = u16::from_le_bytes(self.random());
                let key = FractionalIndex::between_jittered(last.as_ref(), None, entropy)?;
                out.push(key.clone());
                last = Some(key);
            }
            return Ok(());
        };
        let entropy = u16::from_le_bytes(self.random());
        let mid = FractionalIndex::between_jittered(lower, Some(upper), entropy)?;
        let below = n / 2;
        self.spread(lower, Some(&mid), below, out)?;
        out.push(mid.clone());
        self.spread(Some(&mid), Some(upper), n - below - 1, out)
    }
}
