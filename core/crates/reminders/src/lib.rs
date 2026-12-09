//! The reminder planner (brief §6.3, ADR 0011).
//!
//! [`reminder_plan`] turns the decrypted lists on this device into the
//! notifications the app registers with the OS. It runs on the device only,
//! so the server never learns when anything is due.
//!
//! # What fires
//!
//! Each [`ReminderRule`] of an open task fires once per occurrence:
//!
//! - **Planned-for reminders** fire for the task's current occurrence (the
//!   one Today shows; see [`current_occurrence`]) and, for a recurring task
//!   on a fixed schedule, for every later occurrence too. So a phone left
//!   alone for a week still reminds on time.
//! - **Deadline reminders** fire once, for the deadline.
//!
//! Only tasks that are open, in a list that isn't archived, and unassigned
//! or assigned to this user. A sub-task reminds by its own date or deadline,
//! also when its parent is closed (docs/adr/0023, decision 6). Every rule
//! hangs on one of the two, so the parent plays no part.
//!
//! # When
//!
//! - **Timed tasks** fire at their time: floating times in the device's
//!   zone, pinned times in their own zone. Daylight saving follows
//!   [`resolve_local`]: a time that doesn't exist moves forward by the gap,
//!   a repeated one fires the first time.
//! - **All-day tasks** fire at [`ReminderSettings::all_day_at`] on the day,
//!   in the device's zone.
//! - **"Before" offsets** subtract whole days in calendar days first, so
//!   "1 day before 09:00" stays 09:00 across a daylight-saving change; the
//!   remainder is real minutes.
//!
//! # Never late, never twice, never a burst
//!
//! - **Nothing fires in the past.** A reminder whose minute has passed when
//!   the plan is made is dropped, never delivered late. One in the current
//!   minute stays in the plan, for the app to show at once: a reminder set
//!   for 21:10 at 21:10:30 is on time, not missed. The app re-plans
//!   whenever data changes, so the OS has every future firing before it is
//!   due.
//! - **Grouping:** firings in the same minute share one [`Notification`],
//!   and a task appears in it once (anti-guilt rule 9).
//! - **Stable ids:** a notification's id is its minute, so re-planning
//!   replaces it in place instead of adding a second one. Each firing also
//!   has a stable [`Firing::key`] (task, occurrence, rule).
//!
//! The plan is a pure function of the snapshot, the time, the zone and the
//! settings.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use chrono::{DateTime, Days, NaiveDate, NaiveTime, TimeDelta, Utc};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use todomu_model::recurrence::{RecurrenceAnchor, resolve_local};
use todomu_model::{
    Assignee, ListId, MAX_MINUTES_BEFORE, ReminderBase, ReminderRule, Snapshot, Task, TaskId, Tz,
    UserId, When, current_occurrence, list_order, sibling_order,
};

/// Device-level reminder settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReminderSettings {
    /// When reminders for all-day tasks fire, in the device's zone.
    pub all_day_at: NaiveTime,
}

impl Default for ReminderSettings {
    fn default() -> Self {
        Self {
            all_day_at: NaiveTime::from_hms_opt(9, 0, 0).expect("valid time"),
        }
    }
}

/// One reminder: one rule of one occurrence of one task.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Firing {
    /// The task that reminds.
    pub task: TaskId,
    /// The task's list.
    pub list: ListId,
    /// Which occurrence: the series date for a recurring task's planned
    /// date (also when that one occurrence was moved), otherwise the date of
    /// the base as written.
    pub occurrence: NaiveDate,
    /// This occurrence's planned date or the deadline, which the reminder
    /// is about.
    pub base: When,
    /// The rule that fires.
    pub rule: ReminderRule,
    /// When it fires: the base less the rule's offset (see [`fire_at`]).
    pub at: DateTime<Utc>,
}

impl Firing {
    /// Stable across re-plans: `<task>/<occurrence>/<p|d><minutes before>`.
    pub fn key(&self) -> String {
        let base = match self.rule.base {
            ReminderBase::PlannedFor => 'p',
            ReminderBase::Deadline => 'd',
        };
        format!(
            "{}/{}/{base}{}",
            self.task,
            self.occurrence.format("%Y-%m-%d"),
            self.rule.offset.minutes()
        )
    }
}

/// One OS notification: every firing in one minute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notification {
    /// `todomu-<minutes since 1970>`. The same minute always has the same
    /// id, so registering a new plan replaces notifications in place.
    pub id: String,
    /// The earliest firing's time.
    pub at: DateTime<Utc>,
    /// In order: list, then position. Each task at most once.
    pub firings: Vec<Firing>,
}

/// The output of [`reminder_plan`]: what to register with the OS, and until
/// when that is enough.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReminderPlan {
    /// The nearest notifications, in time order.
    pub notifications: Vec<Notification>,
    /// Every firing before this instant is in the plan. It's `until`, or
    /// earlier if `max_count` cut the plan short. Re-plan before it.
    pub complete_until: DateTime<Utc>,
}

/// Plans the notifications from the start of `now`'s minute up to `until`, at most
/// `max_count` of them (iOS keeps 64).
///
/// `me` is this device's user; tasks assigned to anyone else don't remind
/// here. `tz` is the device's current zone: re-plan when it changes.
pub fn reminder_plan(
    snapshot: &Snapshot,
    me: Option<UserId>,
    now: DateTime<Utc>,
    tz: Tz,
    until: DateTime<Utc>,
    max_count: usize,
    settings: &ReminderSettings,
) -> ReminderPlan {
    let window = Window {
        now,
        until,
        tz,
        settings,
        // One more than fits, so a cut plan knows where it stops.
        cap: max_count.saturating_add(1),
    };
    let mut firings: Vec<(Firing, &Task)> = Vec::new();
    // `until` itself is in the window, even when it is `now`.
    if until >= now {
        let active_lists: HashSet<ListId> = snapshot
            .lists
            .iter()
            .filter(|l| !l.archived)
            .map(|l| l.id)
            .collect();
        for task in &snapshot.tasks {
            let mine = match task.assignee {
                None => true,
                Some(Assignee::Member(u)) => Some(u) == me,
                Some(Assignee::Guest(_)) => false,
            };
            if mine
                && !task.reminders.is_empty()
                && task.is_open()
                && active_lists.contains(&task.list_id)
            {
                for f in window.task_firings(task) {
                    firings.push((f, task));
                }
            }
        }
    }

    let mut lists: Vec<_> = snapshot.lists.iter().collect();
    lists.sort_by(|a, b| list_order(a, b));
    let ranks: HashMap<ListId, usize> = lists.iter().enumerate().map(|(i, l)| (l.id, i)).collect();
    let rank = |l: &ListId| ranks.get(l).copied().unwrap_or(usize::MAX);
    firings.sort_by(|(a, ta), (b, tb)| {
        minute(a.at)
            .cmp(&minute(b.at))
            .then_with(|| rank(&a.list).cmp(&rank(&b.list)))
            .then_with(|| sibling_order(ta, tb))
            .then_with(|| a.at.cmp(&b.at))
            .then_with(|| rule_order(&a.rule, &b.rule))
    });

    let mut notifications: Vec<Notification> = Vec::new();
    let mut complete_until = until;
    for (f, _) in firings {
        if let Some(n) = notifications
            .last_mut()
            .filter(|n| minute(n.at) == minute(f.at))
        {
            if !n.firings.iter().any(|g| g.task == f.task) {
                n.at = n.at.min(f.at);
                n.firings.push(f);
            }
        } else if notifications.len() == max_count {
            // The start of the first minute left out.
            complete_until = DateTime::from_timestamp(minute(f.at) * 60, 0).unwrap_or(f.at);
            break;
        } else {
            notifications.push(Notification {
                id: format!("todomu-{}", minute(f.at)),
                at: f.at,
                firings: vec![f],
            });
        }
    }
    ReminderPlan {
        notifications,
        complete_until,
    }
}

fn minute(at: DateTime<Utc>) -> i64 {
    at.timestamp().div_euclid(60)
}

/// A firing at `at` is past at `now` when its minute is over. One in the
/// current minute isn't: it fires at once.
pub fn is_past(at: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    minute(at) < minute(now)
}

/// When one reminder of a task goes off, for the reminders editor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NextFiring {
    /// The next firing, or when none is left, the last one there was.
    pub at: DateTime<Utc>,
    /// No firing is left: the reminder won't go off again.
    pub past: bool,
}

/// How far ahead [`next_firing`] looks for a later occurrence of a series.
/// Far beyond any series the editor makes; a leap day's yearly series
/// skips at most eight years.
const NEXT_FIRING_YEARS: i64 = 10;

/// When `rule` of `task` goes off next, by the plan's rules: the current
/// occurrence, or for a series on a fixed schedule the next occurrence
/// whose firing isn't past. `None` when the task lacks the rule's date.
///
/// Whether the task is open or whose it is plays no part: this is when the
/// reminder is set for, which the editor shows and checks.
pub fn next_firing(
    task: &Task,
    rule: ReminderRule,
    now: DateTime<Utc>,
    tz: Tz,
    settings: &ReminderSettings,
) -> Option<NextFiring> {
    let minutes = rule.offset.minutes().min(MAX_MINUTES_BEFORE);
    let base = match rule.base {
        ReminderBase::Deadline => task.deadline?,
        ReminderBase::PlannedFor => current_occurrence(task, now, tz)?.1,
    };
    let at = fire_at(base, minutes, tz, settings)?;
    if !is_past(at, now) {
        return Some(NextFiring { at, past: false });
    }
    if rule.base == ReminderBase::PlannedFor {
        let window = Window {
            now,
            until: now
                .checked_add_signed(TimeDelta::days(NEXT_FIRING_YEARS * 366))
                .unwrap_or(DateTime::<Utc>::MAX_UTC),
            tz,
            settings,
            cap: 1,
        };
        let mut later = Vec::new();
        window.planned_firings(task, rule, &mut later);
        if let Some(f) = later.into_iter().min_by_key(|f| f.at) {
            return Some(NextFiring {
                at: f.at,
                past: false,
            });
        }
    }
    Some(NextFiring { at, past: true })
}

fn rule_order(a: &ReminderRule, b: &ReminderRule) -> Ordering {
    (a.base, a.offset.minutes()).cmp(&(b.base, b.offset.minutes()))
}

/// The instant a reminder `minutes` before `base` fires.
pub fn fire_at(
    base: When,
    minutes: u32,
    tz: Tz,
    settings: &ReminderSettings,
) -> Option<DateTime<Utc>> {
    let (local, zone) = match base {
        When::Date(d) => (d.and_time(settings.all_day_at), tz),
        When::Floating(at) => (at, tz),
        When::Zoned { at, tz } => (at, tz),
    };
    let local = local.checked_sub_days(Days::new(u64::from(minutes / (24 * 60))))?;
    resolve_local(local, zone)
        .checked_sub_signed(TimeDelta::minutes(i64::from(minutes % (24 * 60))))
}

struct Window<'a> {
    now: DateTime<Utc>,
    until: DateTime<Utc>,
    tz: Tz,
    settings: &'a ReminderSettings,
    /// No rule needs more firings than this.
    cap: usize,
}

impl Window<'_> {
    fn firing(
        &self,
        task: &Task,
        rule: ReminderRule,
        occurrence: NaiveDate,
        base: When,
    ) -> Option<Firing> {
        let minutes = rule.offset.minutes().min(MAX_MINUTES_BEFORE);
        let at = fire_at(base, minutes, self.tz, self.settings)?;
        (!is_past(at, self.now) && at <= self.until).then_some(Firing {
            task: task.id,
            list: task.list_id,
            occurrence,
            base,
            rule,
            at,
        })
    }

    fn task_firings(&self, task: &Task) -> Vec<Firing> {
        let mut out = Vec::new();
        for &rule in &task.reminders {
            match rule.base {
                ReminderBase::Deadline => {
                    if let Some(d) = task.deadline {
                        out.extend(self.firing(task, rule, d.date(), d));
                    }
                }
                ReminderBase::PlannedFor => self.planned_firings(task, rule, &mut out),
            }
        }
        out
    }

    /// The current occurrence, then later ones of a fixed schedule, until
    /// past the window or `cap` firings.
    fn planned_firings(&self, task: &Task, rule: ReminderRule, out: &mut Vec<Firing>) {
        let Some((slot, when)) = current_occurrence(task, self.now, self.tz) else {
            return;
        };
        let mut count = 0;
        if let Some(f) = self.firing(task, rule, slot, when) {
            out.push(f);
            count += 1;
        }
        let Some(rec) = task
            .recurrence
            .as_ref()
            .filter(|r| r.anchor == RecurrenceAnchor::FromSchedule)
        else {
            return;
        };
        // Occurrences whose firing can fall in the window, as dates written
        // in the task's calendar. Two days of slack covers every zone
        // offset and daylight-saving shift.
        let before = TimeDelta::minutes(i64::from(rule.offset.minutes().min(MAX_MINUTES_BEFORE)));
        let slack = Days::new(2);
        let (Some(lo), Some(hi)) = (
            self.now
                .checked_add_signed(before)
                .and_then(|t| t.date_naive().checked_sub_days(slack)),
            self.until
                .checked_add_signed(before)
                .and_then(|t| t.date_naive().checked_add_days(slack)),
        ) else {
            return;
        };
        // Series dates strictly after the current occurrence.
        let mut after = slot.max(when.date()).max(lo.pred_opt().unwrap_or(lo));
        'dates: while count < self.cap {
            let dates = rec.dates_after(after, 64);
            if dates.is_empty() {
                break;
            }
            for d in dates {
                if d > hi || count >= self.cap {
                    break 'dates;
                }
                if let Some(f) = self.firing(task, rule, d, when.with_date(d)) {
                    out.push(f);
                    count += 1;
                }
                after = d;
            }
        }
    }
}
