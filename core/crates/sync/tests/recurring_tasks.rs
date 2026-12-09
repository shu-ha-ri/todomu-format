//! Recurring tasks end to end through commands (brief §6.4 golden cases that
//! need the model: editing one instance vs the series, checklist resets,
//! skipping missed occurrences).

mod common;

use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc, Weekday};
use common::*;
use todomu_model::recurrence::{OnMissed, RecurrenceAnchor, RecurrenceRule};
use todomu_model::*;
use todomu_sync::{OpKind, TaskField};

const TZ: Tz = Tz::UTC;

fn d(s: &str) -> NaiveDate {
    NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
}

fn dt(s: &str) -> NaiveDateTime {
    NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M").unwrap()
}

fn at(s: &str) -> DateTime<Utc> {
    dt(s).and_utc()
}

fn series(rule: RecurrenceRule, start: &str, anchor: RecurrenceAnchor) -> Recurrence {
    Recurrence {
        rule,
        start: d(start),
        anchor,
        on_missed: OnMissed::SkipToNext,
        ends: None,
    }
}

fn weekly(day: Weekday, start: &str) -> Recurrence {
    series(
        RecurrenceRule::Weekly {
            interval: 1,
            weekdays: vec![day],
        },
        start,
        RecurrenceAnchor::FromSchedule,
    )
}

#[test]
fn moving_one_instance_does_not_move_the_series() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let t = a.add_task(list, None, "Bins out").unwrap();
    a.set_planned_for(t, Some(When::Floating(dt("2026-11-10 19:00"))))
        .unwrap();
    // Every Tuesday, set on Wednesday 4 Nov: first occurrence Tue 10 Nov.
    a.set_recurrence(t, Some(weekly(Weekday::Tue, "2026-11-04")), d("2026-11-04"))
        .unwrap();
    let task = a.snapshot().task(t).cloned().unwrap();
    assert_eq!(
        task.planned_for,
        Some(When::Floating(dt("2026-11-10 19:00")))
    );
    assert_eq!(task.occurrence, Some(d("2026-11-10")));

    // This week only: Monday instead. Done on Monday.
    a.set_planned_for(t, Some(When::Floating(dt("2026-11-09 19:00"))))
        .unwrap();
    a.complete(t, noon(d("2026-11-09")), TZ).unwrap();
    let task = a.snapshot().task(t).cloned().unwrap();
    assert!(task.is_open(), "recurring tasks stay open and move on");
    assert_eq!(
        task.planned_for,
        Some(When::Floating(dt("2026-11-17 19:00"))),
        "back on Tuesdays, time kept"
    );
    assert_eq!(task.occurrence, Some(d("2026-11-17")));
}

#[test]
fn editing_the_series_moves_to_the_new_schedule() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let t = a.add_task(list, None, "Bins out").unwrap();
    a.set_planned_for(t, Some(When::Floating(dt("2026-11-10 19:00"))))
        .unwrap();
    a.set_recurrence(t, Some(weekly(Weekday::Tue, "2026-11-04")), d("2026-11-04"))
        .unwrap();

    // Collection day changes to Thursday, edited on Monday 9 Nov.
    a.set_recurrence(t, Some(weekly(Weekday::Thu, "2026-11-09")), d("2026-11-09"))
        .unwrap();
    let task = a.snapshot().task(t).cloned().unwrap();
    assert_eq!(
        task.planned_for,
        Some(When::Floating(dt("2026-11-12 19:00")))
    );
    assert_eq!(task.occurrence, Some(d("2026-11-12")));

    // Stopping the repeat keeps the current date.
    a.set_recurrence(t, None, d("2026-11-09")).unwrap();
    let task = a.snapshot().task(t).cloned().unwrap();
    assert_eq!((task.recurrence, task.occurrence), (None, None));
    assert_eq!(
        task.planned_for,
        Some(When::Floating(dt("2026-11-12 19:00")))
    );
}

#[test]
fn checklist_resets_in_the_same_order_when_a_recurring_task_comes_back() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let t = a.add_task(list, None, "Weekly shop").unwrap();
    let items: Vec<TaskId> = ["milk", "bread", "eggs", "coffee"]
        .iter()
        .map(|s| a.add_task(list, Some(t), *s).unwrap())
        .collect();
    a.move_task(items[3], 0).unwrap(); // coffee first
    a.set_recurrence(t, Some(weekly(Weekday::Sat, "2026-11-04")), d("2026-11-04"))
        .unwrap();
    let before: Vec<TaskId> = a.snapshot().subtasks(t).iter().map(|s| s.id).collect();

    a.complete(items[0], noon(d("2026-11-07")), TZ).unwrap();
    a.complete(items[3], noon(d("2026-11-07")), TZ).unwrap();
    a.let_go(items[2]).unwrap();
    a.complete(t, noon(d("2026-11-07")), TZ).unwrap();

    let s = a.snapshot();
    let after: Vec<&Task> = s.subtasks(t);
    assert_eq!(after.iter().map(|x| x.id).collect::<Vec<_>>(), before);
    assert!(
        after.iter().all(|x| x.is_open()),
        "every item unticked for next week"
    );
    assert_eq!(
        s.task(t).unwrap().planned_for,
        Some(When::Date(d("2026-11-14")))
    );
}

#[test]
fn a_missed_daily_task_shows_today_without_a_backlog() {
    let mut a = device(1);
    let list = a.create_list("Health").unwrap();
    let t = a.add_task(list, None, "Stretch").unwrap();
    a.set_planned_for(t, Some(When::Date(d("2026-11-01"))))
        .unwrap();
    a.set_recurrence(
        t,
        Some(series(
            RecurrenceRule::Daily { interval: 1 },
            "2026-11-01",
            RecurrenceAnchor::FromSchedule,
        )),
        d("2026-11-01"),
    )
    .unwrap();

    // Three days pass without it being done.
    let s = a.snapshot();
    let view = s.today(at("2026-11-04 08:00"), TZ, &ViewSettings::default());
    assert_eq!(view.rest.len(), 1);
    assert!(
        !view.rest[0].carried_over,
        "skipped to today's occurrence, nothing piled up"
    );
    let week = s.upcoming(d("2026-11-04"), d("2026-11-06"), at("2026-11-04 08:00"), TZ);
    assert_eq!(
        week.iter().map(|i| i.date).collect::<Vec<_>>(),
        vec![d("2026-11-04"), d("2026-11-05"), d("2026-11-06")]
    );

    // Doing it today moves it to tomorrow, not to 2 November.
    a.complete(t, noon(d("2026-11-04")), TZ).unwrap();
    assert_eq!(
        a.snapshot().task(t).unwrap().planned_for,
        Some(When::Date(d("2026-11-05")))
    );
}

#[test]
fn a_missed_weekly_task_waits_for_its_next_day() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let t = a.add_task(list, None, "Water plants").unwrap();
    a.set_planned_for(t, Some(When::Date(d("2026-10-31"))))
        .unwrap();
    a.set_recurrence(t, Some(weekly(Weekday::Sat, "2026-10-31")), d("2026-10-31"))
        .unwrap();

    let s = a.snapshot();
    let now = at("2026-11-04 08:00"); // Wednesday
    assert!(
        s.today(now, TZ, &ViewSettings::default()).is_empty(),
        "no guilt on Wednesday"
    );
    let next = s.upcoming(d("2026-11-04"), d("2026-11-10"), now, TZ);
    assert_eq!(
        next.iter().map(|i| i.date).collect::<Vec<_>>(),
        vec![d("2026-11-07")]
    );
}

#[test]
fn a_missed_from_completion_task_carries_over() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let t = a.add_task(list, None, "Descale kettle").unwrap();
    a.set_planned_for(t, Some(When::Date(d("2026-11-01"))))
        .unwrap();
    a.set_recurrence(
        t,
        Some(series(
            RecurrenceRule::Daily { interval: 3 },
            "2026-11-01",
            RecurrenceAnchor::FromCompletion,
        )),
        d("2026-11-01"),
    )
    .unwrap();
    let view = a
        .snapshot()
        .today(at("2026-11-04 08:00"), TZ, &ViewSettings::default());
    assert!(view.rest[0].carried_over);

    a.complete(t, noon(d("2026-11-04")), TZ).unwrap();
    assert_eq!(
        a.snapshot().task(t).unwrap().planned_for,
        Some(When::Date(d("2026-11-07"))),
        "3 days after done"
    );
}

#[test]
fn completing_a_one_off_task_marks_it_done() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let t = a.add_task(list, None, "Call plumber").unwrap();
    a.complete(t, noon(d("2026-11-04")), TZ).unwrap();
    assert!(matches!(
        a.snapshot().task(t).unwrap().state,
        TaskState::Done { .. }
    ));
}

#[test]
fn completing_a_repeating_parent_writes_one_op_per_subtask() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let t = a.add_task(list, None, "Weekly shop").unwrap();
    let dated = a.add_task(list, Some(t), "Write the list").unwrap();
    a.set_planned_for(dated, Some(When::Date(d("2026-11-05"))))
        .unwrap();
    a.set_deadline(dated, Some(When::Date(d("2026-11-06"))))
        .unwrap();
    let timed = a.add_task(list, Some(t), "Order online").unwrap();
    a.set_planned_for(timed, Some(When::Floating(dt("2026-11-06 18:00"))))
        .unwrap();
    let plain = a.add_task(list, Some(t), "Bags").unwrap();
    let untouched = a.add_task(list, Some(t), "Coins").unwrap();
    // Every Saturday, set on Wednesday 4 Nov: first occurrence Sat 7 Nov.
    a.set_recurrence(t, Some(weekly(Weekday::Sat, "2026-11-04")), d("2026-11-04"))
        .unwrap();
    a.complete(dated, noon(d("2026-11-05")), TZ).unwrap();
    a.complete(plain, noon(d("2026-11-07")), TZ).unwrap();

    let before = a.pending_ops(list).len();
    a.complete(t, noon(d("2026-11-07")), TZ).unwrap();
    let ops: Vec<OpKind> = a
        .pending_ops(list)
        .into_iter()
        .skip(before)
        .map(|op| op.kind)
        .collect();
    let of = |task: TaskId| -> Vec<&[TaskField]> {
        ops.iter()
            .filter_map(|kind| match kind {
                OpKind::UpdateTask { task: id, fields } if *id == task => Some(&fields[..]),
                _ => None,
            })
            .collect()
    };

    // One op per sub-task, and only the fields that change: an edit made
    // elsewhere at the same time loses to nothing it did not touch.
    assert_eq!(ops.len(), 4, "the parent and three sub-tasks");
    assert_eq!(of(t).len(), 1);
    assert_eq!(
        of(dated),
        [[
            TaskField::State(TaskState::Open),
            TaskField::PlannedFor(Some(When::Date(d("2026-11-12")))),
            TaskField::Deadline(Some(When::Date(d("2026-11-13")))),
        ]]
    );
    assert_eq!(
        of(timed),
        [[TaskField::PlannedFor(Some(When::Floating(dt(
            "2026-11-13 18:00"
        ))))]]
    );
    assert_eq!(of(plain), [[TaskField::State(TaskState::Open)]]);
    assert!(of(untouched).is_empty(), "open and undated: nothing to say");

    let s = a.snapshot();
    assert!(s.subtasks(t).iter().all(|x| x.is_open()));
    assert_eq!(
        s.task(dated).unwrap().deadline,
        Some(When::Date(d("2026-11-13")))
    );
    assert_eq!(
        s.task(timed).unwrap().planned_for,
        Some(When::Floating(dt("2026-11-13 18:00")))
    );
}

/// Midday UTC on `date`: a tick then, from a device in UTC.
fn noon(date: NaiveDate) -> chrono::DateTime<chrono::Utc> {
    date.and_hms_opt(12, 0, 0).unwrap().and_utc()
}
