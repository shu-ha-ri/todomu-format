//! Completing a repeating parent: what happens to its sub-tasks
//! (docs/adr/0023, decision 4). The sync layer only writes the plan.

use chrono::{NaiveDate, NaiveDateTime};
use todomu_model::recurrence::{OnMissed, RecurrenceAnchor, RecurrenceRule};
use todomu_model::*;

const BERLIN: Tz = Tz::Europe__Berlin;
const TOKYO: Tz = Tz::Asia__Tokyo;

fn date(s: &str) -> NaiveDate {
    NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
}

fn datetime(s: &str) -> NaiveDateTime {
    NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M").unwrap()
}

fn day(s: &str) -> Option<When> {
    Some(When::Date(date(s)))
}

fn hlc() -> Hlc {
    Hlc {
        wall_ms: 1,
        counter: 0,
        device: DeviceId::from_random_bytes([9; 16]),
    }
}

fn id(n: u8) -> TaskId {
    TaskId::from_random_bytes([n; 16])
}

fn task(n: u8, key: &str) -> Task {
    Task {
        id: id(n),
        list_id: ListId::from_random_bytes([1; 16]),
        parent: None,
        via: None,
        title: format!("task {n}"),
        notes: None,
        sort_key: FractionalIndex::parse(key).unwrap(),
        state: TaskState::Open,
        planned_for: None,
        deadline: None,
        recurrence: None,
        occurrence: None,
        reminders: vec![],
        assignee: None,
        attachments: vec![],
        created_at: hlc(),
        last_touched: hlc(),
        tags: vec![],
        flagged: false,
        comments: vec![],
    }
}

fn every(days: u32, start: &str) -> Recurrence {
    Recurrence {
        rule: RecurrenceRule::Daily { interval: days },
        start: date(start),
        anchor: RecurrenceAnchor::FromSchedule,
        on_missed: OnMissed::SkipToNext,
        ends: None,
    }
}

/// Task 1: repeats every seven days from Monday 2 Nov 2026 and is due then.
fn weekly_parent() -> Task {
    let mut parent = task(1, "V");
    parent.planned_for = day("2026-11-02");
    parent.recurrence = Some(every(7, "2026-11-02"));
    parent
}

fn subtask(n: u8, key: &str) -> Task {
    let mut t = task(n, key);
    t.parent = Some(id(1));
    t
}

/// The plan for ticking `parent` on `completed_on`: its next date, the
/// sub-tasks that reset and the ones that shift.
fn advance(
    parent: Task,
    subtasks: Vec<Task>,
    completed_on: &str,
) -> (When, Vec<TaskId>, Vec<SubtaskShift>) {
    let mut tasks = vec![parent.clone()];
    tasks.extend(subtasks);
    let snapshot = Snapshot {
        lists: vec![],
        tasks,
        documents: Vec::new(),
    };
    let now = date(completed_on)
        .and_hms_opt(12, 0, 0)
        .unwrap()
        .and_local_timezone(BERLIN)
        .unwrap()
        .with_timezone(&chrono::Utc);
    match plan_completion(&snapshot, &parent, now, BERLIN) {
        CompletionPlan::Advance {
            planned_for,
            reset_subtasks,
            shift_subtasks,
            ..
        } => (planned_for, reset_subtasks, shift_subtasks),
        CompletionPlan::Finish => panic!("the parent should move on"),
    }
}

fn shift(n: u8, planned_for: Option<When>, deadline: Option<When>) -> SubtaskShift {
    SubtaskShift {
        task: id(n),
        planned_for,
        deadline,
    }
}

#[test]
fn advance_shifts_dates_by_the_jump() {
    let mut dated = subtask(2, "a");
    dated.planned_for = day("2026-11-03");
    let mut due = subtask(3, "b");
    due.deadline = day("2026-11-06");
    let undated = subtask(4, "c");
    // A ticked one shifts too: it is open again in the next round.
    let mut ticked = subtask(5, "d");
    ticked.state = TaskState::Done { at: hlc() };
    ticked.planned_for = day("2026-11-02");
    ticked.deadline = day("2026-11-04");
    // Another task's sub-task is not this parent's business.
    let mut elsewhere = task(6, "e");
    elsewhere.parent = Some(id(9));
    elsewhere.planned_for = day("2026-11-03");

    let (next, _, shifts) = advance(
        weekly_parent(),
        vec![ticked, elsewhere, undated, due, dated],
        "2026-11-02",
    );

    assert_eq!(Some(next), day("2026-11-09"));
    // In display order; a date the sub-task doesn't have stays unset.
    assert_eq!(
        shifts,
        [
            shift(2, day("2026-11-10"), None),
            shift(3, None, day("2026-11-13")),
            shift(5, day("2026-11-09"), day("2026-11-11")),
        ]
    );
}

#[test]
fn the_time_of_day_stays() {
    let mut timed = subtask(2, "a");
    timed.planned_for = Some(When::Floating(datetime("2026-11-03 09:30")));
    timed.deadline = Some(When::Zoned {
        at: datetime("2026-11-04 18:00"),
        tz: TOKYO,
    });

    let (_, _, shifts) = advance(weekly_parent(), vec![timed], "2026-11-02");

    assert_eq!(
        shifts,
        [shift(
            2,
            Some(When::Floating(datetime("2026-11-10 09:30"))),
            Some(When::Zoned {
                at: datetime("2026-11-11 18:00"),
                tz: TOKYO,
            }),
        )]
    );
}

#[test]
fn a_subtask_with_its_own_repeat_is_left_alone() {
    let mut repeating = subtask(2, "a");
    repeating.planned_for = day("2026-11-03");
    repeating.deadline = day("2026-11-04");
    repeating.recurrence = Some(every(2, "2026-11-03"));
    let mut plain = subtask(3, "b");
    plain.planned_for = day("2026-11-03");

    let (_, _, shifts) = advance(weekly_parent(), vec![repeating, plain], "2026-11-02");

    assert_eq!(shifts, [shift(3, day("2026-11-10"), None)]);
}

#[test]
fn a_late_tick_shifts_by_the_whole_jump() {
    let mut dated = subtask(2, "a");
    dated.planned_for = day("2026-11-03");

    // Ticked on Wednesday 18 Nov, more than two weeks late. The parent
    // counts as the occurrence of the 23rd and moves on to the 30th: four
    // weeks from its date, one week from that occurrence.
    let (next, _, shifts) = advance(weekly_parent(), vec![dated], "2026-11-18");

    assert_eq!(Some(next), day("2026-11-30"));
    // Still the day after the parent.
    assert_eq!(shifts, [shift(2, day("2026-12-01"), None)]);
}

#[test]
fn a_moved_occurrence_shifts_from_where_it_was_moved_to() {
    let moved_to = |day_of_november: &str| {
        let mut parent = weekly_parent();
        parent.occurrence = Some(date("2026-11-02"));
        parent.planned_for = day(day_of_november);
        parent
    };
    let dated = || {
        let mut t = subtask(2, "a");
        t.planned_for = day("2026-11-05");
        t
    };

    // This one occurrence was moved to Wednesday the 4th and ticked then.
    // The parent's date moves five days, so the sub-task's does too.
    let (next, _, shifts) = advance(moved_to("2026-11-04"), vec![dated()], "2026-11-04");
    assert_eq!(Some(next), day("2026-11-09"));
    assert_eq!(shifts, [shift(2, day("2026-11-10"), None)]);

    // Moved onto the next occurrence's day and ticked early: the parent's
    // date stays, so nothing is written for the sub-task.
    let (next, _, shifts) = advance(moved_to("2026-11-09"), vec![dated()], "2026-11-05");
    assert_eq!(Some(next), day("2026-11-09"));
    assert_eq!(shifts, []);
}

#[test]
fn let_go_subtasks_reset_as_today() {
    let open = subtask(2, "a");
    let mut ticked = subtask(3, "b");
    ticked.state = TaskState::Done { at: hlc() };
    let mut let_go = subtask(4, "c");
    let_go.state = TaskState::LetGo { at: hlc() };

    let (_, reset, shifts) = advance(weekly_parent(), vec![open, let_go, ticked], "2026-11-02");

    assert_eq!(reset, [id(3), id(4)]);
    assert_eq!(shifts, []);
}

/// A daily task at 09:00 Berlin, due 2 Nov, ticked from somewhere else at
/// `utc`; where it moves to.
fn zoned_tick(utc: &str, device: Tz) -> When {
    let mut t = task(1, "V");
    t.planned_for = Some(When::Zoned {
        at: datetime("2026-11-02 09:00"),
        tz: BERLIN,
    });
    t.recurrence = Some(every(1, "2026-11-02"));
    let snapshot = Snapshot {
        lists: vec![],
        tasks: vec![t.clone()],
        documents: Vec::new(),
    };
    let now = datetime(utc).and_utc();
    match plan_completion(&snapshot, &t, now, device) {
        CompletionPlan::Advance { planned_for, .. } => planned_for,
        CompletionPlan::Finish => panic!("a daily task moves on"),
    }
}

#[test]
fn a_zoned_task_ticked_while_travelling_keeps_to_its_own_zone() {
    let berlin = |at| When::Zoned {
        at: datetime(at),
        tz: BERLIN,
    };
    // 2 Nov 20:00 UTC is already 3 Nov in Tokyo but still 2 Nov in Berlin:
    // the tick finishes 2 Nov, as it would in Berlin, and doesn't skip 3 Nov.
    assert_eq!(
        zoned_tick("2026-11-02 20:00", TOKYO),
        berlin("2026-11-03 09:00")
    );
    // 3 Nov 01:00 UTC is still 2 Nov in New York but 3 Nov in Berlin, where
    // 2 Nov was missed and the task shows on 3 Nov: the tick finishes 3 Nov.
    let new_york = Tz::America__New_York;
    assert_eq!(
        zoned_tick("2026-11-03 01:00", new_york),
        berlin("2026-11-04 09:00")
    );
}
