//! Derived views and the anti-guilt rules they implement (brief §2.3).

use chrono::{DateTime, NaiveDate, NaiveDateTime, TimeZone, Utc};
use todomu_model::*;

const TZ: Tz = Tz::Europe__Berlin;

fn dev() -> DeviceId {
    DeviceId::from_random_bytes([9; 16])
}

fn hlc_at(t: DateTime<Utc>) -> Hlc {
    Hlc {
        wall_ms: u64::try_from(t.timestamp_millis()).unwrap(),
        counter: 0,
        device: dev(),
    }
}

fn date(s: &str) -> NaiveDate {
    NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
}

fn datetime(s: &str) -> NaiveDateTime {
    NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M").unwrap()
}

/// "Now" in these tests: Wednesday 4 Nov 2026, 10:00 Berlin.
fn now() -> DateTime<Utc> {
    TZ.from_local_datetime(&datetime("2026-11-04 10:00"))
        .unwrap()
        .with_timezone(&Utc)
}

fn list(n: u8, key: &str) -> List {
    List {
        id: ListId::from_random_bytes([n; 16]),
        name: format!("list {n}"),
        sort_key: FractionalIndex::parse(key).unwrap(),
        members: vec![],
        share_links: vec![],
        key_epoch: 0,
        archived: false,
        created_at: hlc_at(now()),
        appearance: ListAppearance::default(),
        kind: ListKind::Tasks,
    }
}

fn task(n: u8, list: &List, key: &str) -> Task {
    Task {
        id: TaskId::from_random_bytes([n; 16]),
        list_id: list.id,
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
        created_at: hlc_at(now()),
        last_touched: hlc_at(now()),
        tags: vec![],
        flagged: false,
        comments: vec![],
    }
}

fn ids(items: &[TodayItem]) -> Vec<TaskId> {
    items.iter().map(|i| i.task).collect()
}

fn sub(n: u8, parent: &Task, key: &str) -> Task {
    let mut t = task(
        n,
        &List {
            id: parent.list_id,
            ..list(0, "V")
        },
        key,
    );
    t.parent = Some(parent.id);
    t
}

fn day(s: &str) -> Option<When> {
    Some(When::Date(date(s)))
}

/// Untouched for longer than the default 60 days.
fn long_ago() -> Hlc {
    hlc_at(now() - chrono::TimeDelta::days(61))
}

fn done() -> TaskState {
    TaskState::Done { at: hlc_at(now()) }
}

fn upcoming_ids(s: &Snapshot) -> Vec<TaskId> {
    s.upcoming(date("2026-11-04"), date("2026-11-30"), now(), TZ)
        .into_iter()
        .map(|i| i.task)
        .collect()
}

#[test]
fn today_includes_planned_and_carried_over_but_not_future_or_done() {
    let l = list(1, "V");
    let mut today = task(1, &l, "a");
    today.planned_for = Some(When::Date(date("2026-11-04")));
    let mut yesterday = task(2, &l, "b");
    yesterday.planned_for = Some(When::Date(date("2026-11-03")));
    let mut tomorrow = task(3, &l, "c");
    tomorrow.planned_for = Some(When::Date(date("2026-11-05")));
    let mut done = task(4, &l, "d");
    done.planned_for = Some(When::Date(date("2026-11-04")));
    done.state = TaskState::Done { at: hlc_at(now()) };
    let unplanned = task(6, &l, "f");

    let s = Snapshot {
        lists: vec![l],
        tasks: vec![today.clone(), yesterday.clone(), tomorrow, done, unplanned],
        documents: Vec::new(),
    };
    let view = s.today(now(), TZ, &ViewSettings::default());
    assert_eq!(ids(&view.rest), vec![today.id, yesterday.id]);
    assert!(!view.rest[0].carried_over);
    assert!(
        view.rest[1].carried_over,
        "missed tasks carry over softly, never 'overdue'"
    );
}

#[test]
fn today_shows_every_task_for_today() {
    let l = list(1, "V");
    let tasks: Vec<Task> = (1..=10)
        .map(|n| {
            let mut t = task(n, &l, &format!("{n}1"));
            t.planned_for = Some(When::Date(date("2026-11-04")));
            t
        })
        .collect();
    let s = Snapshot {
        lists: vec![l],
        tasks,
        documents: Vec::new(),
    };
    let view = s.today(now(), TZ, &ViewSettings::default());
    // No cap (docs/adr/0044), and nothing flagged: no Priority.
    assert_eq!((view.priority.len(), view.rest.len()), (0, 10));
    assert_eq!(s.badge_count(now(), TZ, &ViewSettings::default()), 10);
}

#[test]
fn timed_first_by_time_then_planned_then_due_then_carried_over() {
    let l = list(1, "V");
    let mut carried = task(1, &l, "1");
    carried.planned_for = Some(When::Date(date("2026-11-01")));
    let mut due = task(2, &l, "2");
    due.deadline = Some(When::Date(date("2026-11-04")));
    let mut planned = task(3, &l, "3");
    planned.planned_for = Some(When::Date(date("2026-11-04")));
    let mut at_15 = task(4, &l, "4");
    at_15.planned_for = Some(When::Floating(datetime("2026-11-04 15:00")));
    let mut at_09 = task(5, &l, "5");
    at_09.planned_for = Some(When::Floating(datetime("2026-11-04 09:00")));
    let s = Snapshot {
        lists: vec![l],
        tasks: vec![
            carried.clone(),
            due.clone(),
            planned.clone(),
            at_15.clone(),
            at_09.clone(),
        ],
        documents: Vec::new(),
    };
    let view = s.today(now(), TZ, &ViewSettings::default());
    assert_eq!(
        ids(&view.rest),
        vec![at_09.id, at_15.id, planned.id, due.id, carried.id]
    );
    assert!(view.rest[3].because_of_deadline);
}

#[test]
fn archived_lists_stay_out_of_today() {
    let mut l = list(1, "V");
    l.archived = true;
    let mut t = task(1, &l, "a");
    t.planned_for = Some(When::Date(date("2026-11-04")));
    let s = Snapshot {
        lists: vec![l],
        tasks: vec![t],
        documents: Vec::new(),
    };
    assert!(s.today(now(), TZ, &ViewSettings::default()).is_empty());
}

#[test]
fn untouched_tasks_fade_to_someday_and_leave_today() {
    let l = list(1, "V");
    let long_ago = hlc_at(now() - chrono::TimeDelta::days(61));
    let mut stale_unplanned = task(1, &l, "a");
    stale_unplanned.last_touched = long_ago;
    let mut stale_carried = task(2, &l, "b");
    stale_carried.planned_for = Some(When::Date(date("2026-08-01")));
    stale_carried.last_touched = long_ago;
    let mut stale_but_planned_ahead = task(3, &l, "c");
    stale_but_planned_ahead.planned_for = Some(When::Date(date("2026-12-01")));
    stale_but_planned_ahead.last_touched = long_ago;
    let mut fresh = task(4, &l, "d");
    fresh.planned_for = Some(When::Date(date("2026-11-01")));

    let s = Snapshot {
        lists: vec![l],
        tasks: vec![
            stale_unplanned.clone(),
            stale_carried.clone(),
            stale_but_planned_ahead,
            fresh.clone(),
        ],
        documents: Vec::new(),
    };
    let settings = ViewSettings::default();
    assert_eq!(
        s.someday(now(), TZ, &settings),
        vec![stale_unplanned.id, stale_carried.id]
    );
    assert_eq!(ids(&s.today(now(), TZ, &settings).rest), vec![fresh.id]);
}

#[test]
fn fading_is_derived_and_never_mutates_the_task() {
    let l = list(1, "V");
    let mut t = task(1, &l, "a");
    t.last_touched = hlc_at(now() - chrono::TimeDelta::days(90));
    let s = Snapshot {
        lists: vec![l],
        tasks: vec![t],
        documents: Vec::new(),
    };
    let before = s.clone();
    let _ = s.someday(now(), TZ, &ViewSettings::default());
    assert_eq!(s, before);
}

#[test]
fn badge_never_counts_the_backlog_beyond_today() {
    let l = list(1, "V");
    let mut later = task(1, &l, "a");
    later.planned_for = Some(When::Date(date("2026-11-20")));
    let unplanned = task(2, &l, "b");
    let s = Snapshot {
        lists: vec![l],
        tasks: vec![later, unplanned],
        documents: Vec::new(),
    };
    assert_eq!(s.badge_count(now(), TZ, &ViewSettings::default()), 0);
}

#[test]
fn zoned_times_land_on_the_local_day() {
    // A call at 01:00 Berlin on 5 Nov is still 4 Nov in New York.
    let l = list(1, "V");
    let mut call = task(1, &l, "a");
    call.planned_for = Some(When::Zoned {
        at: datetime("2026-11-05 01:00"),
        tz: Tz::Europe__Berlin,
    });
    let s = Snapshot {
        lists: vec![l],
        tasks: vec![call.clone()],
        documents: Vec::new(),
    };
    let ny = Tz::America__New_York;
    assert_eq!(
        ids(&s.today(now(), ny, &ViewSettings::default()).rest),
        vec![call.id]
    );
    assert!(s.today(now(), TZ, &ViewSettings::default()).is_empty());
}

#[test]
fn list_view_orders_siblings_and_breaks_sort_key_ties_by_id() {
    let l = list(1, "V");
    let a = task(2, &l, "m");
    let b = task(1, &l, "m"); // same key, smaller id
    let c = task(3, &l, "a");
    let mut sub1 = task(10, &l, "z");
    sub1.parent = Some(c.id);
    sub1.state = TaskState::Done { at: hlc_at(now()) };
    let mut sub2 = task(11, &l, "b");
    sub2.parent = Some(c.id);
    let s = Snapshot {
        lists: vec![l.clone()],
        tasks: vec![a.clone(), b.clone(), c.clone(), sub1.clone(), sub2.clone()],
        documents: Vec::new(),
    };
    let view = s.list_view(l.id);
    assert_eq!(
        view.iter().map(|e| e.task).collect::<Vec<_>>(),
        vec![c.id, b.id, a.id]
    );
    assert_eq!(
        view[0].subtasks,
        vec![sub2.id, sub1.id],
        "ticked items stay in place"
    );
    assert!(check_invariants(&s).is_empty());
}

#[test]
fn invariants_catch_structural_problems() {
    let l = list(1, "V");
    let p = task(1, &l, "a");
    let mut child = task(2, &l, "b");
    child.parent = Some(p.id);
    let mut grandchild = task(3, &l, "c");
    grandchild.parent = Some(child.id);
    let mut orphan = task(4, &l, "d");
    orphan.parent = Some(TaskId::from_random_bytes([99; 16]));
    let other = list(2, "W");
    let stray = task(5, &other, "e"); // list not in snapshot
    let s = Snapshot {
        lists: vec![l],
        tasks: vec![p, child, grandchild.clone(), orphan.clone(), stray.clone()],
        documents: Vec::new(),
    };
    let v = check_invariants(&s);
    assert!(v.contains(&Violation::SubtaskTooDeep(grandchild.id)));
    assert!(v.contains(&Violation::OrphanSubtask(orphan.id)));
    assert!(v.contains(&Violation::TaskInMissingList(stray.id)));
}

// ---- Sub-tasks (docs/adr/0023) ----

/// One parent with three sub-tasks linked straight to it and three shown
/// through another: `[p, s1, s2, s3, t1, t2, u1]`.
fn tree(l: &List) -> Vec<Task> {
    let p = task(1, l, "a");
    let s1 = sub(10, &p, "m");
    let s2 = sub(11, &p, "c");
    let s3 = sub(9, &p, "m"); // same key as s1, smaller id
    let mut t1 = sub(12, &p, "z");
    t1.via = Some(s2.id);
    let mut t2 = sub(13, &p, "a"); // the smallest key, still after s2
    t2.via = Some(s2.id);
    let mut u1 = sub(14, &p, "a");
    u1.via = Some(t1.id);
    vec![p, s1, s2, s3, t1, t2, u1]
}

#[test]
fn subtasks_come_in_rule_5_order() {
    let l = list(1, "V");
    let tasks = tree(&l);
    let [p, s1, s2, s3, t1, t2, u1] = [0, 1, 2, 3, 4, 5, 6].map(|i| tasks[i].id);
    let other = task(2, &l, "b");
    let others = sub(20, &other, "a");
    let s = Snapshot {
        lists: vec![l.clone()],
        tasks: tasks.into_iter().chain([other, others]).collect(),
        documents: Vec::new(),
    };
    let want = vec![s2, t2, t1, u1, s3, s1];
    assert_eq!(
        s.subtasks(p).iter().map(|t| t.id).collect::<Vec<_>>(),
        want,
        "by sort key then id; one shown through another task comes right after it"
    );
    assert_eq!(s.list_view(l.id)[0].subtasks, want);
}

#[test]
fn goes_with_follows_the_links_down() {
    let l = list(1, "V");
    let tasks = tree(&l);
    let [p, s1, s2, s3, t1, t2, u1] = [0, 1, 2, 3, 4, 5, 6].map(|i| tasks[i].id);
    let s = Snapshot {
        lists: vec![l],
        tasks,
        documents: Vec::new(),
    };
    assert_eq!(s.goes_with(p), vec![s2, t2, t1, u1, s3, s1]);
    assert_eq!(s.goes_with(s2), vec![t2, t1, u1]);
    assert_eq!(s.goes_with(t1), vec![u1]);
    assert_eq!(s.goes_with(s1), vec![]);
    assert_eq!(s.goes_with(TaskId::from_random_bytes([99; 16])), vec![]);
}

#[test]
fn today_shows_a_subtask_by_its_own_date_or_deadline() {
    let l = list(1, "V");
    let undated = task(1, &l, "a");
    let mut planned = task(2, &l, "b");
    planned.planned_for = day("2026-11-04");
    let mut after = task(3, &l, "c");
    after.planned_for = day("2026-11-04");
    let mut step = sub(10, &planned, "z");
    step.planned_for = day("2026-11-04");
    let mut due = sub(11, &undated, "a");
    due.deadline = day("2026-11-04");
    let mut carried = sub(12, &undated, "b");
    carried.planned_for = day("2026-11-03");
    let s = Snapshot {
        lists: vec![l.clone()],
        tasks: vec![
            undated,
            planned.clone(),
            after.clone(),
            step.clone(),
            due.clone(),
            carried.clone(),
        ],
        documents: Vec::new(),
    };
    let view = s.today(now(), TZ, &ViewSettings::default());
    assert_eq!(
        ids(&view.rest),
        vec![planned.id, step.id, after.id, due.id, carried.id],
        "a sub-task's place is right after its parent's"
    );
    assert_eq!(view.rest[1].list, l.id);
    assert!(view.rest[3].because_of_deadline);
    assert!(view.rest[4].carried_over);
}

#[test]
fn upcoming_shows_a_subtask_by_its_date_only() {
    let l = list(1, "V");
    let p = task(1, &l, "a");
    let mut planned = sub(10, &p, "a");
    planned.planned_for = day("2026-11-06");
    let mut due = sub(11, &p, "b");
    due.deadline = day("2026-11-06");
    let s = Snapshot {
        lists: vec![l],
        tasks: vec![p, planned.clone(), due],
        documents: Vec::new(),
    };
    assert_eq!(upcoming_ids(&s), vec![planned.id]);
}

#[test]
fn a_parents_date_brings_no_undated_subtasks() {
    let l = list(1, "V");
    let mut today = task(1, &l, "a");
    today.planned_for = day("2026-11-04");
    let mut later = task(2, &l, "b");
    later.planned_for = day("2026-11-06");
    let s = Snapshot {
        lists: vec![l],
        tasks: vec![
            today.clone(),
            later.clone(),
            sub(10, &today, "a"),
            sub(11, &later, "a"),
        ],
        documents: Vec::new(),
    };
    assert_eq!(
        ids(&s.today(now(), TZ, &ViewSettings::default()).rest),
        vec![today.id]
    );
    assert_eq!(upcoming_ids(&s), vec![today.id, later.id]);
}

#[test]
fn open_subtasks_of_a_closed_parent_leave_the_list() {
    let l = list(1, "V");
    let mut ticked = task(1, &l, "a");
    ticked.state = done();
    let mut let_go = task(2, &l, "b");
    let_go.state = TaskState::LetGo { at: hlc_at(now()) };
    let open = task(3, &l, "c");
    let mut dated = sub(11, &let_go, "a");
    dated.planned_for = day("2026-11-04");
    let s = Snapshot {
        lists: vec![l.clone()],
        tasks: vec![
            ticked.clone(),
            let_go,
            open.clone(),
            sub(10, &ticked, "a"),
            dated,
            sub(12, &open, "a"),
        ],
        documents: Vec::new(),
    };
    let view = s.list_view(l.id);
    assert_eq!(view.len(), 1, "no row for them, with or without a date");
    assert_eq!(view[0].task, open.id);
    // They keep their state, and come back with the parent.
    assert!(s.subtasks(ticked.id)[0].is_open());
}

#[test]
fn a_dated_one_stays_in_today_and_upcoming() {
    let l = list(1, "V");
    let mut ticked = task(1, &l, "a");
    ticked.planned_for = day("2026-11-04");
    ticked.state = done();
    let mut let_go = task(2, &l, "b");
    let_go.state = TaskState::LetGo { at: hlc_at(now()) };
    let mut planned = sub(10, &ticked, "a");
    planned.planned_for = day("2026-11-04");
    let mut due = sub(11, &let_go, "a");
    due.deadline = day("2026-11-04");
    let mut later = sub(12, &let_go, "b");
    later.planned_for = day("2026-11-06");
    let mut ticked_too = sub(13, &ticked, "b");
    ticked_too.planned_for = day("2026-11-04");
    ticked_too.state = done();
    let s = Snapshot {
        lists: vec![l],
        tasks: vec![
            ticked,
            let_go,
            planned.clone(),
            due.clone(),
            later.clone(),
            ticked_too,
        ],
        documents: Vec::new(),
    };
    assert_eq!(
        ids(&s.today(now(), TZ, &ViewSettings::default()).rest),
        vec![planned.id, due.id]
    );
    assert_eq!(upcoming_ids(&s), vec![planned.id, later.id]);
}

#[test]
fn someday_shows_a_faded_dated_subtask() {
    let l = list(1, "V");
    let p = task(1, &l, "a");
    let mut planned = sub(10, &p, "a");
    planned.planned_for = day("2026-08-01");
    planned.last_touched = long_ago();
    let mut due = sub(11, &p, "b");
    due.deadline = day("2026-08-01");
    due.last_touched = long_ago();
    let mut fresh = sub(12, &p, "c");
    fresh.planned_for = day("2026-08-01");
    let s = Snapshot {
        lists: vec![l],
        tasks: vec![p, planned.clone(), due.clone(), fresh.clone()],
        documents: Vec::new(),
    };
    let settings = ViewSettings::default();
    assert_eq!(s.someday(now(), TZ, &settings), vec![planned.id, due.id]);
    assert_eq!(ids(&s.today(now(), TZ, &settings).rest), vec![fresh.id]);
}

#[test]
fn also_one_of_a_closed_parent() {
    let l = list(1, "V");
    let mut p = task(1, &l, "a");
    p.state = done();
    let mut faded = sub(10, &p, "a");
    faded.planned_for = day("2026-08-01");
    faded.last_touched = long_ago();
    let s = Snapshot {
        lists: vec![l],
        tasks: vec![p, faded.clone()],
        documents: Vec::new(),
    };
    assert_eq!(
        s.someday(now(), TZ, &ViewSettings::default()),
        vec![faded.id]
    );
}

#[test]
fn an_undated_subtask_never_appears_alone() {
    let l = list(1, "V");
    let fresh = task(1, &l, "a");
    let mut stale = task(2, &l, "b");
    stale.last_touched = long_ago();
    let mut closed = task(3, &l, "c");
    closed.state = done();
    let subs: Vec<Task> = [&fresh, &stale, &closed]
        .into_iter()
        .zip(10..)
        .map(|(p, n)| {
            let mut t = sub(n, p, "a");
            t.last_touched = long_ago();
            t
        })
        .collect();
    let s = Snapshot {
        lists: vec![l],
        tasks: [fresh, stale.clone(), closed]
            .into_iter()
            .chain(subs)
            .collect(),
        documents: Vec::new(),
    };
    let settings = ViewSettings::default();
    assert_eq!(s.someday(now(), TZ, &settings), vec![stale.id]);
    assert!(s.today(now(), TZ, &settings).is_empty());
    assert_eq!(upcoming_ids(&s), vec![]);
}

#[test]
fn the_badge_counts_dated_subtasks() {
    let l = list(1, "V");
    let mut p = task(1, &l, "a");
    p.planned_for = day("2026-11-04");
    let mut planned = sub(10, &p, "a");
    planned.planned_for = day("2026-11-04");
    let mut due = sub(11, &p, "b");
    due.deadline = day("2026-11-04");
    let undated = sub(12, &p, "c");
    let s = Snapshot {
        lists: vec![l],
        tasks: vec![p, planned, due, undated],
        documents: Vec::new(),
    };
    let settings = ViewSettings::default();
    assert_eq!(s.badge_count(now(), TZ, &settings), 3);
    let view = s.today(now(), TZ, &settings);
    assert_eq!(view.rest.len(), 3);
}

#[test]
fn the_shown_tree_passes_the_invariants() {
    let l = list(1, "V");
    let healthy = Snapshot {
        lists: vec![l.clone()],
        tasks: tree(&l),
        documents: Vec::new(),
    };
    assert_eq!(check_invariants(&healthy), vec![]);

    // `via` must be another sub-task of the same parent.
    let broken = |change: &dyn Fn(&mut Vec<Task>) -> TaskId| {
        let mut s = healthy.clone();
        let id = change(&mut s.tasks);
        assert!(
            check_invariants(&s).contains(&Violation::SubtaskTooDeep(id)),
            "{:?}",
            check_invariants(&s)
        );
    };
    // Of another parent.
    broken(&|tasks| {
        let q = task(2, &l, "b");
        let other = sub(20, &q, "a");
        tasks[4].via = Some(other.id);
        tasks.extend([q, other]);
        tasks[4].id
    });
    // The parent itself.
    broken(&|tasks| {
        tasks[1].via = Some(tasks[0].id);
        tasks[1].id
    });
    // On a top-level task.
    broken(&|tasks| {
        tasks[0].via = Some(tasks[1].id);
        tasks[0].id
    });
    // Not in the snapshot.
    broken(&|tasks| {
        tasks[1].via = Some(TaskId::from_random_bytes([99; 16]));
        tasks[1].id
    });
    // A loop: s2 through u1, which is shown through t1, through s2.
    broken(&|tasks| {
        tasks[2].via = Some(tasks[6].id);
        tasks[2].id
    });
}
