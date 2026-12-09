//! Today in my own order (docs/adr/0043, 0044): under "Priority" the
//! flagged tasks I haven't placed, then the flagged ones I placed, by
//! place; then the tasks I placed, by place, then the others, in the
//! automatic order.

use chrono::{DateTime, NaiveDate, NaiveDateTime, TimeZone, Utc};
use std::collections::BTreeMap;
use todomu_model::*;

const TZ: Tz = Tz::Europe__Berlin;

fn hlc_at(t: DateTime<Utc>) -> Hlc {
    Hlc {
        wall_ms: u64::try_from(t.timestamp_millis()).unwrap(),
        counter: 0,
        device: DeviceId::from_random_bytes([9; 16]),
    }
}

fn datetime(s: &str) -> NaiveDateTime {
    NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M").unwrap()
}

fn day(s: &str) -> Option<When> {
    Some(When::Date(
        NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap(),
    ))
}

/// Wednesday 4 Nov 2026, 10:00 Berlin.
fn now() -> DateTime<Utc> {
    TZ.from_local_datetime(&datetime("2026-11-04 10:00"))
        .unwrap()
        .with_timezone(&Utc)
}

fn list() -> List {
    List {
        id: ListId::from_random_bytes([1; 16]),
        name: "list".into(),
        sort_key: FractionalIndex::parse("V").unwrap(),
        members: vec![],
        share_links: vec![],
        key_epoch: 0,
        archived: false,
        created_at: hlc_at(now()),
        appearance: ListAppearance::default(),
        kind: ListKind::Tasks,
    }
}

/// Task `n`, planned for today, `key` its place in its list.
fn task(n: u8, list: &List, key: &str, flagged: bool) -> Task {
    Task {
        id: TaskId::from_random_bytes([n; 16]),
        list_id: list.id,
        parent: None,
        via: None,
        title: format!("task {n}"),
        notes: None,
        sort_key: FractionalIndex::parse(key).unwrap(),
        state: TaskState::Open,
        planned_for: day("2026-11-04"),
        deadline: None,
        recurrence: None,
        occurrence: None,
        reminders: vec![],
        assignee: None,
        attachments: vec![],
        created_at: hlc_at(now()),
        last_touched: hlc_at(now()),
        tags: vec![],
        flagged,
        comments: vec![],
    }
}

fn place(s: &str) -> FractionalIndex {
    FractionalIndex::parse(s).unwrap()
}

fn shown(s: &Snapshot, places: &BTreeMap<TaskId, FractionalIndex>) -> TodayView {
    s.today_placed(now(), TZ, &ViewSettings::default(), places)
}

fn ids(view: &TodayView) -> Vec<u8> {
    view.all().map(|i| i.task.as_bytes()[0]).collect()
}

fn section(items: &[TodayItem]) -> Vec<u8> {
    items.iter().map(|i| i.task.as_bytes()[0]).collect()
}

/// Six tasks in list order 1..6; 2 and 5 flagged.
fn six() -> Snapshot {
    let l = list();
    let tasks = (1..=6)
        .map(|n| task(n, &l, &n.to_string(), n == 2 || n == 5))
        .collect();
    Snapshot {
        lists: vec![l],
        tasks,
        documents: Vec::new(),
    }
}

fn id(n: u8) -> TaskId {
    TaskId::from_random_bytes([n; 16])
}

#[test]
fn without_places_today_is_as_before() {
    let s = six();
    let view = shown(&s, &BTreeMap::new());
    assert_eq!(ids(&view), [2, 5, 1, 3, 4, 6]);
    assert_eq!(view, s.today(now(), TZ, &ViewSettings::default()));
}

#[test]
fn priority_holds_the_flagged_tasks_placed_or_not() {
    let s = six();
    // I placed 6, 1 and 5 (flagged), in that order.
    let places = BTreeMap::from([
        (id(6), place("a")),
        (id(1), place("b")),
        (id(5), place("c")),
    ]);
    let view = shown(&s, &places);
    // Priority: 2 (flagged, not placed), then 5 (flagged, placed).
    assert_eq!(section(&view.priority), [2, 5]);
    // The rest: 6, 1 (placed), then 3, 4.
    assert_eq!(section(&view.rest), [6, 1, 3, 4]);
}

#[test]
fn equal_places_go_by_task_id() {
    let s = six();
    let places = BTreeMap::from([(id(4), place("a")), (id(3), place("a"))]);
    assert_eq!(ids(&shown(&s, &places)), [2, 5, 3, 4, 1, 6]);
}

#[test]
fn nothing_flagged_no_priority_and_no_cap() {
    let mut s = six();
    for t in &mut s.tasks {
        t.flagged = false;
    }
    // Six more after them in the list: twelve in all.
    let more = (7..=12)
        .zip(["7", "8", "9", "A", "B", "C"])
        .map(|(n, key)| {
            let mut t = s.tasks[0].clone();
            t.id = id(n);
            t.sort_key = place(key);
            t
        });
    s.tasks.extend(more.collect::<Vec<_>>());
    let view = shown(&s, &BTreeMap::new());
    assert!(view.priority.is_empty());
    assert_eq!(section(&view.rest), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
}

#[test]
fn a_place_of_a_task_not_in_today_does_nothing() {
    let s = six();
    let gone = BTreeMap::from([(id(9), place("a"))]);
    assert_eq!(ids(&shown(&s, &gone)), [2, 5, 1, 3, 4, 6]);
    // An undated task with a place stays out of Today.
    let mut s = s;
    s.tasks[0].planned_for = None;
    let places = BTreeMap::from([(id(1), place("a"))]);
    assert_eq!(ids(&shown(&s, &places)), [2, 5, 3, 4, 6]);
}
