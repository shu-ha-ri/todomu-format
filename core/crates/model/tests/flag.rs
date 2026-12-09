//! A flagged task (docs/adr/0039): under "Priority" in Today (docs/adr/0044),
//! in its place in a list.

use chrono::{DateTime, NaiveDate, NaiveDateTime, TimeZone, Utc};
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

fn task(n: u8, list: &List, key: &str, planned_for: Option<When>, flagged: bool) -> Task {
    Task {
        id: TaskId::from_random_bytes([n; 16]),
        list_id: list.id,
        parent: None,
        via: None,
        title: format!("task {n}"),
        notes: None,
        sort_key: FractionalIndex::parse(key).unwrap(),
        state: TaskState::Open,
        planned_for,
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

fn ids(items: &[TodayItem]) -> Vec<TaskId> {
    items.iter().map(|i| i.task).collect()
}

#[test]
fn flagged_tasks_come_first_in_today_then_the_usual_order() {
    let l = list();
    let carried = task(1, &l, "1", day("2026-11-01"), true);
    let planned = task(2, &l, "2", day("2026-11-04"), false);
    let at_09 = task(
        3,
        &l,
        "3",
        Some(When::Floating(datetime("2026-11-04 09:00"))),
        false,
    );
    let flagged_planned = task(4, &l, "4", day("2026-11-04"), true);
    let s = Snapshot {
        lists: vec![l],
        tasks: vec![
            carried.clone(),
            planned.clone(),
            at_09.clone(),
            flagged_planned.clone(),
        ],
        documents: Vec::new(),
    };
    let view = s.today(now(), TZ, &ViewSettings::default());
    // Under "Priority" (docs/adr/0044), every flagged one, however many.
    assert_eq!(ids(&view.priority), vec![flagged_planned.id, carried.id]);
    assert_eq!(ids(&view.rest), vec![at_09.id, planned.id]);
}

#[test]
fn a_list_keeps_its_own_order() {
    let l = list();
    let a = task(1, &l, "a", None, false);
    let b = task(2, &l, "b", None, true);
    let s = Snapshot {
        lists: vec![l.clone()],
        tasks: vec![a.clone(), b.clone()],
        documents: Vec::new(),
    };
    assert_eq!(
        s.list_view(l.id).iter().map(|e| e.task).collect::<Vec<_>>(),
        vec![a.id, b.id]
    );
}

#[test]
fn an_undated_flagged_task_stays_out_of_today() {
    let l = list();
    let t = task(1, &l, "a", None, true);
    let s = Snapshot {
        lists: vec![l],
        tasks: vec![t],
        documents: Vec::new(),
    };
    assert!(s.today(now(), TZ, &ViewSettings::default()).is_empty());
}
