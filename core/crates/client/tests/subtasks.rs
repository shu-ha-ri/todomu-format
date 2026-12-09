//! Sub-tasks in the records the apps read: the parent's editor, the rows
//! of the dated lists and search (docs/adr/0023, stages 1 and 2).

use std::cell::Cell;
use std::rc::Rc;
use todomu_client::*;

const NOW_MS: u64 = 1_793_955_600_000; // 2026-11-06T09:00:00Z (10:00 in Berlin), a Friday
const DAY_MS: u64 = 86_400_000;
const DEVICE: &str = "6f1c1b2a-7d43-4c3e-9a51-0b8f0f6a2e10";

/// A clock the test can move on: fading into Someday takes weeks.
#[derive(Debug)]
struct Clock {
    now_ms: Rc<Cell<u64>>,
    counter: u8,
}

impl Env for Clock {
    fn now_ms(&mut self) -> u64 {
        self.now_ms.get()
    }
    fn fill_random(&mut self, buf: &mut [u8]) {
        for b in buf {
            self.counter = self.counter.wrapping_add(1);
            *b = self.counter;
        }
    }
}

fn client_and_clock() -> (Client<Clock>, Rc<Cell<u64>>) {
    let now_ms = Rc::new(Cell::new(NOW_MS));
    let env = Clock {
        now_ms: now_ms.clone(),
        counter: 0,
    };
    let c = Client::new(env, DEVICE, &[7; 32], "Europe/Berlin").unwrap();
    (c, now_ms)
}

fn client() -> Client<Clock> {
    client_and_clock().0
}

/// The id and title of a row's parent.
fn parent(t: &TaskItem) -> Option<(&str, &str)> {
    Some((t.parent_id.as_deref()?, t.parent_title.as_deref()?))
}

fn titles(rows: &[TaskItem]) -> Vec<&str> {
    rows.iter().map(|t| t.title.as_str()).collect()
}

#[test]
fn a_subtask_item_carries_state_dates_assignee_and_marks() {
    let mut c = client();
    let list = c.create_list("Trip").unwrap();
    let pack = c.add_task(&list, "Pack").unwrap();
    let me = Assignee::Member {
        user_id: c.user_id(),
    };
    let reminder = Reminder {
        base: ReminderBase::PlannedFor,
        minutes_before: 30,
    };

    let socks = c.add_subtask(&pack, "Socks").unwrap();
    let passport = c.add_subtask(&pack, "Passport").unwrap();
    c.set_planned_for(&passport, Some("2026-11-07T08:00"))
        .unwrap();
    c.set_deadline(&passport, Some("2026-11-09")).unwrap();
    c.set_notes(&passport, Some("top drawer".into())).unwrap();
    c.set_assignee(&passport, Some(me.clone())).unwrap();
    c.set_reminders(&passport, vec![reminder]).unwrap();
    let plants = c.add_subtask(&pack, "Water the plants").unwrap();
    c.set_planned_for(&plants, Some("2026-11-06")).unwrap();
    let daily = Recurrence {
        rule: RecurrenceRule::Daily { interval: 1 },
        start: "2026-11-06".into(),
        from_completion: false,
        ends: None,
    };
    c.set_recurrence(&plants, Some(daily)).unwrap();
    let keys = c.add_subtask(&pack, "Keys").unwrap();
    c.complete(&keys).unwrap();
    let umbrella = c.add_subtask(&pack, "Umbrella").unwrap();
    c.let_go(&umbrella).unwrap();

    // Only a title: as before, with nothing for the small line.
    let plain = |id: &str, title: &str| SubtaskItem {
        id: id.to_string(),
        title: title.to_string(),
        done: false,
        status: TaskStatus::Open,
        planned_for: None,
        deadline: None,
        assignee: None,
        has_notes: false,
        notes: None,
        repeats: false,
        has_reminders: false,
        can_promote: true,
        tags: vec![],
        flagged: false,
    };
    assert_eq!(
        c.task(&pack).unwrap().subtasks,
        vec![
            plain(&socks, "Socks"),
            SubtaskItem {
                planned_for: Some("2026-11-07T08:00".into()),
                deadline: Some("2026-11-09".into()),
                assignee: Some(me),
                has_notes: true,
                notes: Some("top drawer".into()),
                has_reminders: true,
                ..plain(&passport, "Passport")
            },
            SubtaskItem {
                planned_for: Some("2026-11-06".into()),
                repeats: true,
                ..plain(&plants, "Water the plants")
            },
            SubtaskItem {
                done: true,
                status: TaskStatus::Done,
                can_promote: false,
                ..plain(&keys, "Keys")
            },
            SubtaskItem {
                done: true,
                status: TaskStatus::LetGo,
                can_promote: false,
                ..plain(&umbrella, "Umbrella")
            },
        ]
    );
    // The list's rows carry the same records.
    assert_eq!(
        c.list_tasks(&list).unwrap()[0].subtasks,
        c.task(&pack).unwrap().subtasks
    );
}

#[test]
fn a_task_item_names_its_parent() {
    let mut c = client();
    let list = c.create_list("Trip").unwrap();
    let pack = c.add_task(&list, "Pack").unwrap();
    let socks = c.add_subtask(&pack, "Socks").unwrap();

    assert_eq!(
        parent(&c.task(&socks).unwrap()),
        Some((pack.as_str(), "Pack"))
    );
    let top = c.task(&pack).unwrap();
    assert_eq!((top.parent_id, top.parent_title), (None, None));

    // "Promote to task" is for an open sub-task: not for a task, not for
    // a ticked sub-task.
    assert!(c.task(&socks).unwrap().can_promote);
    assert!(!c.task(&pack).unwrap().can_promote);
    c.complete(&socks).unwrap();
    assert!(!c.task(&socks).unwrap().can_promote);
    c.reopen(&socks).unwrap();

    // The title is read, not kept.
    c.set_title(&pack, "Pack the bags").unwrap();
    assert_eq!(
        parent(&c.task(&socks).unwrap()),
        Some((pack.as_str(), "Pack the bags"))
    );
}

/// One level is shown: a task that was moved under another with its own
/// sub-tasks has none in its record. They are the new parent's rows.
#[test]
fn a_subtasks_item_has_no_subtasks() {
    let mut c = client();
    let list = c.create_list("Trip").unwrap();
    let trip = c.add_task(&list, "Plan the trip").unwrap();
    let pack = c.add_task(&list, "Pack").unwrap();
    let socks = c.add_subtask(&pack, "Socks").unwrap();
    assert_eq!(c.task(&socks).unwrap().subtasks, vec![]);

    c.make_subtask_of(&pack, &trip).unwrap();
    assert_eq!(c.task(&pack).unwrap().subtasks, vec![]);
    let rows: Vec<String> = c
        .task(&trip)
        .unwrap()
        .subtasks
        .into_iter()
        .map(|s| s.title)
        .collect();
    assert_eq!(rows, ["Pack", "Socks"]);
    // The row names the task it is shown under, not the one in between.
    assert_eq!(
        parent(&c.task(&socks).unwrap()),
        Some((trip.as_str(), "Plan the trip"))
    );
}

#[test]
fn search_finds_the_subtask_itself() {
    let mut c = client();
    let home = c.create_list("Home").unwrap();
    c.add_task(&home, "Bank letter").unwrap();
    let call = c.add_task(&home, "Call the bank").unwrap();
    c.add_task(&home, "Bank holiday").unwrap();
    let iban = c.add_subtask(&call, "IBAN für Müller").unwrap();
    c.set_notes(&iban, Some("the bank in Köln".into())).unwrap();

    // One word, one row: the sub-task, with its parent named. The parent
    // is no hit through it.
    let hits = c.search_tasks("muller");
    assert_eq!(titles(&hits), ["IBAN für Müller"]);
    assert_eq!(parent(&hits[0]), Some((call.as_str(), "Call the bank")));
    // Its notes count, as a task's do.
    assert_eq!(titles(&c.search_tasks("koln")), ["IBAN für Müller"]);
    // It comes right after its parent's place, among the hits that match
    // as well; a match in notes ranks after titles (docs/adr/0049).
    c.add_subtask(&call, "Bank card").unwrap();
    assert_eq!(
        titles(&c.search_tasks("bank")),
        [
            "Bank letter",
            "Call the bank",
            "Bank card",
            "Bank holiday",
            "IBAN für Müller",
        ]
    );
}

#[test]
fn closed_parent_subtasks_sort_with_the_closed() {
    let mut c = client();
    let home = c.create_list("Home").unwrap();
    let plan = c.add_task(&home, "Plan the trip").unwrap();
    c.add_subtask(&plan, "Book the train").unwrap();
    let hotel = c.add_subtask(&plan, "Book the hotel").unwrap();
    c.complete(&hotel).unwrap();
    let ferry = c.add_subtask(&plan, "Book the ferry").unwrap();
    c.let_go(&ferry).unwrap();
    let last_year = c.add_task(&home, "Last year's trip").unwrap();
    c.add_subtask(&last_year, "Book the taxi").unwrap();
    c.complete(&last_year).unwrap();
    c.add_task(&home, "Book club").unwrap();

    let hits = c.search_tasks("book");
    assert_eq!(
        titles(&hits),
        [
            // Open, in the list's order.
            "Book the train",
            "Book club",
            // Ticked, let go, and the one that left the list with its
            // parent.
            "Book the hotel",
            "Book the ferry",
            "Book the taxi",
        ]
    );
    // It kept its own state.
    assert_eq!(hits[4].status, TaskStatus::Open);
}

#[test]
fn today_upcoming_someday_and_reminder_rows_name_the_parent() {
    let (mut c, clock) = client_and_clock();
    let list = c.create_list("Trip").unwrap();
    let pack = c.add_task(&list, "Pack").unwrap();
    let named = Some((pack.as_str(), "Pack"));
    let passport = c.add_subtask(&pack, "Passport").unwrap();
    c.set_planned_for(&passport, Some("2026-11-06T18:00"))
        .unwrap();
    c.set_reminders(
        &passport,
        vec![Reminder {
            base: ReminderBase::PlannedFor,
            minutes_before: 0,
        }],
    )
    .unwrap();
    let tickets = c.add_subtask(&pack, "Tickets").unwrap();
    c.set_planned_for(&tickets, Some("2026-11-08")).unwrap();

    let today = c.today();
    let row = today.rest.iter().find(|e| e.task.id == passport);
    assert_eq!(parent(&row.expect("on Today").task), named);

    let upcoming = c.upcoming("2026-11-07", "2026-11-10").unwrap();
    let row = upcoming.iter().find(|e| e.task.id == tickets);
    assert_eq!(parent(&row.expect("in Upcoming").task), named);

    // The notification line takes the parent's title from the task; the
    // list's name stays beside it.
    let plan = c.reminder_plan(24, 64);
    let item = &plan.notifications[0].items[0];
    assert_eq!(item.task.id, passport);
    assert_eq!(parent(&item.task), named);
    assert_eq!(item.list_name, "Trip");

    // Untouched for two months, the dated sub-task has faded.
    clock.set(NOW_MS + 61 * DAY_MS);
    let someday = c.someday();
    let row = someday.iter().find(|t| t.id == passport);
    assert_eq!(parent(row.expect("in Someday")), named);
}
