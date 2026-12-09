use todomu_client::*;

/// A fixed clock: 2026-11-06 09:00 UTC (10:00 in Berlin).
#[derive(Debug)]
struct FixedEnv {
    now_ms: u64,
    counter: u8,
}

impl Env for FixedEnv {
    fn now_ms(&mut self) -> u64 {
        self.now_ms
    }
    fn fill_random(&mut self, buf: &mut [u8]) {
        for b in buf {
            self.counter = self.counter.wrapping_add(1);
            *b = self.counter;
        }
    }
}

const NOW_MS: u64 = 1_793_955_600_000; // 2026-11-06T09:00:00Z
const DEVICE: &str = "6f1c1b2a-7d43-4c3e-9a51-0b8f0f6a2e10";

fn client() -> Client<FixedEnv> {
    let env = FixedEnv {
        now_ms: NOW_MS,
        counter: 0,
    };
    Client::new(env, DEVICE, &[7; 32], "Europe/Berlin").unwrap()
}

/// The same answer is pinned in the Swift, Kotlin and JS smoke tests, so
/// every platform must derive identical keys from the same seed.
pub const USER_ID_FOR_SEED_7: &str =
    "3a222b83a12e6e23041017a9373dcbfed9caef65da2c6b285860edb4da4f4a0a";

#[test]
fn user_id_for_a_fixed_seed() {
    assert_eq!(user_id_for_seed(&[7; 32]).unwrap(), USER_ID_FOR_SEED_7);
    assert_eq!(client().user_id(), USER_ID_FOR_SEED_7);
    assert!(matches!(
        user_id_for_seed(&[7; 31]),
        Err(ClientError::InvalidInput { .. })
    ));
}

#[test]
fn fresh_seeds_and_device_ids() {
    let a = new_identity_seed().unwrap();
    assert_eq!(a.len(), 32);
    assert_ne!(a, new_identity_seed().unwrap());
    let d = new_device_id().unwrap();
    assert_eq!(d.len(), 36);
    assert!(
        Client::new(
            FixedEnv {
                now_ms: NOW_MS,
                counter: 0
            },
            &d,
            &a,
            "UTC"
        )
        .is_ok()
    );
}

#[test]
fn plan_complete_and_views() {
    let mut c = client();
    let list = c.create_list("Home").unwrap();
    let milk = c.add_task(&list, "Buy milk").unwrap();
    let call = c.add_task(&list, "Call Anna").unwrap();
    c.add_subtask(&milk, "Oat milk").unwrap();
    c.set_planned_for(&milk, Some("2026-11-05")).unwrap();
    c.set_planned_for(&call, Some("2026-11-04T15:00[Europe/Berlin]"))
        .unwrap();

    let lists = c.lists();
    // My Inbox first, then mine.
    assert_eq!(lists.len(), 2);
    assert!(lists[0].inbox);
    assert_eq!((lists[1].name.as_str(), lists[1].open_tasks), ("Home", 2));
    assert!(!lists[1].shared && !lists[1].inbox);

    let today = c.today();
    let titles: Vec<_> = today.rest.iter().map(|e| e.task.title.as_str()).collect();
    assert_eq!(titles.len(), 2);
    assert!(titles.contains(&"Buy milk") && titles.contains(&"Call Anna"));
    let call_entry = today.rest.iter().find(|e| e.task.id == call).unwrap();
    assert!(call_entry.carried_over, "yesterday's plan carries over");
    assert_eq!(
        call_entry.task.planned_for.as_deref(),
        Some("2026-11-04T15:00[Europe/Berlin]")
    );
    assert_eq!(c.badge_count(), 2);

    let item = c.task(&milk).unwrap();
    assert_eq!(item.subtasks.len(), 1);
    assert_eq!(item.subtasks[0].title, "Oat milk");

    c.complete(&milk).unwrap();
    assert_eq!(c.task(&milk).unwrap().status, TaskStatus::Done);
    assert_eq!(c.badge_count(), 1);
    c.let_go(&call).unwrap();
    assert_eq!(c.badge_count(), 0);
    assert!(c.list_tasks(&list).unwrap().is_empty());
    c.reopen(&call).unwrap();
    assert_eq!(c.list_tasks(&list).unwrap().len(), 1);

    c.set_planned_for(&call, Some("2026-11-07")).unwrap();
    let up = c.upcoming("2026-11-06", "2026-11-10").unwrap();
    assert_eq!(up.len(), 1);
    assert_eq!(up[0].date, "2026-11-07");
}

#[test]
fn ordering_and_errors() {
    let mut c = client();
    let list = c.create_list("Work").unwrap();
    let a = c.add_task(&list, "A").unwrap();
    let b = c.add_task(&list, "B").unwrap();
    c.move_task(&b, 0).unwrap();
    let order: Vec<_> = c
        .list_tasks(&list)
        .unwrap()
        .into_iter()
        .map(|t| t.id)
        .collect();
    assert_eq!(order, vec![b.clone(), a.clone()]);

    // Indexes count what the list shows. With B, (Done), A, D, dragging
    // B below A is index 1 among the others shown (A, D).
    let done = c.add_task(&list, "Done").unwrap();
    c.add_task(&list, "D").unwrap();
    c.move_task(&done, 1).unwrap();
    c.complete(&done).unwrap();
    c.move_task(&b, 1).unwrap();
    let titles: Vec<_> = c
        .list_tasks(&list)
        .unwrap()
        .into_iter()
        .map(|t| t.title)
        .collect();
    assert_eq!(titles, ["A", "B", "D"]);

    let sub = c.add_subtask(&a, "step").unwrap();
    assert!(matches!(
        c.add_subtask(&sub, "too deep"),
        Err(ClientError::InvalidInput { .. })
    ));
    assert!(matches!(
        c.add_task("nope", "x"),
        Err(ClientError::InvalidInput { .. })
    ));
    assert_eq!(
        c.add_task("6f1c1b2a-7d43-4c3e-9a51-0b8f0f6a2e11", "x"),
        Err(ClientError::UnknownList)
    );
    assert_eq!(
        c.complete("6f1c1b2a-7d43-4c3e-9a51-0b8f0f6a2e11"),
        Err(ClientError::UnknownTask)
    );
    assert!(matches!(
        c.set_planned_for(&a, Some("next tuesday")),
        Err(ClientError::InvalidInput { .. })
    ));
    assert!(c.set_time_zone("Mars/Base").is_err());
    c.set_time_zone("Asia/Tokyo").unwrap();
    assert_eq!(c.time_zone(), "Asia/Tokyo");
}

#[test]
fn error_kinds_are_stable() {
    assert_eq!(ClientError::UnknownTask.kind(), "UnknownTask");
    let invalid = ClientError::InvalidInput { reason: "x".into() };
    assert_eq!(invalid.kind(), "InvalidInput");
}

#[test]
fn reminders_are_set_and_planned() {
    let mut c = client();
    let list = c.create_list("Home").unwrap();
    let meds = c.add_task(&list, "Take meds").unwrap();
    c.set_planned_for(&meds, Some("2026-11-06T18:00")).unwrap();
    let at = |base, minutes_before| Reminder {
        base,
        minutes_before,
    };
    c.set_reminders(
        &meds,
        vec![
            at(ReminderBase::PlannedFor, 0),
            at(ReminderBase::PlannedFor, 30),
            at(ReminderBase::PlannedFor, 0),
        ],
    )
    .unwrap();
    // Stored sorted, without the duplicate.
    assert_eq!(
        c.task(&meds).unwrap().reminders,
        vec![
            at(ReminderBase::PlannedFor, 30),
            at(ReminderBase::PlannedFor, 0)
        ]
    );
    let bills = c.add_task(&list, "Pay bills").unwrap();
    c.set_deadline(&bills, Some("2026-11-07")).unwrap();
    c.set_reminders(&bills, vec![at(ReminderBase::Deadline, 0)])
        .unwrap();

    let plan = c.reminder_plan(48, 64);
    let ms = |s: &str| {
        chrono::DateTime::parse_from_rfc3339(s)
            .unwrap()
            .timestamp_millis()
    };
    let got: Vec<_> = plan
        .notifications
        .iter()
        .map(|n| {
            (
                n.at_ms,
                n.items[0].task.title.as_str(),
                n.items[0].due.as_str(),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            (ms("2026-11-06T16:30:00Z"), "Take meds", "2026-11-06T18:00"),
            (ms("2026-11-06T17:00:00Z"), "Take meds", "2026-11-06T18:00"),
            (ms("2026-11-07T08:00:00Z"), "Pay bills", "2026-11-07"),
        ]
    );
    assert_eq!(plan.notifications[0].items[0].list_name, "Home");
    assert_eq!(plan.complete_until_ms, ms("2026-11-08T09:00:00Z"));

    // All-day reminders follow the device setting.
    c.set_all_day_reminder_time("07:30").unwrap();
    assert_eq!(c.all_day_reminder_time(), "07:30");
    let last = c.reminder_plan(48, 64).notifications.pop().unwrap();
    assert_eq!(last.at_ms, ms("2026-11-07T06:30:00Z"));

    // A cut plan says how far it reaches.
    let cut = c.reminder_plan(48, 1);
    assert_eq!(cut.notifications.len(), 1);
    assert_eq!(cut.complete_until_ms, ms("2026-11-06T17:00:00Z"));

    assert!(matches!(
        c.set_reminders(&meds, vec![at(ReminderBase::PlannedFor, 31 * 24 * 60 + 1)]),
        Err(ClientError::InvalidInput { .. })
    ));
    assert!(matches!(
        c.set_all_day_reminder_time("9am"),
        Err(ClientError::InvalidInput { .. })
    ));
}

#[test]
fn search_finds_tasks_across_lists() {
    let mut c = client();
    let home = c.create_list("Home").unwrap();
    let work = c.create_list("Work").unwrap();
    let milk = c.add_task(&home, "Oat milk").unwrap();
    c.add_task(&home, "Water the plants").unwrap();
    let report = c.add_task(&work, "Straßenfest report").unwrap();
    c.set_notes(&report, Some("ask about Milk prices".into()))
        .unwrap();
    let call = c.add_task(&work, "Call the bank").unwrap();
    c.add_subtask(&call, "IBAN für Müller").unwrap();
    c.complete(&milk).unwrap();

    let mut titles =
        |q: &str| -> Vec<String> { c.search_tasks(q).into_iter().map(|t| t.title).collect() };
    // Notes count; a match in a title ranks above one in notes, even for a
    // done task (docs/adr/0049).
    assert_eq!(titles("milk"), ["Oat milk", "Straßenfest report"]);
    // Letter by letter, ignoring case and accents; every word must match.
    assert_eq!(titles("str"), ["Straßenfest report"]);
    assert_eq!(titles("strasse"), ["Straßenfest report"]);
    // A sub-task is its own hit (docs/adr/0023); its parent does not match
    // through it, so the words must be in one row.
    assert_eq!(titles("MULLER"), ["IBAN für Müller"]);
    assert_eq!(titles("call iban"), Vec::<String>::new());
    assert_eq!(titles("call milk"), Vec::<String>::new());
    assert!(titles("   ").is_empty());
}
