//! Importing from Todoist, Apple Reminders and Microsoft To Do (issue
//! #110, docs/adr/0041), with small hand-made exports in
//! `tests/fixtures/import`.

use todomu_client::*;

const NOW_MS: u64 = 1_793_955_600_000; // 2026-11-06T09:00:00Z (10:00 in Berlin), a Friday
const TODAY: &str = "2026-11-06";
const DEVICE: &str = "6f1c1b2a-7d43-4c3e-9a51-0b8f0f6a2e10";

#[derive(Debug)]
struct FixedEnv(u8);

impl Env for FixedEnv {
    fn now_ms(&mut self) -> u64 {
        NOW_MS
    }
    fn fill_random(&mut self, buf: &mut [u8]) {
        for b in buf {
            self.0 = self.0.wrapping_add(1);
            *b = self.0;
        }
    }
}

fn client() -> Client<FixedEnv> {
    Client::new(FixedEnv(0), DEVICE, &[7; 32], "Europe/Berlin").unwrap()
}

fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/fixtures/import/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn titles(rows: &[TaskItem]) -> Vec<&str> {
    rows.iter().map(|t| t.title.as_str()).collect()
}

fn reasons(s: &ImportSummary) -> Vec<(ImportReason, Option<&str>, Option<&str>)> {
    s.left_out
        .iter()
        .map(|l| (l.reason, l.task.as_deref(), l.detail.as_deref()))
        .collect()
}

fn by_title<'a>(rows: &'a [TaskItem], title: &str) -> &'a TaskItem {
    rows.iter()
        .find(|t| t.title == title)
        .unwrap_or_else(|| panic!("no {title}"))
}

#[test]
fn a_todoist_project_becomes_a_new_list() {
    let name = "Groceries [2203306141].csv";
    let data = todoist_import(name, &fixture(name), TODAY).unwrap();
    assert_eq!(data.source, ImportSource::Todoist);
    assert_eq!(
        import_preview(&data),
        vec![ImportListPreview {
            name: "Groceries".into(),
            tasks: 7,
            done: 0
        }]
    );

    let mut c = client();
    // A list of mine with the same name stays as it is.
    let mine = c.create_list("Groceries").unwrap();
    c.add_task(&mine, "Bread").unwrap();
    let summary = c.import_lists(&data, &[], false).unwrap();
    assert_eq!(summary.lists.len(), 1);
    let made = &summary.lists[0];
    assert_eq!(
        (made.name.as_str(), made.tasks, made.subtasks),
        ("Groceries", 7, 2)
    );
    assert_ne!(made.id, mine);
    assert_eq!(titles(&c.list_tasks(&mine).unwrap()), vec!["Bread"]);
    let names: Vec<String> = c.lists().into_iter().map(|l| l.name).collect();
    assert_eq!(names, vec![INBOX_LABEL, "Groceries", "Groceries"]);

    let rows = c.list_tasks(&made.id).unwrap();
    assert_eq!(
        titles(&rows),
        vec![
            "Buy milk",
            "Water the plants",
            "Pay rent",
            "Clean filters",
            "Check mail",
            "Call Anna",
            "Fix bike"
        ]
    );
    let milk = by_title(&rows, "Buy milk");
    assert_eq!(milk.notes.as_deref(), Some("Oat, not soy.\nTwo cartons."));
    assert_eq!(milk.planned_for.as_deref(), Some("2026-11-07T09:00"));
    let subs: Vec<&str> = milk.subtasks.iter().map(|s| s.title.as_str()).collect();
    assert_eq!(subs, vec!["Oat milk", "Barista edition"]);
    // Its label came as a tag, priority 1 as the flag, and the note on
    // the sub-task as a comment.
    assert_eq!(milk.tags, vec!["errands"]);
    assert!(milk.flagged);
    let barista = &milk.subtasks[1];
    let comments: Vec<String> = c
        .comments(&barista.id)
        .unwrap()
        .into_iter()
        .map(|c| c.text)
        .collect();
    assert_eq!(comments, vec!["The blue one"]);
    assert!(!by_title(&rows, "Pay rent").flagged);

    let plants = by_title(&rows, "Water the plants");
    assert_eq!(plants.planned_for.as_deref(), Some("2026-11-09T08:00"));
    assert_eq!(
        plants.recurrence.as_ref().unwrap().rule,
        RecurrenceRule::Weekly {
            interval: 1,
            weekdays: vec![Weekday::Mon]
        }
    );
    let rent = by_title(&rows, "Pay rent");
    assert_eq!(rent.planned_for.as_deref(), Some("2026-12-01"));
    assert_eq!(rent.deadline.as_deref(), Some("2026-12-15"));
    assert_eq!(
        by_title(&rows, "Call Anna").planned_for.as_deref(),
        Some("2026-11-20")
    );
    for t in ["Clean filters", "Check mail", "Fix bike"] {
        let t = by_title(&rows, t);
        assert_eq!(
            (t.planned_for.as_deref(), t.recurrence.as_ref()),
            (None, None)
        );
    }

    assert_eq!(
        reasons(&summary),
        vec![
            (
                ImportReason::Repeat,
                Some("Clean filters"),
                Some("every 2nd and 4th tuesday")
            ),
            (
                ImportReason::Repeat,
                Some("Check mail"),
                Some("every 3 hours")
            ),
            (ImportReason::Date, Some("Fix bike"), Some("übermorgen")),
            (ImportReason::Nesting, Some("Barista edition"), None),
            (ImportReason::Priority, Some("Pay rent"), Some("medium")),
            (ImportReason::Priority, Some("Clean filters"), Some("low")),
            (ImportReason::Section, None, Some("Weekly")),
        ]
    );
}

#[test]
fn a_todoist_backup_zip_has_a_list_per_project() {
    let data = todoist_import("Todoist backup.zip", &fixture("Todoist backup.zip"), TODAY).unwrap();
    let names: Vec<&str> = data.lists.iter().map(|l| l.name.as_str()).collect();
    assert_eq!(names, vec!["Todoist Inbox", "Work"]);

    // Only the second.
    let mut c = client();
    let summary = c.import_lists(&data, &[1], false).unwrap();
    assert_eq!(summary.lists.len(), 1);
    let work = c.list_tasks(&summary.lists[0].id).unwrap();
    assert_eq!(titles(&work), vec!["Quarterly report"]);
    assert_eq!(
        work[0].notes.as_deref(),
        Some("Numbers from Q3, then slides.")
    );
    assert_eq!(work[0].subtasks.len(), 2);
    assert_eq!(
        work[0].recurrence.as_ref().unwrap().rule,
        RecurrenceRule::Monthly {
            interval: 3,
            day: MonthDay::Day { day: 6 }
        }
    );
    assert!(matches!(
        c.import_lists(&data, &[2], false),
        Err(ClientError::InvalidInput { .. })
    ));
}

#[test]
fn files_that_arent_todoist_exports_are_refused() {
    for (name, bytes) in [
        ("notes.csv", b"Name,Age\nAnna,3\n".to_vec()),
        ("photo.csv", vec![0xff, 0xd8, 0xff]),
        (
            "empty.zip",
            b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0".to_vec(),
        ),
        ("cut.zip", b"PK\x03\x04 and then nothing".to_vec()),
    ] {
        assert!(
            matches!(
                todoist_import(name, &bytes, TODAY),
                Err(ClientError::InvalidInput { .. })
            ),
            "{name}"
        );
    }
}

fn todo_data() -> ImportData {
    let lists = todo_lists_page(200, &fixture("todo-lists.json")).unwrap();
    assert_eq!(lists.next, None);
    let names: Vec<&str> = lists.lists.iter().map(|l| l.name.as_str()).collect();
    assert_eq!(names, vec!["Tasks", "Home"]);
    let home = &lists.lists[1];
    let url = todo_tasks_url(&home.id);
    assert_eq!(
        url,
        "https://graph.microsoft.com/v1.0/me/todo/lists/AAMkADIyAAAhrbPWAAA%3D/tasks?$expand=checklistItems&$top=100"
    );
    let call = todo_call(&url, "secret-token").unwrap();
    assert_eq!(call.headers[0].value, "Bearer secret-token");

    let mut list = ImportList {
        name: home.name.clone(),
        tasks: Vec::new(),
        left_out: Vec::new(),
    };
    let first = todo_tasks_page(
        &home.name,
        200,
        &fixture("todo-tasks-1.json"),
        "Europe/Berlin",
    )
    .unwrap();
    assert!(todo_call(first.next.as_deref().unwrap(), "t").is_ok());
    let second = todo_tasks_page(
        &home.name,
        200,
        &fixture("todo-tasks-2.json"),
        "Europe/Berlin",
    )
    .unwrap();
    assert_eq!(second.next, None);
    for p in [first, second] {
        list.tasks.extend(p.tasks);
        list.left_out.extend(p.left_out);
    }
    ImportData {
        source: ImportSource::MicrosoftToDo,
        lists: vec![list],
    }
}

#[test]
fn microsoft_to_do_pages_become_a_list() {
    let data = todo_data();
    assert_eq!(
        import_preview(&data),
        vec![ImportListPreview {
            name: "Home".into(),
            tasks: 3,
            done: 1
        }]
    );
    let mut c = client();
    let summary = c.import_lists(&data, &[0], false).unwrap();
    let rows = c.list_tasks(&summary.lists[0].id).unwrap();
    assert_eq!(
        titles(&rows),
        vec!["Renew passport", "Bins out", "Pay the gardener"]
    );

    let passport = by_title(&rows, "Renew passport");
    assert_eq!(
        passport.notes.as_deref(),
        Some("Photos from the shop & the old passport.")
    );
    // Due that day, reminded at 07:30 UTC: planned for 08:30 in Berlin.
    assert_eq!(passport.planned_for.as_deref(), Some("2026-11-10T08:30"));
    assert_eq!(passport.reminders.len(), 1);
    assert_eq!(passport.reminders[0].minutes_before, 0);
    let steps: Vec<(&str, bool)> = passport
        .subtasks
        .iter()
        .map(|s| (s.title.as_str(), s.done))
        .collect();
    assert_eq!(steps, vec![("Book photo", true), ("Fill in form", false)]);
    // Its categories came as tags and "Important" as the flag.
    assert_eq!(passport.tags, vec!["Admin", "Travel"]);
    assert!(passport.flagged);

    // Midnight in Berlin, given in UTC.
    let bins = by_title(&rows, "Bins out");
    assert_eq!(bins.planned_for.as_deref(), Some("2026-11-10"));
    let rec = bins.recurrence.as_ref().unwrap();
    assert_eq!(
        rec.rule,
        RecurrenceRule::Weekly {
            interval: 2,
            weekdays: vec![Weekday::Tue]
        }
    );
    assert_eq!(rec.start, "2026-11-10");

    assert_eq!(
        reasons(&summary),
        vec![
            (ImportReason::DoneTask, Some("Return library books"), None),
            (
                ImportReason::Repeat,
                Some("Pay the gardener"),
                Some("every month on last Mon, last Fri")
            ),
            (ImportReason::Attachment, Some("Renew passport"), None),
        ]
    );
}

#[test]
fn apple_reminders_come_as_the_app_hands_them_over() {
    let data: ImportData = serde_json::from_slice(&fixture("reminders.json")).unwrap();
    assert_eq!(data.source, ImportSource::AppleReminders);
    let mut c = client();
    let summary = c.import_lists(&data, &[], true).unwrap();
    let names: Vec<&str> = summary.lists.iter().map(|l| l.name.as_str()).collect();
    assert_eq!(names, vec!["Reminders", "Shopping"]);
    let rows = c.list_tasks(&summary.lists[0].id).unwrap();
    // The done one came, ticked.
    assert_eq!(titles(&rows), vec!["Dentist", "Stretch", "Water the fern"]);
    let done = c.list_done_tasks(&summary.lists[0].id).unwrap();
    assert_eq!(titles(&done), vec!["Old errand"]);

    let dentist = by_title(&rows, "Dentist");
    let before: Vec<u32> = dentist.reminders.iter().map(|r| r.minutes_before).collect();
    assert_eq!(before, vec![60, 0]);
    assert!(dentist.flagged);
    let stretch = by_title(&rows, "Stretch");
    assert_eq!(stretch.planned_for.as_deref(), Some("2026-11-09T07:00"));
    assert_eq!(
        stretch.recurrence.as_ref().unwrap().ends,
        Some(RecurrenceEnd::Until {
            date: "2027-03-31".into()
        })
    );
    let fern = by_title(&rows, "Water the fern");
    assert_eq!(
        (fern.planned_for.as_deref(), fern.recurrence.as_ref()),
        (Some("2026-11-07"), None)
    );
    assert_eq!(
        reasons(&summary),
        vec![(
            ImportReason::Repeat,
            Some("Water the fern"),
            Some("every month on day 7, day 21")
        ),]
    );
}

#[test]
fn an_import_survives_reopening_the_database() {
    let dir = std::env::temp_dir().join(format!("todomu-import-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("db.sqlite");
    let data = todoist_import("Todoist backup.zip", &fixture("Todoist backup.zip"), TODAY).unwrap();
    let id = {
        let mut c = Client::open(FixedEnv(0), &path, &[7; 32], "Europe/Berlin").unwrap();
        c.import_lists(&data, &[0], false).unwrap().lists[0]
            .id
            .clone()
    };
    let c = Client::open(FixedEnv(100), &path, &[7; 32], "Europe/Berlin").unwrap();
    assert_eq!(
        titles(&c.list_tasks(&id).unwrap()),
        vec!["Reply to Jo", "Book flights"]
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_large_import_stays_quick() {
    let mut list = ImportList {
        name: "Big".into(),
        tasks: Vec::new(),
        left_out: Vec::new(),
    };
    for i in 0..600 {
        let mut t = ImportTask::titled(format!("Task {i}"));
        t.planned_for = Some("2026-11-20".into());
        t.reminders = vec![ImportReminder::Before { minutes: 30 }];
        list.tasks.push(t);
    }
    let data = ImportData {
        source: ImportSource::Todoist,
        lists: vec![list],
    };
    let mut c = client();
    let started = std::time::Instant::now();
    let summary = c.import_lists(&data, &[], false).unwrap();
    assert_eq!(summary.lists[0].tasks, 600);
    assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
}

fn rows_of(c: &mut Client<FixedEnv>, list: &str) -> Vec<TaskItem> {
    let mut rows = c.list_tasks(list).unwrap();
    rows.extend(c.list_done_tasks(list).unwrap());
    rows
}

#[test]
fn nextcloud_tasks_ics_becomes_a_list() {
    let data = ics_import("Haushalt.ics", &fixture("Haushalt.ics")).unwrap();
    assert_eq!(data.source, ImportSource::Ics);
    assert_eq!(
        import_preview(&data),
        vec![ImportListPreview {
            name: "Haushalt".into(),
            tasks: 2,
            done: 1
        }]
    );
    let mut c = client();
    let summary = c.import_lists(&data, &[], true).unwrap();
    assert!(summary.left_out.is_empty(), "{:?}", summary.left_out);
    let rows = rows_of(&mut c, &summary.lists[0].id);
    // The event in the file isn't a task.
    assert_eq!(
        titles(&rows),
        vec![
            "Steuererklärung abgeben",
            "Blumen gießen",
            "Altes Fahrrad verkaufen"
        ]
    );

    let tax = by_title(&rows, "Steuererklärung abgeben");
    assert_eq!(
        tax.notes.as_deref(),
        Some("Belege im Ordner, Mappe 2\nDann ELSTER")
    );
    assert_eq!(
        (tax.planned_for.as_deref(), tax.deadline.as_deref()),
        (None, Some("2026-12-31"))
    );
    assert_eq!(tax.tags, vec!["Finanzen", "Wichtig"]);
    assert!(tax.flagged);
    assert_eq!(
        tax.reminders,
        vec![Reminder {
            base: ReminderBase::Deadline,
            minutes_before: 1440
        }]
    );
    let subs: Vec<(&str, bool)> = tax
        .subtasks
        .iter()
        .map(|s| (s.title.as_str(), s.done))
        .collect();
    assert_eq!(subs, vec![("Belege sortieren", true)]);

    let plants = by_title(&rows, "Blumen gießen");
    assert_eq!(
        plants.planned_for.as_deref(),
        Some("2026-11-07T08:00[Europe/Berlin]")
    );
    assert_eq!(
        plants.deadline.as_deref(),
        Some("2026-11-07T09:00[Europe/Berlin]")
    );
    assert_eq!(
        plants.recurrence.as_ref().unwrap().rule,
        RecurrenceRule::Weekly {
            interval: 1,
            weekdays: vec![Weekday::Sat]
        }
    );
    assert_eq!(
        plants.reminders,
        vec![Reminder {
            base: ReminderBase::PlannedFor,
            minutes_before: 30
        }]
    );
    // Cancelled comes in done.
    assert_ne!(
        by_title(&rows, "Altes Fahrrad verkaufen").status,
        TaskStatus::Open
    );
}

#[test]
fn thunderbird_ics_without_a_calendar_name_is_named_after_the_file() {
    let data = ics_import("Arbeit.ics", &fixture("Arbeit.ics")).unwrap();
    assert_eq!(data.lists[0].name, "Arbeit");
    let mut c = client();
    let summary = c.import_lists(&data, &[], false).unwrap();
    let rows = rows_of(&mut c, &summary.lists[0].id);
    assert_eq!(
        titles(&rows),
        vec![
            "Quarterly report",
            "Check the build server",
            "Book the venue"
        ]
    );

    let report = by_title(&rows, "Quarterly report");
    // A folded line comes back whole; the URL goes under the notes.
    assert_eq!(
        report.notes.as_deref(),
        Some(
            "Numbers from finance first. This line is long enough that Thunderbird folds it over more than one line in the file.\n\nhttps://intranet.example.com/reports/q4"
        )
    );
    assert_eq!(
        report.planned_for.as_deref(),
        Some("2026-11-09T10:00[Europe/Berlin]")
    );
    assert_eq!(
        report.deadline.as_deref(),
        Some("2026-11-13T17:00[Europe/Berlin]")
    );
    assert_eq!(report.tags, vec!["Business"]);
    assert_eq!(
        report.reminders,
        vec![
            Reminder {
                base: ReminderBase::PlannedFor,
                minutes_before: 15
            },
            Reminder {
                base: ReminderBase::Deadline,
                minutes_before: 1440
            },
        ]
    );
    // Thunderbird's old zone names.
    let build = by_title(&rows, "Check the build server");
    assert_eq!(
        build.planned_for.as_deref(),
        Some("2026-11-09T08:00[Europe/Berlin]")
    );
    assert_eq!(build.recurrence, None);
    // An alarm at a moment counts back from the due time.
    let venue = by_title(&rows, "Book the venue");
    assert_eq!(venue.deadline.as_deref(), Some("2026-11-20T12:00[UTC]"));
    assert_eq!(
        venue.reminders,
        vec![Reminder {
            base: ReminderBase::Deadline,
            minutes_before: 28 * 60
        }]
    );

    assert_eq!(
        reasons(&summary),
        vec![
            (
                ImportReason::Repeat,
                Some("Check the build server"),
                Some("FREQ=HOURLY;INTERVAL=4")
            ),
            (
                ImportReason::Priority,
                Some("Quarterly report"),
                Some("medium")
            ),
            (ImportReason::Priority, Some("Book the venue"), Some("low")),
            (ImportReason::Attachment, Some("Quarterly report"), None),
        ]
    );
}

#[test]
fn tasks_org_ics_with_sub_tasks_a_repeat_and_a_bad_date() {
    let data = ics_import("tasks.org.ics", &fixture("tasks.org.ics")).unwrap();
    let mut c = client();
    let summary = c.import_lists(&data, &[], false).unwrap();
    assert_eq!(summary.lists[0].name, "Tasks.org");
    let rows = rows_of(&mut c, &summary.lists[0].id);
    assert_eq!(titles(&rows), vec!["Water the plants", "Repot the fern"]);

    // A repeat with only a due date: planned for it, no deadline.
    let plants = by_title(&rows, "Water the plants");
    assert_eq!(
        (plants.planned_for.as_deref(), plants.deadline.as_deref()),
        (Some("2026-11-08"), None)
    );
    assert_eq!(
        plants.recurrence.as_ref().unwrap().rule,
        RecurrenceRule::Daily { interval: 2 }
    );
    assert_eq!(
        plants.reminders,
        vec![Reminder {
            base: ReminderBase::PlannedFor,
            minutes_before: 0
        }]
    );
    // A sub-task's sub-task comes as a sub-task; an escaped comma stays in
    // the tag.
    let subs: Vec<&str> = plants.subtasks.iter().map(|s| s.title.as_str()).collect();
    assert_eq!(subs, vec!["Buy soil", "Big bag"]);
    assert_eq!(
        c.task(&plants.subtasks[0].id).unwrap().tags,
        vec!["Garden, outside"]
    );

    let fern = by_title(&rows, "Repot the fern");
    assert_eq!(fern.deadline, None);
    assert_eq!(fern.comment_count, 1);

    assert_eq!(
        reasons(&summary),
        vec![
            (
                ImportReason::Date,
                Some("Repot the fern"),
                Some("20261199T120000")
            ),
            (ImportReason::Nesting, Some("Big bag"), None),
            (
                ImportReason::Priority,
                Some("Water the plants"),
                Some("low")
            ),
        ]
    );
}

#[test]
fn a_zip_of_ics_files_has_a_list_per_calendar() {
    // Todomu's own .ics export of several lists is such a zip.
    let mut c = client();
    let a = c.create_list("Work").unwrap();
    c.add_task(&a, "Report").unwrap();
    let b = c.create_list("Home").unwrap();
    c.add_task(&b, "Bins").unwrap();
    let zip = c.export(&[a, b], ExportFormat::Ics).unwrap();
    let data = ics_import(&zip.name, &zip.bytes).unwrap();
    let names: Vec<&str> = data.lists.iter().map(|l| l.name.as_str()).collect();
    assert_eq!(names, vec!["Work", "Home"]);
}

#[test]
fn files_without_tasks_are_refused() {
    let events = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nSUMMARY:Party\r\nDTSTART:20301201T190000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    for (name, bytes) in [
        ("party.ics", events.as_bytes().to_vec()),
        ("notes.ics", b"Just some text".to_vec()),
        ("photo.ics", vec![0xff, 0xd8, 0xff]),
        (
            "empty.zip",
            b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0".to_vec(),
        ),
    ] {
        assert!(
            matches!(
                ics_import(name, &bytes),
                Err(ClientError::InvalidInput { .. })
            ),
            "{name}"
        );
    }
}

#[test]
fn a_loop_of_parents_is_broken_and_a_missing_parent_ignored() {
    let ics = "BEGIN:VCALENDAR\nBEGIN:VTODO\nUID:a\nSUMMARY:A\nRELATED-TO:b\nEND:VTODO\nBEGIN:VTODO\nUID:b\nSUMMARY:B\nRELATED-TO:a\nEND:VTODO\nBEGIN:VTODO\nUID:c\nSUMMARY:C\nRELATED-TO:gone\nEND:VTODO\nBEGIN:VTODO\nSUMMARY:\nEND:VTODO\nEND:VCALENDAR\n";
    let data = ics_import("loop.ics", ics.as_bytes()).unwrap();
    let levels: Vec<(&str, u32)> = data.lists[0]
        .tasks
        .iter()
        .map(|t| (t.title.as_str(), t.level))
        .collect();
    // The loop is broken at its first task.
    assert_eq!(levels, vec![("A", 0), ("B", 1), ("C", 0), ("", 0)]);
    let mut c = client();
    c.import_lists(&data, &[], false).unwrap();
}
