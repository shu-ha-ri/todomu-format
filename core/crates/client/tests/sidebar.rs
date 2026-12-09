//! Groups in the sidebar: my own arrangement of my lists (ADR 0015).

use std::path::PathBuf;
use todomu_client::*;

const NOW_MS: u64 = 1_793_955_600_000;
const DEVICE: &str = "6f1c1b2a-7d43-4c3e-9a51-0b8f0f6a2e10";
const SEED: [u8; 32] = [7; 32];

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
    Client::new(FixedEnv(0), DEVICE, &SEED, "Europe/Berlin").unwrap()
}

fn temp_db(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("todomu-sidebar-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("device.sqlite3")
}

/// The sidebar as text: `Home Work | Projects[Music Site] Areas(folded)[]`,
/// after my Inbox, which always comes first (docs/adr/0027).
fn shape(c: &Client<FixedEnv>) -> String {
    let mut s = c.sidebar();
    assert!(s.lists[0].inbox, "my Inbox comes first");
    s.lists.remove(0);
    assert!(s.groups.iter().all(|g| g.lists.iter().all(|l| !l.inbox)));
    let names = |ls: &[ListItem]| {
        ls.iter()
            .map(|l| l.name.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    };
    let groups: Vec<String> = s
        .groups
        .iter()
        .map(|g| {
            let fold = if g.collapsed { "(folded)" } else { "" };
            format!("{}{fold}[{}]", g.name, names(&g.lists))
        })
        .collect();
    format!("{} | {}", names(&s.lists), groups.join(" "))
}

#[test]
fn lists_start_ungrouped_in_creation_order() {
    let mut c = client();
    c.create_list("Home").unwrap();
    c.create_list("Work").unwrap();
    assert_eq!(shape(&c), "Home Work | ");
}

#[test]
fn groups_hold_lists_in_my_order() {
    let mut c = client();
    let home = c.create_list("Home").unwrap();
    let music = c.create_list("Music").unwrap();
    let site = c.create_list("Site").unwrap();
    let projects = c.create_group("  Projects ").unwrap();
    let areas = c.create_group("Areas").unwrap();
    assert_eq!(shape(&c), "Home Music Site | Projects[] Areas[]");

    c.move_list(&site, Some(&projects), None).unwrap();
    c.move_list(&music, Some(&projects), Some(&site)).unwrap();
    c.move_list(&home, Some(&areas), None).unwrap();
    assert_eq!(shape(&c), " | Projects[Music Site] Areas[Home]");

    // Within a group, and back out of it.
    c.move_list(&site, Some(&projects), Some(&music)).unwrap();
    assert_eq!(shape(&c), " | Projects[Site Music] Areas[Home]");
    c.move_list(&music, None, None).unwrap();
    assert_eq!(shape(&c), "Music | Projects[Site] Areas[Home]");

    c.move_group(&areas, Some(&projects)).unwrap();
    c.set_group_collapsed(&projects, true).unwrap();
    c.rename_group(&areas, "Life").unwrap();
    assert_eq!(shape(&c), "Music | Life[Home] Projects(folded)[Site]");

    // Ungrouping keeps the lists, after the ungrouped ones.
    c.delete_group(&areas).unwrap();
    assert_eq!(shape(&c), "Music Home | Projects(folded)[Site]");
    c.move_group(&projects, None).unwrap();
    assert_eq!(c.sidebar().groups.len(), 1);
}

#[test]
fn new_archived_and_deleted_lists() {
    let mut c = client();
    let home = c.create_list("Home").unwrap();
    let work = c.create_list("Work").unwrap();
    let g = c.create_group("Areas").unwrap();
    c.move_list(&home, Some(&g), None).unwrap();
    c.move_list(&work, Some(&g), None).unwrap();

    // A new list appears ungrouped.
    let trip = c.create_list("Trip").unwrap();
    assert_eq!(shape(&c), "Trip | Areas[Home Work]");

    // An archived list leaves the sidebar but keeps its place.
    c.set_list_archived(&home, true).unwrap();
    assert_eq!(shape(&c), "Trip | Areas[Work]");
    c.set_list_archived(&home, false).unwrap();
    assert_eq!(shape(&c), "Trip | Areas[Home Work]");

    c.delete_list(&trip).unwrap();
    assert_eq!(shape(&c), " | Areas[Home Work]");
    assert_eq!(c.lists().len(), 3, "my Inbox, Home and Work");
}

#[test]
fn moving_a_list_before_itself_changes_nothing() {
    let mut c = client();
    let home = c.create_list("Home").unwrap();
    c.create_list("Work").unwrap();
    c.move_list(&home, None, Some(&home)).unwrap();
    assert_eq!(shape(&c), "Home Work | ");
}

#[test]
fn mistakes_change_nothing() {
    let mut c = client();
    let home = c.create_list("Home").unwrap();
    let work = c.create_list("Work").unwrap();
    let g = c.create_group("Areas").unwrap();
    let before = shape(&c);

    fn invalid<T>(r: Result<T, ClientError>) -> bool {
        matches!(r, Err(ClientError::InvalidInput { .. }))
    }
    assert!(invalid(c.create_group("  ")));
    assert!(invalid(c.rename_group(&g, "")));
    assert!(invalid(c.rename_group("nope", "Life")));
    assert!(invalid(c.set_group_collapsed("nope", true)));
    assert!(invalid(c.delete_group("nope")));
    assert!(invalid(c.move_group("nope", None)));
    assert!(invalid(c.move_group(&g, Some("nope"))));
    assert!(invalid(c.move_list(&home, Some("nope"), None)));
    // `before` must be in the target: Work isn't in the group.
    assert!(invalid(c.move_list(&home, Some(&g), Some(&work))));
    assert!(matches!(
        c.move_list("0123456789abcdef0123456789abcdef", None, None),
        Err(ClientError::UnknownList | ClientError::InvalidInput { .. })
    ));
    assert_eq!(shape(&c), before);
}

#[test]
fn the_layout_survives_a_restart() {
    let path = temp_db("restart");
    {
        let mut c = Client::open(FixedEnv(0), &path, &SEED, "Europe/Berlin").unwrap();
        let home = c.create_list("Home").unwrap();
        c.create_list("Work").unwrap();
        let g = c.create_group("Areas").unwrap();
        c.move_list(&home, Some(&g), None).unwrap();
        c.set_group_collapsed(&g, true).unwrap();
    }
    let c = Client::open(FixedEnv(50), &path, &SEED, "Europe/Berlin").unwrap();
    assert_eq!(shape(&c), "Work | Areas(folded)[Home]");
}

#[test]
fn records_storage_carries_the_layout() {
    let mut c = Client::open_records(FixedEnv(0), &SEED, "Europe/Berlin", Vec::new()).unwrap();
    let home = c.create_list("Home").unwrap();
    let g = c.create_group("Areas").unwrap();
    c.move_list(&home, Some(&g), None).unwrap();
    let records: Vec<StoredRecord> = c
        .take_writes()
        .into_iter()
        .filter_map(|w| {
            w.value.map(|value| StoredRecord {
                name: w.name,
                value,
            })
        })
        .collect();
    assert!(records.iter().any(|r| r.name == "app/sidebar"));
    let c = Client::open_records(FixedEnv(50), &SEED, "Europe/Berlin", records).unwrap();
    assert_eq!(shape(&c), " | Areas[Home]");
}

/// A dated sub-task is a row of Today, but a list's count stays its open
/// top-level tasks (docs/adr/0023).
#[test]
fn sidebar_counts_stay_top_level() {
    let mut c = client();
    let home = c.create_list("Home").unwrap();
    let pack = c.add_task(&home, "Pack").unwrap();
    c.add_subtask(&pack, "Socks").unwrap();
    let passport = c.add_subtask(&pack, "Passport").unwrap();
    c.set_planned_for(&passport, Some("2026-11-06")).unwrap();
    c.add_task(&home, "Call the bank").unwrap();
    // A closed parent's open sub-task counts no more than the others.
    let old = c.add_task(&home, "Last year's trip").unwrap();
    c.add_subtask(&old, "Book the taxi").unwrap();
    c.complete(&old).unwrap();

    assert_eq!(c.sidebar().lists[1].open_tasks, 2);
    assert_eq!(c.lists()[1].open_tasks, 2);
}

/// My Inbox stays first and in no group; moving it is refused, and moving
/// a list before it puts that list first after it (docs/adr/0027).
#[test]
fn the_inbox_stays_first() {
    let mut c = client();
    let inbox = c.inbox().unwrap();
    let home = c.create_list("Home").unwrap();
    let work = c.create_list("Work").unwrap();
    let g = c.create_group("Areas").unwrap();
    assert_eq!(c.sidebar().lists[0].id, inbox);
    assert!(matches!(
        c.move_list(&inbox, Some(&g), None),
        Err(ClientError::InboxFixed)
    ));
    assert!(matches!(
        c.move_list(&inbox, None, None),
        Err(ClientError::InboxFixed)
    ));
    c.move_list(&work, None, Some(&inbox)).unwrap();
    assert_eq!(shape(&c), "Work Home | Areas[]");
    c.move_list(&work, None, Some(&inbox)).unwrap();
    assert_eq!(shape(&c), "Work Home | Areas[]");
    c.move_list(&home, Some(&g), None).unwrap();
    assert_eq!(shape(&c), "Work | Areas[Home]");
}
