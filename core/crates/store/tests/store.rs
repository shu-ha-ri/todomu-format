use std::collections::BTreeMap;
use todomu_crypto::{Identity, IdentitySeed};
use todomu_model::*;
use todomu_store::*;
use todomu_sync::*;

#[derive(Debug)]
struct TestEnv(u64);

impl Env for TestEnv {
    fn now_ms(&mut self) -> u64 {
        1_793_955_600_000
    }
    fn fill_random(&mut self, buf: &mut [u8]) {
        for b in buf {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (self.0 >> 56) as u8;
        }
    }
}

fn seed(n: u8) -> IdentitySeed {
    IdentitySeed::from_bytes([n; 32])
}

fn dev(n: u8) -> DeviceId {
    DeviceId::from_random_bytes([n; 16])
}

/// Storage as a plain map, the way IndexedDB would hold it.
#[derive(Default)]
struct Disk(BTreeMap<String, Vec<u8>>);

impl Disk {
    fn apply(&mut self, writes: &[Write]) {
        for w in writes {
            match &w.value {
                Some(v) => self.0.insert(w.name.clone(), v.clone()),
                None => self.0.remove(&w.name),
            };
        }
    }
    fn records(&self) -> Vec<Record> {
        self.0
            .iter()
            .map(|(n, v)| Record {
                name: n.clone(),
                value: v.clone(),
            })
            .collect()
    }
}

fn save(p: &mut Persister, ws: &Workspace<TestEnv>, disk: &mut Disk) -> Vec<String> {
    let b = p.changes(ws, &[]).unwrap();
    disk.apply(&b.writes);
    let names = b.writes.iter().map(|w| w.name.clone()).collect();
    p.written(b);
    names
}

fn same(a: &Workspace<TestEnv>, b: &Workspace<TestEnv>) {
    assert_eq!(a.snapshot(), b.snapshot());
    assert_eq!(a.outbox(), b.outbox());
    assert_eq!(a.device(), b.device());
    for l in a.lists() {
        assert_eq!(a.cursor(l), b.cursor(l));
        assert_eq!(a.key_epochs(l), b.key_epochs(l));
        assert_eq!(a.pending_ops(l), b.pending_ops(l));
    }
}

#[test]
fn round_trip_and_incremental_writes() {
    let mut disk = Disk::default();
    let Loaded {
        workspace: mut ws,
        persister: mut p,
        fresh,
        ..
    } = load(&seed(1), TestEnv(1), dev(1), disk.records()).unwrap();
    assert!(fresh);
    let list = ws.create_list("Home").unwrap();
    ws.add_task(list, None, "Buy milk").unwrap();
    let names = save(&mut p, &ws, &mut disk);
    assert_eq!(names, ["meta", "device", &format!("list/{list}")]);

    // Nothing changed: nothing to write.
    assert!(p.changes(&ws, &[]).unwrap().is_empty());

    // Sync: the log arrives, the outbox empties.
    let mut relay = MemoryRelay::new();
    let out = ws.outbox().to_vec();
    for o in &out {
        relay.append(o.list, std::slice::from_ref(&o.entry), 1_793_955_600_000);
    }
    ws.acknowledge(out.len());
    ws.receive(list, relay.fetch(list, 0, usize::MAX));
    let names = save(&mut p, &ws, &mut disk);
    assert!(names.contains(&format!("log/{list}/000000000000")));
    assert!(names.contains(&format!("log/{list}/000000000001")));
    assert!(names.contains(&"device".to_string()));

    // An app record is written once, then only when it changes.
    let b = p
        .changes(&ws, &[("settings", b"tz=Europe/Berlin")])
        .unwrap();
    assert_eq!(b.writes.len(), 1);
    disk.apply(&b.writes);
    p.written(b);
    assert!(
        p.changes(&ws, &[("settings", b"tz=Europe/Berlin")])
            .unwrap()
            .is_empty()
    );

    let loaded = load(&seed(1), TestEnv(2), dev(99), disk.records()).unwrap();
    assert!(!loaded.fresh);
    same(&ws, &loaded.workspace);
    assert_eq!(
        loaded.workspace.device(),
        dev(1),
        "the stored device id wins"
    );
    assert_eq!(loaded.app["settings"].as_slice(), b"tz=Europe/Berlin");
    // The reloaded persister knows what's stored.
    assert!(
        loaded
            .persister
            .changes(&loaded.workspace, &[("settings", b"tz=Europe/Berlin")])
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_lost_write_is_written_again() {
    let mut disk = Disk::default();
    let mut l = load(&seed(1), TestEnv(1), dev(1), disk.records()).unwrap();
    let list = l.workspace.create_list("A").unwrap();
    save(&mut l.persister, &l.workspace, &mut disk);
    l.workspace.add_task(list, None, "kept").unwrap();
    // The app crashed before this batch reached the disk.
    let lost = l.persister.changes(&l.workspace, &[]).unwrap();
    assert!(!lost.is_empty());
    drop(lost);
    // Storage still holds the earlier state…
    let back = load(&seed(1), TestEnv(2), dev(1), disk.records()).unwrap();
    assert!(back.workspace.snapshot().tasks.is_empty());
    // …and a later save still includes the change.
    save(&mut l.persister, &l.workspace, &mut disk);
    let back = load(&seed(1), TestEnv(3), dev(1), disk.records()).unwrap();
    assert_eq!(back.workspace.snapshot().tasks.len(), 1);
}

#[test]
fn foreign_or_damaged_storage_is_refused() {
    let mut disk = Disk::default();
    let mut l = load(&seed(1), TestEnv(1), dev(1), disk.records()).unwrap();
    let list = l.workspace.create_list("A").unwrap();
    save(&mut l.persister, &l.workspace, &mut disk);

    assert_eq!(
        load(&seed(2), TestEnv(1), dev(1), disk.records()).unwrap_err(),
        StoreError::WrongIdentity
    );

    let mut tampered = Disk(disk.0.clone());
    let v = tampered.0.get_mut(&format!("list/{list}")).unwrap();
    let last = v.len() - 1;
    v[last] ^= 1;
    assert!(matches!(
        load(&seed(1), TestEnv(1), dev(1), tampered.records()),
        Err(StoreError::Damaged(_))
    ));

    // A value moved to another record's name doesn't open.
    let mut moved = Disk(disk.0.clone());
    let device = moved.0["device"].clone();
    moved.0.insert(format!("list/{list}"), device);
    assert!(matches!(
        load(&seed(1), TestEnv(1), dev(1), moved.records()),
        Err(StoreError::Damaged(_))
    ));

    // A log with a hole.
    let mut relay = MemoryRelay::new();
    for o in l.workspace.outbox().to_vec() {
        relay.append(o.list, std::slice::from_ref(&o.entry), 1_793_955_600_000);
    }
    let n = l.workspace.outbox().len();
    l.workspace.acknowledge(n);
    l.workspace.receive(list, relay.fetch(list, 0, usize::MAX));
    save(&mut l.persister, &l.workspace, &mut disk);
    let mut holey = Disk(disk.0.clone());
    holey.0.remove(&format!("log/{list}/000000000000"));
    assert!(matches!(
        load(&seed(1), TestEnv(1), dev(1), holey.records()),
        Err(StoreError::Damaged(_))
    ));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn a_sqlite_file_holds_nothing_readable() {
    let dir = std::env::temp_dir().join(format!("todomu-store-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("device.sqlite3");
    let _ = std::fs::remove_file(&path);

    let list = {
        let mut file = SqliteFile::open(&path).unwrap();
        let mut l = load(&seed(1), TestEnv(1), dev(1), file.load().unwrap()).unwrap();
        let list = l.workspace.create_list("Secret plans").unwrap();
        l.workspace.add_task(list, None, "Buy a ring").unwrap();
        let b = l.persister.changes(&l.workspace, &[]).unwrap();
        file.apply(&b.writes).unwrap();
        l.persister.written(b);
        list
    };

    let file = SqliteFile::open(&path).unwrap();
    let l = load(&seed(1), TestEnv(2), dev(1), file.load().unwrap()).unwrap();
    let titles: Vec<_> = l
        .workspace
        .snapshot()
        .tasks
        .iter()
        .map(|t| t.title.clone())
        .collect();
    assert_eq!(titles, ["Buy a ring"]);
    assert_eq!(l.workspace.lists(), vec![list]);
    drop(file);

    // Neither the database nor its WAL contains the text.
    for entry in std::fs::read_dir(&dir).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        for needle in [&b"Buy a ring"[..], b"Secret plans"] {
            assert!(!bytes.windows(needle.len()).any(|w| w == needle));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// How long a heavy device takes to load (the replay cost). Run with
/// `cargo test -p todomu-store --release -- --ignored --nocapture`.
#[test]
#[ignore]
fn replay_cost() {
    let mut disk = Disk::default();
    let mut l = load(&seed(1), TestEnv(1), dev(1), disk.records()).unwrap();
    let mut relay = MemoryRelay::new();
    let lists: Vec<ListId> = (0..5)
        .map(|i| l.workspace.create_list(format!("List {i}")).unwrap())
        .collect();
    let mut tasks = Vec::new();
    for i in 0..10_000 {
        let list = lists[i % lists.len()];
        if i % 3 == 0 || tasks.is_empty() {
            tasks.push(
                l.workspace
                    .add_task(list, None, format!("Task {i}"))
                    .unwrap(),
            );
        } else {
            let t = tasks[i % tasks.len()];
            l.workspace.set_title(t, format!("Renamed {i}")).unwrap();
        }
    }
    let out = l.workspace.outbox().to_vec();
    for o in &out {
        relay.append(o.list, std::slice::from_ref(&o.entry), 1_793_955_600_000);
    }
    l.workspace.acknowledge(out.len());
    for list in &lists {
        l.workspace
            .receive(*list, relay.fetch(*list, 0, usize::MAX));
    }
    save(&mut l.persister, &l.workspace, &mut disk);
    let bytes: usize = disk.0.values().map(Vec::len).sum();

    let records = disk.records();
    let key = todomu_crypto::LocalStoreKey::derive(&seed(1));
    let t = std::time::Instant::now();
    let opened: Vec<_> = records
        .iter()
        .map(|r| key.open(&r.name, &r.value).unwrap())
        .collect();
    println!("  opening records: {:?}", t.elapsed());
    let t = std::time::Instant::now();
    let entries: Vec<_> = opened
        .iter()
        .skip(2)
        .filter_map(|b| Received::decode(b).ok())
        .collect();
    println!("  decoding {} entries: {:?}", entries.len(), t.elapsed());
    let started = std::time::Instant::now();
    let back = load(&seed(1), TestEnv(2), dev(1), records).unwrap();
    let took = started.elapsed();
    assert_eq!(back.workspace.snapshot().tasks.len(), tasks.len());
    println!(
        "{} log entries, {} KB stored: loaded in {took:?}",
        lists
            .iter()
            .map(|l| back.workspace.log(*l).len())
            .sum::<usize>(),
        bytes / 1024
    );
}

/// Checkpoints (docs/adr/0029): launching with a 200,000-entry list, with
/// and without them, as the list grows. A busy list: one change in a
/// hundred makes a task, the rest rename them (2,000 tasks in the end;
/// making them through the workspace costs a view of the list per
/// change, which is what bounds the test's own run time). The phone downloads 500
/// entries at a time and saves after each, as the engine does. Run with
/// `cargo test -p todomu-store --release -- --ignored --nocapture launch`.
#[test]
#[ignore]
fn launch_time_with_a_long_list() {
    // The last point falls between two checkpoints: the most a launch
    // replays.
    const TOTAL: usize = 204_500;
    const BATCH: usize = 500;
    let mut relay = MemoryRelay::new();
    let mut laptop = Workspace::new(dev(1), TestEnv(1), Identity::from_seed(seed(1)));
    laptop.set_compaction(CompactionPolicy::OFF);
    let list = laptop.create_list("Busy").unwrap();
    // Two phones of the same person: one from before checkpoints, one with.
    let mut phones = [
        (CompactionPolicy::OFF, Disk::default()),
        (CompactionPolicy::default(), Disk::default()),
    ]
    .map(|(policy, mut disk)| {
        let mut l = load(&seed(1), TestEnv(2), dev(2), disk.records()).unwrap();
        l.workspace.set_compaction(policy);
        l.workspace.join_list(list, l.workspace.user_id().unwrap());
        save(&mut l.persister, &l.workspace, &mut disk);
        (l, disk)
    });
    let mut tasks = Vec::new();
    let mut made = 0;
    let mut timings = Vec::new();
    while made < TOTAL {
        for _ in 0..BATCH {
            if made % 100 == 0 || tasks.is_empty() {
                tasks.push(laptop.add_task(list, None, format!("Task {made}")).unwrap());
            } else {
                let t = tasks[made.wrapping_mul(7919) % tasks.len()];
                laptop.set_title(t, format!("Renamed {made}")).unwrap();
            }
            made += 1;
        }
        sync(&mut relay, &mut laptop);
        for (l, disk) in &mut phones {
            while l.workspace.cursor(list) < relay.len(list) {
                let next = relay.fetch(list, l.workspace.cursor(list), BATCH);
                l.workspace.receive(list, next);
                save(&mut l.persister, &l.workspace, disk);
            }
        }
        if made % 50_000 == 0 || made == TOTAL {
            let mut row = vec![made];
            for (l, disk) in &phones {
                let records = disk.records();
                let t = std::time::Instant::now();
                let back = load(&seed(1), TestEnv(3), dev(2), records).unwrap();
                row.push(t.elapsed().as_millis() as usize);
                assert_eq!(back.workspace.cursor(list), l.workspace.cursor(list));
                assert_eq!(back.workspace.confirmed(list), l.workspace.confirmed(list));
                row.push(disk.0.values().map(Vec::len).sum::<usize>() / 1024);
                row.push(back.workspace.log(list).len());
            }
            timings.push(row);
        }
    }
    println!(
        "{TOTAL} entries, {} tasks; per list length: \
         load ms / stored KB / log entries replayed, without and with checkpoints",
        tasks.len()
    );
    for r in &timings {
        println!(
            "{:>7}: without {:>6} ms {:>7} KB {:>7} | with {:>5} ms {:>6} KB {:>5}",
            r[0], r[1], r[2], r[3], r[4], r[5], r[6]
        );
    }
    let (first, last) = (&timings[0], &timings[timings.len() - 1]);
    // With checkpoints, a launch replays a bounded log however long the
    // history, and stores it in bounded space.
    assert!(last[6] < CompactionPolicy::default().checkpoint_every + BATCH);
    assert!(first[6] < CompactionPolicy::default().checkpoint_every + BATCH);
    assert!(last[3] >= TOTAL);
}

/// Uploads the outbox, then reads every followed list to its end.
fn sync(relay: &mut MemoryRelay, ws: &mut Workspace<TestEnv>) {
    let out = ws.outbox().to_vec();
    for o in &out {
        relay.append(o.list, std::slice::from_ref(&o.entry), 1_793_955_600_000);
    }
    ws.acknowledge(out.len());
    for list in ws.lists() {
        ws.receive(list, relay.fetch(list, ws.cursor(list), usize::MAX));
        ws.caught_up(list, false);
    }
}

fn settle(relay: &mut MemoryRelay, devices: &mut [&mut Workspace<TestEnv>]) {
    for _ in 0..6 {
        for d in devices.iter_mut() {
            sync(relay, d);
        }
    }
    assert!(devices.iter().all(|d| d.outbox().is_empty()));
}

/// Anna adds Ben to a list through his contact link and he declines. His
/// device has read the list's log and saved it, the leave not yet written.
#[allow(clippy::type_complexity)]
fn declining() -> (
    MemoryRelay,
    Workspace<TestEnv>,
    Workspace<TestEnv>,
    Persister,
    Disk,
    ListId,
) {
    let mut relay = MemoryRelay::new();
    let mut disk = Disk::default();
    let mut anna = Workspace::new(dev(1), TestEnv(1), Identity::from_seed(seed(1)));
    let Loaded {
        workspace: mut ben,
        persister: mut p,
        ..
    } = load(&seed(2), TestEnv(2), dev(2), disk.records()).unwrap();
    let today = chrono::NaiveDate::from_ymd_opt(2026, 11, 6).unwrap();
    let (_, url) = ben
        .new_contact_link("Anna", today, "https://app.example.org")
        .unwrap();
    settle(&mut relay, &mut [&mut ben]);
    let list = anna.create_list("Groceries").unwrap();
    anna.add_task(list, None, "Milk").unwrap();
    let contact = todomu_crypto::parse_contact_url(&url).unwrap();
    anna.invite_member(list, &contact, Role::Editor).unwrap();
    settle(&mut relay, &mut [&mut anna]);

    let listed = relay.listing_for_user(ben.user_id().unwrap());
    for (l, position) in ben.invites_to_fetch(&listed) {
        let got = relay.fetch(l, position as usize, 1);
        ben.offer_invitation(l, position, got.first().map(|r| &r.entry));
    }
    ben.decline_invitation(list).unwrap();
    ben.receive(list, relay.fetch(list, 0, usize::MAX));
    let names = save(&mut p, &ben, &mut disk);
    assert!(names.contains(&format!("list/{list}")));
    assert!(names.contains(&format!("log/{list}/000000000000")));
    (relay, anna, ben, p, disk, list)
}

#[test]
fn a_list_no_longer_followed_leaves_storage() {
    let (mut relay, mut anna, mut ben, mut p, mut disk, list) = declining();
    settle(&mut relay, &mut [&mut ben, &mut anna]);
    assert!(!ben.lists().contains(&list));
    save(&mut p, &ben, &mut disk);
    let left: Vec<&String> = disk
        .0
        .keys()
        .filter(|n| n.contains(&list.to_string()))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    // Nothing more to write, here or after a restart.
    assert!(p.changes(&ben, &[]).unwrap().is_empty());
    let back = load(&seed(2), TestEnv(3), dev(2), disk.records()).unwrap();
    same(&ben, &back.workspace);
    assert_eq!(back.workspace.lists(), ben.lists());
    assert!(
        back.persister
            .changes(&back.workspace, &[])
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_list_followed_again_from_the_start_restores_as_it_is() {
    let (mut relay, mut anna, mut ben, mut p, mut disk, list) = declining();
    let stored = ben.cursor(list);
    settle(&mut relay, &mut [&mut ben, &mut anna]);
    assert!(!ben.lists().contains(&list));

    // Not saved since. Anna adds him again and he joins by the list's
    // link; one entry of its log is here when the app is closed.
    let ben_id = ben.public_identity().unwrap();
    anna.add_member(list, ben_id, Role::Editor).unwrap();
    settle(&mut relay, &mut [&mut anna]);
    ben.join_list(list, anna.user_id().unwrap());
    ben.receive(list, relay.fetch(list, 0, 1));
    assert!(ben.cursor(list) < stored);
    save(&mut p, &ben, &mut disk);

    let back = load(&seed(2), TestEnv(3), dev(2), disk.records()).unwrap();
    assert_eq!(back.workspace.cursor(list), ben.cursor(list));
    same(&ben, &back.workspace);
    assert!(
        back.persister
            .changes(&back.workspace, &[])
            .unwrap()
            .is_empty()
    );
}

/// A device that rewound its log (docs/adr/0028) stores the new one, even
/// when it grew past the old length before the next save.
#[test]
fn a_rewound_log_is_stored_afresh() {
    let mut disk = Disk::default();
    let Loaded {
        workspace: mut ws,
        persister: mut p,
        ..
    } = load(&seed(1), TestEnv(1), dev(1), disk.records()).unwrap();
    let list = ws.create_list("Home").unwrap();
    ws.add_task(list, None, "One").unwrap();
    ws.add_task(list, None, "Two").unwrap();
    let mut relay = MemoryRelay::new();
    let out = ws.outbox().to_vec();
    for o in &out {
        relay.append(o.list, std::slice::from_ref(&o.entry), 1_793_955_600_000);
    }
    ws.acknowledge(out.len());
    ws.receive(list, relay.fetch(list, 0, usize::MAX));
    save(&mut p, &ws, &mut disk);
    assert_eq!(ws.cursor(list), 4);

    // The relay lost the last two entries and took other ones since.
    let kept: Vec<Vec<u8>> = relay.log(list)[..2].iter().map(Received::encode).collect();
    ws.rolled_back(list, 2);
    ws.verify_entries(list, 0, &kept, 2);
    assert_eq!(ws.cursor(list), 2, "rewound");
    assert_eq!(
        ws.pending_ops(list).len(),
        2,
        "my two tasks wait to go up again"
    );
    let mut other = MemoryRelay::new();
    other.append(
        list,
        &relay.log(list)[..2]
            .iter()
            .map(|r| r.entry.clone())
            .collect::<Vec<_>>(),
        1,
    );
    let resent: Vec<LogEntry> = relay.log(list)[2..]
        .iter()
        .rev()
        .map(|r| r.entry.clone())
        .collect();
    other.append(list, &resent, 1_793_955_600_000);
    ws.receive(list, other.fetch(list, 2, usize::MAX));
    assert_eq!(ws.cursor(list), 4);
    save(&mut p, &ws, &mut disk);

    let back = load(&seed(1), TestEnv(2), dev(1), disk.records()).unwrap();
    same(&ws, &back.workspace);
    assert_eq!(back.workspace.log(list), ws.log(list));
    assert_eq!(back.workspace.log_head(list), ws.log_head(list));
}
