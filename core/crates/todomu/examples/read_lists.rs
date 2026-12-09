//! Signs in with a recovery phrase, syncs with the relay and prints every
//! list with its open tasks.
//!
//! ```text
//! TODOMU_ORIGIN=http://127.0.0.1:8787 TODOMU_PHRASE_FILE=phrase.txt \
//!   cargo run -p todomu --example read_lists
//! ```
//!
//! See `common/mod.rs` for the settings. The relay sees only sealed
//! changes; everything printed here was decrypted on this device.

mod common;

use common::{Result, err};
use std::process::ExitCode;
use todomu::TaskItem;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("read_lists: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let origin = common::origin()?;
    let mut c = common::sign_in()?;
    common::sync(&mut c, &origin)?;
    println!("Account {}", c.user_id());
    for list in c.lists() {
        let mut flags = Vec::new();
        if list.inbox {
            flags.push("inbox");
        }
        if list.shared {
            flags.push("shared");
        }
        if list.archived {
            flags.push("archived");
        }
        let flags = if flags.is_empty() {
            String::new()
        } else {
            format!(" ({})", flags.join(", "))
        };
        println!("\n{}{flags}", list.name);
        for task in c.list_tasks(&list.id).map_err(err)? {
            println!("  - {}{}", task.title, when(&task));
            for sub in &task.subtasks {
                println!("      [{}] {}", if sub.done { "x" } else { " " }, sub.title);
            }
        }
        let done = c.list_done_tasks(&list.id).map_err(err)?;
        if !done.is_empty() {
            println!("  ({} done)", done.len());
        }
    }
    Ok(())
}

/// When a task is planned and due, as the library gives them (formats in
/// `todomu::text`).
fn when(t: &TaskItem) -> String {
    let mut s = String::new();
    if let Some(p) = &t.planned_for {
        s += &format!("  planned {p}");
    }
    if let Some(d) = &t.deadline {
        s += &format!("  due {d}");
    }
    if t.recurrence.is_some() {
        s += "  (repeats)";
    }
    if !t.tags.is_empty() {
        s += &format!("  {}", t.tags.join(" "));
    }
    s
}
