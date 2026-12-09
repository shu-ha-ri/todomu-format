//! Adds a task to a list and syncs it to the relay.
//!
//! ```text
//! TODOMU_ORIGIN=http://127.0.0.1:8787 TODOMU_PHRASE_FILE=phrase.txt \
//!   cargo run -p todomu --example add_task -- "Buy oat milk" [--list Groceries] [--due 2026-12-24]
//! ```
//!
//! Without `--list` the task goes to the Inbox ("Quick List"). See
//! `common/mod.rs` for the settings.

mod common;

use common::{Result, err};
use std::process::ExitCode;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("add_task: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let mut title = None;
    let mut list = None;
    let mut due = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--list" => list = Some(args.next().ok_or("--list needs a name")?),
            "--due" => due = Some(args.next().ok_or("--due needs a date")?),
            _ if title.is_none() => title = Some(a),
            _ => return Err(format!("unexpected argument {a:?}")),
        }
    }
    let title = title.ok_or("usage: add_task <title> [--list <name>] [--due <YYYY-MM-DD>]")?;

    let origin = common::origin()?;
    let mut c = common::sign_in()?;
    // Sync first, so the account's lists are on this device.
    common::sync(&mut c, &origin)?;
    let list = common::find_list(&mut c, list.as_deref())?;
    let task = c.add_task(&list, &title).map_err(err)?;
    if let Some(d) = &due {
        // A day (`2026-12-24`), a local time (`2026-12-24T17:00`) or a
        // time in a zone (`2026-12-24T17:00[Europe/Berlin]`).
        c.set_deadline(&task, Some(d)).map_err(err)?;
    }
    // The change is sealed and signed on this device, then sent.
    common::sync(&mut c, &origin)?;
    println!("added {task}");
    Ok(())
}
