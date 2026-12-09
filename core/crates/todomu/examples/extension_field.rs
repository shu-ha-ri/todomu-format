//! Writes an extension field on a task and reads it back
//! (docs/adr/0046, docs/spec/3-ops.md).
//!
//! Extension fields let another app keep its own data on a task: each has
//! a name, `domain/field` with a domain the app controls, and a value that
//! is one CBOR item in its deterministic encoding. Apps that don't know a
//! field keep it as it is.
//!
//! ```text
//! TODOMU_ORIGIN=http://127.0.0.1:8787 TODOMU_PHRASE_FILE=phrase.txt \
//!   cargo run -p todomu --example extension_field -- <task title> <minutes>
//! ```
//!
//! Sets `example.org/estimate` (an unsigned integer: the minutes the task
//! should take) on the first open task with that title in any list, syncs,
//! and prints the task's extension fields. See `common/mod.rs` for the
//! settings.

mod common;

use common::{Result, err};
use std::process::ExitCode;

const FIELD: &str = "example.org/estimate";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("extension_field: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [title, minutes] = &args[..] else {
        return Err("usage: extension_field <task title> <minutes>".into());
    };
    let minutes: u64 = minutes.parse().map_err(err)?;

    let origin = common::origin()?;
    let mut c = common::sign_in()?;
    // Sync first: a list takes extension fields once its members' devices
    // have said they read them, which the sync tells this device.
    common::sync(&mut c, &origin)?;
    let mut found = None;
    for list in c.lists() {
        let tasks = c.list_tasks(&list.id).map_err(err)?;
        if let Some(t) = tasks.into_iter().find(|t| &t.title == title) {
            found = Some(t.id);
            break;
        }
    }
    let task = found.ok_or_else(|| format!("no open task titled {title:?}"))?;

    // `NeedsNewerApps` here means someone in the list still runs an app
    // that can't read extension fields.
    c.set_task_extension_field(&task, FIELD, Some(cbor_uint(minutes)))
        .map_err(err)?;
    common::sync(&mut c, &origin)?;

    for (name, value) in c.task_extension_fields(&task).map_err(err)? {
        let hex: String = value.iter().map(|b| format!("{b:02x}")).collect();
        match read_cbor_uint(&value) {
            Some(n) => println!("{name} = {n} (CBOR {hex})"),
            None => println!("{name} = CBOR {hex}"),
        }
    }
    Ok(())
}

/// `n` as a CBOR unsigned integer (major type 0) in its shortest form,
/// which is the deterministic encoding.
fn cbor_uint(n: u64) -> Vec<u8> {
    match n {
        0..=23 => vec![n as u8],
        24..=0xff => vec![0x18, n as u8],
        0x100..=0xffff => [vec![0x19], (n as u16).to_be_bytes().to_vec()].concat(),
        0x1_0000..=0xffff_ffff => [vec![0x1a], (n as u32).to_be_bytes().to_vec()].concat(),
        _ => [vec![0x1b], n.to_be_bytes().to_vec()].concat(),
    }
}

/// A CBOR unsigned integer back, if that's what `b` is.
fn read_cbor_uint(b: &[u8]) -> Option<u64> {
    let (&first, rest) = b.split_first()?;
    if first >> 5 != 0 {
        return None;
    }
    let len = match first & 0x1f {
        n @ 0..=23 => return rest.is_empty().then_some(u64::from(n)),
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        _ => return None,
    };
    if rest.len() != len {
        return None;
    }
    Some(rest.iter().fold(0, |n, &x| (n << 8) | u64::from(x)))
}
