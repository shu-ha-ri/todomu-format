//! The format's test vectors (issue #119, `docs/spec/vectors/`).
//!
//! Each spec section has a file of vectors: an input, what a reader must
//! make of it, and the spec rule it pins. They are generated here from the
//! core with fixed seeds and checked in. The tests in `tests/vectors.rs`
//! regenerate them and fail if the files changed, then read each file back
//! and check every vector against the core from the JSON alone, as another
//! implementation would.
//!
//! Regenerate after a deliberate change:
//!
//! ```text
//! cargo run -p todomu-vectors
//! ```
//!
//! The file format is in `docs/spec/vectors/README.md`.

#![warn(missing_docs)]

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

pub mod env;
pub mod keys;
pub mod log;
pub mod merge;
pub mod model;
pub mod ops;
pub mod relay;

/// The vector files' format version (`docs/spec/vectors/README.md`).
pub const FORMAT: u32 = 1;

/// One file of vectors: those of one spec section.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct File {
    /// Always [`FORMAT`].
    pub format: u32,
    /// The spec section's file, e.g. `3-ops.md`.
    pub section: String,
    /// The section's title, e.g. `The relay`.
    pub title: String,
    /// The vectors, in the order they were generated.
    pub vectors: Vec<Vector>,
}

/// One vector.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Vector {
    /// Unique within the file, `kebab-case`.
    pub name: String,
    /// What it shows, in a sentence or two.
    pub description: String,
    /// The rule it pins: a spec file and heading anchor, e.g.
    /// `3-ops.md#36-crit`.
    pub spec: String,
    /// What kind of check it is, so a runner can dispatch on it; each
    /// section's kinds are listed in the README.
    pub kind: String,
    /// What a reader is given; its fields depend on `kind`.
    pub input: Value,
    /// What a reader must make of `input`.
    pub expect: Value,
}

impl Vector {
    /// A vector from its parts.
    pub fn new(
        name: &str,
        kind: &str,
        spec: &str,
        description: &str,
        input: Value,
        expect: Value,
    ) -> Self {
        Self {
            name: name.to_owned(),
            description: description.to_owned(),
            spec: spec.to_owned(),
            kind: kind.to_owned(),
            input,
            expect,
        }
    }
}

/// A section's generator and checker.
#[derive(Debug, Clone, Copy)]
pub struct Section {
    /// The vector file's name, e.g. `3-ops.json`.
    pub file: &'static str,
    /// Makes the file's vectors from the core.
    pub generate: fn() -> File,
    /// Checks every vector of `file` against the core, from the JSON alone.
    /// Each failure names its vector.
    pub check: fn(&File) -> Vec<String>,
}

/// Every section, in spec order.
pub const SECTIONS: &[Section] = &[
    Section {
        file: "1-model.json",
        generate: model::generate,
        check: model::check,
    },
    Section {
        file: "2-merge.json",
        generate: merge::generate,
        check: merge::check,
    },
    Section {
        file: "3-ops.json",
        generate: ops::generate,
        check: ops::check,
    },
    Section {
        file: "4-log.json",
        generate: log::generate,
        check: log::check,
    },
    Section {
        file: "5-keys.json",
        generate: keys::generate,
        check: keys::check,
    },
    Section {
        file: "6-relay.json",
        generate: relay::generate,
        check: relay::check,
    },
];

/// Whether this build runs the reference relay (`todomu-relay`, the
/// `relay` feature, on by default). Without it, the relay vectors that need
/// a relay are skipped: see [`comparable`].
pub const WITH_RELAY: bool = cfg!(feature = "relay");

/// The kinds of vector that run the reference relay.
pub const RELAY_KINDS: &[&str] = &["relay-challenge", "relay-exchange"];

/// What this build can generate and check of a checked-in `file`: all of
/// it with the `relay` feature. Without it, `file` without the vectors of
/// [`RELAY_KINDS`] and without the relay's defaults in `limits` (its
/// `expect.relay`), which only the reference relay can say.
pub fn comparable(file: &File) -> File {
    let mut file = file.clone();
    if !WITH_RELAY {
        file.vectors
            .retain(|v| !RELAY_KINDS.contains(&v.kind.as_str()));
        for v in &mut file.vectors {
            if v.kind == "limits"
                && let Some(o) = v.expect.as_object_mut()
            {
                o.remove("relay");
            }
        }
    }
    file
}

/// The file of zone names the reference knows (spec 2.8.5), beside the
/// vector files: for a reader whose host can't list them exactly.
pub const ZONE_NAMES_FILE: &str = "tz-names.json";

/// The zone names the reference knows, as [`ZONE_NAMES_FILE`] holds them:
/// `{"release", "names"}`, the names in the order of their bytes.
pub fn zone_names() -> String {
    let mut names: Vec<&str> = chrono_tz::TZ_VARIANTS.iter().map(|tz| tz.name()).collect();
    names.sort_unstable();
    let mut s = serde_json::to_string_pretty(&serde_json::json!({
        "release": chrono_tz::IANA_TZDB_VERSION,
        "names": names,
    }))
    .expect("names always serialize");
    s.push('\n');
    s
}

/// Where the vector files live: `docs/spec/vectors/`.
pub fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/spec/vectors")
}

/// A file as written: pretty JSON, keys sorted, a final newline.
pub fn render(file: &File) -> String {
    let mut s = serde_json::to_string_pretty(file).expect("vectors always serialize");
    s.push('\n');
    s
}

/// Lower-case hex, as every byte string in the files is written.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The bytes of a hex string; `None` if it isn't lower- or upper-case hex
/// of whole bytes.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// A field of a vector's JSON as hex bytes, for `check` functions.
pub fn bytes_at(v: &Value, key: &str) -> Result<Vec<u8>, String> {
    v.get(key)
        .and_then(Value::as_str)
        .and_then(unhex)
        .ok_or_else(|| format!("`{key}` isn't hex"))
}

/// A field of a vector's JSON as a string.
pub fn str_at<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("`{key}` isn't a string"))
}

/// Runs `one` on every vector of `file` whose kind it knows, collecting
/// failures as `name: why`. A vector of a kind nobody checks is a failure.
pub fn check_each(file: &File, one: impl Fn(&Vector) -> Option<Result<(), String>>) -> Vec<String> {
    let mut failures = Vec::new();
    for v in &file.vectors {
        match one(v) {
            Some(Ok(())) => {}
            Some(Err(why)) => failures.push(format!("{}: {why}", v.name)),
            None => failures.push(format!("{}: no check for kind `{}`", v.name, v.kind)),
        }
    }
    failures
}
