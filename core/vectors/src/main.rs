//! Writes the vector files into `docs/spec/vectors/` (issue #119), and the
//! list of zone names the reference knows (`tz-names.json`).
//!
//! ```text
//! cargo run -p todomu-vectors                      # write every file
//! cargo run -p todomu-vectors -- 3-ops.json        # write only these
//! cargo run -p todomu-vectors -- --check 3-ops.json  # check them, write nothing
//! ```

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let check = args.first().is_some_and(|a| a == "--check");
    if check {
        args.remove(0);
    }
    let dir = todomu_vectors::dir();
    let mut failed = false;
    for s in todomu_vectors::SECTIONS {
        if !args.is_empty() && !args.iter().any(|a| a == s.file) {
            continue;
        }
        let path = dir.join(s.file);
        if check {
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            let file: todomu_vectors::File = match serde_json::from_str(&text) {
                Ok(f) => f,
                Err(e) => {
                    println!("{}: doesn't parse: {e}", s.file);
                    failed = true;
                    continue;
                }
            };
            // Without the reference relay, what it can't say is left out
            // of both sides (`comparable`).
            let fresh = (s.generate)();
            let ours = todomu_vectors::comparable(&file);
            let same = if todomu_vectors::WITH_RELAY {
                text == todomu_vectors::render(&fresh)
            } else {
                todomu_vectors::render(&ours) == todomu_vectors::render(&fresh)
            };
            if !same {
                println!("{}: out of date", s.file);
                failed = true;
            }
            let failures = (s.check)(&ours);
            for f in &failures {
                println!("{}: {f}", s.file);
            }
            failed |= !failures.is_empty();
            let skipped = file.vectors.len() - ours.vectors.len();
            if skipped > 0 {
                println!(
                    "{}: {} vectors checked, {skipped} skipped (they run the reference relay)",
                    s.file,
                    ours.vectors.len()
                );
            } else {
                println!("{}: {} vectors checked", s.file, file.vectors.len());
            }
        } else {
            if !todomu_vectors::WITH_RELAY && s.file == "6-relay.json" {
                println!("{}: not written: it needs the `relay` feature", s.file);
                failed = true;
                continue;
            }
            let file = (s.generate)();
            std::fs::write(&path, todomu_vectors::render(&file))
                .unwrap_or_else(|e| panic!("writing {}: {e}", path.display()));
            println!("{} vectors in {}", file.vectors.len(), path.display());
        }
    }
    let file = todomu_vectors::ZONE_NAMES_FILE;
    if args.is_empty() || args.iter().any(|a| a == file) {
        let path = dir.join(file);
        let names = todomu_vectors::zone_names();
        if check {
            if std::fs::read_to_string(&path).unwrap_or_default() == names {
                println!("{file}: the reference's names");
            } else {
                println!("{file}: out of date");
                failed = true;
            }
        } else {
            std::fs::write(&path, names)
                .unwrap_or_else(|e| panic!("writing {}: {e}", path.display()));
            println!("zone names in {}", path.display());
        }
    }
    if failed {
        std::process::exit(1);
    }
}
