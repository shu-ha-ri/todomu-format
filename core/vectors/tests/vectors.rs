//! The checked-in vector files (docs/spec/vectors) are what the core
//! generates, and every vector in them holds against the core when read
//! back from the JSON alone.

use todomu_vectors::{File, SECTIONS, ZONE_NAMES_FILE, comparable, dir, render, zone_names};

#[test]
fn the_files_are_what_the_core_generates() {
    let mut stale = Vec::new();
    for s in SECTIONS {
        let want = render(&(s.generate)());
        let have = std::fs::read_to_string(dir().join(s.file)).unwrap_or_default();
        // Without the reference relay (the `relay` feature), only what it
        // doesn't run is compared.
        let have = match serde_json::from_str::<File>(&have) {
            Ok(f) if !todomu_vectors::WITH_RELAY => render(&comparable(&f)),
            _ => have,
        };
        if have != want {
            stale.push(s.file);
        }
    }
    assert!(
        stale.is_empty(),
        "out of date: {stale:?}; run `cargo run -p todomu-vectors` if the change is deliberate"
    );
}

#[test]
fn every_vector_holds_against_the_core() {
    let mut failures = Vec::new();
    for s in SECTIONS {
        let text = std::fs::read_to_string(dir().join(s.file)).expect("the file is there");
        let file: File = comparable(&serde_json::from_str(&text).expect("the file parses"));
        assert_eq!(file.format, todomu_vectors::FORMAT, "{}", s.file);
        assert!(!file.vectors.is_empty(), "{} has no vectors", s.file);
        let mut names = std::collections::BTreeSet::new();
        for v in &file.vectors {
            assert!(names.insert(&v.name), "{}: `{}` twice", s.file, v.name);
        }
        failures.extend(
            (s.check)(&file)
                .into_iter()
                .map(|f| format!("{}: {f}", s.file)),
        );
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn the_zone_names_are_those_the_core_knows() {
    let have = std::fs::read_to_string(dir().join(ZONE_NAMES_FILE)).unwrap_or_default();
    assert!(
        have == zone_names(),
        "{ZONE_NAMES_FILE} is out of date; run `cargo run -p todomu-vectors`"
    );
    let file: serde_json::Value = serde_json::from_str(&have).expect("the file parses");
    let names = file["names"].as_array().expect("names");
    assert_eq!(names.len(), chrono_tz::TZ_VARIANTS.len());
    for n in names {
        let n = n.as_str().expect("a name");
        assert!(n.parse::<chrono_tz::Tz>().is_ok(), "{n}");
    }
}
