//! Which texts are Todomu links (issue #71): what the apps open from the
//! system and what their scanners take.

use todomu_client::{LinkKind, link_kind};

const BASE: &str = "https://todomu.app";

#[test]
fn the_kinds_on_the_apps_host() {
    assert_eq!(
        link_kind("https://todomu.app/join#abc", BASE),
        Some(LinkKind::Join)
    );
    assert_eq!(
        link_kind("https://todomu.app/contact#abc", BASE),
        Some(LinkKind::Contact)
    );
    assert_eq!(
        link_kind("https://todomu.app/pair#abc", BASE),
        Some(LinkKind::Pair)
    );
    assert_eq!(
        link_kind("https://todomu.app/task#abc.def", BASE),
        Some(LinkKind::Task)
    );
    // As scanned or pasted: spaces around it, the host in capitals.
    assert_eq!(
        link_kind("  https://TODOMU.app/pair#abc\n", BASE),
        Some(LinkKind::Pair)
    );
}

#[test]
fn a_real_link_of_each_kind() {
    let start = todomu_client::pairing_start(BASE).unwrap();
    assert_eq!(link_kind(&start.link, BASE), Some(LinkKind::Pair));
}

#[test]
fn anything_else_is_no_todomu_link() {
    for text in [
        "",
        "hello",
        "#abc",
        "todomu.app/join#abc",
        "http://todomu.app/join#abc",
        "https://example.com/join#abc",
        "https://todomu.app.example.com/join#abc",
        "https://evil.example/https://todomu.app/join#abc",
        "https://todomu.app/l/abc#def",
        "https://todomu.app/join",
        "https://todomu.app/join#",
        "https://todomu.app/join/#abc",
        "https://todomu.app/join?x=1#abc",
        "https://todomu.app/task",
        "https://todomu.app/task#",
        "https://todomu.app/tasks#abc.def",
        "https://example.com/task#abc.def",
        "https://todomu.app#abc",
        "WIFI:S:home;T:WPA;P:secret;;",
    ] {
        assert_eq!(link_kind(text, BASE), None, "{text:?}");
    }
}

#[test]
fn the_base_decides_the_host() {
    assert_eq!(
        link_kind("https://127.0.0.1:8789/join#abc", "https://127.0.0.1:8789"),
        Some(LinkKind::Join)
    );
    assert_eq!(
        link_kind("https://todomu.app/join#abc", "https://127.0.0.1:8789"),
        None
    );
}
