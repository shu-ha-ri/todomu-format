//! The limits of an attachment (docs/adr/0026).

use todomu_model::*;

const MIB: u64 = 1024 * 1024;

fn relay(size: u64) -> Attachment {
    Attachment {
        name: "receipt.jpg".into(),
        media_type: "image/jpeg".into(),
        size,
        file_id: [1; 16],
        key: [0xAB; 32],
        chunks: vec![[2; 32]; Attachment::chunk_count(size) as usize],
        thumbnail: Some(vec![3; 100]),
        places: vec![Place::Relay],
    }
}

fn inline(len: usize) -> Attachment {
    Attachment {
        size: len as u64,
        chunks: vec![],
        places: vec![Place::Inline(vec![4; len])],
        ..relay(0)
    }
}

fn link(url: &str) -> Place {
    Place::Link { url: url.into() }
}

#[test]
fn files_within_the_limits_are_valid() {
    for a in [
        relay(0),
        relay(1),
        relay(MIB),
        relay(MIB + 1),
        relay(Attachment::MAX_SIZE),
        inline(0),
        inline(Attachment::MAX_INLINE),
        Attachment {
            places: vec![Place::Relay, link("https://drive.example.com/f/1")],
            ..relay(3 * MIB)
        },
        Attachment {
            places: vec![link("https://drive.example.com/f/1")],
            ..relay(Attachment::MAX_LINKED_SIZE)
        },
        Attachment {
            thumbnail: Some(vec![0; Attachment::MAX_THUMBNAIL]),
            name: "é".repeat(Attachment::MAX_NAME),
            ..relay(5)
        },
    ] {
        assert_eq!(a.validate(), Ok(()), "{a:?}");
    }
    assert_eq!(Attachment::chunk_count(0), 1);
    assert_eq!(Attachment::chunk_count(MIB), 1);
    assert_eq!(Attachment::chunk_count(MIB + 1), 2);
}

#[test]
fn files_beyond_the_limits_are_refused() {
    use AttachmentError as E;
    let linked = |size| Attachment {
        places: vec![link("https://drive.example.com/f/1")],
        ..relay(size)
    };
    let cases = [
        (relay(Attachment::MAX_SIZE + 1), E::TooBig),
        // Also in the mailbox: the mailbox's limit.
        (
            Attachment {
                places: vec![Place::Relay, link("https://x.example/f")],
                ..relay(Attachment::MAX_SIZE + 1)
            },
            E::TooBig,
        ),
        (linked(Attachment::MAX_LINKED_SIZE + 1), E::TooBig),
        (
            Attachment {
                chunks: vec![[2; 32]; 2],
                ..relay(MIB)
            },
            E::Chunks,
        ),
        (
            Attachment {
                chunks: vec![],
                ..relay(10)
            },
            E::Chunks,
        ),
        (
            Attachment {
                places: vec![link("http://drive.example.com/f/1")],
                ..relay(10)
            },
            E::Link,
        ),
        (
            Attachment {
                places: vec![link("https://")],
                ..relay(10)
            },
            E::Link,
        ),
        (
            Attachment {
                places: vec![link(&format!("https://x.example/{}", "a".repeat(1024)))],
                ..relay(10)
            },
            E::Link,
        ),
        (inline(Attachment::MAX_INLINE + 1), E::Inline),
        (
            Attachment {
                size: 3,
                ..inline(4)
            },
            E::Inline,
        ),
        (
            Attachment {
                chunks: vec![[2; 32]],
                ..inline(4)
            },
            E::Chunks,
        ),
        (
            Attachment {
                places: vec![Place::Inline(vec![1; 4]), Place::Relay],
                ..inline(4)
            },
            E::Places,
        ),
        (
            Attachment {
                places: vec![],
                ..relay(10)
            },
            E::Places,
        ),
        (
            Attachment {
                places: vec![Place::Relay; Attachment::MAX_PLACES + 1],
                ..relay(10)
            },
            E::Places,
        ),
        (
            Attachment {
                thumbnail: Some(vec![0; Attachment::MAX_THUMBNAIL + 1]),
                ..relay(10)
            },
            E::Thumbnail,
        ),
        (
            Attachment {
                name: " a.jpg".into(),
                ..relay(10)
            },
            E::Name,
        ),
        (
            Attachment {
                name: String::new(),
                ..relay(10)
            },
            E::Name,
        ),
        (
            Attachment {
                name: "a".repeat(Attachment::MAX_NAME + 1),
                ..relay(10)
            },
            E::Name,
        ),
        (
            Attachment {
                media_type: "x".repeat(Attachment::MAX_MEDIA_TYPE + 1),
                ..relay(10)
            },
            E::MediaType,
        ),
        (
            Attachment {
                media_type: "image/ jpeg".into(),
                ..relay(10)
            },
            E::MediaType,
        ),
    ];
    for (a, why) in cases {
        assert_eq!(a.validate(), Err(why), "{a:?}");
    }
}

#[test]
fn debug_never_prints_the_key_or_the_file() {
    let a = inline(20);
    let shown = format!("{a:?}");
    assert!(!shown.contains("171"), "{shown}"); // 0xAB
    assert!(!shown.to_lowercase().contains("ab, "), "{shown}");
    assert!(shown.contains("<secret>"), "{shown}");
    assert!(shown.contains("Inline(20 bytes)"), "{shown}");
}

#[test]
fn the_task_view_has_no_key_and_no_bytes() {
    let id = AttachmentId::from_random_bytes([9; 16]);
    let at = Hlc::zero(DeviceId::from_random_bytes([1; 16]));
    let info = inline(20).info(id, at);
    assert_eq!(
        info,
        AttachmentInfo {
            id,
            name: "receipt.jpg".into(),
            media_type: "image/jpeg".into(),
            size: 20,
            has_thumbnail: true,
            inline: true,
            added: at,
        }
    );
    assert!(!relay(5).info(id, at).inline);
}
