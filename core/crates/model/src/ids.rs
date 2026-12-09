//! Identifiers. All are random; none encode time, device or person
//! (see `docs/adr/0003-id-format.md`). They are visible to the server.

use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;

pub use todomu_hlc::DeviceId;

/// Fills a buffer from the operating system's secure random source.
pub(crate) fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("OS random source unavailable");
    b
}

macro_rules! uuid_id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        pub struct $name(pub Uuid);

        impl $name {
            /// A fresh random (v4) id.
            pub fn random() -> Self {
                Self::from_random_bytes(random_bytes())
            }

            /// A v4 id from caller-supplied random bytes (used by the
            /// deterministic simulator).
            pub fn from_random_bytes(bytes: [u8; 16]) -> Self {
                Self(uuid::Builder::from_random_bytes(bytes).into_uuid())
            }

            /// The id's 16 bytes.
            pub fn as_bytes(&self) -> &[u8; 16] {
                self.0.as_bytes()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), &self.0.simple().to_string()[..8])
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, f)
            }
        }
    };
}

uuid_id!(
    /// A list.
    ListId
);
uuid_id!(
    /// A task or subtask.
    TaskId
);
uuid_id!(
    /// A document in a vault (docs/adr/0047).
    DocumentId
);
uuid_id!(
    /// A file attached to a task or document (docs/adr/0026). Unique within
    /// its task or document.
    AttachmentId
);
uuid_id!(
    /// A comment on a task (docs/adr/0040). Unique within its task.
    CommentId
);
uuid_id!(
    /// A saved view in my personal list (docs/adr/0051).
    ViewId
);
uuid_id!(
    /// A browser-guest share link. Visible to the server for routing,
    /// revocation and rate limits; the link *secret* never is.
    ShareLinkId
);

/// A user, derived from their identity public keys (see the `crypto` crate).
/// There is no email or username.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UserId(pub [u8; 32]);

impl UserId {
    /// The id's 32 bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UserId(")?;
        for b in &self.0[..4] {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}
