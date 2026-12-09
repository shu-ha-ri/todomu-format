//! The login to the relay, kept across launches (issue #64) and, for a
//! browser guest, across reloads (docs/adr/0020): the sealed `app/session`
//! record, so a launch with an unexpired token syncs without a challenge
//! and a login.
//!
//! Storage is sealed per identity (or per guest secret) and refuses
//! another identity's records, so a stored login never outlives the
//! identity it belongs to: becoming another identity (restore, pairing,
//! switching after a move) opens other storage, without it.
//!
//! The record also names the relays that gave this identity a session.
//! A member's first round with any other relay registers right away
//! instead of trying a login first (issue #98): an identity made here
//! that hasn't synced yet. Storage that starts empty for an identity made
//! elsewhere (a second device, a restored identity) registers too; for an
//! identity the relay knows, that is a login after the proof of work.

use crate::{Client, Env};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use todomu_protocol::ErrorCode;
use todomu_sync::SyncError;
use zeroize::{Zeroize, Zeroizing};

/// `app/session`: the login, so a launch or reload doesn't log in again.
pub(crate) const RECORD: &str = "session";
/// The login alone.
const SESSION_V1: u8 = 0x01;
/// The login, and the relays that know this identity.
const SESSION_V2: u8 = 0x02;

/// A login to one relay: its bearer token and when it ends, by this
/// device's clock.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub(crate) struct SavedSession {
    origin: String,
    token: String,
    expires_at_ms: u64,
}

impl Drop for SavedSession {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

impl std::fmt::Debug for SavedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SavedSession")
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

/// What `app/session` holds.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Login {
    /// The login, until a sync engine for its relay takes it up.
    pub(crate) saved: Option<SavedSession>,
    /// The origins of the relays that gave this identity a session.
    pub(crate) known_to: BTreeSet<String>,
}

#[derive(Serialize, Deserialize)]
struct LoginV2<'a> {
    session: Option<Cow<'a, SavedSession>>,
    known_to: Cow<'a, BTreeSet<String>>,
}

fn encode(s: Option<&SavedSession>, known_to: &BTreeSet<String>) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(vec![SESSION_V2]);
    let v2 = LoginV2 {
        session: s.map(Cow::Borrowed),
        known_to: Cow::Borrowed(known_to),
    };
    out.extend(postcard::to_allocvec(&v2).expect("a session always serializes"));
    out
}

/// A record that doesn't decode is no login: the client logs in again. A
/// version 1 record's relay knows the identity, if it holds a login.
fn decode(bytes: &[u8]) -> Login {
    match bytes.split_first() {
        Some((&SESSION_V1, rest)) => {
            let saved: Option<SavedSession> = postcard::from_bytes(rest).ok().flatten();
            let known_to = saved.iter().map(|s| s.origin.clone()).collect();
            Login { saved, known_to }
        }
        Some((&SESSION_V2, rest)) => match postcard::from_bytes::<LoginV2>(rest) {
            Ok(v2) => Login {
                saved: v2.session.map(Cow::into_owned),
                known_to: v2.known_to.into_owned(),
            },
            Err(_) => Login::default(),
        },
        _ => Login::default(),
    }
}

/// The stored login among the `app/…` records storage opened.
pub(crate) fn stored(app: &BTreeMap<String, Zeroizing<Vec<u8>>>) -> Login {
    app.get(RECORD).map(|b| decode(b)).unwrap_or_default()
}

impl<E: Env> Client<E> {
    /// The `app/session` record: the sync engine's login once there is
    /// one (none when it forgot it), else the one stored; and the relays
    /// that know this identity, the engine's among them once it has a
    /// login.
    pub(crate) fn session_record(&self) -> Zeroizing<Vec<u8>> {
        let live = self.engine.as_ref().map(|e| {
            e.session().map(|(token, expires_at_ms)| SavedSession {
                origin: e.origin().to_string(),
                token: token.to_string(),
                expires_at_ms,
            })
        });
        let mut known_to = Cow::Borrowed(&self.login.known_to);
        if let Some(Some(s)) = &live
            && !known_to.contains(&s.origin)
        {
            known_to.to_mut().insert(s.origin.clone());
        }
        match live {
            Some(s) => encode(s.as_ref(), &known_to),
            None => encode(self.login.saved.as_ref(), &known_to),
        }
    }

    /// Hands the stored login to a new sync engine. A login to another
    /// relay is dropped: the engine logs in afresh, once. A member whose
    /// identity this relay hasn't given a session yet registers right
    /// away (issue #98).
    pub(crate) fn resume_saved_session(&mut self) {
        let Some(engine) = self.engine.as_mut() else {
            return;
        };
        if let Some(s) = self.login.saved.take()
            && s.origin == engine.origin()
        {
            engine.resume_session(s.token.clone(), s.expires_at_ms);
        }
        if engine.session().is_none()
            && self.ws.guest_link().is_none()
            && !self.login.known_to.contains(engine.origin())
        {
            engine.register_first();
        }
    }

    /// After a sync round: an identity that moved away (docs/adr/0025) has
    /// no use for its login. The relay refuses it on every request, so
    /// it is forgotten, here and in storage.
    pub(crate) fn note_session_end(&mut self, r: &todomu_sync::SyncReport) {
        if let Some(e) = &self.engine
            && e.session().is_some()
            && !self.login.known_to.contains(e.origin())
        {
            self.login.known_to.insert(e.origin().to_string());
        }
        let moved_away =
            r.moved || matches!(&r.error, Some(SyncError::Server(e)) if e.code == ErrorCode::Moved);
        if moved_away {
            self.login.saved = None;
            if let Some(e) = self.engine.as_mut() {
                e.forget_session();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_round_trips_and_garbage_is_none() {
        let s = SavedSession {
            origin: "https://sync.todomu.app".into(),
            token: "secret-token".into(),
            expires_at_ms: 5,
        };
        let known: BTreeSet<String> = [s.origin.clone()].into();
        let login = |saved: Option<&SavedSession>, known_to: &BTreeSet<String>| Login {
            saved: saved.cloned(),
            known_to: known_to.clone(),
        };
        assert_eq!(decode(&encode(Some(&s), &known)), login(Some(&s), &known));
        assert_eq!(decode(&encode(None, &known)), login(None, &known));
        assert_eq!(decode(&encode(None, &BTreeSet::new())), Login::default());
        assert_eq!(decode(b"\x02"), Login::default());
        assert_eq!(decode(b"\x03"), Login::default());
        assert!(!format!("{s:?}").contains("secret-token"));
    }

    #[test]
    fn a_version_1_record_knows_its_relay_if_it_holds_a_login() {
        let s = SavedSession {
            origin: "https://sync.todomu.app".into(),
            token: "secret-token".into(),
            expires_at_ms: 5,
        };
        let v1 = |saved: Option<&SavedSession>| {
            let mut out = vec![SESSION_V1];
            out.extend(postcard::to_allocvec(&saved).unwrap());
            out
        };
        let l = decode(&v1(Some(&s)));
        assert_eq!(l.saved, Some(s.clone()));
        assert_eq!(l.known_to, [s.origin.clone()].into());
        assert_eq!(decode(&v1(None)), Login::default());
    }
}
