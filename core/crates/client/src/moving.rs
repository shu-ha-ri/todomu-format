//! Replacing an identity (docs/adr/0025): pinning my recovery key, and
//! moving to a new identity so a lost device is shut out.
//!
//! The app hands the core the recovery secret only at the moment it has
//! it in hand (behind the device's lock): once to pin it, once to move.
//! The core keeps no recovery secret of the identity it runs as. While a
//! move is under way it keeps the new identity's secrets in its sealed
//! records, so they can't get lost between the move going out and the app
//! switching to them.

use crate::records::{MoveStatus, NewIdentity};
use crate::{Client, ClientError, Env};
use serde::{Deserialize, Serialize};
use todomu_crypto::{Identity, Moved, RecoveryPin, RecoverySecret};
use zeroize::{Zeroize, Zeroizing};

/// `app/move`: a move under way, or done.
pub(crate) const RECORD: &str = "move";
const MOVE_V1: u8 = 0x01;

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct MoveState {
    /// The signed move, until the relay takes or refuses it.
    statement: Option<Vec<u8>>,
    /// The new identity's recovery secret (its seed comes from it).
    new_secret: Option<[u8; 32]>,
    done: bool,
    refused: Option<String>,
    /// My recovery pin, held until this device has my personal list (after
    /// its first sync round), so it doesn't start a second one.
    pin: Option<Vec<u8>>,
}

impl std::fmt::Debug for MoveState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MoveState")
            .field("pending", &self.statement.is_some())
            .field("done", &self.done)
            .field("refused", &self.refused)
            .finish_non_exhaustive()
    }
}

impl Drop for MoveState {
    fn drop(&mut self) {
        self.new_secret.zeroize();
    }
}

impl MoveState {
    pub(crate) fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(vec![MOVE_V1]);
        out.extend(postcard::to_allocvec(self).expect("a move always serializes"));
        out
    }

    /// A record that doesn't decode is no move.
    pub(crate) fn decode(bytes: &[u8]) -> Self {
        match bytes.split_first() {
            Some((&MOVE_V1, rest)) => postcard::from_bytes(rest).unwrap_or_default(),
            _ => Self::default(),
        }
    }

    /// The move waiting to go out.
    pub(crate) fn pending(&self) -> Option<&[u8]> {
        if self.done {
            return None;
        }
        self.statement.as_deref()
    }
}

fn secret(bytes: &[u8]) -> Result<RecoverySecret, ClientError> {
    let b: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ClientError::invalid("the recovery secret must be 32 bytes"))?;
    Ok(RecoverySecret::from_bytes(b))
}

impl<E: Env> Client<E> {
    /// The identity `recovery_secret` makes, if it is mine.
    fn mine(&self, recovery_secret: &[u8]) -> Result<(RecoverySecret, Identity), ClientError> {
        let s = secret(recovery_secret)?;
        let id = Identity::from_seed(s.identity_seed());
        if self.ws.user_id() != Some(id.user_id()) {
            return Err(ClientError::invalid(
                "that recovery phrase belongs to another identity",
            ));
        }
        Ok((s, id))
    }

    /// Pins my recovery key (docs/adr/0025): in my personal list, so every
    /// device of mine pins it in my lists and at the relay with no secret
    /// of its own. Call it once with the secret in hand: when the identity
    /// is made, restored or paired, and once for an identity from before
    /// this. Nothing happens if it is pinned already.
    pub fn set_recovery_secret(&mut self, recovery_secret: &[u8]) -> Result<(), ClientError> {
        let (s, id) = self.mine(recovery_secret)?;
        if self.ws.my_recovery_pin().is_none() {
            let pin = RecoveryPin::sign(&id, &s);
            if self.ws.has_personal_list() {
                self.ws.set_recovery_pin(&pin)?;
            } else {
                self.move_state.pin = Some(pin.to_bytes());
            }
        }
        self.save()
    }

    /// After a sync round that went through: every list is downloaded, my
    /// personal lists too, so a held pin can be written now (into a new
    /// personal list if I have none at all).
    fn write_held_pin(&mut self) {
        let Some(bytes) = self.move_state.pin.take() else {
            return;
        };
        if self.ws.my_recovery_pin().is_some() {
            return;
        }
        if let Ok(pin) = RecoveryPin::from_bytes(&bytes) {
            let _ = self.ws.set_recovery_pin(&pin);
        }
    }

    /// Whether my recovery key is pinned (my devices then keep it pinned in
    /// my lists and at the relay).
    pub fn recovery_pinned(&self) -> bool {
        self.ws.my_recovery_pin().is_some() || self.move_state.pin.is_some()
    }

    /// Starts moving to a new identity, to shut out a lost device
    /// (docs/adr/0025). Needs my recovery secret. The new identity is added
    /// to every list I own, and the move goes out with a later sync round,
    /// once each list is ready: keep syncing until [`move_status`] is
    /// [`MoveStatus::Done`], then open the identity [`moved_to`] returns.
    /// Starting again before it went out replaces the move.
    ///
    /// [`move_status`]: Self::move_status
    /// [`moved_to`]: Self::moved_to
    pub fn begin_move(&mut self, recovery_secret: &[u8]) -> Result<(), ClientError> {
        if self.move_state.done {
            return Err(ClientError::NotAllowed);
        }
        let (old_secret, me) = self.mine(recovery_secret)?;
        if self.ws.my_recovery_pin().is_none() {
            if !self.ws.has_personal_list() {
                return Err(ClientError::invalid(
                    "sync once before replacing your identity",
                ));
            }
            self.ws
                .set_recovery_pin(&RecoveryPin::sign(&me, &old_secret))?;
        }
        let new_secret = RecoverySecret::generate().map_err(|e| ClientError::Internal {
            reason: e.to_string(),
        })?;
        let new = Identity::from_seed(new_secret.identity_seed());
        let statement = Moved::sign(me.public(), &old_secret, &new, &new_secret);
        self.ws.prepare_move(new.public())?;
        self.move_state = MoveState {
            statement: Some(statement.to_bytes()),
            new_secret: Some(*new_secret.expose_bytes()),
            done: false,
            refused: None,
            pin: None,
        };
        self.save()
    }

    /// Drops a move that hasn't gone out. The new identity stays in the
    /// lists it was added to, unused.
    pub fn cancel_move(&mut self) -> Result<(), ClientError> {
        if self.move_state.done {
            return Err(ClientError::NotAllowed);
        }
        let pin = self.move_state.pin.take();
        self.move_state = MoveState::default();
        self.move_state.pin = pin;
        if let Some(e) = self.engine.as_mut() {
            e.cancel_move();
        }
        self.save()
    }

    /// Where a move to a new identity stands (docs/adr/0025).
    pub fn move_status(&self) -> MoveStatus {
        let m = &self.move_state;
        if m.done {
            MoveStatus::Done
        } else if let Some(reason) = &m.refused {
            MoveStatus::Refused {
                reason: reason.clone(),
            }
        } else if m.statement.is_some() {
            MoveStatus::Waiting
        } else {
            MoveStatus::None
        }
    }

    /// The identity I moved to, once the move is done: open it, as after
    /// restoring (docs/adr/0018), and pin its recovery key with
    /// [`set_recovery_secret`](Self::set_recovery_secret). Secret.
    pub fn moved_to(&self) -> Option<NewIdentity> {
        let m = &self.move_state;
        if !m.done {
            return None;
        }
        let s = RecoverySecret::from_bytes(m.new_secret?);
        Some(NewIdentity {
            identity_seed: s.identity_seed().expose_bytes().to_vec(),
            recovery_secret: s.expose_bytes().to_vec(),
        })
    }

    /// After a sync round: what the relay said to my move.
    pub(crate) fn note_move(&mut self, r: &todomu_sync::SyncReport) {
        if r.error.is_none() {
            self.write_held_pin();
        }
        if r.moved {
            self.move_state.done = true;
            self.move_state.statement = None;
        } else if let Some(code) = r.move_refused {
            self.move_state.statement = None;
            self.move_state.refused = Some(format!("{code:?}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_state_round_trips_and_garbage_is_no_move() {
        let s = MoveState {
            statement: Some(vec![1, 2]),
            new_secret: Some([3; 32]),
            done: false,
            refused: None,
            pin: None,
        };
        let back = MoveState::decode(&s.encode());
        assert_eq!(back.pending(), Some(&[1u8, 2][..]));
        assert_eq!(back.new_secret, Some([3; 32]));
        assert!(MoveState::decode(b"\x02").pending().is_none());
    }
}
