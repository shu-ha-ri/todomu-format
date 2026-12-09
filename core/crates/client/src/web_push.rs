//! Reminders in a closed web app (docs/adr/0024). The browser seals each
//! reminder for its own push subscription; the core only carries the
//! schedule to the relay in the next sync round, like a push token
//! (docs/adr/0016). Turning it on: `web_push_key_request` → send it →
//! `web_push_key_result` gives the relay's VAPID key to subscribe with.

use crate::records::*;
use crate::sync::{call, normalize_origin};
use crate::{Client, ClientError, Env};
use todomu_protocol::{
    ErrorCode, MAX_WEBPUSH_ENDPOINT, MAX_WEBPUSH_ENTRIES, Request, Response, WEBPUSH_AHEAD_MINUTES,
    WEBPUSH_PAYLOAD,
};
use todomu_sync::WebPushAction;

/// The request for the relay's VAPID public key. No login needed.
pub fn web_push_key_request(server_origin: &str) -> Result<HttpCall, ClientError> {
    let origin = normalize_origin(server_origin)?;
    Ok(call(&origin, Request::WebPushKey.to_http()))
}

/// Reads the answer to `web_push_key_request`: the key (an uncompressed
/// P-256 point, 65 bytes: the `applicationServerKey` to subscribe with),
/// or `None` when the relay has no web push (it answers `NotFound`, as
/// one from before web push does too).
pub fn web_push_key_result(status: u16, body: &[u8]) -> Result<Option<Vec<u8>>, ClientError> {
    let _ = status; // the body says everything
    match Response::decode(body) {
        Ok(Response::WebPushKey(key)) if key.len() == 65 && key[0] == 0x04 => Ok(Some(key)),
        Ok(Response::WebPushKey(_)) => Err(ClientError::invalid(
            "the server's web push key isn't a P-256 public key",
        )),
        Ok(Response::Error(e)) if e.code == ErrorCode::NotFound => Ok(None),
        Ok(Response::Error(e)) => Err(ClientError::invalid(format!(
            "the server refused: {:?}",
            e.code
        ))),
        _ => Err(ClientError::invalid(
            "the server answered something unexpected",
        )),
    }
}

// App shell, not the library's API: see the `todomu` crate's docs.
#[doc(hidden)]
impl<E: Env> Client<E> {
    /// Replaces the relay's schedule for this browser's push subscription
    /// (`endpoint`) with `schedule`, in the next sync round: at most 64
    /// entries, each exactly 1,126 bytes, at most 15 days ahead. It
    /// replaces a change for the same endpoint that hasn't gone out yet.
    /// Each change is sent once; if the relay refuses it, sync goes on.
    /// Members only.
    pub fn set_web_push_schedule(
        &mut self,
        endpoint: &str,
        schedule: Vec<WebPushEntry>,
    ) -> Result<(), ClientError> {
        self.check_web_push(endpoint)?;
        if schedule.len() > MAX_WEBPUSH_ENTRIES {
            return Err(ClientError::invalid(format!(
                "a web push schedule holds at most {MAX_WEBPUSH_ENTRIES} entries, not {}",
                schedule.len()
            )));
        }
        let now_minute = self.ws.env_mut().now_ms() / 60_000;
        let last = now_minute.saturating_add(u64::from(WEBPUSH_AHEAD_MINUTES));
        let mut entries = Vec::with_capacity(schedule.len());
        for (i, e) in schedule.into_iter().enumerate() {
            if e.payload.len() != WEBPUSH_PAYLOAD {
                return Err(ClientError::invalid(format!(
                    "web push entry {i}: the payload must be {WEBPUSH_PAYLOAD} bytes, not {}",
                    e.payload.len()
                )));
            }
            if u64::from(e.minute) > last {
                return Err(ClientError::invalid(format!(
                    "web push entry {i}: minute {} is more than 15 days ahead",
                    e.minute
                )));
            }
            entries.push(todomu_protocol::WebPushEntry {
                minute: e.minute,
                payload: e.payload,
            });
        }
        self.queue_web_push(endpoint, WebPushAction::Put(entries));
        Ok(())
    }

    /// Deletes this browser's push subscription (`endpoint`) and its
    /// schedule on the relay, in the next sync round. Unsubscribe in the
    /// browser first, so nothing more arrives even if the relay isn't
    /// reached. Members only.
    pub fn clear_web_push(&mut self, endpoint: &str) -> Result<(), ClientError> {
        self.check_web_push(endpoint)?;
        self.queue_web_push(endpoint, WebPushAction::Delete);
        Ok(())
    }

    /// Whether a web push change is waiting for a sync round.
    pub fn web_push_pending(&self) -> bool {
        !self.web_push.is_empty() || self.engine.as_ref().is_some_and(|e| e.web_push_pending())
    }

    fn check_web_push(&self, endpoint: &str) -> Result<(), ClientError> {
        if self.ws.guest_link().is_some() {
            return Err(ClientError::invalid(
                "reminders through the server need an account, not a share link",
            ));
        }
        if !endpoint.starts_with("https://") || endpoint.len() <= "https://".len() {
            return Err(ClientError::invalid(
                "a push subscription's endpoint must be an https:// URL",
            ));
        }
        if endpoint.len() > MAX_WEBPUSH_ENDPOINT {
            return Err(ClientError::invalid(format!(
                "a push subscription's endpoint is at most {MAX_WEBPUSH_ENDPOINT} bytes"
            )));
        }
        Ok(())
    }

    fn queue_web_push(&mut self, endpoint: &str, action: WebPushAction) {
        match self.engine.as_mut() {
            Some(engine) => engine.queue_web_push(endpoint.to_string(), action),
            None => {
                self.web_push.retain(|(e, _)| e != endpoint);
                self.web_push.push((endpoint.to_string(), action));
            }
        }
    }
}
