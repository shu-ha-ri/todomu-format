//! Several devices for one person (docs/adr/0017): moving the identity.
//!
//! On the new device, before it has an identity worth keeping:
//! `pairing_start` → show the link → repeat `pairing_poll` (send it) and
//! `pairing_result` until it returns the identity → store the seed, open a
//! fresh database with it. On a device that has the identity:
//! `Client::add_device(link, recovery_secret)` after the person confirms; the next sync
//! round sends it (`SyncReport::paired`).

use crate::records::*;
use crate::sync::{call, normalize_origin};
use crate::{Client, ClientError, Env};
use todomu_crypto::{PairingRequest, parse_pairing_link};
use todomu_protocol::{ErrorCode, Request, Response};

fn crypto_error(e: todomu_crypto::CryptoError) -> ClientError {
    ClientError::Internal {
        reason: e.to_string(),
    }
}

fn request(bytes: &[u8]) -> Result<PairingRequest, ClientError> {
    PairingRequest::from_bytes(bytes).map_err(|_| ClientError::invalid("not a pairing request"))
}

/// A new pairing code. `link_base` is the link domain, e.g.
/// `https://todomu.app`.
pub fn pairing_start(link_base: &str) -> Result<PairingStart, ClientError> {
    let req = PairingRequest::generate().map_err(crypto_error)?;
    Ok(PairingStart {
        link: req.link(link_base),
        request: req.to_bytes().to_vec(),
    })
}

/// The request that asks `server_origin` whether the identity has arrived.
pub fn pairing_poll(server_origin: &str, request_bytes: &[u8]) -> Result<HttpCall, ClientError> {
    let origin = normalize_origin(server_origin)?;
    let channel = request(request_bytes)?.channel();
    Ok(call(&origin, Request::GetPairing { channel }.to_http()))
}

/// Reads the answer to `pairing_poll`: the identity, or `None` while
/// nothing has arrived yet.
pub fn pairing_result(
    request_bytes: &[u8],
    status: u16,
    body: &[u8],
) -> Result<Option<PairedIdentity>, ClientError> {
    let _ = status; // the body says everything
    let blob = match Response::decode(body) {
        Ok(Response::Pairing(blob)) => blob,
        Ok(Response::Error(e)) if e.code == ErrorCode::NotFound => return Ok(None),
        Ok(Response::Error(e)) if e.code == ErrorCode::RateLimited => return Ok(None),
        _ => {
            return Err(ClientError::invalid(
                "the server answered something unexpected",
            ));
        }
    };
    let payload = request(request_bytes)?
        .open(&blob)
        .map_err(|_| ClientError::invalid("what arrived isn't for this device"))?;
    // seed(32) ‖ secret length (0 or 32) ‖ recovery secret ‖ server origin
    let short = || ClientError::invalid("what arrived is too short");
    let seed = payload.get(..32).ok_or_else(short)?;
    let n = usize::from(*payload.get(32).ok_or_else(short)?);
    if n != 0 && n != 32 {
        return Err(ClientError::invalid("what arrived doesn't read"));
    }
    let secret = payload.get(33..33 + n).ok_or_else(short)?;
    let server = String::from_utf8(payload[33 + n..].to_vec())
        .map_err(|_| ClientError::invalid("what arrived names no server"))?;
    Ok(Some(PairedIdentity {
        identity_seed: seed.to_vec(),
        recovery_secret: (n == 32).then(|| secret.to_vec()),
        server,
    }))
}

impl<E: Env> Client<E> {
    /// Sends my identity to the new device that shows `link`, in the next
    /// sync round. Ask first: that device will see and change all my
    /// lists. Needs sync to be on, since it travels through the server.
    ///
    /// `recovery_secret` (this identity's, if it has one) goes along, so
    /// the new device can show the recovery phrase too.
    pub fn add_device(
        &mut self,
        link: &str,
        recovery_secret: Option<Vec<u8>>,
    ) -> Result<(), ClientError> {
        let target =
            parse_pairing_link(link).map_err(|_| ClientError::invalid("not a pairing link"))?;
        let Some(engine) = self.engine.as_ref() else {
            return Err(ClientError::invalid(
                "turn on sync first: the new device gets your identity through the server",
            ));
        };
        let origin = engine.origin().to_string();
        let secret = recovery_secret
            .filter(|s| s.len() == 32)
            .unwrap_or_default();
        let mut extra = Vec::with_capacity(1 + secret.len() + origin.len());
        extra.push(u8::try_from(secret.len()).expect("0 or 32"));
        extra.extend_from_slice(&secret);
        extra.extend_from_slice(origin.as_bytes());
        let blob = self.ws.seal_identity_for(&target, &extra)?;
        self.engine
            .as_mut()
            .expect("checked above")
            .queue_pairing(target.channel, blob);
        Ok(())
    }
}
