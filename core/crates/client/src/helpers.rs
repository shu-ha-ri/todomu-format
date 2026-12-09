//! Recovery helpers (docs/adr/0053): 2 to 5 people I know each keep a part
//! of my recovery secret, and any `k` of them can help a new device of
//! mine in.
//!
//! **My side.** [`Client::set_helpers`] (with the recovery secret in hand,
//! behind the device's lock) splits it and asks each helper;
//! [`Client::helpers`] says where each stands. Calling it again with other
//! people, or the same ones after a move (docs/adr/0025: their parts then
//! show [`HelperStatus::OutOfDate`]), splits again.
//! [`Client::help_notices`] says when a helper sent their part.
//!
//! **A helper's side.** The invitation says it is a helper's
//! ([`InvitationKind::Helper`]); once accepted, [`Client::people_i_help`]
//! lists the person. A help link opens with [`parse_help_link`] (its five
//! words, to compare on a call) and [`Client::send_help`] sends the part
//! with the next sync round.
//!
//! **The new device**, with no identity yet: [`new_help_request`] → send
//! the link, show the words → repeat [`help_poll`] (send it) and
//! [`help_result`] until it returns the identity → restore it as one from
//! the recovery phrase. All it keeps meanwhile is the request's bytes
//! ([`resume_help_request`] shows the link and words again).

use crate::records::*;
use crate::sync::{call, normalize_origin};
use crate::text::{parse_user_id, user_id_text};
use crate::{Client, ClientError, Env};
use std::collections::{BTreeMap, BTreeSet};
use todomu_crypto::{HelpRequest, HelperPart, RecoverySecret};
use todomu_model::{Profile, UserId};
use todomu_protocol::{ErrorCode, Request, Response};

/// `app/help`: when this device last showed its help notices.
pub(crate) const RECORD: &str = "help";
const SEEN_V1: u8 = 0x01;

/// The newest help notice this device has shown, by when it was sent (ms
/// since 1970). Kept on this device only. A device starts with all that
/// was sent before it first opened counted as seen: a device that just
/// recovered through helpers doesn't tell itself about it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Seen(pub(crate) u64);

impl Seen {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = vec![SEEN_V1];
        out.extend_from_slice(&self.0.to_be_bytes());
        out
    }

    /// `None` for a record that doesn't read.
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        match bytes.split_first() {
            Some((&SEEN_V1, rest)) => Some(Self(u64::from_be_bytes(rest.try_into().ok()?))),
            _ => None,
        }
    }
}

fn internal(e: todomu_crypto::CryptoError) -> ClientError {
    ClientError::Internal {
        reason: e.to_string(),
    }
}

fn request(bytes: &[u8]) -> Result<HelpRequest, ClientError> {
    HelpRequest::from_bytes(bytes).map_err(|_| ClientError::invalid("not a help request"))
}

fn words(w: [&str; todomu_crypto::HELP_WORDS]) -> Vec<String> {
    w.iter().map(|w| (*w).to_string()).collect()
}

fn shown(req: &HelpRequest, link_base: &str) -> HelpRequestStart {
    HelpRequestStart {
        link: req.link(link_base),
        words: words(req.words()),
        request: req.to_bytes().to_vec(),
    }
}

/// A new device's request for help (docs/adr/0053). `link_base` is the
/// link domain, e.g. `https://todomu.app`.
pub fn new_help_request(link_base: &str) -> Result<HelpRequestStart, ClientError> {
    Ok(shown(
        &HelpRequest::generate().map_err(internal)?,
        link_base,
    ))
}

/// The link and words of a request kept from before (after a restart).
pub fn resume_help_request(
    link_base: &str,
    request_bytes: &[u8],
) -> Result<HelpRequestStart, ClientError> {
    Ok(shown(&request(request_bytes)?, link_base))
}

/// The request that asks `server_origin` which parts came. It needs no
/// login: the new device has no identity yet.
pub fn help_poll(server_origin: &str, request_bytes: &[u8]) -> Result<HttpCall, ClientError> {
    let origin = normalize_origin(server_origin)?;
    let request = request(request_bytes)?.request_id();
    Ok(call(&origin, Request::GetHelp { request }.to_http()))
}

/// Reads the answer to [`help_poll`]: what came so far, and the identity
/// once enough parts of one split did. `None`: the server asks to wait;
/// poll again later.
///
/// Parts that don't open or don't read are left out. `parts_received`
/// counts the parts of the split furthest along (the most parts, then
/// the newest). Parts of more than one identity (someone else posted to
/// the request, docs/adr/0053) recover nothing: `conflict`, and the app
/// starts again with a new request. Of one identity's splits, the one
/// with the most parts counts, then the one whose part came last.
pub fn help_result(
    request_bytes: &[u8],
    status: u16,
    body: &[u8],
) -> Result<Option<HelpProgress>, ClientError> {
    let _ = status; // the body says everything
    let blobs = match Response::decode(body) {
        Ok(Response::Help(blobs)) => blobs,
        Ok(Response::Error(e)) if e.code == ErrorCode::RateLimited => return Ok(None),
        _ => {
            return Err(ClientError::invalid(
                "the server answered something unexpected",
            ));
        }
    };
    let req = request(request_bytes)?;
    let mut parts: Vec<HelperPart> = Vec::new();
    for blob in &blobs {
        if let Ok(p) = req.open(blob)
            && !parts.contains(&p)
        {
            parts.push(p);
        }
    }
    // Per split: how many parts, where the last one came, and how many
    // it takes.
    type Split = (UserId, [u8; todomu_crypto::SPLIT_ID_LEN]);
    let mut splits: BTreeMap<Split, (usize, usize, u8)> = BTreeMap::new();
    for (i, p) in parts.iter().enumerate() {
        let e = splits
            .entry((p.owner(), p.split_id()))
            .or_insert((0, 0, p.k()));
        e.0 += 1;
        e.1 = i;
    }
    let rank = |s: &Split| splits.get(s).map(|&(n, last, _)| (n, last));
    // The identity with the most parts, then the newest.
    let best_of = |owner: &UserId| {
        splits
            .keys()
            .filter(|(o, _)| o == owner)
            .filter_map(&rank)
            .max()
    };
    let owners: BTreeSet<UserId> = parts.iter().map(HelperPart::owner).collect();
    let conflict = owners.len() > 1;
    let recovered = if conflict {
        None
    } else {
        todomu_crypto::recover_from_parts(&parts)
            .into_iter()
            .max_by_key(|(_, owner)| best_of(owner))
    };
    let leading = splits
        .keys()
        .filter(|(o, _)| recovered.as_ref().is_none_or(|(_, r)| r == o))
        .max_by_key(|s| rank(s));
    let (received, needed) = leading
        .and_then(|s| splits.get(s))
        .map_or((0, None), |&(n, _, k)| (n, Some(u32::from(k))));
    Ok(Some(HelpProgress {
        parts_received: u32::try_from(received).unwrap_or(u32::MAX),
        needed,
        user_id: recovered.as_ref().map(|(_, o)| user_id_text(o)),
        recovered: recovered.map(|(secret, _)| restored(&secret)),
        conflict,
    }))
}

fn restored(secret: &RecoverySecret) -> RestoredIdentity {
    RestoredIdentity {
        identity_seed: secret.identity_seed().expose_bytes().to_vec(),
        recovery_secret: Some(secret.expose_bytes().to_vec()),
    }
}

/// The five words of a help link, to compare on a call before sending.
pub fn parse_help_link(url: &str) -> Result<HelpLinkInfo, ClientError> {
    let target =
        todomu_crypto::parse_help_link(url).map_err(|_| ClientError::invalid("not a help link"))?;
    Ok(HelpLinkInfo {
        words: words(target.words()),
    })
}

fn person(profile: Option<Profile>) -> (Option<String>, Option<String>, Option<String>) {
    match profile {
        Some(p) => (
            Some(p.name).filter(|n| !n.is_empty()),
            p.avatar,
            Some(p.color),
        ),
        None => (None, None, None),
    }
}

impl<E: Env> Client<E> {
    /// My recovery helpers and where each stands. Empty for a guest.
    pub fn helpers(&self) -> RecoveryHelpers {
        let Some(me) = self.ws.user_id() else {
            return RecoveryHelpers::default();
        };
        let lists = self.ws.helper_lists();
        // The newest split is the one that counts.
        let newest = lists
            .iter()
            .filter_map(|l| l.part.as_ref())
            .max_by_key(|(hlc, _)| *hlc)
            .map(|(_, p)| p);
        let helpers = lists
            .iter()
            .map(|l| {
                let current = l.part.as_ref().is_some_and(|(_, p)| {
                    p.owner() == me && newest.is_some_and(|n| n.split_id() == p.split_id())
                });
                let status = if !l.member {
                    HelperStatus::Left
                } else if !current {
                    HelperStatus::OutOfDate
                } else if l.joined {
                    HelperStatus::Helping
                } else {
                    HelperStatus::Asked
                };
                let (display_name, avatar, color) = person(l.profile.clone());
                HelperItem {
                    user_id: user_id_text(&l.helper),
                    display_name,
                    avatar,
                    color,
                    status,
                }
            })
            .collect();
        RecoveryHelpers {
            k: newest.map_or(0, |p| u32::from(p.k())),
            n: newest.map_or(0, |p| u32::from(p.n())),
            helpers,
        }
    }

    /// Makes `people` (2 to 5 people I know, by user id) my recovery
    /// helpers: splits `recovery_secret` (this identity's) afresh, asks
    /// each new one with an invitation, and deletes the lists of helpers
    /// not among them. With the same people, splits again: after a move,
    /// or once a helper left. An identity from before recovery phrases has
    /// no recovery secret and can't have helpers.
    pub fn set_helpers(
        &mut self,
        recovery_secret: &[u8],
        people: Vec<String>,
    ) -> Result<(), ClientError> {
        let secret: [u8; 32] = recovery_secret
            .try_into()
            .map_err(|_| ClientError::invalid("the recovery secret must be 32 bytes"))?;
        let people = people
            .iter()
            .map(|p| parse_user_id(p))
            .collect::<Result<Vec<_>, _>>()?;
        self.ws
            .set_helpers(&RecoverySecret::from_bytes(secret), &people)?;
        self.save()
    }

    /// The people I help: whose part I keep. Empty for a guest.
    pub fn people_i_help(&self) -> Vec<HelpedPerson> {
        let mut out: Vec<HelpedPerson> = Vec::new();
        for h in self.ws.helped_lists() {
            let user_id = user_id_text(&h.part.owner());
            if out.iter().any(|p| p.user_id == user_id) {
                continue;
            }
            let (display_name, avatar, color) = person(h.profile);
            out.push(HelpedPerson {
                user_id,
                display_name,
                avatar,
                color,
                k: u32::from(h.part.k()),
                n: u32::from(h.part.n()),
            });
        }
        out.sort_by_cached_key(|p| {
            (
                p.display_name.is_none(),
                p.display_name.as_deref().map(str::to_lowercase),
                p.user_id.clone(),
            )
        });
        out
    }

    /// Sends my part of `owner`'s recovery secret to the new device that
    /// shows `link`, with the next sync round, and notes in their list
    /// that I did, so their other devices show it. Only after the words
    /// matched on a call. Needs sync to be on.
    pub fn send_help(&mut self, link: &str, owner: &str) -> Result<(), ClientError> {
        let target = todomu_crypto::parse_help_link(link)
            .map_err(|_| ClientError::invalid("not a help link"))?;
        let owner = parse_user_id(owner)?;
        let Some(helped) = self
            .ws
            .helped_lists()
            .into_iter()
            .find(|h| h.part.owner() == owner)
        else {
            return Err(todomu_sync::CommandError::NotAHelper.into());
        };
        if self.engine.is_none() {
            return Err(ClientError::invalid(
                "turn on sync first: the part travels through the server",
            ));
        }
        let blob = todomu_crypto::seal_part(&target, &helped.part).map_err(internal)?;
        let at = self.ws.env_mut().now_ms();
        self.ws.note_help_sent(helped.list, at)?;
        self.engine
            .as_mut()
            .expect("checked above")
            .queue_help(target.request_id, blob);
        self.save()
    }

    /// When my helpers sent their parts to a new device, since this device
    /// last marked them seen ([`mark_help_notices_seen`]), oldest first:
    /// "Anna sent her part to help recover your account. If that wasn't
    /// you, lock out the other device."
    ///
    /// [`mark_help_notices_seen`]: Self::mark_help_notices_seen
    #[doc(hidden)] // app shell: see the `todomu` crate's docs
    pub fn help_notices(&self) -> Vec<HelpNotice> {
        self.ws
            .help_sent_notices()
            .into_iter()
            .filter(|n| n.at > self.help_seen.0)
            .map(|n| HelpNotice {
                id: format!("todomu-help-{}-{}", user_id_text(&n.helper), n.at),
                helper_id: user_id_text(&n.helper),
                helper_name: n.profile.map(|p| p.name).filter(|n| !n.is_empty()),
                at_ms: i64::try_from(n.at).unwrap_or(i64::MAX),
            })
            .collect()
    }

    /// Counts every help notice there is as seen, on this device.
    #[doc(hidden)] // app shell: see the `todomu` crate's docs
    pub fn mark_help_notices_seen(&mut self) -> Result<(), ClientError> {
        let newest = self
            .ws
            .help_sent_notices()
            .iter()
            .map(|n| n.at)
            .max()
            .unwrap_or(0);
        self.help_seen = Seen(self.help_seen.0.max(newest));
        self.save()
    }
}
