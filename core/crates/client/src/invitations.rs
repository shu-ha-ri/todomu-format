//! Invitations in the app, and my contact links (docs/adr/0022).
//!
//! A **contact link** is made for one person and named ("Mathilda"); the
//! name stays on my devices. Whoever holds it can add me to a list, and my
//! devices then show an **invitation**: who added me, to which list, and
//! through which link. Accepting follows the list; declining leaves it.
//! Stopping a link ends invitations through it.
//!
//! A new invitation is reported once per device, in
//! [`SyncReport::invitations`], so the app can notify about it. What this
//! device already reported is kept in its storage (the `app/invitations`
//! record, sealed like everything else), by invite id: a relay that hides
//! an invitation and shows it again gets no second notification.

use crate::convert;
use crate::text::*;
use crate::{
    Client, ClientError, ContactLinkItem, Env, InvitationItem, InvitationKind, MemberRole,
    NewContactLink, PersonItem, SyncReport,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use todomu_sync::PendingInvitation;

/// The name of the record (`app/invitations`).
pub(crate) const RECORD: &str = "invitations";

/// How many reported invitations are remembered beyond those waiting.
const MAX_REPORTED: usize = 256;

/// The invitations this device has told the app about, by invite id,
/// oldest first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Reported(Vec<[u8; 16]>);

/// The stored form. A later one becomes a new variant.
#[derive(Serialize, Deserialize)]
enum Stored {
    V1(Vec<[u8; 16]>),
}

impl Reported {
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, ClientError> {
        match postcard::from_bytes(bytes) {
            Ok(Stored::V1(ids)) => Ok(Self(ids)),
            Err(_) => Err(ClientError::Storage {
                reason: "the reported invitations don't read (from a newer version?)".into(),
            }),
        }
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(&Stored::V1(self.0.clone())).expect("ids always serialize")
    }
}

fn item(p: PendingInvitation) -> InvitationItem {
    let profile = p.profile;
    InvitationItem {
        id: format!("todomu-invitation-{}", p.list),
        list_id: p.list.to_string(),
        list_name: p.list_name,
        inviter_id: user_id_text(&p.inviter.user_id()),
        inviter_name: profile
            .as_ref()
            .map(|p| p.name.clone())
            .filter(|n| !n.is_empty()),
        inviter_avatar: profile.as_ref().and_then(|p| p.avatar.clone()),
        inviter_color: profile.map(|p| p.color),
        role: convert::role(p.role),
        kind: match p.kind {
            todomu_model::ListKind::Tasks => InvitationKind::List,
            todomu_model::ListKind::Vault => InvitationKind::Vault,
            todomu_model::ListKind::Helper => InvitationKind::Helper,
        },
        link_id: p.link.as_ref().map(contact_link_id_text),
        link_name: p.link_name,
    }
}

impl<E: Env> Client<E> {
    /// The invitations waiting for my answer. Empty for a guest.
    pub fn invitations(&self) -> Vec<InvitationItem> {
        self.ws.invitations().into_iter().map(item).collect()
    }

    /// Accepts the invitation to `list`: this device follows the list, and
    /// its tasks arrive with the next sync.
    pub fn accept_invitation(&mut self, list: &str) -> Result<(), ClientError> {
        self.ws.accept_invitation(parse_list_id(list)?)?;
        self.save()
    }

    /// Declines the invitation to `list`: I leave the list, and the
    /// invitation goes away on all my devices.
    pub fn decline_invitation(&mut self, list: &str) -> Result<(), ClientError> {
        self.ws.decline_invitation(parse_list_id(list)?)?;
        self.save()
    }

    /// My contact links, oldest first, stopped ones included.
    pub fn contact_links(&self) -> Vec<ContactLinkItem> {
        self.ws
            .contact_links()
            .into_iter()
            .map(|l| ContactLinkItem {
                id: contact_link_id_text(&l.id),
                name: l.name,
                made: date_text(l.made),
                stopped: l.stopped,
            })
            .collect()
    }

    /// Makes a contact link for one person. `name` is what I call it
    /// ("Mathilda"): required, and kept on my devices only. `base_url` is
    /// the app's link domain.
    pub fn new_contact_link(
        &mut self,
        name: &str,
        base_url: &str,
    ) -> Result<NewContactLink, ClientError> {
        let today = self.today_date();
        let (id, url) = self.ws.new_contact_link(name, today, base_url)?;
        self.saved(NewContactLink {
            id: contact_link_id_text(&id),
            url: url.to_string(),
        })
    }

    /// The URL of a contact link of mine that isn't stopped, to show it
    /// again. It holds the link's secret: don't log it.
    pub fn contact_link_url(&self, link: &str, base_url: &str) -> Result<String, ClientError> {
        self.ws
            .contact_link_url(parse_contact_link_id(link)?, base_url)
            .map(|url| url.to_string())
            .ok_or_else(|| ClientError::invalid("no such contact link, or it was stopped"))
    }

    /// Stops a contact link, on all my devices and for good. Invitations
    /// through it are no longer shown; lists I joined are untouched.
    pub fn stop_contact_link(&mut self, link: &str) -> Result<(), ClientError> {
        self.ws.stop_contact_link(parse_contact_link_id(link)?)?;
        self.save()
    }

    // ---- people I know (docs/adr/0036) ----

    /// People I know and haven't forgotten, by name: everyone on a list
    /// I'm on, and everyone my devices remember from one. For "Previously
    /// connected to". Empty for a guest.
    pub fn known_people(&self) -> Vec<PersonItem> {
        let mut out: Vec<PersonItem> = self
            .ws
            .known_people()
            .into_iter()
            .map(|p| {
                let profile = p.profile;
                PersonItem {
                    user_id: user_id_text(&p.identity.user_id()),
                    display_name: profile
                        .as_ref()
                        .map(|p| p.name.clone())
                        .filter(|n| !n.is_empty()),
                    avatar: profile.as_ref().and_then(|p| p.avatar.clone()),
                    color: profile.map(|p| p.color),
                }
            })
            .collect();
        out.sort_by_cached_key(|p| {
            (
                p.display_name.is_none(),
                p.display_name.as_deref().map(str::to_lowercase),
                p.user_id.clone(),
            )
        });
        out
    }

    /// Adds someone I know to `list` (owners only), without their contact
    /// link. They get an invitation in their app. Someone already in the
    /// list is left as they are. Not to my Inbox (`InboxFixed`).
    pub fn add_known_person(
        &mut self,
        list: &str,
        user_id: &str,
        role: MemberRole,
    ) -> Result<(), ClientError> {
        let list = self.not_inbox(list)?;
        self.ws
            .invite_known(list, parse_user_id(user_id)?, convert::model_role(role))?;
        self.save()
    }

    /// Forgets someone I know, on all my devices: they're no longer
    /// listed, and their invitations need one of my contact links again.
    /// Lists we share are untouched.
    pub fn forget_person(&mut self, user_id: &str) -> Result<(), ClientError> {
        self.ws.forget_person(parse_user_id(user_id)?)?;
        self.save()
    }

    /// Puts the invitations this device hasn't reported yet into `report`
    /// and remembers them, by invite id: one that went away and shows
    /// again isn't new, a later invitation to the same list is. A round
    /// that ended with a problem reports none; they wait for the next.
    pub(crate) fn report_invitations(&mut self, report: &mut SyncReport) {
        if report.problem.is_some() {
            return;
        }
        let waiting = self.ws.invitations();
        let now: BTreeSet<[u8; 16]> = waiting.iter().map(|p| p.id).collect();
        for p in waiting {
            if !self.reported.0.contains(&p.id) {
                self.reported.0.push(p.id);
                report.invitations.push(item(p));
            }
        }
        // The oldest that no longer wait make room.
        let mut over = self.reported.0.len().saturating_sub(MAX_REPORTED);
        self.reported.0.retain(|id| {
            let drop = over > 0 && !now.contains(id);
            over -= usize::from(drop);
            !drop
        });
    }
}
