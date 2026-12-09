//! Sharing: people with the app, and browser guests.
//!
//! **Adding someone with the app** starts with their **contact link**
//! ([`Client::new_contact_link`], e.g. as a QR code): an owner adds them
//! with [`Client::add_member`], and the owner's device sends them the keys
//! on its next sync. Then either works:
//!
//! - Their app shows an invitation ([`Client::invitations`]) and they
//!   accept it (docs/adr/0022).
//! - The owner gives them the list's **invitation link**
//!   ([`Client::invitation_link`]) and their device follows the list with
//!   [`Client::join`] (ADR 0007).
//!
//! Both name the list's creator, so the server can't substitute a list of
//! its own.
//!
//! **Browser guests** use a share link ([`Client::create_share_link`]),
//! whose URL holds a secret; a guest client opens it with
//! [`Client::new_guest`].

use crate::ProfileItem;
use crate::convert;
use crate::text::*;
use crate::{
    Client, ClientError, Env, JoinedList, MemberItem, MemberRole, NewShareLink, Persistence,
    ShareLinkItem,
};
use todomu_model::{DeviceId, List, ViewSettings};
use todomu_reminders::ReminderSettings;
use todomu_sync::Workspace;

impl<E: Env> Client<E> {
    /// Opens a list as a browser guest from its share URL, keeping
    /// nothing. The web app keeps its guests with
    /// [`Client::open_guest_records`].
    pub fn new_guest(
        env: E,
        device_id: &str,
        share_url: &str,
        time_zone: &str,
    ) -> Result<Self, ClientError> {
        let device = uuid::Uuid::try_parse(device_id)
            .map_err(|_| ClientError::invalid(format!("not a device id: {device_id:?}")))?;
        todomu_crypto::parse_share_url(share_url)
            .map_err(|_| ClientError::invalid("not a share link"))?;
        Ok(Self {
            ws: Workspace::new_guest(DeviceId(device), env, share_url)?,
            tz: parse_time_zone(time_zone)?,
            settings: ViewSettings::default(),
            reminder_settings: ReminderSettings::default(),
            layout: crate::sidebar::Layout::default(),
            reported: crate::invitations::Reported::default(),
            engine: None,
            push: None,
            web_push: Vec::new(),
            login: crate::session::Login::default(),
            link_refused: false,
            uploads: Default::default(),
            tick_undos: Default::default(),
            comments_before: None,
            search: Default::default(),
            move_state: crate::moving::MoveState::default(),
            help_seen: Default::default(),
            persist: Persistence::None,
        })
    }

    /// The invitation link for `list`: give it to someone you added, so
    /// their device follows the list.
    /// Not for my Inbox (`InboxFixed`).
    pub fn invitation_link(&self, list: &str, base_url: &str) -> Result<String, ClientError> {
        let list = self.not_inbox(list)?;
        let creator = self.ws.creator(list).ok_or(ClientError::UnknownList)?;
        Ok(invitation_link(base_url, &list, &creator))
    }

    /// Follows the list in an invitation link and returns its id. Its
    /// tasks arrive with the next sync, once an owner has added me.
    pub fn join(&mut self, invitation: &str) -> Result<String, ClientError> {
        if self.ws.user_id().is_none() {
            return Err(ClientError::NotAllowed);
        }
        let (list, creator) = parse_invitation_link(invitation)?;
        self.ws.join_list(list, creator);
        self.saved(list.to_string())
    }

    /// The list an invitation link names, when this device already follows
    /// it (#87): my own list, or one I joined. The join screens show it
    /// instead of offering Join again. `None` for a list to join (new, or
    /// one I left or was removed from) and for anything that isn't an
    /// invitation link. Joins nothing.
    pub fn invitation_list(&self, invitation: &str) -> Option<JoinedList> {
        let (list, _) = parse_invitation_link(invitation).ok()?;
        if !self.ws.follows(list) {
            return None;
        }
        let id = list.to_string();
        Some(JoinedList {
            list: self.lists().into_iter().find(|l| l.id == id),
            vault: self.vaults().into_iter().find(|v| v.id == id),
            id,
        })
    }

    /// Adds the person behind a contact link (owners only). Adding someone
    /// already in the list changes their role. They get an invitation in
    /// their app. Not to my Inbox (`InboxFixed`).
    pub fn add_member(
        &mut self,
        list: &str,
        contact: &str,
        role: MemberRole,
    ) -> Result<(), ClientError> {
        let list = self.not_inbox(list)?;
        let who = parse_contact_link(contact)?;
        self.ws
            .invite_member(list, &who, convert::model_role(role))?;
        self.save()
    }

    /// Changes a member's role (owners only): owner, editor or viewer. A
    /// list always keeps an owner. A viewer's changes from then on are
    /// refused; earlier ones stay. Not in my Inbox (`InboxFixed`).
    pub fn set_role(
        &mut self,
        list: &str,
        user_id: &str,
        role: MemberRole,
    ) -> Result<(), ClientError> {
        let list_id = self.not_inbox(list)?;
        let user = parse_user_id(user_id)?;
        let m = self
            .list_model(list_id)?
            .members
            .into_iter()
            .find(|m| m.user == user)
            .ok_or_else(|| ClientError::invalid("not a member of this list"))?;
        let public = todomu_crypto::PublicIdentity {
            sign: m.keys.sign,
            agree: m.keys.agree,
        };
        self.ws
            .add_member(list_id, public, convert::model_role(role))?;
        self.save()
    }

    /// Removes a member (owners only). Their share links stop working, and
    /// an owner device changes the list's key so they can't read on. Not in
    /// my Inbox (`InboxFixed`).
    pub fn remove_member(&mut self, list: &str, user_id: &str) -> Result<(), ClientError> {
        self.ws
            .remove_member(self.not_inbox(list)?, parse_user_id(user_id)?)?;
        self.save()
    }

    /// Leaves a list. An owner can leave only once another owner holds
    /// all of its keys (`NotAllowed` until then); a viewer can always
    /// leave. Not my Inbox (`InboxFixed`).
    pub fn leave(&mut self, list: &str) -> Result<(), ClientError> {
        let me = self.ws.user_id().ok_or(ClientError::NotAllowed)?;
        self.ws.remove_member(self.not_inbox(list)?, me)?;
        self.save()
    }

    /// My profile (issue #5), as my devices share it.
    pub fn profile(&self) -> Option<ProfileItem> {
        self.ws.profile().map(|p| ProfileItem {
            name: p.name,
            avatar: p.avatar,
            color: p.color,
        })
    }

    /// Sets my profile; the people I share lists with see it once my
    /// devices sync. `avatar` and `color` are the apps' ids.
    pub fn set_profile(
        &mut self,
        name: &str,
        avatar: Option<String>,
        color: &str,
    ) -> Result<(), ClientError> {
        let profile = todomu_model::Profile {
            name: name.trim().to_string(),
            avatar,
            color: color.to_string(),
        };
        if !profile.is_valid() {
            return Err(ClientError::invalid(format!(
                "a name of at most {} characters, and an avatar and color the app knows",
                todomu_model::Profile::MAX_NAME
            )));
        }
        self.ws.set_profile(profile)?;
        self.save()
    }

    /// The members of a list: owners, then editors, then viewers.
    pub fn members(&self, list: &str) -> Result<Vec<MemberItem>, ClientError> {
        let me = self.ws.user_id();
        let id = parse_list_id(list)?;
        let profiles = self.ws.profiles(id);
        let joined = self.ws.joined(id);
        let mine = self.ws.profile();
        let creator = self.ws.creator(id);
        // Someone added who hasn't joined has no profile in the list yet:
        // the one I know them by, if I do (docs/adr/0036).
        let known: std::collections::BTreeMap<_, _> = self
            .ws
            .known_people()
            .into_iter()
            .filter_map(|p| Some((p.identity.user_id(), p.profile?)))
            .collect();
        let mut out: Vec<MemberItem> = self
            .list_model(id)?
            .members
            .iter()
            .map(|m| {
                // My own, even before it reached this list.
                let p = if Some(m.user) == me {
                    mine.as_ref().or(profiles.get(&m.user))
                } else {
                    profiles.get(&m.user).or(known.get(&m.user))
                };
                MemberItem {
                    user_id: user_id_text(&m.user),
                    role: convert::role(m.role),
                    me: Some(m.user) == me,
                    display_name: p
                        .map(|p| p.name.clone())
                        .filter(|n| !n.is_empty())
                        .or_else(|| m.display_name.clone()),
                    avatar: p.and_then(|p| p.avatar.clone()),
                    color: p.map(|p| p.color.clone()),
                    // A device that follows the list says so in it, with
                    // or without a profile; until then they were only
                    // added.
                    invited: Some(m.user) != me
                        && Some(m.user) != creator
                        && !joined.contains(&m.user),
                }
            })
            .collect();
        out.sort_by_key(|m| match m.role {
            MemberRole::Owner => 0,
            MemberRole::Editor => 1,
            MemberRole::Viewer => 2,
        });
        Ok(out)
    }

    /// Creates a link for browser guests (owners only). Share the URL; it
    /// isn't stored and can't be shown again. Not for my Inbox
    /// (`InboxFixed`).
    pub fn create_share_link(
        &mut self,
        list: &str,
        label: Option<String>,
        base_url: &str,
    ) -> Result<NewShareLink, ClientError> {
        let (id, url) = self
            .ws
            .create_share_link(self.not_inbox(list)?, label, base_url)?;
        self.saved(NewShareLink {
            id: id.to_string(),
            url: url.to_string(),
        })
    }

    /// Stops a share link working (owners only). An owner device then
    /// changes the list's key.
    pub fn revoke_share_link(&mut self, list: &str, link: &str) -> Result<(), ClientError> {
        self.ws
            .revoke_share_link(parse_list_id(list)?, parse_link_id(link)?)?;
        self.save()
    }

    /// A list's share links, live ones first.
    pub fn share_links(&self, list: &str) -> Result<Vec<ShareLinkItem>, ClientError> {
        let mut out: Vec<ShareLinkItem> = self
            .list_model(parse_list_id(list)?)?
            .share_links
            .iter()
            .map(|l| ShareLinkItem {
                id: l.id.to_string(),
                label: l.label.clone(),
                created_by: user_id_text(&l.created_by),
                revoked: l.revoked,
            })
            .collect();
        out.sort_by_key(|l| l.revoked);
        Ok(out)
    }

    /// Whether every device of mine in use reads hybrid X25519 + ML-KEM-768
    /// key wraps, so my ML-KEM key is published and owners send me those
    /// (docs/adr/0030). The core switches on its own, at the end of a sync
    /// round; this is for showing it. False for a guest.
    pub fn hybrid_ready(&mut self) -> bool {
        self.ws.hybrid_ready()
    }

    /// Whether `list`'s current key went out in hybrid wraps only, so a
    /// recording of the relay can't be opened by breaking X25519 alone
    /// (docs/adr/0030). False before this device has the list's first key.
    pub fn list_hybrid(&self, list: &str) -> Result<bool, ClientError> {
        Ok(self.ws.list_hybrid(parse_list_id(list)?).unwrap_or(false))
    }

    fn list_model(&self, id: todomu_model::ListId) -> Result<List, ClientError> {
        self.ws
            .snapshot()
            .lists
            .into_iter()
            .find(|l| l.id == id)
            .ok_or(ClientError::UnknownList)
    }
}
