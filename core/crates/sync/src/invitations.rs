//! Contact links and invitations (docs/adr/0022): the part of
//! [`Workspace`] that makes my links, invites through someone else's, and
//! finds, shows and answers the invitations sent to me.

use crate::list_state::{ListState, Principal};
use crate::log::LogEntry;
use crate::op::*;
use crate::workspace::{CommandError, Env, Outgoing, Workspace};
use chrono::NaiveDate;
use std::collections::{BTreeMap, BTreeSet};
use todomu_crypto as crypto;
use todomu_crypto::{ContactSecret, PublicIdentity};
use todomu_model::*;
use zeroize::Zeroizing;

/// Names one of my contact links to the apps. Derived from the link's
/// secret, and not secret itself.
pub type ContactLinkId = [u8; 16];

/// One of my contact links (docs/adr/0022), as my devices share it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactLinkInfo {
    /// Names the link to the apps.
    pub id: ContactLinkId,
    /// What I called it. Never leaves my devices.
    pub name: String,
    /// The day I made it.
    pub made: NaiveDate,
    /// A stopped link shows no more invitations.
    pub stopped: bool,
}

/// An invitation waiting for my answer: someone holding one of my live
/// contact links added me to their list (docs/adr/0022).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingInvitation {
    /// Names this one invitation ([`crypto::invite_id`]): the same if the
    /// relay shows it again, another for a later invitation to the list.
    pub id: [u8; 16],
    /// The list I'm invited to.
    pub list: ListId,
    /// Who created the list, as the inviter says.
    pub creator: UserId,
    /// The list's name, as the inviter says.
    pub list_name: String,
    /// Who invited me.
    pub inviter: PublicIdentity,
    /// The inviter's profile; self-chosen, like every profile.
    pub profile: Option<Profile>,
    /// What I'd be in the list.
    pub role: Role,
    /// What the list holds, as the inviter says: a recovery helper's list
    /// asks me to be one of their helpers (docs/adr/0053).
    pub kind: ListKind,
    /// The contact link it came through; `None` when it came from
    /// someone I know, without one (docs/adr/0036).
    pub link: Option<ContactLinkId>,
    /// What I called that link; `None` when it came without one.
    pub link_name: Option<String>,
}

/// Someone I know (docs/adr/0036): on a list I follow now, or remembered
/// from one, and not forgotten.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonInfo {
    /// Their public keys.
    pub identity: PublicIdentity,
    /// The profile they show on a list we share, or showed last.
    pub profile: Option<Profile>,
}

/// An invitation that checked out, kept as it came so it can be saved.
#[derive(Debug)]
pub(crate) struct Pending {
    position: u64,
    sealed: Vec<u8>,
    invitation: crypto::Invitation,
    /// `None`: no live link of mine matched; its inviter is someone I know.
    link: Option<ContactLinkId>,
}

/// How many unmatched invites a device keeps to check again later.
pub const MAX_KEPT_INVITES: usize = 32;

impl<E: Env> Workspace<E> {
    // ---- contact links and invitations (docs/adr/0022) ----

    /// Makes a contact link for someone and returns its URL, to show as a
    /// QR code or share. `name` is what I call it ("Mathilda"); it stays on
    /// my devices. The URL holds the link's secret: don't log it.
    pub fn new_contact_link(
        &mut self,
        name: &str,
        today: NaiveDate,
        base_url: &str,
    ) -> Result<(ContactLinkId, Zeroizing<String>), CommandError> {
        let me = self.public_identity().ok_or(CommandError::NotAllowed)?;
        let name = name.trim();
        if name.is_empty() || name.chars().count() > Profile::MAX_NAME {
            return Err(CommandError::InvalidName);
        }
        let secret = ContactSecret::generate()?;
        self.write_personal(ListField::ContactLink {
            secret: *secret.expose_bytes(),
            name: name.to_string(),
            made: today,
            stopped: false,
        })?;
        Ok((
            secret.link_id(),
            crypto::contact_url(base_url, &me, &secret),
        ))
    }

    /// My contact links, oldest first, stopped ones included.
    pub fn contact_links(&self) -> Vec<ContactLinkInfo> {
        let mut out: Vec<ContactLinkInfo> = self
            .personal()
            .contact_links
            .iter()
            .map(|(secret, l)| ContactLinkInfo {
                id: ContactSecret::from_bytes(*secret).link_id(),
                name: l.name.clone(),
                made: l.made,
                stopped: l.stopped,
            })
            .collect();
        out.sort_by(|a, b| (a.made, &a.name, a.id).cmp(&(b.made, &b.name, b.id)));
        out
    }

    /// The URL of a live contact link of mine, to show it again.
    pub fn contact_link_url(&self, id: ContactLinkId, base_url: &str) -> Option<Zeroizing<String>> {
        let me = self.public_identity()?;
        let (secret, _) = self
            .live_contact_links()
            .into_iter()
            .find(|(s, _)| s.link_id() == id)?;
        Some(crypto::contact_url(base_url, &me, &secret))
    }

    /// Stops a contact link, on all my devices and for good: invitations
    /// through it are no longer shown. Lists I joined are untouched.
    pub fn stop_contact_link(&mut self, id: ContactLinkId) -> Result<(), CommandError> {
        let personal = self.personal();
        let (secret, link) = personal
            .contact_links
            .iter()
            .find(|(s, _)| ContactSecret::from_bytes(**s).link_id() == id)
            .ok_or(CommandError::UnknownContactLink)?;
        if !link.stopped {
            self.write_personal(ListField::ContactLink {
                secret: *secret,
                name: link.name.clone(),
                made: link.made,
                stopped: true,
            })?;
        }
        self.refresh_invitations();
        Ok(())
    }

    /// My contact links that still work, with what I called each.
    fn live_contact_links(&self) -> Vec<(ContactSecret, String)> {
        self.personal()
            .contact_links
            .iter()
            .filter(|(_, l)| !l.stopped)
            .map(|(s, l)| (ContactSecret::from_bytes(*s), l.name.clone()))
            .collect()
    }

    /// Adds the person whose contact link this is, like
    /// [`add_member`](Self::add_member). An invitation sealed for them
    /// also goes into the list's log, once the log shows they hold its key,
    /// so their app shows "… added you to …".
    pub fn invite_member(
        &mut self,
        list: ListId,
        contact: &crypto::ContactLink,
        role: Role,
    ) -> Result<(), CommandError> {
        let user = contact.identity.user_id();
        self.invite_with(list, &contact.identity, &contact.secret, role)?;
        // Adding someone by their link again takes back forgetting them.
        if self.personal().is_forgotten(&user) {
            self.write_personal(ListField::Forgotten {
                user,
                forgotten: false,
            })?;
        }
        Ok(())
    }

    /// Adds someone I know (docs/adr/0036) without their contact link.
    /// The invite carries a tag from a fresh random secret, which matches
    /// none of their links: their device shows it because it knows me.
    /// Someone already on the list is left as they are.
    pub fn invite_known(
        &mut self,
        list: ListId,
        user: UserId,
        role: Role,
    ) -> Result<(), CommandError> {
        let person = self
            .known_people()
            .into_iter()
            .find(|p| p.identity.user_id() == user)
            .ok_or(CommandError::UnknownPerson)?;
        let state = self.lists.get(&list).ok_or(CommandError::UnknownList)?;
        self.check_not_viewer(list)?;
        if state.admin_view().members().any(|m| m.user == user) {
            return Ok(());
        }
        let secret = ContactSecret::generate()?;
        self.invite_with(list, &person.identity, &secret, role)
    }

    /// Adds `identity` to `list` and queues an invite sealed for them, its
    /// tag made with `secret`.
    fn invite_with(
        &mut self,
        list: ListId,
        identity: &PublicIdentity,
        secret: &ContactSecret,
        role: Role,
    ) -> Result<(), CommandError> {
        let user = identity.user_id();
        let sealed = match &self.principal {
            Principal::Member(me) if me.user_id() != user => {
                // A recovery helper's list isn't shown (docs/adr/0053), so
                // its name and kind come from its state.
                let state = self.lists.get(&list).ok_or(CommandError::UnknownList)?;
                let overlay = state.overlay();
                let name = overlay.list_name(list).ok_or(CommandError::UnknownList)?;
                let kind = overlay.live_kind(list).unwrap_or_default();
                drop(overlay);
                let creator = self.creator(list).ok_or(CommandError::UnknownList)?;
                let profile = self.profile();
                let details = crypto::InviteDetails {
                    list: &list,
                    creator: &creator,
                    list_name: &name,
                    profile: profile.as_ref(),
                    role,
                    kind,
                };
                Some(crypto::seal_invite(me, identity, secret, &details)?)
            }
            _ => None,
        };
        self.add_member(list, *identity, role)?;
        let Some(sealed) = sealed else {
            return Ok(());
        };
        if let Some(state) = self.lists.get_mut(&list) {
            // One invite per person: a newer one replaces an unsent one.
            state.invites.retain(|(to, _)| *to != user);
            state.invites.push((user, sealed));
        }
        self.flush_invites(list);
        Ok(())
    }

    /// Queues the invites of `list` that can go out now for upload.
    pub(crate) fn flush_invites(&mut self, list: ListId) {
        let Some(me) = self.user_id() else { return };
        let Some(state) = self.lists.get_mut(&list) else {
            return;
        };
        for (to, sealed) in state.take_ready_invites(&me) {
            self.outbox.push(Outgoing {
                list,
                entry: LogEntry::Invite { to, sealed },
            });
        }
    }

    /// Discovery, first half. `listed` is everything the relay's listing
    /// names for me, each list with its newest invite position for me.
    /// Call it with my personal list up to date. Returns the invites to
    /// fetch (that one entry each) and hand to
    /// [`offer_invitation`](Self::offer_invitation): those of lists I
    /// don't follow, that I haven't declined and that this device hasn't
    /// looked at yet. Each is fetched once, whether or not any contact
    /// link of mine is live, so the relay can't tell which ones matched.
    ///
    /// An invitation waiting for my answer goes away when its list is no
    /// longer listed (I was removed). A list whose invitation I declined
    /// on another device and that still lists me is followed, unseen,
    /// until this device has seen or written my leaving
    /// ([`caught_up`](Self::caught_up)): any of my devices finishes it.
    pub fn invites_to_fetch(&mut self, listed: &[(ListId, Option<u64>)]) -> Vec<(ListId, u64)> {
        if self.user_id().is_none() {
            return Vec::new();
        }
        let now: BTreeMap<ListId, Option<u64>> = listed.iter().copied().collect();
        self.invitations
            .retain(|list, p| now.get(list) == Some(&Some(p.position)));
        self.ignored
            .retain(|(list, position), _| now.get(list) == Some(&Some(*position)));
        self.left
            .retain(|(list, position)| now.get(list) == Some(&Some(*position)));
        let personal = self.personal();
        for (list, invite) in &now {
            let (Some(position), Some(declined)) = (invite, personal.declined(list)) else {
                continue;
            };
            // An invite removed with my access is no longer listed, so
            // this is the one I declined and I may still be a member.
            if *position == declined.invite
                && !self.lists.contains_key(list)
                && !self.left.contains(&(*list, *position))
            {
                self.lists
                    .insert(*list, ListState::joined(*list, Some(declined.creator)));
                self.declining.insert(*list);
            }
        }
        now.into_iter()
            .filter_map(|(list, invite)| Some((list, invite?)))
            .filter(|(list, position)| {
                !self.lists.contains_key(list)
                    && !personal.declined_invite(list, *position)
                    && !self.invitations.contains_key(list)
                    && !self.ignored.contains_key(&(*list, *position))
            })
            .collect()
    }

    /// Discovery, second half: the entry at `position` of `list`'s log, as
    /// fetched (`None`: the relay gave nothing usable). It becomes an
    /// invitation waiting for my answer only if it is an invite for me
    /// that opens, is signed by its inviter, names this list and me, and
    /// carries the tag of one of my live contact links. Anything else is
    /// ignored, silently, and not fetched again. Returns whether an
    /// invitation was added.
    pub fn offer_invitation(
        &mut self,
        list: ListId,
        position: u64,
        entry: Option<&LogEntry>,
    ) -> bool {
        let sealed = match entry {
            Some(LogEntry::Invite { to, sealed }) if Some(*to) == self.user_id() => Some(sealed),
            _ => None,
        };
        match sealed.and_then(|sealed| self.check_invite(list, position, sealed)) {
            Some(p) => self.invitations.insert(list, p).is_none(),
            None => {
                // Kept if a link that hasn't reached this device yet could
                // still match it.
                let kept = sealed
                    .filter(|sealed| {
                        self.ignored.values().flatten().count() < MAX_KEPT_INVITES
                            && self.is_for_me(list, position, sealed)
                    })
                    .cloned();
                self.ignored.insert((list, position), kept);
                false
            }
        }
    }

    /// Whether a sealed invite is a real one for me to `list` that I
    /// could still answer, whatever contact link it came through.
    fn is_for_me(&self, list: ListId, position: u64, sealed: &[u8]) -> bool {
        let Principal::Member(me) = &self.principal else {
            return false;
        };
        !self.lists.contains_key(&list)
            && !self.personal().declined_invite(&list, position)
            && crypto::open_invite(me, &list, sealed)
                .is_ok_and(|i| i.inviter.user_id() != me.user_id())
    }

    fn check_invite(&self, list: ListId, position: u64, sealed: &[u8]) -> Option<Pending> {
        let Principal::Member(me) = &self.principal else {
            return None;
        };
        if self.lists.contains_key(&list) || self.personal().declined_invite(&list, position) {
            return None;
        }
        let invitation = crypto::open_invite(me, &list, sealed).ok()?;
        if invitation.inviter.user_id() == me.user_id() {
            return None;
        }
        let link = self
            .live_contact_links()
            .into_iter()
            .find(|(secret, _)| invitation.through(secret))
            .map(|(secret, _)| secret.link_id());
        if link.is_none() && !self.knows(&invitation.inviter.user_id()) {
            return None;
        }
        Some(Pending {
            position,
            sealed: sealed.to_vec(),
            invitation,
            link,
        })
    }

    // ---- people I know (docs/adr/0036) ----

    /// People I know and haven't forgotten: everyone on a list I follow
    /// other than me, and everyone my devices remember from one. Each with
    /// the profile a list we share shows now, else the one remembered.
    pub fn known_people(&self) -> Vec<PersonInfo> {
        let Some(me) = self.user_id() else {
            return Vec::new();
        };
        let personal = self.personal();
        let mut out: BTreeMap<UserId, PersonInfo> = personal
            .people
            .iter()
            .map(|(user, (_, p))| {
                let identity = PublicIdentity {
                    sign: p.keys.sign,
                    agree: p.keys.agree,
                };
                (
                    *user,
                    PersonInfo {
                        identity,
                        profile: p.profile.clone(),
                    },
                )
            })
            .collect();
        for (list, state) in &self.lists {
            if self.declining.contains(list) {
                continue;
            }
            let profiles = state.overlay().profiles(*list);
            for m in state.admin().members().filter(|m| m.user != me) {
                let person = out.entry(m.user).or_insert_with(|| PersonInfo {
                    identity: PublicIdentity {
                        sign: m.keys.sign,
                        agree: m.keys.agree,
                    },
                    profile: None,
                });
                if let Some(p) = profiles.get(&m.user) {
                    person.profile = Some(p.clone());
                }
            }
        }
        out.retain(|user, _| !personal.is_forgotten(user));
        out.into_values().collect()
    }

    /// Whether I know `user` and haven't forgotten them.
    fn knows(&self, user: &UserId) -> bool {
        self.known_people()
            .iter()
            .any(|p| p.identity.user_id() == *user)
    }

    /// Forgets someone I know, on all my devices: they aren't shown, and
    /// their invitations need a tag again. Lists we share are untouched.
    pub fn forget_person(&mut self, user: UserId) -> Result<(), CommandError> {
        if !self.personal().is_forgotten(&user) {
            self.write_personal(ListField::Forgotten {
                user,
                forgotten: true,
            })?;
        }
        self.refresh_invitations();
        Ok(())
    }

    /// Remembers the people on `list` in my personal list: anyone it has
    /// no record of, or whose profile there changed. Best effort.
    pub(crate) fn remember_people_in(&mut self, list: ListId) {
        let Some(me) = self.user_id() else { return };
        if self.declining.contains(&list) {
            return;
        }
        let Some(state) = self.lists.get(&list) else {
            return;
        };
        let profiles = state.overlay().profiles(list);
        let personal = self.personal();
        let writes: Vec<ListField> = state
            .admin()
            .members()
            .filter(|m| m.user != me)
            .filter_map(|m| {
                let profile = profiles.get(&m.user).cloned();
                match personal.people.get(&m.user) {
                    Some((_, known))
                        if known.keys == m.keys
                            && (profile.is_none() || known.profile == profile) =>
                    {
                        None
                    }
                    Some((_, known)) => Some(ListField::Person {
                        user: m.user,
                        keys: m.keys,
                        profile: profile.or_else(|| known.profile.clone()),
                    }),
                    None => Some(ListField::Person {
                        user: m.user,
                        keys: m.keys,
                        profile,
                    }),
                }
            })
            .collect();
        for field in writes {
            if self.write_personal(field).is_err() {
                return;
            }
        }
    }

    /// Invitations waiting for my answer, each naming the contact link it
    /// came through.
    pub fn invitations(&self) -> Vec<PendingInvitation> {
        if self.invitations.is_empty() {
            return Vec::new();
        }
        let links: BTreeMap<ContactLinkId, String> = self
            .live_contact_links()
            .into_iter()
            .map(|(secret, name)| (secret.link_id(), name))
            .collect();
        self.invitations
            .iter()
            .filter_map(|(list, p)| {
                Some(PendingInvitation {
                    id: crypto::invite_id(&p.sealed),
                    list: *list,
                    creator: p.invitation.creator,
                    list_name: p.invitation.list_name.clone(),
                    inviter: p.invitation.inviter,
                    profile: p.invitation.profile.clone(),
                    role: p.invitation.role,
                    kind: p.invitation.kind,
                    link: p.link,
                    link_name: match p.link {
                        Some(link) => Some(links.get(&link)?.clone()),
                        None => None,
                    },
                })
            })
            .collect()
    }

    /// Accepts an invitation: follows the list, with the creator its
    /// inviter named. My other devices follow it too.
    pub fn accept_invitation(&mut self, list: ListId) -> Result<(), CommandError> {
        let pending = self
            .invitations
            .remove(&list)
            .ok_or(CommandError::NoInvitation)?;
        self.join_list(list, pending.invitation.creator);
        Ok(())
    }

    /// Declines an invitation: my other devices drop it, and this device
    /// follows the list just long enough to leave it, unseen. The inviter
    /// sees me gone, and the list's keys rotate away from me.
    pub fn decline_invitation(&mut self, list: ListId) -> Result<(), CommandError> {
        let pending = self
            .invitations
            .get(&list)
            .ok_or(CommandError::NoInvitation)?;
        let (creator, invite) = (pending.invitation.creator, pending.position);
        self.write_personal(ListField::Declined {
            list,
            creator,
            invite,
        })?;
        self.invitations.remove(&list);
        self.lists
            .entry(list)
            .or_insert_with(|| ListState::joined(list, Some(creator)));
        self.declining.insert(list);
        Ok(())
    }

    /// Call when `list`'s log has been read as far as the server has it
    /// (`refused`: the server refused this device instead). For a list I
    /// declined this writes my leaving, and stops following the list once
    /// the log shows I'm out, or the server says so. A log that isn't a
    /// list I could leave ends it too: one whose creator isn't who the
    /// invitation named, or whose key didn't come with it. For every list,
    /// entries of mine the server acknowledged but doesn't have are taken
    /// up again (`settle_lost`), and an owner's device
    /// does the key upkeep the log asks for.
    pub fn caught_up(&mut self, list: ListId, refused: bool) {
        // Refused a list whose log I've never seen and whose genesis I sent:
        // the relay doesn't know the list, so it lost all of it.
        let unknown = refused
            && self.lists.get(&list).is_some_and(|s| {
                s.cursor() == 0
                    && s.in_flight
                        .iter()
                        .any(|e| matches!(e, LogEntry::KeyEpoch { .. }))
            });
        if !refused || unknown {
            self.settle_lost(list);
        }
        // Key upkeep, now that it sees the whole log (docs/adr/0007).
        if !refused && !self.declining.contains(&list) {
            self.maintain_keys(list);
            // And a head op, when one is due (docs/adr/0028).
            self.send_head(list);
        }
        if !self.declining.contains(&list) {
            return;
        }
        let Some(me) = self.user_id() else { return };
        // All of the log is here, so nothing more will show me in it.
        if refused || self.still_participant(list) != Some(true) {
            return self.done_leaving(list);
        }
        let Some(state) = self.lists.get(&list) else {
            return;
        };
        let leave =
            |f: &ListField| matches!(f, ListField::Member { user, member: None } if *user == me);
        let leaving = state.pending.iter().any(|(op, _)| match &op.kind {
            OpKind::UpdateList { fields } => fields.iter().any(leave),
            _ => false,
        });
        if leaving {
            return;
        }
        let stranding = state
            .admin()
            .members()
            .any(|m| m.user == me && m.role == Role::Owner)
            && !state.another_owner_has_all_keys(&me);
        // Written under an older key, it would be refused and dropped,
        // round after round.
        let holds_key = state
            .keyring()
            .is_some_and(|k| Some(k.current().epoch()) == state.current_epoch());
        let left = holds_key
            && !stranding
            && self
                .commit(list, |_| OpKind::UpdateList {
                    fields: vec![ListField::Member {
                        user: me,
                        member: None,
                    }],
                })
                .is_ok();
        if !left {
            // Can't leave on paper (the list's current key didn't open for
            // me, say): forget the list all the same.
            self.done_leaving(list);
        }
    }

    /// Stops following a list I declined, for good: this device doesn't
    /// take the leaving up again while the same invite is listed.
    fn done_leaving(&mut self, list: ListId) {
        if let Some(declined) = self.personal().declined(&list) {
            self.left.insert((list, declined.invite));
        }
        self.stop_following(list);
    }

    /// Forgets a list I declined, with anything still waiting to go to it.
    fn stop_following(&mut self, list: ListId) {
        self.discard_outgoing(list);
        self.lists.remove(&list);
        self.declining.remove(&list);
    }

    /// Brings what this device follows in line with the newest answer on
    /// any of my devices, so it is what a restart would load: a list I
    /// joined here and declined elsewhere later is dropped, and a list I
    /// declined here and joined elsewhere later is followed like any other.
    pub(crate) fn settle_answers(&mut self) {
        let personal = self.personal();
        self.declining.retain(|list| personal.has_declined(list));
        let declined: Vec<ListId> = self
            .lists
            .keys()
            .filter(|list| personal.has_declined(list) && !self.declining.contains(list))
            .copied()
            .collect();
        for list in declined {
            self.stop_following(list);
        }
    }

    /// Drops invitations that no longer stand: answered on another device
    /// of mine, or through a link that was stopped. And looks again, here
    /// on the device, at the invites kept because no link matched: a link
    /// made on another device may have arrived.
    pub(crate) fn refresh_invitations(&mut self) {
        let personal = self.personal();
        let live: BTreeSet<ContactLinkId> = self
            .live_contact_links()
            .iter()
            .map(|(secret, _)| secret.link_id())
            .collect();
        let known: BTreeSet<UserId> = self
            .known_people()
            .iter()
            .map(|p| p.identity.user_id())
            .collect();
        let secrets: Vec<ContactSecret> = self
            .live_contact_links()
            .into_iter()
            .map(|(secret, _)| secret)
            .collect();
        let lists = &self.lists;
        let ignored = &mut self.ignored;
        self.invitations.retain(|list, p| {
            // Through a link that stopped, it stands if I know its inviter.
            // One taken from someone I know may match a link that reached
            // this device since, as it would after a restart.
            if p.link.is_none_or(|l| !live.contains(&l)) {
                p.link = secrets
                    .iter()
                    .find(|secret| p.invitation.through(secret))
                    .map(ContactSecret::link_id);
            }
            let stands = !lists.contains_key(list)
                && !personal.declined_invite(list, p.position)
                && (p.link.is_some() || known.contains(&p.invitation.inviter.user_id()));
            if !stands {
                // Looked at already: nothing to fetch again.
                ignored.insert((*list, p.position), None);
            }
            stands
        });
        let kept: Vec<(ListId, u64)> = self
            .ignored
            .iter()
            .filter(|((list, _), sealed)| sealed.is_some() && !self.invitations.contains_key(list))
            .map(|(at, _)| *at)
            .collect();
        for (list, position) in kept {
            let Some(Some(sealed)) = self.ignored.get(&(list, position)) else {
                continue;
            };
            if let Some(p) = self.check_invite(list, position, sealed) {
                self.ignored.remove(&(list, position));
                self.invitations.insert(list, p);
            }
        }
    }

    /// For saving: the invitations waiting for my answer, as they came.
    pub(crate) fn saved_invitations(&self) -> Vec<(ListId, u64, Vec<u8>)> {
        self.invitations
            .iter()
            .map(|(list, p)| (*list, p.position, p.sealed.clone()))
            .collect()
    }

    /// For saving: the invite positions this device looked at.
    pub(crate) fn saved_ignored(&self) -> Vec<(ListId, u64, Option<Vec<u8>>)> {
        self.ignored
            .iter()
            .map(|((list, position), sealed)| (*list, *position, sealed.clone()))
            .collect()
    }

    /// For saving: the declined invites this device is done leaving.
    pub(crate) fn saved_left(&self) -> Vec<(ListId, u64)> {
        self.left.iter().copied().collect()
    }

    /// After a restore: checks each saved invitation again, as when it came.
    pub(crate) fn restore_invitations(
        &mut self,
        saved: Vec<(ListId, u64, Vec<u8>)>,
        ignored: Vec<(ListId, u64, Option<Vec<u8>>)>,
        left: Vec<(ListId, u64)>,
    ) {
        self.left = left.into_iter().collect();
        self.ignored = ignored
            .into_iter()
            .map(|(list, position, sealed)| ((list, position), sealed))
            .collect();
        for (list, position, sealed) in saved {
            match self.check_invite(list, position, &sealed) {
                Some(p) => {
                    self.invitations.insert(list, p);
                }
                None => {
                    self.ignored.insert((list, position), None);
                }
            }
        }
    }

    /// After a restore: drops the lists I declined and have left. Their
    /// saved records may still be around; they must not be followed again.
    pub(crate) fn forget_declined(&mut self) {
        let personal = self.personal();
        self.declining.retain(|id| personal.has_declined(id));
        let declining = &self.declining;
        self.lists
            .retain(|id, _| declining.contains(id) || !personal.has_declined(id));
        let lists = &self.lists;
        self.declining.retain(|id| lists.contains_key(id));
        self.outbox.retain(|o| lists.contains_key(&o.list));
    }
}
