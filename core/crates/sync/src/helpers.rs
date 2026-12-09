//! Recovery helpers' lists (docs/adr/0053): the part of [`Workspace`]
//! that keeps my recovery secret split among the people I picked, and the
//! parts others gave me to keep.
//!
//! Each helper has a small list of their own ([`ListKind::Helper`]): I am
//! its owner, they are a viewer, and it holds their part of my secret
//! ([`ListField::HelperPart`]) and, once they sent it to a new device, when
//! ([`ListField::HelpSent`]). No snapshot shows these lists, so no list of
//! lists, Today, search, export or Files does.

use crate::op::{ListField, OP_ENCODING_V2, OpKind};
use crate::workspace::{CommandError, Env, Workspace};
use std::collections::{BTreeMap, BTreeSet};
use todomu_crypto as crypto;
use todomu_model::*;

/// One of my recovery helpers' lists: I own it, the helper views it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelperList {
    /// The helper's list.
    pub list: ListId,
    /// The helper: the list's viewer, or who left it.
    pub helper: UserId,
    /// Still in the list: they haven't declined or left.
    pub member: bool,
    /// They opened the list on a device of theirs: they accepted.
    pub joined: bool,
    /// The profile they show there, or the one I know them by.
    pub profile: Option<Profile>,
    /// The part the list holds, and the clock that wrote it.
    pub part: Option<(Hlc, crypto::HelperPart)>,
}

/// A recovery helper's list I view: someone I help.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelpedList {
    /// Their list for me.
    pub list: ListId,
    /// Their part, mine to keep and send.
    pub part: crypto::HelperPart,
    /// The list's owner, as a member now.
    pub owner: Option<UserId>,
    /// The profile they show there, or the one I know them by.
    pub profile: Option<Profile>,
}

/// A helper said they sent their part to a new device (docs/adr/0053).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelpSentNotice {
    /// The helper list it was written in.
    pub list: ListId,
    /// Who sent their part.
    pub helper: UserId,
    /// When, in ms since 1970, by the helper's clock.
    pub at: u64,
    /// The profile they show there, if any.
    pub profile: Option<Profile>,
}

impl<E: Env> Workspace<E> {
    /// My recovery helpers' lists, live ones I own, oldest first.
    pub fn helper_lists(&self) -> Vec<HelperList> {
        let Some(me) = self.user_id() else {
            return Vec::new();
        };
        let known = self.known_profiles();
        let mut out = Vec::new();
        for (&list, state) in &self.lists {
            if !self.is_helper_list(list) {
                continue;
            }
            let admin = state.admin_view();
            if !admin
                .members()
                .any(|m| m.user == me && m.role == Role::Owner)
            {
                continue;
            }
            let viewer = admin
                .members()
                .find(|m| m.user != me && m.role == Role::Viewer)
                .map(|m| m.user);
            let gone = || admin.removed().find(|u| **u != me).copied();
            let Some(helper) = viewer.or_else(gone) else {
                continue;
            };
            let overlay = state.overlay();
            let part = overlay
                .helper_part(list)
                .and_then(|(hlc, bytes)| Some((hlc, crypto::HelperPart::from_bytes(&bytes).ok()?)));
            out.push((
                overlay.list_created_at(list),
                HelperList {
                    list,
                    helper,
                    member: viewer.is_some(),
                    joined: overlay.profile_writers(list).contains(&helper),
                    profile: overlay
                        .profiles(list)
                        .get(&helper)
                        .cloned()
                        .or_else(|| known.get(&helper).cloned().flatten()),
                    part,
                },
            ));
        }
        out.sort_by_key(|(at, l)| (*at, l.list));
        out.into_iter().map(|(_, l)| l).collect()
    }

    /// The recovery helpers' lists I view that hold a part: the people I
    /// help.
    pub fn helped_lists(&self) -> Vec<HelpedList> {
        let Some(me) = self.user_id() else {
            return Vec::new();
        };
        let known = self.known_profiles();
        let mut out = Vec::new();
        for (&list, state) in &self.lists {
            if !self.is_helper_list(list) {
                continue;
            }
            let admin = state.admin_view();
            if !admin
                .members()
                .any(|m| m.user == me && m.role == Role::Viewer)
            {
                continue;
            }
            let overlay = state.overlay();
            let Some(part) = overlay
                .helper_part(list)
                .and_then(|(_, b)| crypto::HelperPart::from_bytes(&b).ok())
            else {
                continue;
            };
            let owner = admin
                .members()
                .find(|m| m.role == Role::Owner)
                .map(|m| m.user);
            let profiles = overlay.profiles(list);
            let profile = [owner, Some(part.owner())]
                .into_iter()
                .flatten()
                .find_map(|u| profiles.get(&u).cloned())
                .or_else(|| known.get(&owner?).cloned().flatten());
            out.push(HelpedList {
                list,
                part,
                owner,
                profile,
            });
        }
        out
    }

    /// Makes a recovery helper's list for `helper`, someone I know,
    /// holding `part`, and invites them as a viewer: their app shows that
    /// I ask them to be one of my helpers.
    pub fn create_helper_list(
        &mut self,
        helper: UserId,
        part: &crypto::HelperPart,
    ) -> Result<ListId, CommandError> {
        let me = self.user_id().ok_or(CommandError::NotAllowed)?;
        if helper == me || !self.known_profiles().contains_key(&helper) {
            return Err(CommandError::UnknownPerson);
        }
        let list = self.create_list_with(
            String::new(),
            vec![
                ListField::Kind(ListKind::Helper.number()),
                ListField::OpsVersion {
                    user: me,
                    version: OP_ENCODING_V2,
                },
            ],
        )?;
        self.set_helper_part(list, part)?;
        self.invite_known(list, helper, Role::Viewer)?;
        Ok(list)
    }

    /// Writes `part` into my recovery helper's list `list`.
    pub fn set_helper_part(
        &mut self,
        list: ListId,
        part: &crypto::HelperPart,
    ) -> Result<(), CommandError> {
        if !self.is_helper_list(list) {
            return Err(CommandError::UnknownList);
        }
        let bytes = part.to_bytes().to_vec();
        self.commit(list, |_| OpKind::UpdateList {
            fields: vec![ListField::HelperPart(bytes)],
        })?;
        Ok(())
    }

    /// Splits my recovery secret afresh among `people` (2 to 5 people I
    /// know): one part in each one's helper list, made and invited where
    /// there is none. The lists of helpers not among them, or who left
    /// theirs, are deleted. With the same people it splits again, after a
    /// move (docs/adr/0025) say. Parts of an earlier split never combine
    /// with the new ones.
    pub fn set_helpers(
        &mut self,
        secret: &crypto::RecoverySecret,
        people: &[UserId],
    ) -> Result<(), CommandError> {
        let me = self.user_id().ok_or(CommandError::NotAllowed)?;
        if crypto::Identity::from_seed(secret.identity_seed()).user_id() != me {
            return Err(CommandError::NotMySecret);
        }
        let distinct: BTreeSet<UserId> = people.iter().copied().collect();
        let n = u8::try_from(people.len()).map_err(|_| CommandError::InvalidHelpers)?;
        if distinct.len() != people.len()
            || distinct.contains(&me)
            || !(crypto::MIN_HELPERS..=crypto::MAX_HELPERS).contains(&n)
        {
            return Err(CommandError::InvalidHelpers);
        }
        let known = self.known_profiles();
        if people.iter().any(|p| !known.contains_key(p)) {
            return Err(CommandError::UnknownPerson);
        }
        let mut kept: BTreeMap<UserId, ListId> = BTreeMap::new();
        let mut dropped = Vec::new();
        for l in self.helper_lists() {
            if l.member && distinct.contains(&l.helper) && !kept.contains_key(&l.helper) {
                kept.insert(l.helper, l.list);
            } else {
                dropped.push(l.list);
            }
        }
        let parts = crypto::split_secret(secret, me, n)?;
        for (person, part) in people.iter().zip(&parts) {
            match kept.get(person) {
                Some(&list) => self.set_helper_part(list, part)?,
                None => {
                    self.create_helper_list(*person, part)?;
                }
            }
        }
        for list in dropped {
            self.delete_list(list)?;
        }
        Ok(())
    }

    /// Writes, in the recovery helper's list `list` I view, that I sent
    /// my part at `at` (ms since 1970): the owner's devices show it.
    pub fn note_help_sent(&mut self, list: ListId, at: u64) -> Result<(), CommandError> {
        let me = self.user_id().ok_or(CommandError::NotAllowed)?;
        if !self.helped_lists().iter().any(|h| h.list == list) {
            return Err(CommandError::NotAHelper);
        }
        self.commit(list, |_| OpKind::UpdateList {
            fields: vec![ListField::HelpSent { user: me, at }],
        })?;
        Ok(())
    }

    /// Every time one of my helpers said they sent their part, in my
    /// helpers' lists, oldest first.
    pub fn help_sent_notices(&self) -> Vec<HelpSentNotice> {
        let Some(me) = self.user_id() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for l in self.helper_lists() {
            let Some(state) = self.lists.get(&l.list) else {
                continue;
            };
            for (user, at) in state.overlay().help_sent(l.list) {
                if user == me {
                    continue;
                }
                out.push(HelpSentNotice {
                    list: l.list,
                    helper: user,
                    at,
                    profile: if user == l.helper {
                        l.profile.clone()
                    } else {
                        state.overlay().profiles(l.list).get(&user).cloned()
                    },
                });
            }
        }
        out.sort_by_key(|n| (n.at, n.helper, n.list));
        out
    }

    /// The people I know, with the profile I know each by.
    fn known_profiles(&self) -> BTreeMap<UserId, Option<Profile>> {
        self.known_people()
            .into_iter()
            .map(|p| (p.identity.user_id(), p.profile))
            .collect()
    }
}
