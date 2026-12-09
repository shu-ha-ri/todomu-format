//! The UniFFI surface for the native apps: Swift (module `TodomuCore`) and
//! Kotlin (package `todomu.core`). Built only with the `uniffi` feature,
//! which `todomu-ffi` turns on.
//!
//! It adds no behaviour: free functions and one `Client` object that pass
//! every call on. The records and errors are the crate's own.

use crate as client;
use crate::{
    Assignee, AttachmentItem, ClientError, CommentItem, ContactLinkItem, DeleteInfo, DocumentDate,
    DocumentItem, DocumentKind, HelpLinkInfo, HelpNotice, HelpProgress, HelpRequestStart,
    HelpedPerson, HttpCall, InvitationItem, LinkKind, ListItem, MemberItem, MemberRole, MoveStatus,
    NewContactLink, NewIdentity, NewShareLink, PairedIdentity, PairingStart, ParentChoice,
    PersonItem, ProfileItem, PushService, RecoveryHelpers, Recurrence, Reminder, ReminderPlan,
    RestoredIdentity, SealedChunk, SearchHit, SearchKind, ShareLinkItem, SidebarLists, SyncStep,
    TaskItem, TaskLinkTarget, Today, UpcomingEntry, VaultItem, WatchResult,
};
use std::sync::{Arc, Mutex, MutexGuard};

mod editor;
mod import;
mod letter;
mod share;
mod tags;
mod typed;
mod views;

// ---- free functions ----

#[uniffi::export]
pub fn core_version() -> String {
    client::core_version()
}

/// The icons a list can have, in the picker's order; the first is the
/// default.
#[uniffi::export]
pub fn list_icons() -> Vec<String> {
    client::list_icons()
}

/// The colors a list's circle can have (the color themes' names).
#[uniffi::export]
pub fn list_colors() -> Vec<String> {
    client::list_colors()
}

/// A new 32-byte identity seed. Store it in the Keychain / Block Store.
#[uniffi::export]
pub fn new_identity_seed() -> Result<Vec<u8>, ClientError> {
    client::new_identity_seed()
}

/// A new identity with its recovery secret (docs/adr/0018).
#[uniffi::export]
pub fn new_identity() -> Result<NewIdentity, ClientError> {
    client::new_identity()
}

/// The identity's 24 recovery words. Secret.
#[uniffi::export]
pub fn recovery_phrase(
    identity_seed: Vec<u8>,
    recovery_secret: Option<Vec<u8>>,
) -> Result<Vec<String>, ClientError> {
    client::recovery_phrase(&identity_seed, recovery_secret)
}

#[uniffi::export]
pub fn restore_identity(phrase: String) -> Result<RestoredIdentity, ClientError> {
    client::restore_identity(&phrase)
}

/// Which kind of Todomu link a text is, if any (issue #71).
#[uniffi::export]
pub fn link_kind(text: String, link_base: String) -> Option<LinkKind> {
    client::link_kind(&text, &link_base)
}

/// A new device's pairing code (docs/adr/0017).
#[uniffi::export]
pub fn pairing_start(link_base: String) -> Result<PairingStart, ClientError> {
    client::pairing_start(&link_base)
}

#[uniffi::export]
pub fn pairing_poll(server_origin: String, request: Vec<u8>) -> Result<HttpCall, ClientError> {
    client::pairing_poll(&server_origin, &request)
}

#[uniffi::export]
pub fn pairing_result(
    request: Vec<u8>,
    status: u16,
    body: Vec<u8>,
) -> Result<Option<PairedIdentity>, ClientError> {
    client::pairing_result(&request, status, &body)
}

/// A new device's request for help from its owner's recovery helpers
/// (docs/adr/0053).
#[uniffi::export]
pub fn new_help_request(link_base: String) -> Result<HelpRequestStart, ClientError> {
    client::new_help_request(&link_base)
}

/// The link and words of a request kept from before.
#[uniffi::export]
pub fn resume_help_request(
    link_base: String,
    request: Vec<u8>,
) -> Result<HelpRequestStart, ClientError> {
    client::resume_help_request(&link_base, &request)
}

#[uniffi::export]
pub fn help_poll(server_origin: String, request: Vec<u8>) -> Result<HttpCall, ClientError> {
    client::help_poll(&server_origin, &request)
}

/// What came so far; `None`: the server asks to wait.
#[uniffi::export]
pub fn help_result(
    request: Vec<u8>,
    status: u16,
    body: Vec<u8>,
) -> Result<Option<HelpProgress>, ClientError> {
    client::help_result(&request, status, &body)
}

/// The five words of a help link.
#[uniffi::export]
pub fn parse_help_link(link: String) -> Result<HelpLinkInfo, ClientError> {
    client::parse_help_link(&link)
}

#[uniffi::export]
pub fn new_device_id() -> Result<String, ClientError> {
    client::new_device_id()
}

#[uniffi::export]
pub fn user_id_for_seed(seed: Vec<u8>) -> Result<String, ClientError> {
    client::user_id_for_seed(&seed)
}

/// Up to `count` dates of a series after `after`, to preview while editing.
#[uniffi::export]
pub fn recurrence_dates(
    recurrence: Recurrence,
    after: String,
    count: u32,
) -> Result<Vec<String>, ClientError> {
    client::recurrence_dates(&recurrence, &after, count)
}

// ---- the client object ----

/// One device's view of its user's lists and tasks. Thread-safe: calls are
/// serialised by an internal lock, so keep them off the main thread once
/// they start touching storage.
#[derive(Debug, uniffi::Object)]
pub struct Client {
    inner: Mutex<client::Client<client::SystemEnv>>,
}

impl Client {
    fn lock(&self) -> MutexGuard<'_, client::Client<client::SystemEnv>> {
        // A panic inside a call leaves the state as of the last completed
        // op (each command applies whole or not at all), so carry on.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[uniffi::export]
impl Client {
    #[uniffi::constructor]
    pub fn new(
        device_id: String,
        identity_seed: Vec<u8>,
        time_zone: String,
    ) -> Result<Arc<Self>, ClientError> {
        let inner = client::Client::new(client::SystemEnv, &device_id, &identity_seed, &time_zone)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(inner),
        }))
    }

    /// Opens (or creates) the device's database at `path` and saves every
    /// change to it. The device id lives in the database.
    #[uniffi::constructor]
    pub fn open(
        path: String,
        identity_seed: Vec<u8>,
        time_zone: String,
    ) -> Result<Arc<Self>, ClientError> {
        let inner = client::Client::open(
            client::SystemEnv,
            std::path::Path::new(&path),
            &identity_seed,
            &time_zone,
        )?;
        Ok(Arc::new(Self {
            inner: Mutex::new(inner),
        }))
    }

    /// Opens a list as a browser-style guest from its share URL (nothing
    /// is stored).
    #[uniffi::constructor]
    pub fn guest(
        device_id: String,
        share_url: String,
        time_zone: String,
    ) -> Result<Arc<Self>, ClientError> {
        let inner =
            client::Client::new_guest(client::SystemEnv, &device_id, &share_url, &time_zone)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(inner),
        }))
    }

    pub fn device_id(&self) -> String {
        self.lock().device_id()
    }

    pub fn user_id(&self) -> String {
        self.lock().user_id()
    }

    pub fn set_time_zone(&self, time_zone: String) -> Result<(), ClientError> {
        self.lock().set_time_zone(&time_zone)
    }

    pub fn time_zone(&self) -> String {
        self.lock().time_zone()
    }

    // lists

    pub fn lists(&self) -> Vec<ListItem> {
        self.lock().lists()
    }

    pub fn create_list(&self, name: String) -> Result<String, ClientError> {
        self.lock().create_list(&name)
    }

    /// My Inbox's list id (docs/adr/0027): where tasks made outside a
    /// list go. The same on all my devices.
    pub fn inbox(&self) -> Result<String, ClientError> {
        self.lock().inbox()
    }

    pub fn rename_list(&self, list: String, name: String) -> Result<(), ClientError> {
        self.lock().rename_list(&list, &name)
    }

    pub fn set_list_appearance(
        &self,
        list: String,
        icon: String,
        color: Option<String>,
    ) -> Result<(), ClientError> {
        self.lock().set_list_appearance(&list, &icon, color)
    }

    pub fn set_list_archived(&self, list: String, archived: bool) -> Result<(), ClientError> {
        self.lock().set_list_archived(&list, archived)
    }

    // groups

    pub fn sidebar(&self) -> SidebarLists {
        self.lock().sidebar()
    }

    pub fn create_group(&self, name: String) -> Result<String, ClientError> {
        self.lock().create_group(&name)
    }

    pub fn rename_group(&self, group: String, name: String) -> Result<(), ClientError> {
        self.lock().rename_group(&group, &name)
    }

    pub fn set_group_collapsed(&self, group: String, collapsed: bool) -> Result<(), ClientError> {
        self.lock().set_group_collapsed(&group, collapsed)
    }

    pub fn delete_group(&self, group: String) -> Result<(), ClientError> {
        self.lock().delete_group(&group)
    }

    pub fn move_group(&self, group: String, before: Option<String>) -> Result<(), ClientError> {
        self.lock().move_group(&group, before.as_deref())
    }

    pub fn move_list(
        &self,
        list: String,
        group: Option<String>,
        before: Option<String>,
    ) -> Result<(), ClientError> {
        self.lock()
            .move_list(&list, group.as_deref(), before.as_deref())
    }

    pub fn delete_list(&self, list: String) -> Result<(), ClientError> {
        self.lock().delete_list(&list)
    }

    // tasks

    pub fn add_task(&self, list: String, title: String) -> Result<String, ClientError> {
        self.lock().add_task(&list, &title)
    }

    pub fn add_subtask(&self, parent: String, title: String) -> Result<String, ClientError> {
        self.lock().add_subtask(&parent, &title)
    }

    pub fn set_title(&self, task: String, title: String) -> Result<(), ClientError> {
        self.lock().set_title(&task, &title)
    }

    pub fn set_notes(&self, task: String, notes: Option<String>) -> Result<(), ClientError> {
        self.lock().set_notes(&task, notes)
    }

    pub fn set_planned_for(&self, task: String, when: Option<String>) -> Result<(), ClientError> {
        self.lock().set_planned_for(&task, when.as_deref())
    }

    pub fn set_deadline(&self, task: String, when: Option<String>) -> Result<(), ClientError> {
        self.lock().set_deadline(&task, when.as_deref())
    }

    pub fn set_flagged(&self, task: String, flagged: bool) -> Result<(), ClientError> {
        self.lock().set_flagged(&task, flagged)
    }

    pub fn set_recurrence(
        &self,
        task: String,
        recurrence: Option<Recurrence>,
    ) -> Result<(), ClientError> {
        self.lock().set_recurrence(&task, recurrence)
    }

    pub fn set_assignee(
        &self,
        task: String,
        assignee: Option<Assignee>,
    ) -> Result<(), ClientError> {
        self.lock().set_assignee(&task, assignee)
    }

    pub fn set_reminders(&self, task: String, reminders: Vec<Reminder>) -> Result<(), ClientError> {
        self.lock().set_reminders(&task, reminders)
    }

    pub fn move_task(&self, task: String, index: u32) -> Result<(), ClientError> {
        self.lock().move_task(&task, index)
    }

    /// Moves a task to `index` in Today (priority, then the rest), my own
    /// order for all my devices (#112).
    pub fn move_today_task(&self, task: String, index: u32) -> Result<(), ClientError> {
        self.lock().move_today_task(&task, index)
    }

    pub fn complete(&self, task: String) -> Result<(), ClientError> {
        self.lock().complete(&task)
    }

    /// Ticks a task off and returns a token for `undo_complete` (#103).
    pub fn complete_with_undo(&self, task: String) -> Result<String, ClientError> {
        self.lock().complete_with_undo(&task)
    }

    /// Puts a task ticked by `complete_with_undo` back as it was.
    pub fn undo_complete(&self, token: String) -> Result<(), ClientError> {
        self.lock().undo_complete(&token)
    }

    pub fn let_go(&self, task: String) -> Result<(), ClientError> {
        self.lock().let_go(&task)
    }

    pub fn reopen(&self, task: String) -> Result<(), ClientError> {
        self.lock().reopen(&task)
    }

    pub fn delete_task(&self, task: String) -> Result<(), ClientError> {
        self.lock().delete_task(&task)
    }

    /// Deletes a list's done and let-go tasks (#101); returns their ids
    /// for `restore_tasks`.
    pub fn delete_done_tasks(&self, list: String) -> Result<Vec<String>, ClientError> {
        self.lock().delete_done_tasks(&list)
    }

    /// Undoes a delete: brings these tasks of `list` back.
    pub fn restore_tasks(&self, list: String, tasks: Vec<String>) -> Result<(), ClientError> {
        self.lock().restore_tasks(&list, tasks)
    }

    pub fn make_subtask_of(&self, task: String, parent: String) -> Result<(), ClientError> {
        self.lock().make_subtask_of(&task, &parent)
    }

    pub fn promote_to_task(&self, task: String) -> Result<(), ClientError> {
        self.lock().promote_to_task(&task)
    }

    /// A new open copy right after the task (#92); returns its id.
    pub fn duplicate_task(&self, task: String) -> Result<String, ClientError> {
        self.lock().duplicate_task(&task)
    }

    /// Moves the task to the end of `list` (#91, #92); returns its id
    /// there, which is new when the list is another one.
    pub fn move_task_to_list(&self, task: String, list: String) -> Result<String, ClientError> {
        self.lock().move_task_to_list(&task, &list)
    }

    /// A link that opens the task for the people in its list.
    pub fn task_link(&self, task: String) -> Result<String, ClientError> {
        self.lock().task_link(&task)
    }

    /// What a task link names, and whether I can see that task.
    pub fn open_task_link(&self, text: String) -> Option<TaskLinkTarget> {
        self.lock().open_task_link(&text)
    }

    /// The lists a spoken or typed name could mean, best first (Siri and
    /// Shortcuts, docs/adr/0032). `inbox_name` is the Inbox's shown name.
    pub fn find_lists(&self, name: String, inbox_name: String) -> Vec<ListItem> {
        self.lock().find_lists(&name, &inbox_name)
    }

    /// Adds a task from Siri or Shortcuts (docs/adr/0032): to `list`, or
    /// my Inbox; planned for `planned_for` if given. Returns its id.
    pub fn add_task_from_outside(
        &self,
        title: String,
        list: Option<String>,
        planned_for: Option<String>,
    ) -> Result<String, ClientError> {
        self.lock()
            .add_task_from_outside(&title, list.as_deref(), planned_for.as_deref())
    }

    pub fn parent_choices(
        &self,
        task: String,
        query: String,
    ) -> Result<Vec<ParentChoice>, ClientError> {
        self.lock().parent_choices(&task, &query)
    }

    pub fn delete_info(&self, task: String) -> Result<DeleteInfo, ClientError> {
        self.lock().delete_info(&task)
    }

    // views

    pub fn task(&self, task: String) -> Result<TaskItem, ClientError> {
        self.lock().task(&task)
    }

    pub fn list_tasks(&self, list: String) -> Result<Vec<TaskItem>, ClientError> {
        self.lock().list_tasks(&list)
    }

    /// A list's done and let-go tasks, most recently closed first (#101).
    pub fn list_done_tasks(&self, list: String) -> Result<Vec<TaskItem>, ClientError> {
        self.lock().list_done_tasks(&list)
    }

    pub fn search_tasks(&self, query: String) -> Vec<TaskItem> {
        self.lock().search_tasks(&query)
    }

    /// Everything matching `query`, best first (docs/adr/0049). `kinds`
    /// empty: every kind; `limit` 0: no cap.
    pub fn search(&self, query: String, kinds: Vec<SearchKind>, limit: u32) -> Vec<SearchHit> {
        self.lock().search(&query, &kinds, limit)
    }

    pub fn today(&self) -> Today {
        self.lock().today()
    }

    /// Writes `lists` (empty: every list) as Todomu's own file or .ics
    /// (docs/adr/0050), for the app to save.
    pub fn export_lists(
        &self,
        lists: Vec<String>,
        format: client::ExportFormat,
    ) -> Result<client::ExportFile, ClientError> {
        self.lock().export(&lists, format)
    }

    pub fn badge_count(&self) -> u32 {
        self.lock().badge_count()
    }

    pub fn upcoming(&self, from: String, to: String) -> Result<Vec<UpcomingEntry>, ClientError> {
        self.lock().upcoming(&from, &to)
    }

    pub fn someday(&self) -> Vec<TaskItem> {
        self.lock().someday()
    }

    // sharing

    pub fn invitation_link(&self, list: String, base_url: String) -> Result<String, ClientError> {
        self.lock().invitation_link(&list, &base_url)
    }

    pub fn join(&self, invitation: String) -> Result<String, ClientError> {
        self.lock().join(&invitation)
    }

    /// The list an invitation link names, if this device already follows
    /// it (#87).
    pub fn invitation_list(&self, invitation: String) -> Option<crate::JoinedList> {
        self.lock().invitation_list(&invitation)
    }

    pub fn add_member(
        &self,
        list: String,
        contact: String,
        role: MemberRole,
    ) -> Result<(), ClientError> {
        self.lock().add_member(&list, &contact, role)
    }

    pub fn set_role(
        &self,
        list: String,
        user_id: String,
        role: MemberRole,
    ) -> Result<(), ClientError> {
        self.lock().set_role(&list, &user_id, role)
    }

    pub fn remove_member(&self, list: String, user_id: String) -> Result<(), ClientError> {
        self.lock().remove_member(&list, &user_id)
    }

    pub fn leave(&self, list: String) -> Result<(), ClientError> {
        self.lock().leave(&list)
    }

    pub fn members(&self, list: String) -> Result<Vec<MemberItem>, ClientError> {
        self.lock().members(&list)
    }

    /// Whether my devices all read hybrid (post-quantum) key wraps and my
    /// ML-KEM key is out (docs/adr/0030). Read only: the core switches on
    /// its own.
    pub fn hybrid_ready(&self) -> bool {
        self.lock().hybrid_ready()
    }

    /// Whether `list`'s current key went out in hybrid wraps only
    /// (docs/adr/0030).
    pub fn list_hybrid(&self, list: String) -> Result<bool, ClientError> {
        self.lock().list_hybrid(&list)
    }

    pub fn create_share_link(
        &self,
        list: String,
        label: Option<String>,
        base_url: String,
    ) -> Result<NewShareLink, ClientError> {
        self.lock().create_share_link(&list, label, &base_url)
    }

    pub fn revoke_share_link(&self, list: String, link: String) -> Result<(), ClientError> {
        self.lock().revoke_share_link(&list, &link)
    }

    pub fn share_links(&self, list: String) -> Result<Vec<ShareLinkItem>, ClientError> {
        self.lock().share_links(&list)
    }

    // invitations and contact links

    pub fn invitations(&self) -> Vec<InvitationItem> {
        self.lock().invitations()
    }

    pub fn accept_invitation(&self, list: String) -> Result<(), ClientError> {
        self.lock().accept_invitation(&list)
    }

    pub fn decline_invitation(&self, list: String) -> Result<(), ClientError> {
        self.lock().decline_invitation(&list)
    }

    pub fn contact_links(&self) -> Vec<ContactLinkItem> {
        self.lock().contact_links()
    }

    pub fn new_contact_link(
        &self,
        name: String,
        base_url: String,
    ) -> Result<NewContactLink, ClientError> {
        self.lock().new_contact_link(&name, &base_url)
    }

    pub fn contact_link_url(&self, link: String, base_url: String) -> Result<String, ClientError> {
        self.lock().contact_link_url(&link, &base_url)
    }

    pub fn stop_contact_link(&self, link: String) -> Result<(), ClientError> {
        self.lock().stop_contact_link(&link)
    }

    pub fn known_people(&self) -> Vec<PersonItem> {
        self.lock().known_people()
    }

    pub fn add_known_person(
        &self,
        list: String,
        user_id: String,
        role: MemberRole,
    ) -> Result<(), ClientError> {
        self.lock().add_known_person(&list, &user_id, role)
    }

    pub fn forget_person(&self, user_id: String) -> Result<(), ClientError> {
        self.lock().forget_person(&user_id)
    }

    // reminders: register the plan with the OS

    pub fn reminder_plan(&self, horizon_hours: u32, max_count: u32) -> ReminderPlan {
        self.lock().reminder_plan(horizon_hours, max_count)
    }

    /// This device's own all-day time, set on every launch (docs/adr/0031).
    pub fn set_all_day_reminder_time(&self, time: String) -> Result<(), ClientError> {
        self.lock().set_all_day_reminder_time(&time)
    }

    /// The person picked an all-day time: shared with all my devices.
    pub fn change_all_day_reminder_time(&self, time: String) -> Result<(), ClientError> {
        self.lock().change_all_day_reminder_time(&time)
    }

    pub fn all_day_reminder_time(&self) -> String {
        self.lock().all_day_reminder_time()
    }

    // sync: the app sends each request with its own HTTP stack

    pub fn sync_start(&self, server_origin: String) -> Result<SyncStep, ClientError> {
        self.lock().sync_start(&server_origin)
    }

    pub fn sync_response(&self, status: u16, body: Vec<u8>) -> SyncStep {
        self.lock().sync_response(status, &body)
    }

    pub fn sync_network_error(&self) -> SyncStep {
        self.lock().sync_network_error()
    }

    pub fn watch_request(&self) -> Option<HttpCall> {
        self.lock().watch_request()
    }

    pub fn watch_result(&self, body: Vec<u8>) -> WatchResult {
        self.lock().watch_result(&body)
    }

    pub fn profile(&self) -> Option<ProfileItem> {
        self.lock().profile()
    }

    // replacing an identity (docs/adr/0025)

    pub fn set_recovery_secret(&self, recovery_secret: Vec<u8>) -> Result<(), ClientError> {
        self.lock().set_recovery_secret(&recovery_secret)
    }

    pub fn recovery_pinned(&self) -> bool {
        self.lock().recovery_pinned()
    }

    pub fn begin_move(&self, recovery_secret: Vec<u8>) -> Result<(), ClientError> {
        self.lock().begin_move(&recovery_secret)
    }

    pub fn cancel_move(&self) -> Result<(), ClientError> {
        self.lock().cancel_move()
    }

    pub fn move_status(&self) -> MoveStatus {
        self.lock().move_status()
    }

    pub fn moved_to(&self) -> Option<NewIdentity> {
        self.lock().moved_to()
    }

    pub fn set_profile(
        &self,
        name: String,
        avatar: Option<String>,
        color: String,
    ) -> Result<(), ClientError> {
        self.lock().set_profile(&name, avatar, &color)
    }

    pub fn add_device(
        &self,
        link: String,
        recovery_secret: Option<Vec<u8>>,
    ) -> Result<(), ClientError> {
        self.lock().add_device(&link, recovery_secret)
    }

    pub fn set_push_token(&self, service: PushService, token: Vec<u8>) {
        self.lock().set_push_token(service, &token);
    }

    // recovery helpers (docs/adr/0053)

    pub fn helpers(&self) -> RecoveryHelpers {
        self.lock().helpers()
    }

    pub fn set_helpers(
        &self,
        recovery_secret: Vec<u8>,
        people: Vec<String>,
    ) -> Result<(), ClientError> {
        self.lock().set_helpers(&recovery_secret, people)
    }

    pub fn people_i_help(&self) -> Vec<HelpedPerson> {
        self.lock().people_i_help()
    }

    pub fn send_help(&self, link: String, owner: String) -> Result<(), ClientError> {
        self.lock().send_help(&link, &owner)
    }

    pub fn help_notices(&self) -> Vec<HelpNotice> {
        self.lock().help_notices()
    }

    pub fn mark_help_notices_seen(&self) -> Result<(), ClientError> {
        self.lock().mark_help_notices_seen()
    }

    // comments (docs/adr/0040)

    /// The task's comments, oldest first.
    pub fn comments(&self, task: String) -> Result<Vec<CommentItem>, ClientError> {
        self.lock().comments(&task)
    }

    /// Writes a comment as me. Its id.
    pub fn add_comment(&self, task: String, text: String) -> Result<String, ClientError> {
        self.lock().add_comment(&task, &text)
    }

    pub fn edit_comment(
        &self,
        task: String,
        comment: String,
        text: String,
    ) -> Result<(), ClientError> {
        self.lock().edit_comment(&task, &comment, &text)
    }

    pub fn delete_comment(&self, task: String, comment: String) -> Result<(), ClientError> {
        self.lock().delete_comment(&task, &comment)
    }

    // attachments (docs/adr/0026)

    /// Starts attaching a file of `size` bytes. Refuses a file over the
    /// limit (`FileTooLarge`) before anything is read.
    pub fn begin_attachment(
        &self,
        task: String,
        name: String,
        media_type: String,
        size: u64,
        thumbnail: Option<Vec<u8>>,
    ) -> Result<String, ClientError> {
        self.lock()
            .begin_attachment(&task, &name, &media_type, size, thumbnail)
    }

    /// The next plaintext piece, in order: exactly 1 MiB except the last.
    /// Store the returned chunk under its hash; `None` for an inline file.
    pub fn seal_attachment_chunk(
        &self,
        upload: String,
        plaintext: Vec<u8>,
    ) -> Result<Option<SealedChunk>, ClientError> {
        self.lock().seal_attachment_chunk(&upload, plaintext)
    }

    pub fn finish_attachment(&self, upload: String) -> Result<String, ClientError> {
        self.lock().finish_attachment(&upload)
    }

    /// The hashes of the chunks to delete.
    pub fn cancel_attachment(&self, upload: String) -> Vec<String> {
        self.lock().cancel_attachment(&upload)
    }

    // the Vault (docs/adr/0047)

    pub fn vaults(&self) -> Vec<VaultItem> {
        self.lock().vaults()
    }

    pub fn create_vault(&self, name: String) -> Result<String, ClientError> {
        self.lock().create_vault(&name)
    }

    pub fn documents(&self, vault: Option<String>) -> Result<Vec<DocumentItem>, ClientError> {
        self.lock().documents(vault)
    }

    pub fn document(&self, document: String) -> Result<DocumentItem, ClientError> {
        self.lock().document(&document)
    }

    pub fn search_documents(&self, query: String) -> Vec<DocumentItem> {
        self.lock().search_documents(&query)
    }

    pub fn add_document(
        &self,
        vault: String,
        title: String,
        kind: DocumentKind,
    ) -> Result<String, ClientError> {
        self.lock().add_document(&vault, &title, kind)
    }

    pub fn set_document_title(&self, document: String, title: String) -> Result<(), ClientError> {
        self.lock().set_document_title(&document, &title)
    }

    pub fn set_document_kind(
        &self,
        document: String,
        kind: DocumentKind,
    ) -> Result<(), ClientError> {
        self.lock().set_document_kind(&document, kind)
    }

    pub fn set_document_notes(
        &self,
        document: String,
        notes: Option<String>,
    ) -> Result<(), ClientError> {
        self.lock().set_document_notes(&document, notes)
    }

    pub fn set_document_date(
        &self,
        document: String,
        which: DocumentDate,
        date: Option<String>,
    ) -> Result<(), ClientError> {
        self.lock().set_document_date(&document, which, date)
    }

    pub fn set_document_tags(
        &self,
        document: String,
        tags: Vec<String>,
    ) -> Result<Vec<String>, ClientError> {
        self.lock().set_document_tags(&document, tags)
    }

    pub fn link_document(
        &self,
        document: String,
        task: String,
        linked: bool,
    ) -> Result<(), ClientError> {
        self.lock().link_document(&document, &task, linked)
    }

    pub fn move_document(&self, document: String, index: u32) -> Result<(), ClientError> {
        self.lock().move_document(&document, index)
    }

    pub fn delete_document(&self, document: String) -> Result<(), ClientError> {
        self.lock().delete_document(&document)
    }

    pub fn restore_document(&self, vault: String, document: String) -> Result<(), ClientError> {
        self.lock().restore_document(&vault, &document)
    }

    pub fn document_tasks(&self, document: String) -> Result<Vec<TaskItem>, ClientError> {
        self.lock().document_tasks(&document)
    }

    pub fn task_documents(&self, task: String) -> Result<Vec<DocumentItem>, ClientError> {
        self.lock().task_documents(&task)
    }

    pub fn task_from_date(
        &self,
        document: String,
        which: DocumentDate,
        list: Option<String>,
        title: String,
    ) -> Result<String, ClientError> {
        self.lock().task_from_date(&document, which, list, &title)
    }

    pub fn add_document_task(
        &self,
        document: String,
        list: Option<String>,
        title: String,
        deadline: String,
    ) -> Result<String, ClientError> {
        self.lock()
            .add_document_task(&document, list, &title, &deadline)
    }

    pub fn set_document_file_text(
        &self,
        document: String,
        file: String,
        text: Option<String>,
    ) -> Result<(), ClientError> {
        self.lock().set_document_file_text(&document, &file, text)
    }

    pub fn document_file_text(
        &self,
        document: String,
        file: String,
    ) -> Result<Option<String>, ClientError> {
        self.lock().document_file_text(&document, &file)
    }

    pub fn attachments(&self, task: String) -> Vec<AttachmentItem> {
        self.lock().attachments(&task)
    }

    pub fn remove_attachment(&self, task: String, attachment: String) -> Result<(), ClientError> {
        self.lock().remove_attachment(&task, &attachment)
    }

    pub fn download_attachment(&self, task: String, attachment: String) -> Result<(), ClientError> {
        self.lock().download_attachment(&task, &attachment)
    }

    pub fn inline_attachment(
        &self,
        task: String,
        attachment: String,
    ) -> Result<Option<Vec<u8>>, ClientError> {
        self.lock().inline_attachment(&task, &attachment)
    }

    pub fn attachment_chunks(
        &self,
        task: String,
        attachment: String,
    ) -> Result<Vec<String>, ClientError> {
        self.lock().attachment_chunks(&task, &attachment)
    }

    pub fn open_attachment_chunk(
        &self,
        task: String,
        attachment: String,
        index: u32,
        ciphertext: Vec<u8>,
    ) -> Result<Vec<u8>, ClientError> {
        self.lock()
            .open_attachment_chunk(&task, &attachment, index, ciphertext)
    }

    pub fn set_auto_download(&self, on: bool) -> Result<(), ClientError> {
        self.lock().set_auto_download(on)
    }

    pub fn auto_download(&self) -> bool {
        self.lock().auto_download()
    }

    pub fn attachment_storage(&self) -> u64 {
        self.lock().attachment_storage()
    }

    /// Hashes of the chunks to delete.
    pub fn free_attachment_storage(&self) -> Vec<String> {
        self.lock().free_attachment_storage()
    }

    /// Hashes of the chunks to delete; call after every sync round and edit.
    pub fn take_chunk_deletions(&self) -> Vec<String> {
        self.lock().take_chunk_deletions()
    }

    /// At launch: the hashes the chunk store holds. Returns stored names
    /// nothing needs, to delete.
    pub fn reconcile_chunks(&self, stored: Vec<String>) -> Vec<String> {
        self.lock().reconcile_chunks(stored)
    }

    /// Opening found these chunk files missing or unreadable: fetched again.
    pub fn chunks_missing(
        &self,
        task: String,
        attachment: String,
        hashes: Vec<String>,
    ) -> Result<(), ClientError> {
        self.lock().chunks_missing(&task, &attachment, hashes)
    }

    /// Stops a download; hashes of the chunks to delete.
    pub fn cancel_download(
        &self,
        task: String,
        attachment: String,
    ) -> Result<Vec<String>, ClientError> {
        self.lock().cancel_download(&task, &attachment)
    }
}
