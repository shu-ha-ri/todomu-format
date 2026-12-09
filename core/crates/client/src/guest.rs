//! A browser guest that comes back (docs/adr/0020, issue #67): its list,
//! unsent changes and login stored in the browser, sealed with a key from
//! a random secret the browser keeps beside them.

use crate::records::StoredRecord;
use crate::text::parse_time_zone;
use crate::{Client, ClientError, Env, Persistence, ViewSettings};
use todomu_model::DeviceId;
use todomu_reminders::ReminderSettings;
use todomu_store::Record;
use zeroize::Zeroizing;

impl<E: Env> Client<E> {
    /// Opens a browser guest from the records the app stored for one share
    /// link (empty the first time). `store_secret` is 32 random bytes the
    /// app made for this link and keeps beside the records. `share_url`
    /// (the whole URL, `#` fragment included) is needed the first time;
    /// later the stored link is used, and a `share_url` given must have
    /// the same link id. Changes are queued: collect them with
    /// [`Client::take_writes`], as with [`Client::open_records`].
    pub fn open_guest_records(
        env: E,
        store_secret: &[u8],
        share_url: Option<&str>,
        time_zone: &str,
        records: Vec<StoredRecord>,
    ) -> Result<Self, ClientError> {
        let secret: Zeroizing<[u8; 32]> = Zeroizing::new(
            store_secret
                .try_into()
                .map_err(|_| ClientError::invalid("the store secret must be 32 bytes"))?,
        );
        let tz = parse_time_zone(time_zone)?;
        let mut b = [0u8; 16];
        getrandom::getrandom(&mut b).map_err(|e| ClientError::Internal {
            reason: e.to_string(),
        })?;
        let records = records
            .into_iter()
            .map(|r| Record {
                name: r.name,
                value: r.value,
            })
            .collect::<Vec<_>>();
        let loaded = todomu_store::load_guest(
            &secret,
            env,
            DeviceId::from_random_bytes(b),
            share_url,
            records,
        )?;
        let login = crate::session::stored(&loaded.app);
        let mut ws = loaded.workspace;
        crate::attachments::restore(&mut ws, &loaded.app);
        let mut c = Self {
            ws,
            tz,
            settings: ViewSettings::default(),
            reminder_settings: ReminderSettings::default(),
            layout: crate::sidebar::Layout::default(),
            reported: crate::invitations::Reported::default(),
            engine: None,
            push: None,
            web_push: Vec::new(),
            login,
            link_refused: false,
            uploads: Default::default(),
            tick_undos: Default::default(),
            comments_before: None,
            search: Default::default(),
            move_state: crate::moving::MoveState::default(),
            help_seen: Default::default(),
            persist: Persistence::Records {
                persister: loaded.persister,
                queued: Vec::new(),
            },
        };
        c.save()?;
        Ok(c)
    }

    /// Whether this guest's share link no longer works: revoked, its maker
    /// gone from the list, or the relay refusing it in the last sync
    /// round. What it stored can then never sync, and the app deletes it.
    /// Always false for a member.
    pub fn share_link_gone(&self) -> bool {
        self.ws.guest_link().is_some() && (self.link_refused || self.ws.guest_link_ended())
    }

    /// Notes, at the end of a sync round, whether the relay refused this
    /// guest's link.
    pub(crate) fn note_link_refused(&mut self, report: &crate::SyncReport) {
        let Some((_, list)) = self.ws.guest_link() else {
            return;
        };
        let list = list.to_string();
        self.link_refused = report.problem.as_ref().is_some_and(|p| {
            p.kind == crate::SyncProblemKind::Server && p.code.as_deref() == Some("NoAccess")
        }) || report.no_access.contains(&list)
            || report.left.contains(&list);
    }
}
