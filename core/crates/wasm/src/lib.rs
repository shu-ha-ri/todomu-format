//! wasm-bindgen bindings for the web app.
//!
//! Like `todomu-ffi`, this crate adds no behaviour: it exposes
//! `todomu-client` one to one. Records cross as plain JS objects
//! (camelCase fields, `null` for absent values). Their TypeScript
//! declarations are derived from the Rust records (`todomu-client`'s `ts`
//! feature). Errors are thrown as `Error`s whose `name` is the error kind
//! (`"UnknownTask"`, `"InvalidInput"`, …).
//!
//! `scripts/smoke-wasm.sh` builds the module and runs the Node smoke test.

#![warn(missing_docs)]

use serde::Serialize;
use todomu_client as client;
use todomu_client::{
    AttachmentItem, ClientError, DocumentDate, DocumentKind, Env, HttpCall, SearchKind,
    StoredRecord, SyncStep,
};
use wasm_bindgen::prelude::*;

mod editor;
mod import;
mod letter;
mod tags;
mod typed;
mod views;

// The records' TypeScript declarations come from the Rust definitions in
// `todomu-client` (its `ts` feature derives them). Only what has no Rust
// type is written here.
#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &'static str = r#"
/** The `name` of a thrown error. */
export type ClientErrorKind =
  | "InvalidInput" | "UnknownList" | "UnknownTask"
  | "NotAllowed" | "ReadOnly" | "NoKey" | "NoRoom" | "Internal" | "Storage"
  | "FileTooLarge" | "InboxFixed" | "NeedsNewerApps" | "UnknownDocument"
  | "TooManyFiles";

/** A written export (docs/adr/0050), its bytes as a `Uint8Array`. */
export interface ExportFileJs {
  name: string;
  mediaType: string;
  bytes: Uint8Array;
  leftOut: ExportLeftOut[];
}
"#;

/// The browser's clock and `crypto.getRandomValues`.
#[derive(Debug, Default)]
struct WebEnv;

impl Env for WebEnv {
    fn now_ms(&mut self) -> u64 {
        // Date.now() is a whole, non-negative number of milliseconds.
        js_sys::Date::now().max(0.0) as u64
    }

    fn fill_random(&mut self, buf: &mut [u8]) {
        getrandom::getrandom(buf).expect("crypto.getRandomValues unavailable");
    }
}

fn js_error(e: ClientError) -> JsValue {
    let err = js_sys::Error::new(&e.to_string());
    err.set_name(e.kind());
    err.into()
}

fn from_js<T: serde::de::DeserializeOwned>(value: JsValue, what: &str) -> Result<T, JsValue> {
    serde_wasm_bindgen::from_value(value).map_err(|e| {
        js_error(ClientError::InvalidInput {
            reason: format!("{what}: {e}"),
        })
    })
}

/// `null`/`undefined` → `None`.
fn from_js_opt<T: serde::de::DeserializeOwned>(
    value: JsValue,
    what: &str,
) -> Result<Option<T>, JsValue> {
    if value.is_null() || value.is_undefined() {
        Ok(None)
    } else {
        from_js(value, what).map(Some)
    }
}

fn to_js<T: Serialize>(value: &T) -> Result<JsValue, JsValue> {
    value
        .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .map_err(|e| {
            js_error(ClientError::Internal {
                reason: e.to_string(),
            })
        })
}

type R<T> = Result<T, JsValue>;

fn set(obj: &js_sys::Object, key: &str, value: &JsValue) {
    // Setting a plain property on a fresh object can't fail.
    let _ = js_sys::Reflect::set(obj, &JsValue::from_str(key), value);
}

/// Built by hand so the body is a `Uint8Array` that `fetch` takes as is.
fn http_call_js(c: &HttpCall) -> JsValue {
    let headers = js_sys::Array::new();
    for h in &c.headers {
        let o = js_sys::Object::new();
        set(&o, "name", &JsValue::from_str(&h.name));
        set(&o, "value", &JsValue::from_str(&h.value));
        headers.push(&o);
    }
    let o = js_sys::Object::new();
    set(&o, "method", &JsValue::from_str(&c.method));
    set(&o, "url", &JsValue::from_str(&c.url));
    set(&o, "headers", &headers);
    set(&o, "body", &js_sys::Uint8Array::from(c.body.as_slice()));
    let opt = |v: &Option<String>| v.as_deref().map_or(JsValue::NULL, JsValue::from_str);
    set(&o, "chunkBody", &opt(&c.chunk_body));
    set(&o, "keepBodyAs", &opt(&c.keep_body_as));
    o.into()
}

/// Built by hand so the thumbnail is a `Uint8Array`.
fn attachment_js(a: &AttachmentItem) -> R<JsValue> {
    let o = js_sys::Object::new();
    set(&o, "id", &JsValue::from_str(&a.id));
    set(&o, "name", &JsValue::from_str(&a.name));
    set(&o, "mediaType", &JsValue::from_str(&a.media_type));
    // Exact up to 2^53; files are at most 10 MiB.
    set(&o, "size", &JsValue::from_f64(a.size as f64));
    set(&o, "thumbnail", &opt_bytes(a.thumbnail.as_ref()));
    set(&o, "state", &to_js(&a.state)?);
    Ok(o.into())
}

fn sync_step_js(step: &SyncStep) -> R<JsValue> {
    let o = js_sys::Object::new();
    match step {
        SyncStep::Send { request } => {
            set(&o, "type", &JsValue::from_str("Send"));
            set(&o, "request", &http_call_js(request));
        }
        SyncStep::Done { report } => {
            set(&o, "type", &JsValue::from_str("Done"));
            set(&o, "report", &to_js(report)?);
        }
    }
    Ok(o.into())
}

/// The core's version, so an app can log which core it runs.
#[wasm_bindgen(js_name = coreVersion)]
pub fn core_version() -> String {
    client::core_version()
}

/// The icons a list can have, in the picker's order; the first is the
/// default.
#[wasm_bindgen(js_name = listIcons)]
pub fn list_icons() -> Vec<String> {
    client::list_icons()
}

/// The colors a list's circle can have (the color themes' names).
#[wasm_bindgen(js_name = listColors)]
pub fn list_colors() -> Vec<String> {
    client::list_colors()
}

/// A new 32-byte identity seed. Store it where the browser keeps secrets
/// (the store session decides where).
#[wasm_bindgen(js_name = newIdentitySeed)]
pub fn new_identity_seed() -> R<Vec<u8>> {
    client::new_identity_seed().map_err(js_error)
}

fn bytes(v: &[u8]) -> JsValue {
    js_sys::Uint8Array::from(v).into()
}

fn opt_bytes(v: Option<&Vec<u8>>) -> JsValue {
    v.map_or(JsValue::NULL, |v| bytes(v))
}

/// A new identity from a fresh recovery secret (ADR 0018).
#[wasm_bindgen(js_name = newIdentity, unchecked_return_type = "NewIdentity")]
pub fn new_identity() -> R<JsValue> {
    let id = client::new_identity().map_err(js_error)?;
    let o = js_sys::Object::new();
    set(&o, "identitySeed", &bytes(&id.identity_seed));
    set(&o, "recoverySecret", &bytes(&id.recovery_secret));
    Ok(o.into())
}

/// The identity's 24 recovery words. Secret.
#[wasm_bindgen(js_name = recoveryPhrase)]
pub fn recovery_phrase(identity_seed: &[u8], recovery_secret: Option<Vec<u8>>) -> R<Vec<String>> {
    client::recovery_phrase(identity_seed, recovery_secret).map_err(js_error)
}

/// The identity a recovery phrase brings back. Secret. `recoverySecret` is
/// `null` for an identity made before recovery phrases.
#[wasm_bindgen(js_name = restoreIdentity, unchecked_return_type = "RestoredIdentity")]
pub fn restore_identity(phrase: &str) -> R<JsValue> {
    let id = client::restore_identity(phrase).map_err(js_error)?;
    let o = js_sys::Object::new();
    set(&o, "identitySeed", &bytes(&id.identity_seed));
    set(
        &o,
        "recoverySecret",
        &opt_bytes(id.recovery_secret.as_ref()),
    );
    Ok(o.into())
}

/// A new device's pairing code (ADR 0017).
#[wasm_bindgen(js_name = pairingStart, unchecked_return_type = "PairingStart")]
pub fn pairing_start(link_base: &str) -> R<JsValue> {
    let s = client::pairing_start(link_base).map_err(js_error)?;
    let o = js_sys::Object::new();
    set(&o, "link", &JsValue::from_str(&s.link));
    set(&o, "request", &bytes(&s.request));
    Ok(o.into())
}

/// The request that asks whether the identity has arrived.
#[wasm_bindgen(js_name = pairingPoll, unchecked_return_type = "HttpCall")]
pub fn pairing_poll(server_origin: &str, request: &[u8]) -> R<JsValue> {
    Ok(http_call_js(
        &client::pairing_poll(server_origin, request).map_err(js_error)?,
    ))
}

/// The identity, or `null` while nothing has arrived.
#[wasm_bindgen(js_name = pairingResult, unchecked_return_type = "PairedIdentity | null")]
pub fn pairing_result(request: &[u8], status: u16, body: &[u8]) -> R<JsValue> {
    let Some(id) = client::pairing_result(request, status, body).map_err(js_error)? else {
        return Ok(JsValue::NULL);
    };
    let o = js_sys::Object::new();
    set(&o, "identitySeed", &bytes(&id.identity_seed));
    set(
        &o,
        "recoverySecret",
        &opt_bytes(id.recovery_secret.as_ref()),
    );
    set(&o, "server", &JsValue::from_str(&id.server));
    Ok(o.into())
}

fn help_request_js(s: &client::HelpRequestStart) -> JsValue {
    let o = js_sys::Object::new();
    set(&o, "link", &JsValue::from_str(&s.link));
    let words = js_sys::Array::new();
    for w in &s.words {
        words.push(&JsValue::from_str(w));
    }
    set(&o, "words", &words);
    set(&o, "request", &bytes(&s.request));
    o.into()
}

/// A new device's request for help from its owner's recovery helpers
/// (ADR 0053): send the link, show the words, keep the request.
#[wasm_bindgen(js_name = newHelpRequest, unchecked_return_type = "HelpRequestStart")]
pub fn new_help_request(link_base: &str) -> R<JsValue> {
    Ok(help_request_js(
        &client::new_help_request(link_base).map_err(js_error)?,
    ))
}

/// The link and words of a request kept from before.
#[wasm_bindgen(js_name = resumeHelpRequest, unchecked_return_type = "HelpRequestStart")]
pub fn resume_help_request(link_base: &str, request: &[u8]) -> R<JsValue> {
    Ok(help_request_js(
        &client::resume_help_request(link_base, request).map_err(js_error)?,
    ))
}

/// The request that asks which parts came. Needs no login.
#[wasm_bindgen(js_name = helpPoll, unchecked_return_type = "HttpCall")]
pub fn help_poll(server_origin: &str, request: &[u8]) -> R<JsValue> {
    Ok(http_call_js(
        &client::help_poll(server_origin, request).map_err(js_error)?,
    ))
}

/// What came so far, and the identity once enough did; `null` while the
/// server asks to wait.
#[wasm_bindgen(js_name = helpResult, unchecked_return_type = "HelpProgress | null")]
pub fn help_result(request: &[u8], status: u16, body: &[u8]) -> R<JsValue> {
    let Some(p) = client::help_result(request, status, body).map_err(js_error)? else {
        return Ok(JsValue::NULL);
    };
    let o = js_sys::Object::new();
    set(&o, "partsReceived", &JsValue::from(p.parts_received));
    set(&o, "needed", &p.needed.map_or(JsValue::NULL, JsValue::from));
    let recovered = match &p.recovered {
        Some(id) => {
            let r = js_sys::Object::new();
            set(&r, "identitySeed", &bytes(&id.identity_seed));
            set(
                &r,
                "recoverySecret",
                &opt_bytes(id.recovery_secret.as_ref()),
            );
            r.into()
        }
        None => JsValue::NULL,
    };
    set(&o, "recovered", &recovered);
    set(
        &o,
        "userId",
        &p.user_id
            .as_deref()
            .map_or(JsValue::NULL, JsValue::from_str),
    );
    set(&o, "conflict", &JsValue::from_bool(p.conflict));
    Ok(o.into())
}

/// The five words of a help link, to compare on a call before sending.
#[wasm_bindgen(js_name = parseHelpLink, unchecked_return_type = "HelpLinkInfo")]
pub fn parse_help_link(link: &str) -> R<JsValue> {
    to_js(&client::parse_help_link(link).map_err(js_error)?)
}

/// The request for the relay's VAPID public key (ADR 0024). Send it with
/// `fetch`, then read the answer with `webPushKeyResult`.
#[wasm_bindgen(js_name = webPushKeyRequest, unchecked_return_type = "HttpCall")]
pub fn web_push_key_request(server_origin: &str) -> R<JsValue> {
    Ok(http_call_js(
        &client::web_push_key_request(server_origin).map_err(js_error)?,
    ))
}

/// The relay's VAPID public key (65 bytes, the `applicationServerKey`),
/// or `null` when the relay has no web push. Throws on any other answer.
#[wasm_bindgen(js_name = webPushKeyResult, unchecked_return_type = "Uint8Array | null")]
pub fn web_push_key_result(status: u16, body: &[u8]) -> R<JsValue> {
    let key = client::web_push_key_result(status, body).map_err(js_error)?;
    Ok(opt_bytes(key.as_ref()))
}

/// A new device id. Generate it once per install and keep it.
#[wasm_bindgen(js_name = newDeviceId)]
pub fn new_device_id() -> R<String> {
    client::new_device_id().map_err(js_error)
}

/// The user id an identity seed belongs to (64 hex digits).
#[wasm_bindgen(js_name = userIdForSeed)]
pub fn user_id_for_seed(seed: &[u8]) -> R<String> {
    client::user_id_for_seed(seed).map_err(js_error)
}

/// Up to `count` dates of a series after `after`, to preview while editing.
#[wasm_bindgen(js_name = recurrenceDates)]
pub fn recurrence_dates(
    #[wasm_bindgen(unchecked_param_type = "Recurrence")] recurrence: JsValue,
    after: &str,
    count: u32,
) -> R<Vec<String>> {
    let rec: client::Recurrence = from_js(recurrence, "recurrence")?;
    client::recurrence_dates(&rec, after, count).map_err(js_error)
}

/// One device's view of its user's lists and tasks.
#[wasm_bindgen]
#[derive(Debug)]
pub struct Client {
    inner: client::Client<WebEnv>,
}

/// `{name, value}` objects from IndexedDB, as the core takes them.
fn stored_records(records: js_sys::Array) -> R<Vec<StoredRecord>> {
    let bad = || {
        js_error(ClientError::Storage {
            reason: "records must be {name: string, value: Uint8Array}".into(),
        })
    };
    let mut parsed = Vec::with_capacity(records.length() as usize);
    for r in records.iter() {
        let name = js_sys::Reflect::get(&r, &JsValue::from_str("name"))
            .ok()
            .and_then(|v| v.as_string())
            .ok_or_else(bad)?;
        let value = js_sys::Reflect::get(&r, &JsValue::from_str("value"))
            .ok()
            .and_then(|v| v.dyn_into::<js_sys::Uint8Array>().ok())
            .ok_or_else(bad)?
            .to_vec();
        parsed.push(StoredRecord { name, value });
    }
    Ok(parsed)
}

#[wasm_bindgen]
impl Client {
    /// Opens the core for a signed-in user on this device, keeping nothing
    /// (the web app uses `openRecords`). `timeZone` is the device's IANA
    /// zone (such as `Europe/Berlin`); update it with `setTimeZone` when it
    /// changes.
    #[wasm_bindgen(constructor)]
    pub fn new(device_id: &str, identity_seed: &[u8], time_zone: &str) -> R<Client> {
        client::Client::new(WebEnv, device_id, identity_seed, time_zone)
            .map(|inner| Client { inner })
            .map_err(js_error)
    }

    /// Opens a device from the records the app stored (empty for a new
    /// device). Collect changes with `takeWrites()` after each call and
    /// store them in one IndexedDB transaction.
    #[wasm_bindgen(js_name = openRecords)]
    pub fn open_records(
        identity_seed: &[u8],
        time_zone: &str,
        #[wasm_bindgen(unchecked_param_type = "StoredRecord[]")] records: js_sys::Array,
    ) -> R<Client> {
        client::Client::open_records(WebEnv, identity_seed, time_zone, stored_records(records)?)
            .map(|inner| Client { inner })
            .map_err(js_error)
    }

    /// Opens a list as a browser guest from its share URL (the whole URL,
    /// including the `#` fragment), keeping nothing. The web app uses
    /// `openGuestRecords`.
    pub fn guest(device_id: &str, share_url: &str, time_zone: &str) -> R<Client> {
        client::Client::new_guest(WebEnv, device_id, share_url, time_zone)
            .map(|inner| Client { inner })
            .map_err(js_error)
    }

    /// Opens a browser guest from the records stored for one share link
    /// (empty the first time), sealed with `storeSecret` (32 random bytes
    /// kept beside them). `shareUrl`, the whole URL with its `#` fragment,
    /// is needed the first time; later the stored link is used. Collect
    /// changes with `takeWrites()`, as with `openRecords`.
    #[wasm_bindgen(js_name = openGuestRecords)]
    pub fn open_guest_records(
        store_secret: &[u8],
        share_url: Option<String>,
        time_zone: &str,
        #[wasm_bindgen(unchecked_param_type = "StoredRecord[]")] records: js_sys::Array,
    ) -> R<Client> {
        client::Client::open_guest_records(
            WebEnv,
            store_secret,
            share_url.as_deref(),
            time_zone,
            stored_records(records)?,
        )
        .map(|inner| Client { inner })
        .map_err(js_error)
    }

    /// Pins my recovery key (docs/adr/0025), with the secret in hand: when
    /// the identity is made, restored or paired, and once for an older one.
    #[wasm_bindgen(js_name = setRecoverySecret)]
    pub fn set_recovery_secret(&mut self, recovery_secret: &[u8]) -> R<()> {
        self.inner
            .set_recovery_secret(recovery_secret)
            .map_err(js_error)
    }

    /// Whether my recovery key is pinned (docs/adr/0025): my devices then
    /// keep it pinned in my lists and at the relay.
    #[wasm_bindgen(getter, js_name = recoveryPinned)]
    pub fn recovery_pinned(&self) -> bool {
        self.inner.recovery_pinned()
    }

    /// Starts moving to a new identity to shut out a lost device; keep
    /// syncing until `moveStatus` is `Done`, then open `movedTo()`.
    #[wasm_bindgen(js_name = beginMove)]
    pub fn begin_move(&mut self, recovery_secret: &[u8]) -> R<()> {
        self.inner.begin_move(recovery_secret).map_err(js_error)
    }

    /// Drops a move that hasn't gone out. The new identity stays in the
    /// lists it was added to, unused.
    #[wasm_bindgen(js_name = cancelMove)]
    pub fn cancel_move(&mut self) -> R<()> {
        self.inner.cancel_move().map_err(js_error)
    }

    /// Where a move to a new identity stands (docs/adr/0025).
    #[wasm_bindgen(js_name = moveStatus, unchecked_return_type = "MoveStatus")]
    pub fn move_status(&self) -> R<JsValue> {
        to_js(&self.inner.move_status())
    }

    /// The identity I moved to, once the move is done. Secret.
    #[wasm_bindgen(js_name = movedTo, unchecked_return_type = "NewIdentity | undefined")]
    pub fn moved_to(&self) -> R<JsValue> {
        match self.inner.moved_to() {
            Some(n) => to_js(&n),
            None => Ok(JsValue::UNDEFINED),
        }
    }

    /// Whether this guest's share link no longer works (revoked, or
    /// refused in the last sync round): delete what is stored for it.
    /// Always false for a member.
    #[wasm_bindgen(getter, js_name = shareLinkGone)]
    pub fn share_link_gone(&self) -> bool {
        self.inner.share_link_gone()
    }

    /// The writes queued since the last call, at most one per record.
    #[wasm_bindgen(js_name = takeWrites, unchecked_return_type = "StoredWrite[]")]
    pub fn take_writes(&mut self) -> js_sys::Array {
        let out = js_sys::Array::new();
        for w in self.inner.take_writes() {
            let o = js_sys::Object::new();
            set(&o, "name", &JsValue::from_str(&w.name));
            let value = w.value.map_or(JsValue::NULL, |v| {
                js_sys::Uint8Array::from(v.as_slice()).into()
            });
            set(&o, "value", &value);
            out.push(&o);
        }
        out
    }

    /// This device's id.
    #[wasm_bindgen(getter, js_name = deviceId)]
    pub fn device_id(&self) -> String {
        self.inner.device_id()
    }

    /// My user id (64 hex digits); empty for a guest.
    #[wasm_bindgen(getter, js_name = userId)]
    pub fn user_id(&self) -> String {
        self.inner.user_id()
    }

    /// The device's IANA time zone, as last set.
    #[wasm_bindgen(getter, js_name = timeZone)]
    pub fn time_zone(&self) -> String {
        self.inner.time_zone()
    }

    /// Changes the device's IANA time zone (such as `Europe/Berlin`);
    /// throws `InvalidInput` for an unknown one.
    #[wasm_bindgen(js_name = setTimeZone)]
    pub fn set_time_zone(&mut self, time_zone: &str) -> R<()> {
        self.inner.set_time_zone(time_zone).map_err(js_error)
    }

    // lists

    /// My lists in their order, archived ones included. My Inbox comes
    /// first (docs/adr/0027).
    #[wasm_bindgen(unchecked_return_type = "ListItem[]")]
    pub fn lists(&self) -> R<JsValue> {
        to_js(&self.inner.lists())
    }

    /// Creates a list with me its owner; returns its id.
    #[wasm_bindgen(js_name = createList)]
    pub fn create_list(&mut self, name: &str) -> R<String> {
        self.inner.create_list(name).map_err(js_error)
    }

    /// My Inbox's list id (docs/adr/0027): where tasks made outside a
    /// list go. The same on all my devices.
    pub fn inbox(&mut self) -> R<String> {
        self.inner.inbox().map_err(js_error)
    }

    /// Renames a list. Not my Inbox (`InboxFixed`).
    #[wasm_bindgen(js_name = renameList)]
    pub fn rename_list(&mut self, list: &str, name: &str) -> R<()> {
        self.inner.rename_list(list, name).map_err(js_error)
    }

    /// Sets a list's icon and color for everyone in it (#52); `color`
    /// `null`: each person's own theme color. Pass both as the app shows
    /// them: only the one that changed is written, so someone else's change
    /// to the other stays.
    #[wasm_bindgen(js_name = setListAppearance)]
    pub fn set_list_appearance(&mut self, list: &str, icon: &str, color: Option<String>) -> R<()> {
        self.inner
            .set_list_appearance(list, icon, color)
            .map_err(js_error)
    }

    /// Archives or brings back a list. Not my Inbox (`InboxFixed`).
    #[wasm_bindgen(js_name = setListArchived)]
    pub fn set_list_archived(&mut self, list: &str, archived: bool) -> R<()> {
        self.inner
            .set_list_archived(list, archived)
            .map_err(js_error)
    }

    // groups

    /// My lists arranged for the sidebar, without archived ones. My Inbox
    /// is always the first list in no group (docs/adr/0027).
    #[wasm_bindgen(unchecked_return_type = "SidebarLists")]
    pub fn sidebar(&self) -> R<JsValue> {
        to_js(&self.inner.sidebar())
    }

    /// Adds an empty sidebar group after the others; returns its id.
    #[wasm_bindgen(js_name = createGroup)]
    pub fn create_group(&mut self, name: &str) -> R<String> {
        self.inner.create_group(name).map_err(js_error)
    }

    /// Gives a sidebar group a new name.
    #[wasm_bindgen(js_name = renameGroup)]
    pub fn rename_group(&mut self, group: &str, name: &str) -> R<()> {
        self.inner.rename_group(group, name).map_err(js_error)
    }

    /// Folds a sidebar group up, or opens it.
    #[wasm_bindgen(js_name = setGroupCollapsed)]
    pub fn set_group_collapsed(&mut self, group: &str, collapsed: bool) -> R<()> {
        self.inner
            .set_group_collapsed(group, collapsed)
            .map_err(js_error)
    }

    /// Removes a sidebar group. Its lists stay, ungrouped, after the
    /// others.
    #[wasm_bindgen(js_name = deleteGroup)]
    pub fn delete_group(&mut self, group: &str) -> R<()> {
        self.inner.delete_group(group).map_err(js_error)
    }

    /// Moves a group before the group `before`, or (`null`) to the end.
    #[wasm_bindgen(js_name = moveGroup)]
    pub fn move_group(&mut self, group: &str, before: Option<String>) -> R<()> {
        self.inner
            .move_group(group, before.as_deref())
            .map_err(js_error)
    }

    /// Moves a list into `group` (`null`: no group), before the list
    /// `before` there, or (`null`) to the end. My Inbox stays first
    /// (`InboxFixed`); before it means first after it.
    #[wasm_bindgen(js_name = moveList)]
    pub fn move_list(
        &mut self,
        list: &str,
        group: Option<String>,
        before: Option<String>,
    ) -> R<()> {
        self.inner
            .move_list(list, group.as_deref(), before.as_deref())
            .map_err(js_error)
    }

    /// Deletes a list. Not my Inbox (`InboxFixed`).
    #[wasm_bindgen(js_name = deleteList)]
    pub fn delete_list(&mut self, list: &str) -> R<()> {
        self.inner.delete_list(list).map_err(js_error)
    }

    // tasks

    /// Adds a task at the end of `list`; returns its id.
    #[wasm_bindgen(js_name = addTask)]
    pub fn add_task(&mut self, list: &str, title: &str) -> R<String> {
        self.inner.add_task(list, title).map_err(js_error)
    }

    /// Adds a sub-task at the end of `parent`'s sub-tasks; returns its id.
    #[wasm_bindgen(js_name = addSubtask)]
    pub fn add_subtask(&mut self, parent: &str, title: &str) -> R<String> {
        self.inner.add_subtask(parent, title).map_err(js_error)
    }

    /// Changes a task's title.
    #[wasm_bindgen(js_name = setTitle)]
    pub fn set_title(&mut self, task: &str, title: &str) -> R<()> {
        self.inner.set_title(task, title).map_err(js_error)
    }

    /// Replaces a task's notes; `null` clears them.
    #[wasm_bindgen(js_name = setNotes)]
    pub fn set_notes(&mut self, task: &str, notes: Option<String>) -> R<()> {
        self.inner.set_notes(task, notes).map_err(js_error)
    }

    /// Plans a task for a day (`2026-11-05`) or a time (`2026-11-05T15:00`,
    /// or pinned to a zone: `2026-11-05T15:00[Europe/Berlin]`); `null`
    /// clears the plan.
    #[wasm_bindgen(js_name = setPlannedFor)]
    pub fn set_planned_for(&mut self, task: &str, when: Option<String>) -> R<()> {
        self.inner
            .set_planned_for(task, when.as_deref())
            .map_err(js_error)
    }

    /// Sets a task's deadline, in the same forms as `setPlannedFor`; `null`
    /// clears it.
    #[wasm_bindgen(js_name = setDeadline)]
    pub fn set_deadline(&mut self, task: &str, when: Option<String>) -> R<()> {
        self.inner
            .set_deadline(task, when.as_deref())
            .map_err(js_error)
    }

    /// Flags or unflags a task (docs/adr/0039). Flagged tasks come first in
    /// Today: flagging clears the task's place there (docs/adr/0043).
    #[wasm_bindgen(js_name = setFlagged)]
    pub fn set_flagged(&mut self, task: &str, flagged: bool) -> R<()> {
        self.inner.set_flagged(task, flagged).map_err(js_error)
    }

    /// Makes a task repeat, or replaces how it repeats ("edit the series");
    /// `null` stops it repeating. The task moves to the series' first
    /// occurrence from today, keeping its time of day. Moving just one
    /// occurrence is `setPlannedFor`.
    #[wasm_bindgen(js_name = setRecurrence)]
    pub fn set_recurrence(
        &mut self,
        task: &str,
        #[wasm_bindgen(unchecked_param_type = "Recurrence | null")] recurrence: JsValue,
    ) -> R<()> {
        let rec = from_js_opt(recurrence, "recurrence")?;
        self.inner.set_recurrence(task, rec).map_err(js_error)
    }

    /// Assigns a task to a member or a share link's guests, or (`null`) to
    /// nobody.
    #[wasm_bindgen(js_name = setAssignee)]
    pub fn set_assignee(
        &mut self,
        task: &str,
        #[wasm_bindgen(unchecked_param_type = "Assignee | null")] assignee: JsValue,
    ) -> R<()> {
        let a = from_js_opt(assignee, "assignee")?;
        self.inner.set_assignee(task, a).map_err(js_error)
    }

    /// Replaces a task's reminders (at most 8, each at most 31 days
    /// before). Re-plan afterwards.
    #[wasm_bindgen(js_name = setReminders)]
    pub fn set_reminders(
        &mut self,
        task: &str,
        #[wasm_bindgen(unchecked_param_type = "Reminder[]")] reminders: JsValue,
    ) -> R<()> {
        let reminders: Vec<client::Reminder> =
            serde_wasm_bindgen::from_value(reminders).map_err(|e| {
                js_error(ClientError::InvalidInput {
                    reason: format!("reminders: {e}"),
                })
            })?;
        self.inner.set_reminders(task, reminders).map_err(js_error)
    }

    /// Moves a task to `index` among its siblings as the views show them
    /// (clamped to the end): the open tasks of `listTasks` for a task, all
    /// of the parent's sub-tasks for a sub-task.
    #[wasm_bindgen(js_name = moveTask)]
    pub fn move_task(&mut self, task: &str, index: u32) -> R<()> {
        self.inner.move_task(task, index).map_err(js_error)
    }

    /// Moves a task to `index` in Today (priority, then the rest) (#112).
    #[wasm_bindgen(js_name = moveTodayTask)]
    pub fn move_today_task(&mut self, task: &str, index: u32) -> R<()> {
        self.inner.move_today_task(task, index).map_err(js_error)
    }

    /// Ticks a task off. A recurring task moves on to its next occurrence.
    pub fn complete(&mut self, task: &str) -> R<()> {
        self.inner.complete(task).map_err(js_error)
    }

    /// Ticks a task off and returns a token for `undoComplete` (#103).
    #[wasm_bindgen(js_name = completeWithUndo)]
    pub fn complete_with_undo(&mut self, task: &str) -> R<String> {
        self.inner.complete_with_undo(task).map_err(js_error)
    }

    /// Puts a task ticked by `completeWithUndo` back as it was.
    #[wasm_bindgen(js_name = undoComplete)]
    pub fn undo_complete(&mut self, token: &str) -> R<()> {
        self.inner.undo_complete(token).map_err(js_error)
    }

    /// Lets a task go: a guilt-free "not doing this".
    #[wasm_bindgen(js_name = letGo)]
    pub fn let_go(&mut self, task: &str) -> R<()> {
        self.inner.let_go(task).map_err(js_error)
    }

    /// Opens a done or let-go task again.
    pub fn reopen(&mut self, task: &str) -> R<()> {
        self.inner.reopen(task).map_err(js_error)
    }

    /// Deletes a task and the sub-tasks shown under it. `deleteInfo` says
    /// what goes and whether to ask first.
    #[wasm_bindgen(js_name = deleteTask)]
    pub fn delete_task(&mut self, task: &str) -> R<()> {
        self.inner.delete_task(task).map_err(js_error)
    }

    /// Deletes a list's done and let-go tasks (#101); returns their ids
    /// for `restoreTasks`.
    #[wasm_bindgen(js_name = deleteDoneTasks)]
    pub fn delete_done_tasks(&mut self, list: &str) -> R<Vec<String>> {
        self.inner.delete_done_tasks(list).map_err(js_error)
    }

    /// Undoes a delete: brings these tasks of `list` back.
    #[wasm_bindgen(js_name = restoreTasks)]
    pub fn restore_tasks(&mut self, list: &str, tasks: Vec<String>) -> R<()> {
        self.inner.restore_tasks(list, tasks).map_err(js_error)
    }

    /// Makes `task` the last sub-task of `parent`. Its own sub-tasks follow
    /// it.
    #[wasm_bindgen(js_name = makeSubtaskOf)]
    pub fn make_subtask_of(&mut self, task: &str, parent: &str) -> R<()> {
        self.inner.make_subtask_of(task, parent).map_err(js_error)
    }

    /// Makes the sub-task `task` a task, right after its parent.
    #[wasm_bindgen(js_name = promoteToTask)]
    pub fn promote_to_task(&mut self, task: &str) -> R<()> {
        self.inner.promote_to_task(task).map_err(js_error)
    }

    /// A new open copy right after the task (#92); returns its id.
    #[wasm_bindgen(js_name = duplicateTask)]
    pub fn duplicate_task(&mut self, task: &str) -> R<String> {
        self.inner.duplicate_task(task).map_err(js_error)
    }

    /// Moves the task to the end of `list` (#91, #92); returns its id
    /// there, which is new when the list is another one.
    #[wasm_bindgen(js_name = moveTaskToList)]
    pub fn move_task_to_list(&mut self, task: &str, list: &str) -> R<String> {
        self.inner.move_task_to_list(task, list).map_err(js_error)
    }

    /// A link that opens the task for the people in its list.
    #[wasm_bindgen(js_name = taskLink)]
    pub fn task_link(&self, task: &str) -> R<String> {
        self.inner.task_link(task).map_err(js_error)
    }

    /// What a task link names, and whether I can see that task.
    #[wasm_bindgen(js_name = openTaskLink, unchecked_return_type = "TaskLinkTarget | null")]
    pub fn open_task_link(&self, text: &str) -> R<JsValue> {
        to_js(&self.inner.open_task_link(text))
    }

    /// The tasks `task` can become a sub-task of: the open top-level tasks
    /// of its list, in list order, without itself and its parent. Every
    /// word of `query` must be in the title; an empty query gives all.
    #[wasm_bindgen(js_name = parentChoices, unchecked_return_type = "ParentChoice[]")]
    pub fn parent_choices(&self, task: &str, query: &str) -> R<JsValue> {
        to_js(&self.inner.parent_choices(task, query).map_err(js_error)?)
    }

    /// What deleting `task` takes along, and whether to ask first: when
    /// sub-tasks go too, or `task` is a sub-task with more than a title.
    #[wasm_bindgen(js_name = deleteInfo, unchecked_return_type = "DeleteInfo")]
    pub fn delete_info(&self, task: &str) -> R<JsValue> {
        to_js(&self.inner.delete_info(task).map_err(js_error)?)
    }

    // views

    /// One task, by its id.
    #[wasm_bindgen(unchecked_return_type = "TaskItem")]
    pub fn task(&self, task: &str) -> R<JsValue> {
        to_js(&self.inner.task(task).map_err(js_error)?)
    }

    /// One list: open top-level tasks in order, each with its sub-tasks.
    #[wasm_bindgen(js_name = listTasks, unchecked_return_type = "TaskItem[]")]
    pub fn list_tasks(&self, list: &str) -> R<JsValue> {
        to_js(&self.inner.list_tasks(list).map_err(js_error)?)
    }

    /// A list's done and let-go tasks, most recently closed first (#101).
    #[wasm_bindgen(js_name = listDoneTasks, unchecked_return_type = "TaskItem[]")]
    pub fn list_done_tasks(&self, list: &str) -> R<JsValue> {
        to_js(&self.inner.list_done_tasks(list).map_err(js_error)?)
    }

    /// Tasks matching a search, across all lists, best first.
    #[wasm_bindgen(js_name = searchTasks, unchecked_return_type = "TaskItem[]")]
    pub fn search_tasks(&mut self, query: &str) -> R<JsValue> {
        to_js(&self.inner.search_tasks(query))
    }

    /// Everything matching a search, best first (docs/adr/0049): tasks,
    /// documents, lists and vaults. `kinds` empty: every kind; `limit` 0:
    /// no cap.
    #[wasm_bindgen(unchecked_return_type = "SearchHit[]")]
    pub fn search(
        &mut self,
        query: &str,
        #[wasm_bindgen(unchecked_param_type = "SearchKind[]")] kinds: JsValue,
        limit: u32,
    ) -> R<JsValue> {
        let kinds: Vec<SearchKind> = from_js(kinds, "search kinds")?;
        to_js(&self.inner.search(query, &kinds, limit))
    }

    /// Today (docs/adr/0044): the flagged tasks under "Priority", then
    /// every other task for today, in my order (docs/adr/0043).
    #[wasm_bindgen(unchecked_return_type = "Today")]
    pub fn today(&mut self) -> R<JsValue> {
        to_js(&self.inner.today())
    }

    /// Writes `lists` (empty: every list) as Todomu's own file or .ics
    /// (docs/adr/0050): `{ name, mediaType, bytes: Uint8Array, leftOut }`,
    /// for the app to download.
    #[wasm_bindgen(js_name = exportLists, unchecked_return_type = "ExportFileJs")]
    pub fn export_lists(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "string[]")] lists: JsValue,
        #[wasm_bindgen(unchecked_param_type = "ExportFormat")] format: JsValue,
    ) -> R<JsValue> {
        let lists: Vec<String> = from_js(lists, "list ids")?;
        let format: client::ExportFormat = from_js(format, "export format")?;
        let f = self.inner.export(&lists, format).map_err(js_error)?;
        let o = js_sys::Object::new();
        set(&o, "name", &JsValue::from_str(&f.name));
        set(&o, "mediaType", &JsValue::from_str(&f.media_type));
        set(&o, "bytes", &js_sys::Uint8Array::from(f.bytes.as_slice()));
        set(&o, "leftOut", &to_js(&f.left_out)?);
        Ok(o.into())
    }

    /// The number for the app icon badge: everything on Today.
    #[wasm_bindgen(js_name = badgeCount)]
    pub fn badge_count(&mut self) -> u32 {
        self.inner.badge_count()
    }

    /// Open tasks planned from `from` to `to` inclusive (`YYYY-MM-DD`),
    /// with each future occurrence of recurring tasks.
    #[wasm_bindgen(unchecked_return_type = "UpcomingEntry[]")]
    pub fn upcoming(&mut self, from: &str, to: &str) -> R<JsValue> {
        to_js(&self.inner.upcoming(from, to).map_err(js_error)?)
    }

    /// Tasks that have quietly faded, for the periodic review.
    #[wasm_bindgen(unchecked_return_type = "TaskItem[]")]
    pub fn someday(&mut self) -> R<JsValue> {
        to_js(&self.inner.someday())
    }

    // sharing

    /// The invitation link for `list` under `baseUrl`: give it to someone
    /// you added, so their device follows the list. Not for my Inbox
    /// (`InboxFixed`).
    #[wasm_bindgen(js_name = invitationLink)]
    pub fn invitation_link(&self, list: &str, base_url: &str) -> R<String> {
        self.inner.invitation_link(list, base_url).map_err(js_error)
    }

    /// Follows the list in an invitation link; returns its id. Its tasks
    /// arrive with the next sync, once an owner has added me.
    pub fn join(&mut self, invitation: &str) -> R<String> {
        self.inner.join(invitation).map_err(js_error)
    }

    /// The list an invitation link names, if this device already follows
    /// it (#87).
    #[wasm_bindgen(js_name = invitationList, unchecked_return_type = "JoinedList | null")]
    pub fn invitation_list(&self, invitation: &str) -> R<JsValue> {
        to_js(&self.inner.invitation_list(invitation))
    }

    /// Adds the person behind a contact link (owners only); adding someone
    /// already in the list changes their role. They get an invitation in
    /// their app. Not to my Inbox (`InboxFixed`).
    #[wasm_bindgen(js_name = addMember)]
    pub fn add_member(
        &mut self,
        list: &str,
        contact: &str,
        #[wasm_bindgen(unchecked_param_type = "MemberRole")] role: JsValue,
    ) -> R<()> {
        let role = from_js(role, "role")?;
        self.inner.add_member(list, contact, role).map_err(js_error)
    }

    /// Changes a member's role (owners only): owner, editor or viewer. A
    /// list always keeps an owner. A viewer's changes from then on are
    /// refused; earlier ones stay. Not in my Inbox (`InboxFixed`).
    #[wasm_bindgen(js_name = setRole)]
    pub fn set_role(
        &mut self,
        list: &str,
        user_id: &str,
        #[wasm_bindgen(unchecked_param_type = "MemberRole")] role: JsValue,
    ) -> R<()> {
        let role = from_js(role, "role")?;
        self.inner.set_role(list, user_id, role).map_err(js_error)
    }

    /// Removes a member (owners only). Their share links stop working, and
    /// an owner device changes the list's key so they can't read on. Not in
    /// my Inbox (`InboxFixed`).
    #[wasm_bindgen(js_name = removeMember)]
    pub fn remove_member(&mut self, list: &str, user_id: &str) -> R<()> {
        self.inner.remove_member(list, user_id).map_err(js_error)
    }

    /// Leaves a list. An owner can leave only once another owner holds all
    /// of its keys (`NotAllowed` until then); a viewer can always leave.
    /// Not my Inbox (`InboxFixed`).
    pub fn leave(&mut self, list: &str) -> R<()> {
        self.inner.leave(list).map_err(js_error)
    }

    /// The members of a list: owners, then editors, then viewers.
    #[wasm_bindgen(unchecked_return_type = "MemberItem[]")]
    pub fn members(&self, list: &str) -> R<JsValue> {
        to_js(&self.inner.members(list).map_err(js_error)?)
    }

    /// Whether my devices all read hybrid (post-quantum) key wraps and my
    /// ML-KEM key is out (docs/adr/0030). Read only: the core switches on
    /// its own.
    #[wasm_bindgen(js_name = hybridReady)]
    pub fn hybrid_ready(&mut self) -> bool {
        self.inner.hybrid_ready()
    }

    /// Whether `list`'s current key went out in hybrid wraps only
    /// (docs/adr/0030).
    #[wasm_bindgen(js_name = listHybrid)]
    pub fn list_hybrid(&self, list: &str) -> R<bool> {
        self.inner.list_hybrid(list).map_err(js_error)
    }

    /// Creates a link for browser guests (owners only). Share the URL; it
    /// isn't stored and can't be shown again. Not for my Inbox
    /// (`InboxFixed`).
    #[wasm_bindgen(js_name = createShareLink, unchecked_return_type = "NewShareLink")]
    pub fn create_share_link(
        &mut self,
        list: &str,
        label: Option<String>,
        base_url: &str,
    ) -> R<JsValue> {
        to_js(
            &self
                .inner
                .create_share_link(list, label, base_url)
                .map_err(js_error)?,
        )
    }

    /// Stops a share link working (owners only). An owner device then
    /// changes the list's key.
    #[wasm_bindgen(js_name = revokeShareLink)]
    pub fn revoke_share_link(&mut self, list: &str, link: &str) -> R<()> {
        self.inner.revoke_share_link(list, link).map_err(js_error)
    }

    /// A list's share links, live ones first.
    #[wasm_bindgen(js_name = shareLinks, unchecked_return_type = "ShareLinkItem[]")]
    pub fn share_links(&self, list: &str) -> R<JsValue> {
        to_js(&self.inner.share_links(list).map_err(js_error)?)
    }

    // invitations and contact links

    /// The invitations waiting for my answer. Empty for a guest.
    #[wasm_bindgen(unchecked_return_type = "InvitationItem[]")]
    pub fn invitations(&self) -> R<JsValue> {
        to_js(&self.inner.invitations())
    }

    /// Accepts the invitation to `list`: this device follows the list, and
    /// its tasks arrive with the next sync.
    #[wasm_bindgen(js_name = acceptInvitation)]
    pub fn accept_invitation(&mut self, list: &str) -> R<()> {
        self.inner.accept_invitation(list).map_err(js_error)
    }

    /// Declines the invitation to `list`: I leave the list, and the
    /// invitation goes away on all my devices.
    #[wasm_bindgen(js_name = declineInvitation)]
    pub fn decline_invitation(&mut self, list: &str) -> R<()> {
        self.inner.decline_invitation(list).map_err(js_error)
    }

    /// My contact links, oldest first, stopped ones included.
    #[wasm_bindgen(js_name = contactLinks, unchecked_return_type = "ContactLinkItem[]")]
    pub fn contact_links(&self) -> R<JsValue> {
        to_js(&self.inner.contact_links())
    }

    /// Makes a contact link for one person. `name` is what I call it
    /// ("Mathilda"): required, and kept on my devices only. `baseUrl` is
    /// the app's link domain.
    #[wasm_bindgen(js_name = newContactLink, unchecked_return_type = "NewContactLink")]
    pub fn new_contact_link(&mut self, name: &str, base_url: &str) -> R<JsValue> {
        to_js(
            &self
                .inner
                .new_contact_link(name, base_url)
                .map_err(js_error)?,
        )
    }

    /// The URL of a contact link of mine that isn't stopped, to show it
    /// again. It holds the link's secret: don't log it.
    #[wasm_bindgen(js_name = contactLinkUrl)]
    pub fn contact_link_url(&self, link: &str, base_url: &str) -> R<String> {
        self.inner
            .contact_link_url(link, base_url)
            .map_err(js_error)
    }

    /// Stops a contact link, on all my devices and for good. Invitations
    /// through it are no longer shown; lists I joined are untouched.
    #[wasm_bindgen(js_name = stopContactLink)]
    pub fn stop_contact_link(&mut self, link: &str) -> R<()> {
        self.inner.stop_contact_link(link).map_err(js_error)
    }

    /// People I know and haven't forgotten, by name: everyone on a list I'm
    /// on, and everyone my devices remember from one. For "Previously
    /// connected to". Empty for a guest.
    #[wasm_bindgen(js_name = knownPeople, unchecked_return_type = "PersonItem[]")]
    pub fn known_people(&self) -> R<JsValue> {
        to_js(&self.inner.known_people())
    }

    /// Adds someone I know to `list` (owners only), without their contact
    /// link. They get an invitation in their app. Someone already in the
    /// list is left as they are. Not to my Inbox (`InboxFixed`).
    #[wasm_bindgen(js_name = addKnownPerson)]
    pub fn add_known_person(
        &mut self,
        list: &str,
        user_id: &str,
        #[wasm_bindgen(unchecked_param_type = "MemberRole")] role: JsValue,
    ) -> R<()> {
        let role = from_js(role, "role")?;
        self.inner
            .add_known_person(list, user_id, role)
            .map_err(js_error)
    }

    /// Forgets someone I know, on all my devices: they're no longer listed,
    /// and their invitations need one of my contact links again. Lists we
    /// share are untouched.
    #[wasm_bindgen(js_name = forgetPerson)]
    pub fn forget_person(&mut self, user_id: &str) -> R<()> {
        self.inner.forget_person(user_id).map_err(js_error)
    }

    // my profile and my devices

    /// My profile (#5), as my devices share it; `null` until it is set.
    #[wasm_bindgen(unchecked_return_type = "ProfileItem | null")]
    pub fn profile(&self) -> R<JsValue> {
        to_js(&self.inner.profile())
    }

    /// Sets my profile; the people I share lists with see it once my
    /// devices sync. `avatar` and `color` are the apps' ids.
    #[wasm_bindgen(js_name = setProfile)]
    pub fn set_profile(&mut self, name: &str, avatar: Option<String>, color: &str) -> R<()> {
        self.inner
            .set_profile(name, avatar, color)
            .map_err(js_error)
    }

    /// Sends my identity to the new device showing `link`, in the next sync
    /// round. Ask first.
    #[wasm_bindgen(js_name = addDevice)]
    pub fn add_device(&mut self, link: &str, recovery_secret: Option<Vec<u8>>) -> R<()> {
        self.inner
            .add_device(link, recovery_secret)
            .map_err(js_error)
    }

    // recovery helpers (ADR 0053)

    /// My recovery helpers and where each stands.
    #[wasm_bindgen(js_name = helpers, unchecked_return_type = "RecoveryHelpers")]
    pub fn helpers(&self) -> R<JsValue> {
        to_js(&self.inner.helpers())
    }

    /// Makes `people` (2 to 5 user ids of people I know) my recovery
    /// helpers, splitting my recovery secret afresh.
    #[wasm_bindgen(js_name = setHelpers)]
    pub fn set_helpers(&mut self, recovery_secret: &[u8], people: Vec<String>) -> R<()> {
        self.inner
            .set_helpers(recovery_secret, people)
            .map_err(js_error)
    }

    /// The people whose part I keep.
    #[wasm_bindgen(js_name = peopleIHelp, unchecked_return_type = "HelpedPerson[]")]
    pub fn people_i_help(&self) -> R<JsValue> {
        to_js(&self.inner.people_i_help())
    }

    /// Sends my part of `owner`'s recovery secret to the new device
    /// showing `link`, in the next sync round. Only after the words
    /// matched on a call.
    #[wasm_bindgen(js_name = sendHelp)]
    pub fn send_help(&mut self, link: &str, owner: &str) -> R<()> {
        self.inner.send_help(link, owner).map_err(js_error)
    }

    /// When my helpers sent their parts, since this device last marked
    /// them seen.
    #[wasm_bindgen(js_name = helpNotices, unchecked_return_type = "HelpNotice[]")]
    pub fn help_notices(&self) -> R<JsValue> {
        to_js(&self.inner.help_notices())
    }

    /// Counts every help notice there is as seen, on this device.
    #[wasm_bindgen(js_name = markHelpNoticesSeen)]
    pub fn mark_help_notices_seen(&mut self) -> R<()> {
        self.inner.mark_help_notices_seen().map_err(js_error)
    }

    // reminders

    /// The notifications for the next `horizonHours`. Browsers can't
    /// schedule notifications ahead, so the web app shows them only while
    /// it's open.
    #[wasm_bindgen(js_name = reminderPlan, unchecked_return_type = "ReminderPlan")]
    pub fn reminder_plan(&mut self, horizon_hours: u32, max_count: u32) -> R<JsValue> {
        to_js(&self.inner.reminder_plan(horizon_hours, max_count))
    }

    /// This browser's own all-day time, set on every start (docs/adr/0031).
    #[wasm_bindgen(js_name = setAllDayReminderTime)]
    pub fn set_all_day_reminder_time(&mut self, time: &str) -> R<()> {
        self.inner.set_all_day_reminder_time(time).map_err(js_error)
    }

    /// The person picked an all-day time: shared with all my devices.
    /// Collect the write with `takeWrites()`.
    #[wasm_bindgen(js_name = changeAllDayReminderTime)]
    pub fn change_all_day_reminder_time(&mut self, time: &str) -> R<()> {
        self.inner
            .change_all_day_reminder_time(time)
            .map_err(js_error)
    }

    /// When all-day tasks remind (`HH:MM`): the time my devices share, else
    /// this browser's own, else 09:00 (docs/adr/0031).
    #[wasm_bindgen(getter, js_name = allDayReminderTime)]
    pub fn all_day_reminder_time(&self) -> String {
        self.inner.all_day_reminder_time()
    }

    // reminders in a closed web app (ADR 0024)

    /// Replaces the relay's schedule for this browser's push subscription
    /// in the next sync round. Each payload is exactly 1,126 bytes, at most
    /// 64 entries; throws `InvalidInput` otherwise.
    #[wasm_bindgen(js_name = setWebPushSchedule)]
    pub fn set_web_push_schedule(
        &mut self,
        endpoint: &str,
        #[wasm_bindgen(unchecked_param_type = "WebPushEntry[]")] schedule: js_sys::Array,
    ) -> R<()> {
        let bad = |i: u32| {
            js_error(ClientError::InvalidInput {
                reason: format!(
                    "web push entry {i} must be {{minute: whole number, payload: Uint8Array}}"
                ),
            })
        };
        let mut entries = Vec::with_capacity(schedule.length() as usize);
        for (i, e) in (0..).zip(schedule.iter()) {
            let minute = js_sys::Reflect::get(&e, &JsValue::from_str("minute"))
                .ok()
                .and_then(|v| v.as_f64())
                .filter(|m| m.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(m))
                .ok_or_else(|| bad(i))?;
            let payload = js_sys::Reflect::get(&e, &JsValue::from_str("payload"))
                .ok()
                .and_then(|v| v.dyn_into::<js_sys::Uint8Array>().ok())
                .ok_or_else(|| bad(i))?
                .to_vec();
            entries.push(client::WebPushEntry {
                // Checked above: a whole number that fits.
                minute: minute as u32,
                payload,
            });
        }
        self.inner
            .set_web_push_schedule(endpoint, entries)
            .map_err(js_error)
    }

    /// Deletes this browser's push subscription and its schedule on the
    /// relay in the next sync round.
    #[wasm_bindgen(js_name = clearWebPush)]
    pub fn clear_web_push(&mut self, endpoint: &str) -> R<()> {
        self.inner.clear_web_push(endpoint).map_err(js_error)
    }

    /// Whether a web push change still waits for a sync round (to delete
    /// on the old server before changing servers).
    #[wasm_bindgen(getter, js_name = webPushPending)]
    pub fn web_push_pending(&self) -> bool {
        self.inner.web_push_pending()
    }

    // sync: the app sends each request with fetch()

    /// Starts a sync round with the relay at `serverOrigin` (such as
    /// `https://sync.example.org`), abandoning one under way. Send each
    /// `Send` step's request and pass the answer to `syncResponse` until a
    /// `Done` step.
    #[wasm_bindgen(js_name = syncStart, unchecked_return_type = "SyncStep")]
    pub fn sync_start(&mut self, server_origin: &str) -> R<JsValue> {
        sync_step_js(&self.inner.sync_start(server_origin).map_err(js_error)?)
    }

    /// The answer to the last request (its HTTP status and body); returns
    /// the round's next step.
    #[wasm_bindgen(js_name = syncResponse, unchecked_return_type = "SyncStep")]
    pub fn sync_response(&mut self, status: u16, body: &[u8]) -> R<JsValue> {
        sync_step_js(&self.inner.sync_response(status, body))
    }

    /// The last request got no answer (offline, timeout). Ends the round.
    #[wasm_bindgen(js_name = syncNetworkError, unchecked_return_type = "SyncStep")]
    pub fn sync_network_error(&mut self) -> R<JsValue> {
        sync_step_js(&self.inner.sync_network_error())
    }

    /// A long-poll request the server answers when any of this device's
    /// lists changes (or after about 25 seconds); `null` until a sync round
    /// has logged in.
    #[wasm_bindgen(js_name = watchRequest, unchecked_return_type = "HttpCall | null")]
    pub fn watch_request(&mut self) -> JsValue {
        self.inner
            .watch_request()
            .map_or(JsValue::NULL, |c| http_call_js(&c))
    }

    /// Reads the answer to a watch.
    #[wasm_bindgen(js_name = watchResult, unchecked_return_type = "WatchResult")]
    pub fn watch_result(&self, body: &[u8]) -> R<JsValue> {
        to_js(&self.inner.watch_result(body))
    }

    // comments (docs/adr/0040)

    /// The task's comments, oldest first.
    #[wasm_bindgen(unchecked_return_type = "CommentItem[]")]
    pub fn comments(&self, task: &str) -> R<JsValue> {
        to_js(&self.inner.comments(task).map_err(js_error)?)
    }

    /// Writes a comment as me. Its id.
    #[wasm_bindgen(js_name = addComment)]
    pub fn add_comment(&mut self, task: &str, text: &str) -> R<String> {
        self.inner.add_comment(task, text).map_err(js_error)
    }

    /// Changes the text of a comment of mine.
    #[wasm_bindgen(js_name = editComment)]
    pub fn edit_comment(&mut self, task: &str, comment: &str, text: &str) -> R<()> {
        self.inner
            .edit_comment(task, comment, text)
            .map_err(js_error)
    }

    /// Deletes a comment, for everyone and for good: mine, or anyone's in a
    /// list I own.
    #[wasm_bindgen(js_name = deleteComment)]
    pub fn delete_comment(&mut self, task: &str, comment: &str) -> R<()> {
        self.inner.delete_comment(task, comment).map_err(js_error)
    }

    // attachments (docs/adr/0026): the worker keeps the chunks in IndexedDB

    /// Starts attaching a file of `size` bytes; refuses one over the limit
    /// (`FileTooLarge`) before anything is read. Returns the upload's id.
    #[wasm_bindgen(js_name = beginAttachment)]
    pub fn begin_attachment(
        &mut self,
        task: &str,
        name: &str,
        media_type: &str,
        size: f64,
        thumbnail: Option<Vec<u8>>,
    ) -> R<String> {
        if !(size >= 0.0 && size.fract() == 0.0) {
            return Err(js_error(ClientError::InvalidInput {
                reason: "a file size is a whole number of bytes".into(),
            }));
        }
        self.inner
            .begin_attachment(task, name, media_type, size as u64, thumbnail)
            .map_err(js_error)
    }

    /// The next plaintext piece (1 MiB except the last). Store the chunk
    /// under its hash; `null` for an inline file.
    #[wasm_bindgen(js_name = sealAttachmentChunk, unchecked_return_type = "SealedChunk | null")]
    pub fn seal_attachment_chunk(&mut self, upload: &str, plaintext: Vec<u8>) -> R<JsValue> {
        Ok(
            match self
                .inner
                .seal_attachment_chunk(upload, plaintext)
                .map_err(js_error)?
            {
                None => JsValue::NULL,
                Some(c) => {
                    let o = js_sys::Object::new();
                    set(&o, "hash", &JsValue::from_str(&c.hash));
                    set(&o, "bytes", &bytes(&c.bytes));
                    o.into()
                }
            },
        )
    }

    /// Adds the attachment to its task once every piece was sealed; its
    /// chunks go to the relay with the next sync rounds. Returns the
    /// attachment's id. If it fails, the upload is still there to cancel.
    #[wasm_bindgen(js_name = finishAttachment)]
    pub fn finish_attachment(&mut self, upload: &str) -> R<String> {
        self.inner.finish_attachment(upload).map_err(js_error)
    }

    /// The hashes of the chunks to delete.
    #[wasm_bindgen(js_name = cancelAttachment)]
    pub fn cancel_attachment(&mut self, upload: &str) -> Vec<String> {
        self.inner.cancel_attachment(upload)
    }

    // the Vault (docs/adr/0047)

    /// My vaults, in the order they were made. Empty until I make one ("My
    /// vault" on first use) or join one.
    #[wasm_bindgen(unchecked_return_type = "VaultItem[]")]
    pub fn vaults(&self) -> R<JsValue> {
        to_js(&self.inner.vaults())
    }

    /// Makes a vault with me its owner; returns its id. Every device of
    /// mine has to run an app that reads the newer op encoding first
    /// (`NeedsNewerApps`).
    #[wasm_bindgen(js_name = createVault)]
    pub fn create_vault(&mut self, name: &str) -> R<String> {
        self.inner.create_vault(name).map_err(js_error)
    }

    /// The documents of `vault`, or (`null`) of every vault: the next date
    /// first, then those without one, by title.
    #[wasm_bindgen(unchecked_return_type = "DocumentItem[]")]
    pub fn documents(&mut self, vault: Option<String>) -> R<JsValue> {
        to_js(&self.inner.documents(vault).map_err(js_error)?)
    }

    /// One document, by its id.
    #[wasm_bindgen(unchecked_return_type = "DocumentItem")]
    pub fn document(&mut self, document: &str) -> R<JsValue> {
        to_js(&self.inner.document(document).map_err(js_error)?)
    }

    /// Documents matching `query`, best first: `search` limited to
    /// documents (docs/adr/0049). Empty for an empty query.
    #[wasm_bindgen(js_name = searchDocuments, unchecked_return_type = "DocumentItem[]")]
    pub fn search_documents(&mut self, query: &str) -> R<JsValue> {
        to_js(&self.inner.search_documents(query))
    }

    /// Adds a document to `vault`, with no files yet. Returns its id.
    #[wasm_bindgen(js_name = addDocument)]
    pub fn add_document(
        &mut self,
        vault: &str,
        title: &str,
        #[wasm_bindgen(unchecked_param_type = "DocumentKind")] kind: JsValue,
    ) -> R<String> {
        let kind: DocumentKind = from_js(kind, "document kind")?;
        self.inner
            .add_document(vault, title, kind)
            .map_err(js_error)
    }

    /// Changes a document's title.
    #[wasm_bindgen(js_name = setDocumentTitle)]
    pub fn set_document_title(&mut self, document: &str, title: &str) -> R<()> {
        self.inner
            .set_document_title(document, title)
            .map_err(js_error)
    }

    /// Changes what kind of document it is.
    #[wasm_bindgen(js_name = setDocumentKind)]
    pub fn set_document_kind(
        &mut self,
        document: &str,
        #[wasm_bindgen(unchecked_param_type = "DocumentKind")] kind: JsValue,
    ) -> R<()> {
        let kind: DocumentKind = from_js(kind, "document kind")?;
        self.inner
            .set_document_kind(document, kind)
            .map_err(js_error)
    }

    /// Replaces a document's notes; `null` clears them.
    #[wasm_bindgen(js_name = setDocumentNotes)]
    pub fn set_document_notes(&mut self, document: &str, notes: Option<String>) -> R<()> {
        self.inner
            .set_document_notes(document, notes)
            .map_err(js_error)
    }

    /// Sets one of a document's dates (`2026-01-31`), or clears it with
    /// `null`. Dates never remind anyone: a task made from one does
    /// (`taskFromDate`).
    #[wasm_bindgen(js_name = setDocumentDate)]
    pub fn set_document_date(
        &mut self,
        document: &str,
        #[wasm_bindgen(unchecked_param_type = "DocumentDate")] which: JsValue,
        date: Option<String>,
    ) -> R<()> {
        let which: DocumentDate = from_js(which, "document date")?;
        self.inner
            .set_document_date(document, which, date)
            .map_err(js_error)
    }

    /// Gives a document exactly the tags `tags`. Returns them as named.
    #[wasm_bindgen(js_name = setDocumentTags)]
    pub fn set_document_tags(&mut self, document: &str, tags: Vec<String>) -> R<Vec<String>> {
        self.inner
            .set_document_tags(document, tags)
            .map_err(js_error)
    }

    /// Links a document to a task (in any list I can see), or unlinks it.
    #[wasm_bindgen(js_name = linkDocument)]
    pub fn link_document(&mut self, document: &str, task: &str, linked: bool) -> R<()> {
        self.inner
            .link_document(document, task, linked)
            .map_err(js_error)
    }

    /// Moves a document to `index` among its vault's.
    #[wasm_bindgen(js_name = moveDocument)]
    pub fn move_document(&mut self, document: &str, index: u32) -> R<()> {
        self.inner.move_document(document, index).map_err(js_error)
    }

    /// Deletes a document, its files with it, until `restoreDocument`
    /// undoes it.
    #[wasm_bindgen(js_name = deleteDocument)]
    pub fn delete_document(&mut self, document: &str) -> R<()> {
        self.inner.delete_document(document).map_err(js_error)
    }

    /// Undoes `deleteDocument`: brings the document back into `vault`.
    #[wasm_bindgen(js_name = restoreDocument)]
    pub fn restore_document(&mut self, vault: &str, document: &str) -> R<()> {
        self.inner
            .restore_document(vault, document)
            .map_err(js_error)
    }

    /// The tasks a document links that this device can see, in the order it
    /// links them.
    #[wasm_bindgen(js_name = documentTasks, unchecked_return_type = "TaskItem[]")]
    pub fn document_tasks(&self, document: &str) -> R<JsValue> {
        to_js(&self.inner.document_tasks(document).map_err(js_error)?)
    }

    /// The documents that link `task`, for the task screen.
    #[wasm_bindgen(js_name = taskDocuments, unchecked_return_type = "DocumentItem[]")]
    pub fn task_documents(&mut self, task: &str) -> R<JsValue> {
        to_js(&self.inner.task_documents(task).map_err(js_error)?)
    }

    /// Makes a task for a document (docs/adr/0048): in `list` (my Quick
    /// List with `null`), titled `title`, due on `deadline` (`2026-03-12`),
    /// linked to the document. Returns its id.
    #[wasm_bindgen(js_name = addDocumentTask)]
    pub fn add_document_task(
        &mut self,
        document: &str,
        list: Option<String>,
        title: &str,
        deadline: &str,
    ) -> R<String> {
        self.inner
            .add_document_task(document, list, title, deadline)
            .map_err(js_error)
    }

    /// Keeps the text read from file `file` of a document, for search
    /// (docs/adr/0048); `null` clears it. Text past 32 KiB is cut at a
    /// word.
    #[wasm_bindgen(js_name = setDocumentFileText)]
    pub fn set_document_file_text(
        &mut self,
        document: &str,
        file: &str,
        text: Option<String>,
    ) -> R<()> {
        self.inner
            .set_document_file_text(document, file, text)
            .map_err(js_error)
    }

    /// The text kept from file `file` of a document; `null` means it hasn't
    /// been read yet.
    #[wasm_bindgen(js_name = documentFileText)]
    pub fn document_file_text(&mut self, document: &str, file: &str) -> R<Option<String>> {
        self.inner
            .document_file_text(document, file)
            .map_err(js_error)
    }

    /// Makes a task from one of a document's dates: `title`, in `list` (my
    /// Quick List with `null`), with the date as its deadline, linked to
    /// the document. Returns the task's id.
    #[wasm_bindgen(js_name = taskFromDate)]
    pub fn task_from_date(
        &mut self,
        document: &str,
        #[wasm_bindgen(unchecked_param_type = "DocumentDate")] which: JsValue,
        list: Option<String>,
        title: &str,
    ) -> R<String> {
        let which: DocumentDate = from_js(which, "document date")?;
        self.inner
            .task_from_date(document, which, list, title)
            .map_err(js_error)
    }

    /// The task's (or document's) files, in the order added, with where
    /// each stands in this browser.
    #[wasm_bindgen(unchecked_return_type = "AttachmentItem[]")]
    pub fn attachments(&self, task: &str) -> R<JsValue> {
        let out = js_sys::Array::new();
        for a in self.inner.attachments(task) {
            out.push(&attachment_js(&a)?);
        }
        Ok(out.into())
    }

    /// Removes a file from its task, for everyone in the list. Its chunks
    /// come back from `takeChunkDeletions` on every device.
    #[wasm_bindgen(js_name = removeAttachment)]
    pub fn remove_attachment(&mut self, task: &str, attachment: &str) -> R<()> {
        self.inner
            .remove_attachment(task, attachment)
            .map_err(js_error)
    }

    /// Fetches a file with the next sync rounds, also with automatic
    /// downloads off or after its space was freed.
    #[wasm_bindgen(js_name = downloadAttachment)]
    pub fn download_attachment(&mut self, task: &str, attachment: &str) -> R<()> {
        self.inner
            .download_attachment(task, attachment)
            .map_err(js_error)
    }

    /// An inline file's bytes; `null` for a file in chunks.
    #[wasm_bindgen(js_name = inlineAttachment, unchecked_return_type = "Uint8Array | null")]
    pub fn inline_attachment(&self, task: &str, attachment: &str) -> R<JsValue> {
        let data = self
            .inner
            .inline_attachment(task, attachment)
            .map_err(js_error)?;
        Ok(opt_bytes(data.as_ref()))
    }

    /// The file's chunk hashes in order (empty for an inline file): read
    /// each stored chunk and open it with `openAttachmentChunk`.
    #[wasm_bindgen(js_name = attachmentChunks)]
    pub fn attachment_chunks(&self, task: &str, attachment: &str) -> R<Vec<String>> {
        self.inner
            .attachment_chunks(task, attachment)
            .map_err(js_error)
    }

    /// Checks chunk `index` of the file against its hash and decrypts it.
    #[wasm_bindgen(js_name = openAttachmentChunk)]
    pub fn open_attachment_chunk(
        &self,
        task: &str,
        attachment: &str,
        index: u32,
        ciphertext: Vec<u8>,
    ) -> R<Vec<u8>> {
        self.inner
            .open_attachment_chunk(task, attachment, index, ciphertext)
            .map_err(js_error)
    }

    /// "Download attachments automatically" in this browser (on unless set;
    /// the web app turns it off at its first launch). Kept with the
    /// device's records.
    #[wasm_bindgen(js_name = setAutoDownload)]
    pub fn set_auto_download(&mut self, on: bool) -> R<()> {
        self.inner.set_auto_download(on).map_err(js_error)
    }

    /// Whether this browser downloads attachments automatically.
    #[wasm_bindgen(js_name = autoDownload)]
    pub fn auto_download(&self) -> bool {
        self.inner.auto_download()
    }

    /// Bytes of chunks this browser keeps.
    #[wasm_bindgen(js_name = attachmentStorage)]
    pub fn attachment_storage(&self) -> f64 {
        self.inner.attachment_storage() as f64
    }

    /// Hashes of the chunks to delete.
    #[wasm_bindgen(js_name = freeAttachmentStorage)]
    pub fn free_attachment_storage(&mut self) -> Vec<String> {
        self.inner.free_attachment_storage()
    }

    /// Hashes of the chunks to delete; call after every sync round and edit.
    #[wasm_bindgen(js_name = takeChunkDeletions)]
    pub fn take_chunk_deletions(&mut self) -> Vec<String> {
        self.inner.take_chunk_deletions()
    }

    /// At launch: the keys of the `chunks` store. Returns stored names
    /// nothing needs, to delete.
    #[wasm_bindgen(js_name = reconcileChunks)]
    pub fn reconcile_chunks(&mut self, stored: Vec<String>) -> Vec<String> {
        self.inner.reconcile_chunks(stored)
    }

    /// Opening found these chunks missing or unreadable: fetched again.
    #[wasm_bindgen(js_name = chunksMissing)]
    pub fn chunks_missing(&mut self, task: &str, attachment: &str, hashes: Vec<String>) -> R<()> {
        self.inner
            .chunks_missing(task, attachment, hashes)
            .map_err(js_error)
    }

    /// Stops a download; the hashes of the chunks to delete.
    #[wasm_bindgen(js_name = cancelDownload)]
    pub fn cancel_download(&mut self, task: &str, attachment: &str) -> R<Vec<String>> {
        self.inner
            .cancel_download(task, attachment)
            .map_err(js_error)
    }
}
