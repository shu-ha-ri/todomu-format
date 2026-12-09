//! Text forms of ids, dates and times shared by every binding.
//!
//! - Ids: hyphenated lowercase UUIDs; user ids: 64 lowercase hex digits.
//! - A day: `2026-11-05`.
//! - A time of day: `09:00`.
//! - A local time, following the device: `2026-11-05T15:00` (seconds only
//!   when non-zero).
//! - A time pinned to a zone: `2026-11-05T15:00[Europe/Berlin]`. The same
//!   shape as an RFC 9557 / JS Temporal zoned time without the offset.
//! - A contact link, which someone gives one person so an owner can add
//!   them: `<base>/contact#<base64url(sign key ‖ agree key ‖ secret)>`
//!   (107 characters after the `#`; docs/adr/0022). The secret lets its
//!   holder invite me, so the link is for that person only.
//! - A contact link's id, which names one of my links: 32 lowercase hex
//!   digits.
//! - An invitation link, which an owner gives a new member so their device
//!   follows the list: `<base>/join#<base64url(list id ‖ creator)>`. It
//!   carries only public values.
//! - A task link, which opens one task for the people in its list:
//!   `<base>/task#<base64url(list id)>.<base64url(task id)>` (docs/adr/0027).
//!   It carries no key or secret: someone not in the list gets nothing.
//!
//! These links keep everything in the fragment (browsers don't send it to
//! servers). Parsing reads only what follows the `#`, so the fragment
//! alone works too.

use crate::ClientError;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{NaiveDate, NaiveDateTime, NaiveTime, Timelike};
use todomu_crypto::{ContactLink, CryptoError};
use todomu_model::{
    AttachmentId, DocumentId, ListId, ShareLinkId, TaskId, Tz, UserId, ViewId, When,
};
use todomu_sync::ContactLinkId;
use uuid::Uuid;

fn uuid(kind: &str, s: &str) -> Result<Uuid, ClientError> {
    Uuid::try_parse(s).map_err(|_| ClientError::invalid(format!("not a {kind} id: {s:?}")))
}

/// A list id from its text form.
pub fn parse_list_id(s: &str) -> Result<ListId, ClientError> {
    uuid("list", s).map(ListId)
}

/// A task id from its text form.
pub fn parse_task_id(s: &str) -> Result<TaskId, ClientError> {
    uuid("task", s).map(TaskId)
}

/// A document id from its text form.
pub fn parse_document_id(s: &str) -> Result<DocumentId, ClientError> {
    uuid("document", s).map(DocumentId)
}

/// A saved view's id from its text form.
pub fn parse_view_id(s: &str) -> Result<ViewId, ClientError> {
    uuid("view", s).map(ViewId)
}

/// An attachment id from its text form.
pub fn parse_attachment_id(s: &str) -> Result<AttachmentId, ClientError> {
    uuid("attachment", s).map(AttachmentId)
}

/// A share link's id from its text form.
pub fn parse_link_id(s: &str) -> Result<ShareLinkId, ClientError> {
    uuid("share link", s).map(ShareLinkId)
}

/// A user id as 64 lowercase hex digits.
pub fn user_id_text(id: &UserId) -> String {
    id.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// A user id from 64 hex digits.
pub fn parse_user_id(s: &str) -> Result<UserId, ClientError> {
    let bad = || ClientError::invalid(format!("not a user id: {s:?}"));
    if s.len() != 64 {
        return Err(bad());
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2).ok_or_else(bad)?, 16).map_err(|_| bad())?;
    }
    Ok(UserId(out))
}

fn link(base_url: &str, path: &str, bytes: &[u8]) -> String {
    format!(
        "{}/{path}#{}",
        base_url.trim_end_matches('/'),
        URL_SAFE_NO_PAD.encode(bytes)
    )
}

fn fragment<const N: usize>(s: &str, what: &str) -> Result<[u8; N], ClientError> {
    let encoded = s.rsplit_once('#').map_or(s, |(_, f)| f).trim();
    URL_SAFE_NO_PAD
        .decode(encoded)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| ClientError::invalid(format!("not a {what} link")))
}

/// What a contact link holds: the keys, checked to be usable, and the
/// link's secret.
pub fn parse_contact_link(s: &str) -> Result<ContactLink, ClientError> {
    todomu_crypto::parse_contact_url(s).map_err(|e| match e {
        CryptoError::BadFragment => ClientError::invalid("not a contact link"),
        _ => ClientError::invalid("a contact link with unusable keys"),
    })
}

/// The kind of a Todomu link: `https://<base's host>/join`, `/contact`,
/// `/pair`, `/task` or `/help`, with something after the `#`. None for anything else: another
/// host or scheme, share links (`/l/…`, for browsers), a bare fragment,
/// plain text. Says nothing about whether the link's contents are usable;
/// opening it does.
#[doc(hidden)] // app shell: see the `todomu` crate's docs
pub fn link_kind(text: &str, base_url: &str) -> Option<crate::LinkKind> {
    let host = |s: &str| -> Option<String> {
        let rest = s.strip_prefix("https://")?;
        let host = rest.split(['/', '#', '?']).next()?;
        (!host.is_empty()).then(|| host.to_ascii_lowercase())
    };
    let text = text.trim();
    if host(text)? != host(base_url)? {
        return None;
    }
    let rest = &text["https://".len()..];
    let (before, fragment) = rest.split_once('#')?;
    if fragment.is_empty() || before.contains('?') {
        return None;
    }
    let path = &before[before.find('/')?..];
    match path {
        "/join" => Some(crate::LinkKind::Join),
        "/contact" => Some(crate::LinkKind::Contact),
        "/pair" => Some(crate::LinkKind::Pair),
        "/task" => Some(crate::LinkKind::Task),
        "/help" => Some(crate::LinkKind::Help),
        _ => None,
    }
}

/// A contact link's id as 32 lowercase hex digits.
pub fn contact_link_id_text(id: &ContactLinkId) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// A contact link's id from 32 hex digits.
pub fn parse_contact_link_id(s: &str) -> Result<ContactLinkId, ClientError> {
    let bad = || ClientError::invalid(format!("not a contact link id: {s:?}"));
    if s.len() != 32 {
        return Err(bad());
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2).ok_or_else(bad)?, 16).map_err(|_| bad())?;
    }
    Ok(out)
}

/// The invitation link to `list`, made by `creator`: `<base>/join#…`.
pub fn invitation_link(base_url: &str, list: &ListId, creator: &UserId) -> String {
    let mut b = list.as_bytes().to_vec();
    b.extend_from_slice(creator.as_bytes());
    link(base_url, "join", &b)
}

/// Where task links point (docs/adr/0027), as the other links' base.
pub const TASK_LINK_BASE: &str = "https://todomu.app";

/// A link to `task` in `list`: `<base>/task#<list>.<task>`, each id as
/// base64url of its 16 bytes.
pub fn task_link(base_url: &str, list: &ListId, task: &TaskId) -> String {
    format!(
        "{}/task#{}.{}",
        base_url.trim_end_matches('/'),
        URL_SAFE_NO_PAD.encode(list.as_bytes()),
        URL_SAFE_NO_PAD.encode(task.as_bytes())
    )
}

/// The list and task in a task link: `https://<any host>/task#…`, or the
/// fragment alone. Anything else, or ids that don't decode, is `None`.
pub fn parse_task_link(s: &str) -> Option<(ListId, TaskId)> {
    let s = s.trim();
    let fragment = match s.split_once('#') {
        Some((before, fragment)) => {
            let rest = before.strip_prefix("https://")?;
            let path = &rest[rest.find('/')?..];
            if path != "/task" {
                return None;
            }
            fragment
        }
        None => s,
    };
    let (list, task) = fragment.split_once('.')?;
    let id = |p: &str| -> Option<Uuid> {
        let b: [u8; 16] = URL_SAFE_NO_PAD.decode(p).ok()?.try_into().ok()?;
        Some(Uuid::from_bytes(b))
    };
    Some((ListId(id(list)?), TaskId(id(task)?)))
}

/// The list and its creator from an invitation link.
pub fn parse_invitation_link(s: &str) -> Result<(ListId, UserId), ClientError> {
    let b: [u8; 48] = fragment(s, "invitation")?;
    let mut list = [0; 16];
    let mut creator = [0; 32];
    list.copy_from_slice(&b[..16]);
    creator.copy_from_slice(&b[16..]);
    Ok((ListId(Uuid::from_bytes(list)), UserId(creator)))
}

/// An IANA time zone, such as `Europe/Berlin`.
pub fn parse_time_zone(s: &str) -> Result<Tz, ClientError> {
    s.parse()
        .map_err(|_| ClientError::invalid(format!("unknown time zone: {s:?}")))
}

/// A day: `2026-11-05`.
pub fn parse_date(s: &str) -> Result<NaiveDate, ClientError> {
    NaiveDate::parse_from_str(s, "%Y-%m-%d")
        .map_err(|_| ClientError::invalid(format!("not a date (YYYY-MM-DD): {s:?}")))
}

/// A day as `2026-11-05`.
pub fn date_text(d: NaiveDate) -> String {
    d.format("%Y-%m-%d").to_string()
}

/// A time of day: `09:00`.
pub fn parse_time_of_day(s: &str) -> Result<NaiveTime, ClientError> {
    NaiveTime::parse_from_str(s, "%H:%M")
        .map_err(|_| ClientError::invalid(format!("not a time of day (HH:MM): {s:?}")))
}

/// A time of day as `09:00`.
pub fn time_of_day_text(t: NaiveTime) -> String {
    t.format("%H:%M").to_string()
}

fn parse_local(s: &str) -> Result<NaiveDateTime, ClientError> {
    ["%Y-%m-%dT%H:%M", "%Y-%m-%dT%H:%M:%S"]
        .iter()
        .find_map(|f| NaiveDateTime::parse_from_str(s, f).ok())
        .ok_or_else(|| ClientError::invalid(format!("not a time (YYYY-MM-DDTHH:MM): {s:?}")))
}

fn local_text(at: NaiveDateTime) -> String {
    if at.second() == 0 {
        at.format("%Y-%m-%dT%H:%M").to_string()
    } else {
        at.format("%Y-%m-%dT%H:%M:%S").to_string()
    }
}

/// A date in any of the three forms: a day, a local time or a time
/// pinned to a zone.
pub fn parse_when(s: &str) -> Result<When, ClientError> {
    if let Some(open) = s.find('[') {
        let zone = s[open + 1..]
            .strip_suffix(']')
            .ok_or_else(|| ClientError::invalid(format!("unclosed time zone in {s:?}")))?;
        return Ok(When::Zoned {
            at: parse_local(&s[..open])?,
            tz: parse_time_zone(zone)?,
        });
    }
    if s.contains('T') {
        parse_local(s).map(When::Floating)
    } else {
        parse_date(s).map(When::Date)
    }
}

/// A date in its text form: a day, a local time or a time pinned to a
/// zone.
pub fn when_text(w: &When) -> String {
    match *w {
        When::Date(d) => date_text(d),
        When::Floating(at) => local_text(at),
        When::Zoned { at, tz } => format!("{}[{}]", local_text(at), tz.name()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn when_round_trips() {
        for s in [
            "2026-11-05",
            "2026-11-05T15:00",
            "2026-11-05T15:00:30",
            "2026-11-05T15:00[Europe/Berlin]",
            "2026-03-29T02:30[Europe/Berlin]",
        ] {
            assert_eq!(when_text(&parse_when(s).unwrap()), s);
        }
    }

    #[test]
    fn links_round_trip_and_junk_is_refused() {
        let id =
            *todomu_crypto::Identity::from_seed(todomu_crypto::IdentitySeed::from_bytes([7; 32]))
                .public();
        let secret = todomu_crypto::ContactSecret::from_bytes([9; 16]);
        let contact = todomu_crypto::contact_url("https://todomu.app/", &id, &secret);
        assert!(contact.starts_with("https://todomu.app/contact#"));
        let fragment = contact.split_once('#').unwrap().1;
        assert_eq!(fragment.len(), 107);
        for s in [contact.as_str(), fragment] {
            let link = parse_contact_link(s).unwrap();
            assert_eq!(link.identity, id);
            assert_eq!(link.secret.link_id(), secret.link_id());
        }

        let link_id = secret.link_id();
        let text = contact_link_id_text(&link_id);
        assert_eq!(text.len(), 32);
        assert_eq!(parse_contact_link_id(&text).unwrap(), link_id);
        assert!(parse_contact_link_id("zz").is_err());
        assert!(parse_contact_link_id(&"é".repeat(16)).is_err());

        let list = ListId::from_random_bytes([3; 16]);
        let user = id.user_id();
        let inv = invitation_link("https://todomu.app", &list, &user);
        assert_eq!(parse_invitation_link(&inv).unwrap(), (list, user));
        assert_eq!(parse_user_id(&user_id_text(&user)).unwrap(), user);

        assert!(parse_contact_link(&inv).is_err(), "wrong length");
        assert!(parse_invitation_link("https://todomu.app/join#!!").is_err());
        let zero = format!("x#{}", URL_SAFE_NO_PAD.encode([0u8; 80]));
        assert!(parse_contact_link(&zero).is_err(), "unusable keys");
        assert!(parse_user_id("zz").is_err());

        let task = TaskId::from_random_bytes([4; 16]);
        let t = task_link("https://todomu.app/", &list, &task);
        assert_eq!(
            t,
            "https://todomu.app/task#AwMDAwMDQwODAwMDAwMDAw.BAQEBAQERASEBAQEBAQEBA"
        );
        assert_eq!(parse_task_link(&t), Some((list, task)));
        let fragment = t.split_once('#').unwrap().1;
        assert_eq!(parse_task_link(fragment), Some((list, task)));
        assert_eq!(parse_task_link(&inv), None, "an invitation");
        assert_eq!(parse_task_link("https://todomu.app/task#a.b"), None);
    }

    #[test]
    fn bad_text_is_invalid_input() {
        for s in [
            "",
            "tomorrow",
            "2026-02-30",
            "2026-11-05T25:00",
            "2026-11-05T15:00[Mars/Base]",
            "2026-11-05T15:00[Europe/Berlin",
        ] {
            assert!(
                matches!(parse_when(s), Err(ClientError::InvalidInput { .. })),
                "{s}"
            );
        }
        assert!(parse_task_id("not-an-id").is_err());
        assert!(parse_time_zone("Europe/Nowhere").is_err());
    }
}

/// Text for searching: lower case, common Latin accents removed, `ß` as
/// `ss`, so "uber" finds "Über" and "strasse" finds "Straße".
pub fn fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars().flat_map(char::to_lowercase) {
        match c {
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => out.push('a'),
            'æ' => out.push_str("ae"),
            'ç' | 'ć' | 'č' | 'ĉ' | 'ċ' => out.push('c'),
            'ď' | 'đ' => out.push('d'),
            'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ė' | 'ę' | 'ě' => out.push('e'),
            'ğ' | 'ģ' => out.push('g'),
            'ì' | 'í' | 'î' | 'ï' | 'ī' | 'į' | 'ı' => out.push('i'),
            'ķ' => out.push('k'),
            'ł' | 'ľ' | 'ļ' | 'ĺ' => out.push('l'),
            'ñ' | 'ń' | 'ň' | 'ņ' => out.push('n'),
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ő' => out.push('o'),
            'œ' => out.push_str("oe"),
            'ŕ' | 'ř' => out.push('r'),
            'ś' | 'š' | 'ş' | 'ș' => out.push('s'),
            'ß' => out.push_str("ss"),
            'ť' | 'ţ' | 'ț' => out.push('t'),
            'ù' | 'ú' | 'û' | 'ü' | 'ū' | 'ů' | 'ű' | 'ų' => out.push('u'),
            'ý' | 'ÿ' => out.push('y'),
            'ź' | 'ż' | 'ž' => out.push('z'),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod fold_tests {
    use super::fold;

    #[test]
    fn folds_case_and_accents() {
        assert_eq!(fold("Über Straße"), "uber strasse");
        assert_eq!(fold("Crème BRÛLÉE"), "creme brulee");
        assert_eq!(fold("Łódź"), "lodz");
    }
}
