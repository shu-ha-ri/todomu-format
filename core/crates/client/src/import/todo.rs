//! Microsoft To Do, which has no export file: its lists and tasks through
//! Microsoft Graph, after a Microsoft sign-in (OAuth 2 authorization code
//! with PKCE, a public client with no secret).
//!
//! The core makes the sign-in address and the requests and reads the
//! answers; the app opens the sign-in (a browser sheet, a Custom Tab, a
//! popup) and sends the requests. The access token lives in the app's
//! memory for the import only: never stored, never logged. Requests that
//! carry it go to Graph only.

use super::{ImportFrequency, ImportReminder};
use super::{ImportLeftOut, ImportReason, ImportRepeat, ImportTask, ImportWeekday};
use crate::text::*;
use crate::{ClientError, HttpCall, HttpHeader, Weekday};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{NaiveDateTime, TimeZone};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const AUTHORITY: &str = "https://login.microsoftonline.com/common/oauth2/v2.0";
const GRAPH: &str = "https://graph.microsoft.com/v1.0";
/// Read access to the person's To Do lists and tasks, nothing more.
pub const TODO_SCOPE: &str = "Tasks.Read";

/// A sign-in under way. `verifier` and `state` stay in the app's memory
/// until the redirect comes back; don't log them.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct MicrosoftSignIn {
    /// Open this in the browser sheet, Custom Tab or popup.
    pub url: String,
    /// Check the redirect against it ([`microsoft_sign_in_code`]).
    pub state: String,
    /// The PKCE code verifier, for [`microsoft_token_call`].
    pub verifier: String,
}

impl std::fmt::Debug for MicrosoftSignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MicrosoftSignIn(…)")
    }
}

/// A To Do list, before its tasks are read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct TodoListRef {
    /// Graph's id for the list, for reading its tasks.
    pub id: String,
    /// The list's name in To Do.
    pub name: String,
}

/// One page of the person's To Do lists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct TodoListsPage {
    /// The lists on this page, in To Do's order.
    pub lists: Vec<TodoListRef>,
    /// The next page's address, for [`todo_call`].
    pub next: Option<String>,
}

/// One page of a To Do list's tasks: append `tasks` and `left_out` to the
/// list's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct TodoTasksPage {
    /// The tasks on this page, each followed by its steps as sub-tasks.
    pub tasks: Vec<ImportTask>,
    /// What reading this page already left out.
    pub left_out: Vec<ImportLeftOut>,
    /// The next page's address, for [`todo_call`]; `None` on the last.
    pub next: Option<String>,
}

// ---- signing in ----

/// Starts a sign-in: the address to open, with a fresh PKCE verifier and
/// state. `redirect_uri` must be one the app registration lists.
pub fn microsoft_sign_in(
    client_id: &str,
    redirect_uri: &str,
) -> Result<MicrosoftSignIn, ClientError> {
    if client_id.trim().is_empty() {
        return Err(ClientError::invalid("no Microsoft client id"));
    }
    let random = |n: usize| -> Result<String, ClientError> {
        let mut b = vec![0u8; n];
        getrandom::getrandom(&mut b).map_err(|e| ClientError::Internal {
            reason: e.to_string(),
        })?;
        Ok(URL_SAFE_NO_PAD.encode(b))
    };
    let verifier = random(32)?;
    let state = random(16)?;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let url = format!(
        "{AUTHORITY}/authorize?{}",
        form(&[
            ("client_id", client_id),
            ("response_type", "code"),
            ("redirect_uri", redirect_uri),
            ("response_mode", "query"),
            ("scope", TODO_SCOPE),
            ("state", &state),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("prompt", "select_account"),
        ])
    );
    Ok(MicrosoftSignIn {
        url,
        state,
        verifier,
    })
}

/// The code from the address the sign-in came back to, checked against
/// the sign-in's `state`. `NotAllowed` when the person cancelled or
/// declined; `InvalidInput` for anything else that isn't a code for this
/// sign-in.
pub fn microsoft_sign_in_code(redirect_url: &str, state: &str) -> Result<String, ClientError> {
    let query = redirect_url
        .split_once('?')
        .map(|(_, q)| q)
        .or_else(|| redirect_url.split_once('#').map(|(_, f)| f))
        .unwrap_or("");
    let query = query.split('#').next().unwrap_or("");
    let params = parse_form(query);
    let get = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    if let Some(e) = get("error") {
        return Err(if e == "access_denied" {
            ClientError::NotAllowed
        } else {
            ClientError::invalid(format!("Microsoft sign-in: {e}"))
        });
    }
    if get("state") != Some(state) {
        return Err(ClientError::invalid("a sign-in answer for another sign-in"));
    }
    get("code")
        .filter(|c| !c.is_empty())
        .map(str::to_string)
        .ok_or_else(|| ClientError::invalid("no code in the sign-in answer"))
}

/// The request that trades the code for an access token. Send it as is;
/// pass the answer to [`microsoft_token`].
pub fn microsoft_token_call(
    client_id: &str,
    redirect_uri: &str,
    code: &str,
    verifier: &str,
) -> HttpCall {
    let body = form(&[
        ("client_id", client_id),
        ("grant_type", "authorization_code"),
        ("scope", TODO_SCOPE),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("code_verifier", verifier),
    ]);
    HttpCall {
        method: "POST".into(),
        url: format!("{AUTHORITY}/token"),
        headers: vec![HttpHeader {
            name: "Content-Type".into(),
            value: "application/x-www-form-urlencoded".into(),
        }],
        body: body.into_bytes(),
        chunk_body: None,
        keep_body_as: None,
    }
}

/// The access token from the token request's answer. Keep it in memory
/// for this import only.
pub fn microsoft_token(status: u16, body: &[u8]) -> Result<String, ClientError> {
    #[derive(Deserialize)]
    struct Answer {
        access_token: Option<String>,
        error: Option<String>,
    }
    let a: Answer = serde_json::from_slice(body)
        .map_err(|_| ClientError::invalid(format!("Microsoft sign-in answered {status}")))?;
    match (status, a.access_token, a.error) {
        (200, Some(t), _) if !t.is_empty() => Ok(t),
        (_, _, Some(e)) => Err(ClientError::invalid(format!("Microsoft sign-in: {e}"))),
        _ => Err(ClientError::invalid(format!(
            "Microsoft sign-in answered {status}"
        ))),
    }
}

// ---- reading To Do ----

/// The first page of the person's To Do lists.
pub fn todo_lists_url() -> String {
    format!("{GRAPH}/me/todo/lists")
}

/// The first page of a To Do list's tasks, with their steps.
pub fn todo_tasks_url(list_id: &str) -> String {
    format!(
        "{GRAPH}/me/todo/lists/{}/tasks?$expand=checklistItems&$top=100",
        encode(list_id)
    )
}

/// A Graph request with the access token. Refused for any address that
/// isn't Graph's, so the token goes nowhere else (a page's `next` is
/// checked too). Don't log the call: it holds the token.
pub fn todo_call(url: &str, access_token: &str) -> Result<HttpCall, ClientError> {
    if !url.starts_with(&format!("{GRAPH}/")) {
        return Err(ClientError::invalid("not a Microsoft Graph address"));
    }
    Ok(HttpCall {
        method: "GET".into(),
        url: url.to_string(),
        headers: vec![
            HttpHeader {
                name: "Authorization".into(),
                value: format!("Bearer {access_token}"),
            },
            // Times in UTC, which the core turns into the device's.
            HttpHeader {
                name: "Prefer".into(),
                value: "outlook.timezone=\"UTC\"".into(),
            },
        ],
        body: Vec::new(),
        chunk_body: None,
        keep_body_as: None,
    })
}

#[derive(Deserialize)]
struct Page<T> {
    value: Vec<T>,
    #[serde(rename = "@odata.nextLink")]
    next_link: Option<String>,
}

fn page<T: serde::de::DeserializeOwned>(status: u16, body: &[u8]) -> Result<Page<T>, ClientError> {
    // Any refusal is `InvalidInput`: `NotAllowed` means only that the
    // person left the sign-in (`microsoft_sign_in_code`).
    match status {
        200..=299 => {}
        s => {
            return Err(ClientError::invalid(format!(
                "Microsoft Graph answered {s}"
            )));
        }
    }
    serde_json::from_slice(body)
        .map_err(|e| ClientError::invalid(format!("an answer from Microsoft Graph: {e}")))
}

/// Reads a page of lists (`status` and body of a [`todo_call`]).
pub fn todo_lists_page(status: u16, body: &[u8]) -> Result<TodoListsPage, ClientError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct List {
        id: String,
        display_name: Option<String>,
    }
    let p: Page<List> = page(status, body)?;
    Ok(TodoListsPage {
        lists: p
            .value
            .into_iter()
            .map(|l| TodoListRef {
                id: l.id,
                name: l.display_name.unwrap_or_default(),
            })
            .collect(),
        next: p.next_link,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Task {
    title: Option<String>,
    body: Option<Body>,
    importance: Option<String>,
    status: Option<String>,
    is_reminder_on: Option<bool>,
    reminder_date_time: Option<DateTimeZone>,
    due_date_time: Option<DateTimeZone>,
    recurrence: Option<Recurrence>,
    categories: Option<Vec<String>>,
    has_attachments: Option<bool>,
    checklist_items: Option<Vec<ChecklistItem>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Body {
    content: Option<String>,
    content_type: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DateTimeZone {
    date_time: String,
    time_zone: Option<String>,
}

#[derive(Deserialize)]
struct Recurrence {
    pattern: Option<Pattern>,
    range: Option<Range>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Pattern {
    #[serde(rename = "type")]
    kind: Option<String>,
    interval: Option<u32>,
    month: Option<u8>,
    day_of_month: Option<i8>,
    days_of_week: Option<Vec<String>>,
    index: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Range {
    #[serde(rename = "type")]
    kind: Option<String>,
    start_date: Option<String>,
    end_date: Option<String>,
    number_of_occurrences: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChecklistItem {
    display_name: Option<String>,
    is_checked: Option<bool>,
}

/// Reads a page of `list_name`'s tasks (`status` and body of a
/// [`todo_call`]); dates in the device's `time_zone`. A task's steps are
/// its sub-tasks; "Important" is its flag; categories are its labels.
pub fn todo_tasks_page(
    list_name: &str,
    status: u16,
    body: &[u8],
    time_zone: &str,
) -> Result<TodoTasksPage, ClientError> {
    let tz = parse_time_zone(time_zone)?;
    let p: Page<Task> = page(status, body)?;
    let mut tasks = Vec::new();
    let mut left_out = Vec::new();
    for g in p.value {
        let mut t = ImportTask::titled(g.title.unwrap_or_default().trim());
        let mut note = |reason, detail: Option<String>| {
            left_out.push(ImportLeftOut {
                reason,
                list: list_name.to_string(),
                task: Some(t.title.clone()),
                detail,
            })
        };
        t.notes = g
            .body
            .and_then(|b| {
                let text = b.content?;
                Some(if b.content_type.as_deref() == Some("html") {
                    html_text(&text)
                } else {
                    text
                })
            })
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty());
        t.done = g.status.as_deref() == Some("completed");
        t.flagged = g.importance.as_deref() == Some("high");
        t.labels = g.categories.unwrap_or_default();
        if g.has_attachments == Some(true) {
            note(ImportReason::Attachment, None);
        }
        if let Some(due) = &g.due_date_time {
            match graph_time(due) {
                // A due date is a day; Graph gives it as its midnight,
                // in UTC or the list's zone.
                Some((at, _)) if at.time() == chrono::NaiveTime::MIN => {
                    t.planned_for = Some(date_text(at.date()));
                }
                Some((at, zone)) => {
                    let local = zone
                        .from_local_datetime(&at)
                        .earliest()
                        .map(|u| u.with_timezone(&tz).date_naive())
                        .unwrap_or(at.date());
                    t.planned_for = Some(date_text(local));
                }
                None => note(ImportReason::Date, Some(due.date_time.clone())),
            }
        }
        if g.is_reminder_on == Some(true)
            && let Some(r) = &g.reminder_date_time
        {
            match graph_time(r) {
                Some((at, zone)) => t.reminders.push(ImportReminder::At {
                    at: format!(
                        "{}[{}]",
                        when_text(&todomu_model::When::Floating(at)),
                        zone.name()
                    ),
                }),
                None => note(ImportReason::Reminder, Some(r.date_time.clone())),
            }
        }
        if let Some(r) = g.recurrence {
            match repeat(&r) {
                Some(rep) => t.repeat = Some(rep),
                None => note(ImportReason::Repeat, r.pattern.and_then(|p| p.kind)),
            }
        }
        let steps = g.checklist_items.unwrap_or_default();
        tasks.push(t);
        for s in steps {
            let mut step = ImportTask::titled(s.display_name.unwrap_or_default().trim());
            step.level = 1;
            step.done = s.is_checked == Some(true);
            tasks.push(step);
        }
    }
    let next = match p.next_link {
        Some(n) if n.starts_with(&format!("{GRAPH}/")) => Some(n),
        Some(_) => return Err(ClientError::invalid("a next page outside Microsoft Graph")),
        None => None,
    };
    Ok(TodoTasksPage {
        tasks,
        left_out,
        next,
    })
}

/// A Graph date-time and its zone: UTC (asked for) or an IANA zone.
/// Windows zone names aren't read.
fn graph_time(d: &DateTimeZone) -> Option<(NaiveDateTime, todomu_model::Tz)> {
    let at = NaiveDateTime::parse_from_str(d.date_time.trim(), "%Y-%m-%dT%H:%M:%S%.f").ok()?;
    let zone = match d.time_zone.as_deref().map(str::trim) {
        None | Some("") | Some("UTC") | Some("tzone://Microsoft/Utc") => "UTC",
        Some(z) => z,
    };
    Some((at, parse_time_zone(zone).ok()?))
}

/// A Graph recurrence as an RRULE-shaped repeat. `None` for a pattern
/// type it doesn't know.
fn repeat(r: &Recurrence) -> Option<ImportRepeat> {
    let p = r.pattern.as_ref()?;
    let days: Vec<Weekday> = p
        .days_of_week
        .iter()
        .flatten()
        .filter_map(|d| graph_weekday(d))
        .collect();
    let n = match p.index.as_deref() {
        Some("second") => 2,
        Some("third") => 3,
        Some("fourth") => 4,
        Some("last") => -1,
        _ => 1,
    };
    let every = |n: i8| {
        days.iter()
            .map(|&weekday| ImportWeekday { weekday, n })
            .collect()
    };
    let day_of_month = || p.day_of_month.filter(|d| *d > 0).into_iter().collect();
    let (frequency, weekdays, month_days, months) = match p.kind.as_deref()? {
        "daily" => (ImportFrequency::Daily, Vec::new(), Vec::new(), Vec::new()),
        "weekly" => (ImportFrequency::Weekly, every(0), Vec::new(), Vec::new()),
        "absoluteMonthly" => (
            ImportFrequency::Monthly,
            Vec::new(),
            day_of_month(),
            Vec::new(),
        ),
        "relativeMonthly" => (ImportFrequency::Monthly, every(n), Vec::new(), Vec::new()),
        "absoluteYearly" => (
            ImportFrequency::Yearly,
            Vec::new(),
            day_of_month(),
            p.month.into_iter().collect(),
        ),
        "relativeYearly" => (
            ImportFrequency::Yearly,
            every(n),
            Vec::new(),
            p.month.into_iter().collect(),
        ),
        _ => return None,
    };
    let range = r.range.as_ref();
    let date = |s: Option<&String>| {
        s.filter(|d| parse_date(d).is_ok() && !d.starts_with("0001"))
            .cloned()
    };
    Some(ImportRepeat {
        frequency,
        interval: p.interval.unwrap_or(1),
        weekdays,
        month_days,
        months,
        set_position: None,
        from_completion: false,
        start: date(range.and_then(|r| r.start_date.as_ref())),
        until: match range.and_then(|r| r.kind.as_deref()) {
            Some("endDate") => date(range.and_then(|r| r.end_date.as_ref())),
            _ => None,
        },
        count: match range.and_then(|r| r.kind.as_deref()) {
            Some("numbered") => range.and_then(|r| r.number_of_occurrences),
            _ => None,
        },
        text: String::new(),
    })
}

fn graph_weekday(d: &str) -> Option<Weekday> {
    Some(match d {
        "monday" => Weekday::Mon,
        "tuesday" => Weekday::Tue,
        "wednesday" => Weekday::Wed,
        "thursday" => Weekday::Thu,
        "friday" => Weekday::Fri,
        "saturday" => Weekday::Sat,
        "sunday" => Weekday::Sun,
        _ => return None,
    })
}

/// The text of an HTML body: tags out, breaks and paragraphs as lines,
/// the common entities decoded.
fn html_text(html: &str) -> String {
    let mut out = String::new();
    let mut rest = html;
    while let Some(open) = rest.find('<') {
        out.push_str(&rest[..open]);
        let Some(close) = rest[open..].find('>') else {
            rest = "";
            break;
        };
        let tag = rest[open + 1..open + close].trim().to_ascii_lowercase();
        let name = tag
            .trim_start_matches('/')
            .split([' ', '/'])
            .next()
            .unwrap_or("");
        if matches!(name, "br" | "p" | "div" | "li" | "tr")
            && !out.ends_with('\n')
            && !out.is_empty()
        {
            out.push('\n');
        }
        rest = &rest[open + close + 1..];
    }
    out.push_str(rest);
    out.replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
        .lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
}

// ---- form encoding ----

fn encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn form(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn parse_form(q: &str) -> Vec<(String, String)> {
    let decode = |s: &str| -> String {
        let s = s.replace('+', " ");
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%'
                && let Some(h) = s.get(i + 1..i + 3)
                && let Ok(v) = u8::from_str_radix(h, 16)
            {
                out.push(v);
                i += 3;
                continue;
            }
            out.push(b[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (decode(k), decode(v))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_in_address_carries_pkce_and_state() {
        let s = microsoft_sign_in("abc-123", "msauth.app.todomu.Todomu://auth").unwrap();
        assert!(
            s.url
                .starts_with(&format!("{AUTHORITY}/authorize?client_id=abc-123&"))
        );
        assert!(
            s.url
                .contains("redirect_uri=msauth.app.todomu.Todomu%3A%2F%2Fauth")
        );
        assert!(s.url.contains("scope=Tasks.Read"));
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(s.verifier.as_bytes()));
        assert!(s.url.contains(&format!(
            "code_challenge={challenge}&code_challenge_method=S256"
        )));
        assert_eq!(s.verifier.len(), 43);
        assert!(!format!("{s:?}").contains(&s.verifier));
        assert!(microsoft_sign_in(" ", "x").is_err());
    }

    #[test]
    fn redirect_code_is_checked_against_the_state() {
        let url = "msauth.app.todomu.Todomu://auth?code=M.C1%2Fx&state=s1";
        assert_eq!(microsoft_sign_in_code(url, "s1").unwrap(), "M.C1/x");
        assert!(microsoft_sign_in_code(url, "s2").is_err());
        assert_eq!(
            microsoft_sign_in_code("x://auth?error=access_denied&state=s1", "s1"),
            Err(ClientError::NotAllowed)
        );
        assert!(microsoft_sign_in_code("x://auth?state=s1", "s1").is_err());
    }

    #[test]
    fn token_answers() {
        let call = microsoft_token_call("id", "x://auth", "c/1", "v");
        assert_eq!(call.method, "POST");
        assert_eq!(
            String::from_utf8(call.body).unwrap(),
            "client_id=id&grant_type=authorization_code&scope=Tasks.Read&code=c%2F1&redirect_uri=x%3A%2F%2Fauth&code_verifier=v"
        );
        assert_eq!(
            microsoft_token(200, br#"{"token_type":"Bearer","access_token":"t0k"}"#).unwrap(),
            "t0k"
        );
        let e = microsoft_token(400, br#"{"error":"invalid_grant"}"#).unwrap_err();
        assert!(e.to_string().contains("invalid_grant"));
        assert!(microsoft_token(502, b"<html>").is_err());
    }

    #[test]
    fn the_token_only_goes_to_graph() {
        assert!(todo_call(&todo_lists_url(), "t").is_ok());
        assert!(todo_call("https://example.com/me/todo/lists", "t").is_err());
        assert!(todo_call("https://graph.microsoft.com.evil/v1.0/x", "t").is_err());
        let next = br#"{"value":[],"@odata.nextLink":"https://evil.example/next"}"#;
        assert!(todo_tasks_page("L", 200, next, "UTC").is_err());
    }

    #[test]
    fn html_bodies_become_text() {
        assert_eq!(
            html_text("<html><body><p>Hi &amp; bye</p><p>Line<br>two</p></body></html>"),
            "Hi & bye\nLine\ntwo"
        );
    }
}
