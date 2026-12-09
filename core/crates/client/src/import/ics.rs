//! iCalendar files of tasks (RFC 5545 VTODOs), as Nextcloud Tasks,
//! Thunderbird, Tasks.org, Evolution and Todomu's own export write them
//! (issue #115, docs/adr/0041).
//!
//! Each VCALENDAR with tasks becomes a list, named by its X-WR-CALNAME or
//! else the file's name. A zip of .ics files gives a list per calendar.
//! Events, journal entries and time zone definitions are skipped.

use super::{
    ImportData, ImportLeftOut, ImportList, ImportReason, ImportReminder, ImportSource, ImportTask,
    zip,
};
use crate::ClientError;
use crate::text::when_text;
use chrono::{NaiveDate, NaiveDateTime};
use std::collections::HashMap;
use todomu_model::{Tz, When};

/// Reads an .ics file, or a zip of them.
pub fn ics_import(file_name: &str, bytes: &[u8]) -> Result<ImportData, ClientError> {
    let mut lists = Vec::new();
    if zip::is_zip(bytes) {
        for (name, content) in zip::files(bytes)? {
            let base = name.rsplit('/').next().unwrap_or(&name);
            if !base.to_ascii_lowercase().ends_with(".ics") || name.starts_with("__MACOSX") {
                continue;
            }
            lists.extend(calendars(base, &content));
        }
    } else {
        let text = String::from_utf8_lossy(bytes);
        if !text.to_ascii_uppercase().contains("BEGIN:VCALENDAR") {
            return Err(ClientError::invalid("not an iCalendar file"));
        }
        lists.extend(calendars(file_name, bytes));
    }
    if lists.is_empty() {
        return Err(ClientError::invalid("no tasks in this file"));
    }
    Ok(ImportData {
        source: ImportSource::Ics,
        lists,
    })
}

/// The calendars of one file that hold tasks.
fn calendars(file_name: &str, bytes: &[u8]) -> Vec<ImportList> {
    let text = String::from_utf8_lossy(bytes);
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let stem = file_name.rsplit(['/', '\\']).next().unwrap_or(file_name);
    let stem = match stem.rsplit_once('.') {
        Some((s, ext)) if ext.eq_ignore_ascii_case("ics") => s,
        _ => stem,
    };
    let mut out = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut name: Option<String> = None;
    let mut todos: Vec<Todo> = Vec::new();
    for line in unfold(text) {
        let Some(p) = prop(&line) else { continue };
        match p.name.as_str() {
            "BEGIN" => {
                let what = p.value.trim().to_ascii_uppercase();
                match (stack.last().map(String::as_str), what.as_str()) {
                    (_, "VCALENDAR") => {
                        name = None;
                        todos.clear();
                    }
                    (Some("VCALENDAR"), "VTODO") => todos.push(Todo::default()),
                    (Some("VTODO"), "VALARM") => {
                        if let Some(t) = todos.last_mut() {
                            t.alarms.push(Vec::new());
                        }
                    }
                    _ => {}
                }
                stack.push(what);
            }
            "END" => {
                if stack.pop().as_deref() == Some("VCALENDAR") && !todos.is_empty() {
                    let n = name.take().filter(|n| !n.trim().is_empty());
                    out.push(list(
                        n.unwrap_or_else(|| stem.to_string()),
                        std::mem::take(&mut todos),
                    ));
                }
            }
            _ => match stack
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .as_slice()
            {
                ["VCALENDAR"] if p.name == "X-WR-CALNAME" => {
                    name = Some(unescape(&p.value).trim().into())
                }
                ["VCALENDAR", "VTODO"] => {
                    if let Some(t) = todos.last_mut() {
                        t.props.push(p);
                    }
                }
                ["VCALENDAR", "VTODO", "VALARM"] => {
                    if let Some(a) = todos.last_mut().and_then(|t| t.alarms.last_mut()) {
                        a.push(p);
                    }
                }
                _ => {}
            },
        }
    }
    out
}

#[derive(Default)]
struct Todo {
    props: Vec<Prop>,
    alarms: Vec<Vec<Prop>>,
}

impl Todo {
    fn get(&self, name: &str) -> Option<&Prop> {
        self.props.iter().find(|p| p.name == name)
    }
    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Prop> + 'a {
        self.props.iter().filter(move |p| p.name == name)
    }
}

/// One content line: `NAME;PARAM=value:VALUE`.
#[derive(Clone, Debug)]
struct Prop {
    /// Upper case.
    name: String,
    /// Upper-case names, values without quotes.
    params: Vec<(String, String)>,
    value: String,
}

impl Prop {
    fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Logical lines: a line starting with a space or tab continues the one
/// before (RFC 5545 §3.1). CRLF or LF.
fn unfold(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in text.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        match (line.strip_prefix([' ', '\t']), out.last_mut()) {
            (Some(rest), Some(last)) => last.push_str(rest),
            _ if line.is_empty() => {}
            _ => out.push(line.to_string()),
        }
    }
    out
}

fn prop(line: &str) -> Option<Prop> {
    let mut chars = line.char_indices().peekable();
    let mut name_end = None;
    while let Some(&(i, c)) = chars.peek() {
        if c == ';' || c == ':' {
            name_end = Some(i);
            break;
        }
        chars.next();
    }
    let name_end = name_end?;
    let name = line[..name_end].trim().to_ascii_uppercase();
    let mut params = Vec::new();
    let mut i = name_end;
    let bytes = line.as_bytes();
    loop {
        match bytes.get(i)? {
            b':' => {
                return Some(Prop {
                    name,
                    params,
                    value: line[i + 1..].to_string(),
                });
            }
            b';' => {
                // A parameter: key=value, the value maybe "quoted".
                let start = i + 1;
                let eq = start + line[start..].find('=')?;
                let key = line[start..eq].trim().to_ascii_uppercase();
                let mut j = eq + 1;
                let mut value = String::new();
                let mut quoted = false;
                while let Some(&b) = bytes.get(j) {
                    match b {
                        b'"' => quoted = !quoted,
                        b';' | b':' if !quoted => break,
                        _ => {}
                    }
                    j += 1;
                }
                value.push_str(&line[eq + 1..j].replace('"', ""));
                params.push((key, value));
                i = j;
            }
            _ => return None,
        }
    }
}

/// A TEXT value without its escapes (RFC 5545 §3.3.11).
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n' | 'N') => out.push('\n'),
            Some(c) => out.push(c),
            None => {}
        }
    }
    out
}

/// A list of TEXT values, split at commas that aren't escaped.
fn text_list(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut part = String::new();
    let mut escaped = false;
    for c in s.chars() {
        match c {
            _ if escaped => {
                part.push('\\');
                part.push(c);
                escaped = false;
            }
            '\\' => escaped = true,
            ',' => out.push(std::mem::take(&mut part)),
            c => part.push(c),
        }
    }
    out.push(part);
    out.iter()
        .map(|p| unescape(p).trim().to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

/// A DATE or DATE-TIME as the core's `When`: a day, a time following the
/// device, or a time in a zone (UTC for `Z`). A TZID Todomu doesn't know
/// (Outlook's Windows names) reads as a time following the device.
fn when(p: &Prop) -> Option<When> {
    let v = p.value.trim();
    if p.param("VALUE")
        .is_some_and(|x| x.eq_ignore_ascii_case("DATE"))
        || v.len() == 8
    {
        return NaiveDate::parse_from_str(v.get(..8)?, "%Y%m%d")
            .ok()
            .map(When::Date);
    }
    let at = NaiveDateTime::parse_from_str(v.get(..15)?, "%Y%m%dT%H%M%S").ok()?;
    if v.ends_with(['Z', 'z']) {
        return Some(When::Zoned { at, tz: Tz::UTC });
    }
    Some(match p.param("TZID").and_then(zone) {
        Some(tz) => When::Zoned { at, tz },
        None => When::Floating(at),
    })
}

/// A TZID: an IANA name, or one with a prefix such as Thunderbird's old
/// `/mozilla.org/20050126_1/Europe/Berlin`.
fn zone(tzid: &str) -> Option<Tz> {
    let tzid = tzid.trim().trim_start_matches('/');
    if let Ok(tz) = tzid.parse() {
        return Some(tz);
    }
    let parts: Vec<&str> = tzid.split('/').collect();
    (2..=3)
        .filter(|&n| parts.len() > n)
        .find_map(|n| parts[parts.len() - n..].join("/").parse().ok())
}

/// A DURATION in minutes, signed: `-PT15M` is -15, `P1D` 1440.
fn duration(s: &str) -> Option<i64> {
    let s = s.trim();
    let (sign, s) = match s.as_bytes().first()? {
        b'-' => (-1, &s[1..]),
        b'+' => (1, &s[1..]),
        _ => (1, s),
    };
    let s = s.strip_prefix(['P', 'p'])?;
    let mut seconds: i64 = 0;
    let mut n = String::new();
    let mut any = false;
    for c in s.chars() {
        match c.to_ascii_uppercase() {
            'T' => {}
            '0'..='9' => n.push(c),
            unit => {
                let v: i64 = n.parse().ok()?;
                n.clear();
                any = true;
                seconds += v * match unit {
                    'W' => 7 * 86_400,
                    'D' => 86_400,
                    'H' => 3_600,
                    'M' => 60,
                    'S' => 1,
                    _ => return None,
                };
            }
        }
    }
    (any && n.is_empty()).then_some(sign * seconds / 60)
}

/// The calendar's tasks as a list: each sub-task after its parent.
fn list(name: String, todos: Vec<Todo>) -> ImportList {
    let mut list = ImportList {
        name,
        tasks: Vec::new(),
        left_out: Vec::new(),
    };
    let uid = |t: &Todo| t.get("UID").map(|p| p.value.trim().to_string());
    let index: HashMap<String, usize> = todos
        .iter()
        .enumerate()
        .filter_map(|(i, t)| Some((uid(t)?, i)))
        .collect();
    let mut parent: Vec<Option<usize>> = vec![None; todos.len()];
    for (i, t) in todos.iter().enumerate() {
        for r in t.all("RELATED-TO") {
            let other = index.get(r.value.trim()).copied().filter(|&o| o != i);
            match r.param("RELTYPE").map(str::to_ascii_uppercase).as_deref() {
                None | Some("PARENT") => {
                    if let Some(o) = other {
                        parent[i] = Some(o);
                    }
                }
                Some("CHILD") => {
                    if let Some(o) = other
                        && parent[o].is_none()
                    {
                        parent[o] = Some(i);
                    }
                }
                _ => {}
            }
        }
    }
    // A loop of parents is broken at its first task.
    for i in 0..todos.len() {
        let mut at = i;
        for _ in 0..todos.len() {
            match parent[at] {
                Some(p) => at = p,
                None => break,
            }
        }
        if parent[at].is_some() {
            parent[i] = None;
        }
    }
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); todos.len()];
    for (i, p) in parent.iter().enumerate() {
        if let Some(p) = p {
            children[*p].push(i);
        }
    }
    let mut order: Vec<(usize, u32)> = Vec::new();
    fn walk(i: usize, level: u32, children: &[Vec<usize>], order: &mut Vec<(usize, u32)>) {
        order.push((i, level));
        for &c in &children[i] {
            walk(c, level + 1, children, order);
        }
    }
    for i in (0..todos.len()).filter(|&i| parent[i].is_none()) {
        walk(i, 0, &children, &mut order);
    }
    for (i, level) in order {
        let (mut task, notes) = task(&todos[i]);
        task.level = level;
        for (reason, detail) in notes {
            list.left_out.push(ImportLeftOut {
                reason,
                list: list.name.clone(),
                task: Some(task.title.clone()),
                detail,
            });
        }
        list.tasks.push(task);
    }
    list
}

/// One VTODO, and what reading it left out.
fn task(t: &Todo) -> (ImportTask, Vec<(ImportReason, Option<String>)>) {
    let mut notes = Vec::new();
    let text = |name: &str| {
        t.get(name)
            .map(|p| unescape(&p.value).trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let mut x = ImportTask::titled(text("SUMMARY").unwrap_or_default());
    x.notes = text("DESCRIPTION");
    if let Some(url) = text("URL")
        && !x.notes.as_deref().is_some_and(|n| n.contains(&url))
    {
        x.notes = Some(match x.notes.take() {
            Some(n) => format!("{n}\n\n{url}"),
            None => url,
        });
    }
    let mut read = |name: &str| -> Option<When> {
        let p = t.get(name)?;
        let w = when(p);
        if w.is_none() {
            notes.push((ImportReason::Date, Some(p.value.trim().to_string())));
        }
        w
    };
    let mut start = read("DTSTART");
    let mut due = read("DUE");
    // A repeating task with only a due date (Tasks.org, Apple Reminders):
    // each occurrence is planned for that day, not a fixed deadline.
    if start.is_none() && t.get("RRULE").is_some() {
        start = due.take();
    }
    x.planned_for = start.as_ref().map(when_text);
    x.deadline = due.as_ref().map(when_text);

    let status = text("STATUS").map(|s| s.to_ascii_uppercase());
    x.done = matches!(status.as_deref(), Some("COMPLETED" | "CANCELLED"))
        || t.get("COMPLETED").is_some()
        || text("PERCENT-COMPLETE").as_deref() == Some("100");
    x.priority = match text("PRIORITY").and_then(|p| p.parse::<u8>().ok()) {
        Some(1..=4) => 3,
        Some(5) => 2,
        Some(6..=9) => 1,
        _ => 0,
    };
    if let Some(r) = t.get("RRULE") {
        let day = |w: &When| match *w {
            When::Date(d) => d,
            When::Floating(at) | When::Zoned { at, .. } => at.date(),
        };
        let first = start.as_ref().or(due.as_ref()).map(day);
        match crate::rrule::read(r.value.trim(), first, false) {
            Some(repeat) => x.repeat = Some(repeat),
            None => notes.push((ImportReason::Repeat, Some(r.value.trim().to_string()))),
        }
    }
    for c in t.all("CATEGORIES") {
        x.labels.extend(text_list(&c.value));
    }
    for c in t.all("COMMENT") {
        let c = unescape(&c.value).trim().to_string();
        if !c.is_empty() {
            x.comments.push(c);
        }
    }
    if t.get("ATTACH").is_some() {
        notes.push((ImportReason::Attachment, None));
    }
    for alarm in &t.alarms {
        let Some(trigger) = alarm.iter().find(|p| p.name == "TRIGGER") else {
            continue;
        };
        match reminder(trigger, start.as_ref(), due.as_ref()) {
            Some(r) => x.reminders.push(r),
            None => notes.push((
                ImportReason::Reminder,
                Some(trigger.value.trim().to_string()),
            )),
        }
    }
    (x, notes)
}

/// A VALARM's TRIGGER as a reminder, against the task's start and due.
fn reminder(trigger: &Prop, start: Option<&When>, due: Option<&When>) -> Option<ImportReminder> {
    if trigger
        .param("VALUE")
        .is_some_and(|v| v.eq_ignore_ascii_case("DATE-TIME"))
    {
        let at = when(trigger)?;
        // Before the task's own time (its start, else its due), when the
        // two can be compared.
        if let Some(minutes) = start
            .or(due)
            .and_then(|b| minutes_between(&at, b))
            .and_then(|m| u32::try_from(m).ok())
        {
            return Some(ImportReminder::Before { minutes });
        }
        return Some(ImportReminder::At { at: when_text(&at) });
    }
    let minutes = duration(&trigger.value)?;
    let to_end = trigger
        .param("RELATED")
        .is_some_and(|r| r.eq_ignore_ascii_case("END"));
    // RFC 5545 counts from DTSTART unless RELATED=END; apps that write
    // only a due date count from it either way.
    let (base, deadline) = match (to_end, start, due) {
        (true, Some(_), Some(d)) => (d, true),
        (true, None, Some(d)) | (false, None, Some(d)) => (d, false),
        (_, Some(s), _) => (s, false),
        (_, None, None) => return None,
    };
    let before = match base {
        // A day: whole days before it, whatever the time of day the other
        // app counted from (Todomu reminds at the all-day time).
        When::Date(_) => {
            if minutes >= 24 * 60 {
                return None;
            }
            u32::try_from((-minutes + 24 * 60 - 1).div_euclid(24 * 60) * 24 * 60).ok()?
        }
        _ => u32::try_from(-minutes).ok()?,
    };
    Some(if deadline {
        ImportReminder::BeforeDeadline { minutes: before }
    } else {
        ImportReminder::Before { minutes: before }
    })
}

/// Minutes from `at` to `base`, when both are times in a zone or both
/// follow the device.
fn minutes_between(at: &When, base: &When) -> Option<i64> {
    use chrono::TimeZone;
    let utc = |w: &When| match *w {
        When::Zoned { at, tz } => tz
            .from_local_datetime(&at)
            .earliest()
            .map(|t| t.naive_utc()),
        _ => None,
    };
    match (at, base) {
        (When::Floating(a), When::Floating(b)) => Some((*b - *a).num_minutes()),
        (When::Zoned { .. }, When::Zoned { .. }) => Some((utc(base)? - utc(at)?).num_minutes()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_unfolded_and_split() {
        let lines =
            unfold("SUMMARY:a long\r\n  title\r\nDUE;TZID=\"Europe/Berlin\":20301201T090000\n\n");
        assert_eq!(
            lines,
            [
                "SUMMARY:a long title",
                "DUE;TZID=\"Europe/Berlin\":20301201T090000"
            ]
        );
        let p = prop(&lines[1]).unwrap();
        assert_eq!(
            (p.name.as_str(), p.param("TZID"), p.value.as_str()),
            ("DUE", Some("Europe/Berlin"), "20301201T090000")
        );
        let p = prop("x-thing;X-A=\"a:b;c\":v:w").unwrap();
        assert_eq!(
            (p.name.as_str(), p.param("X-A"), p.value.as_str()),
            ("X-THING", Some("a:b;c"), "v:w")
        );
        assert!(prop("no colon").is_none());
    }

    #[test]
    fn text_and_lists() {
        assert_eq!(unescape("a\\, b\\; c\\\\d\\nnext\\N"), "a, b; c\\d\nnext\n");
        assert_eq!(
            text_list("Home,Work\\, later, ,x"),
            ["Home", "Work, later", "x"]
        );
    }

    #[test]
    fn dates_in_every_form() {
        let p = |s: &str| prop(s).unwrap();
        let w = |s: &str| when(&p(s)).map(|w| when_text(&w));
        assert_eq!(w("DUE;VALUE=DATE:20301201").as_deref(), Some("2030-12-01"));
        assert_eq!(w("DUE:20301201").as_deref(), Some("2030-12-01"));
        assert_eq!(
            w("DUE:20301201T093000").as_deref(),
            Some("2030-12-01T09:30")
        );
        assert_eq!(
            w("DUE:20301201T093000Z").as_deref(),
            Some("2030-12-01T09:30[UTC]")
        );
        assert_eq!(
            w("DUE;TZID=Europe/Berlin:20301201T093000").as_deref(),
            Some("2030-12-01T09:30[Europe/Berlin]")
        );
        assert_eq!(
            w("DUE;TZID=/mozilla.org/20050126_1/Europe/Berlin:20301201T093000").as_deref(),
            Some("2030-12-01T09:30[Europe/Berlin]")
        );
        assert_eq!(
            w("DUE;TZID=W. Europe Standard Time:20301201T093000").as_deref(),
            Some("2030-12-01T09:30")
        );
        assert_eq!(w("DUE:tomorrow"), None);
    }

    #[test]
    fn durations() {
        assert_eq!(duration("-PT15M"), Some(-15));
        assert_eq!(duration("PT9H"), Some(540));
        assert_eq!(duration("-P1D"), Some(-1440));
        assert_eq!(duration("-P1W"), Some(-10080));
        assert_eq!(duration("-P1DT2H30M"), Some(-1590));
        assert_eq!(duration("PT0S"), Some(0));
        assert_eq!(duration("15M"), None);
        assert_eq!(duration("P"), None);
    }

    #[test]
    fn reminders_against_start_due_or_a_day() {
        let p = |s: &str| prop(s).unwrap();
        let day = When::Date(NaiveDate::from_ymd_opt(2030, 1, 7).unwrap());
        let at = When::Floating(
            NaiveDate::from_ymd_opt(2030, 1, 7)
                .unwrap()
                .and_hms_opt(19, 0, 0)
                .unwrap(),
        );
        let r = |t: &str, s: Option<&When>, d: Option<&When>| reminder(&p(t), s, d);
        assert_eq!(
            r("TRIGGER:-PT15M", Some(&at), None),
            Some(ImportReminder::Before { minutes: 15 })
        );
        assert_eq!(
            r("TRIGGER:-PT15M", None, Some(&at)),
            Some(ImportReminder::Before { minutes: 15 })
        );
        assert_eq!(
            r("TRIGGER;RELATED=END:-P1D", Some(&at), Some(&day)),
            Some(ImportReminder::BeforeDeadline { minutes: 1440 })
        );
        // Todomu's own export: 09:00 on the day, and 09:00 a day before.
        assert_eq!(
            r("TRIGGER:PT9H", Some(&day), None),
            Some(ImportReminder::Before { minutes: 0 })
        );
        assert_eq!(
            r("TRIGGER:-PT15H", Some(&day), None),
            Some(ImportReminder::Before { minutes: 1440 })
        );
        assert_eq!(r("TRIGGER:PT5M", Some(&at), None), None, "after the time");
        assert_eq!(r("TRIGGER:-PT5M", None, None), None, "no date");
        assert_eq!(
            r("TRIGGER;VALUE=DATE-TIME:20300107T080000Z", None, None),
            Some(ImportReminder::At {
                at: "2030-01-07T08:00[UTC]".into()
            })
        );
    }
}
