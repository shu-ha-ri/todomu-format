//! A list as an iCalendar file of VTODOs (RFC 5545), for other task apps
//! (docs/adr/0050).

use crate::rrule::{self, UntilForm};
use chrono::{DateTime, NaiveDate, NaiveTime, TimeZone, Utc};
use todomu_model::{ReminderBase, Task, TaskState, When};

/// Line ends RFC 5545 asks for.
const CRLF: &str = "\r\n";

/// The writer: what goes in every VTODO.
pub(super) struct Calendar {
    out: String,
    now: DateTime<Utc>,
    /// When an all-day reminder fires (the device's setting).
    all_day_at: NaiveTime,
}

impl Calendar {
    pub fn new(name: &str, now: DateTime<Utc>, all_day_at: NaiveTime) -> Self {
        let mut c = Calendar {
            out: String::new(),
            now,
            all_day_at,
        };
        c.line("BEGIN:VCALENDAR");
        c.line("VERSION:2.0");
        c.line("PRODID:-//Todomu//Todomu export//EN");
        c.line("CALSCALE:GREGORIAN");
        c.prop("X-WR-CALNAME", &text(name));
        c
    }

    pub fn finish(mut self) -> String {
        self.line("END:VCALENDAR");
        self.out
    }

    /// One task, with its parent's id for a sub-task.
    pub fn task(&mut self, t: &Task) {
        self.line("BEGIN:VTODO");
        self.prop("UID", &uid(&t.id.to_string()));
        self.prop("DTSTAMP", &utc(self.now));
        if let Some(at) = ms(t.created_at.wall_ms) {
            self.prop("CREATED", &utc(at));
        }
        if let Some(at) = ms(t.last_touched.wall_ms) {
            self.prop("LAST-MODIFIED", &utc(at));
        }
        self.prop("SUMMARY", &text(&t.title));
        if let Some(n) = &t.notes {
            self.prop("DESCRIPTION", &text(n));
        }
        // A repeat needs a start; the series' own if the task has no date.
        let start = t
            .planned_for
            .or_else(|| t.recurrence.as_ref().map(|r| When::Date(r.start)));
        // DTSTART and DUE in one form (RFC 5545 §3.8.2.3): a day next to a
        // time becomes that day at 00:00, so reminders still count from
        // its midnight.
        let form = start
            .iter()
            .chain(t.deadline.iter())
            .map(form_of)
            .max()
            .unwrap_or(Form::Date);
        let mut start_value = start.map(|w| value(&w, form));
        let mut due_value = t.deadline.map(|w| value(&w, form));
        // DUE must come after DTSTART: keep what matters more, the deadline,
        // unless the repeat needs its start.
        if let (Some(s), Some(d)) = (&start_value, &due_value) {
            if d.1 <= s.1 {
                if t.recurrence.is_some() {
                    due_value = None;
                } else {
                    start_value = None;
                }
            }
        }
        let (has_start, has_due) = (start_value.is_some(), due_value.is_some());
        if let Some((params, v)) = start_value {
            self.prop(&format!("DTSTART{params}"), &v);
        }
        if let Some((params, v)) = due_value {
            self.prop(&format!("DUE{params}"), &v);
        }
        match t.state {
            TaskState::Open => self.line("STATUS:NEEDS-ACTION"),
            TaskState::Done { at } => {
                self.line("STATUS:COMPLETED");
                self.line("PERCENT-COMPLETE:100");
                if let Some(at) = ms(at.wall_ms) {
                    self.prop("COMPLETED", &utc(at));
                }
            }
            TaskState::LetGo { .. } => self.line("STATUS:CANCELLED"),
        }
        if t.flagged {
            self.line("PRIORITY:1");
        }
        if let Some(r) = &t.recurrence {
            let until = match form {
                Form::Date => UntilForm::Date,
                Form::Floating => UntilForm::Floating,
                Form::Utc => UntilForm::Utc,
            };
            self.prop("RRULE", &rrule::write(r, until));
        }
        if let Some(p) = t.parent {
            self.prop("RELATED-TO;RELTYPE=PARENT", &uid(&p.to_string()));
        }
        if !t.tags.is_empty() {
            let tags: Vec<String> = t.tags.iter().map(|g| text(&g.name)).collect();
            self.prop("CATEGORIES", &tags.join(","));
        }
        for r in &t.reminders {
            // Only against a date that was written.
            let (base, related) = match r.base {
                ReminderBase::PlannedFor => (t.planned_for.filter(|_| has_start), ""),
                ReminderBase::Deadline => (t.deadline.filter(|_| has_due), ";RELATED=END"),
            };
            let Some(base) = base else { continue };
            // An all-day date fires at the all-day time, counted from its
            // midnight.
            let minutes = i64::from(r.offset.minutes());
            let after = match base {
                When::Date(_) => {
                    i64::from(chrono::Timelike::num_seconds_from_midnight(&self.all_day_at) / 60)
                        - minutes
                }
                _ => -minutes,
            };
            self.line("BEGIN:VALARM");
            self.line("ACTION:DISPLAY");
            self.prop("DESCRIPTION", &text(&t.title));
            self.prop(&format!("TRIGGER{related}"), &duration(after));
            self.line("END:VALARM");
        }
        self.line("END:VTODO");
    }

    fn prop(&mut self, name: &str, value: &str) {
        self.line(&format!("{name}:{value}"));
    }

    /// Writes `l`, folded at 75 octets (RFC 5545 §3.1), never inside a
    /// character.
    fn line(&mut self, l: &str) {
        let mut room = 75;
        let mut used = 0;
        for c in l.chars() {
            if used + c.len_utf8() > room {
                self.out.push_str(CRLF);
                self.out.push(' ');
                room = 74;
                used = 0;
            }
            self.out.push(c);
            used += c.len_utf8();
        }
        self.out.push_str(CRLF);
    }
}

/// How a date is written, plainest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Form {
    /// `;VALUE=DATE:20261205`
    Date,
    /// `20261205T090000`, following the device.
    Floating,
    /// `20261205T080000Z`
    Utc,
}

fn form_of(w: &When) -> Form {
    match w {
        When::Date(_) => Form::Date,
        When::Floating(_) => Form::Floating,
        When::Zoned { .. } => Form::Utc,
    }
}

/// `w` written in `form` (never plainer than its own): the parameters and
/// the value.
fn value(w: &When, form: Form) -> (&'static str, String) {
    let local = |at: chrono::NaiveDateTime| at.format("%Y%m%dT%H%M%S").to_string();
    match (*w, form) {
        (When::Date(d), Form::Date) => (";VALUE=DATE", date(d)),
        (When::Date(d), Form::Floating) => ("", format!("{}T000000", date(d))),
        (When::Date(d), Form::Utc) => ("", format!("{}T000000Z", date(d))),
        (When::Floating(at), Form::Utc) => ("", format!("{}Z", local(at))),
        (When::Floating(at), _) => ("", local(at)),
        (When::Zoned { at, tz }, _) => match tz.from_local_datetime(&at).earliest() {
            Some(t) => ("", utc(t.with_timezone(&Utc))),
            None => ("", local(at)),
        },
    }
}

fn uid(id: &str) -> String {
    format!("{id}@todomu.app")
}

fn ms(wall_ms: u64) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp_millis(i64::try_from(wall_ms).ok()?)
}

fn utc(t: DateTime<Utc>) -> String {
    t.format("%Y%m%dT%H%M%SZ").to_string()
}

fn date(d: NaiveDate) -> String {
    d.format("%Y%m%d").to_string()
}

/// A TEXT value, escaped (RFC 5545 §3.3.11).
fn text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            c => out.push(c),
        }
    }
    out
}

/// Minutes from the base as a DURATION: `-PT15M`, `PT9H`, `-P1D`.
fn duration(minutes: i64) -> String {
    let sign = if minutes < 0 { "-" } else { "" };
    let m = minutes.unsigned_abs();
    if m == 0 {
        return "PT0S".into();
    }
    if m % (24 * 60) == 0 {
        return format!("{sign}P{}D", m / (24 * 60));
    }
    let (h, m) = (m / 60, m % 60);
    match (h, m) {
        (0, m) => format!("{sign}PT{m}M"),
        (h, 0) => format!("{sign}PT{h}H"),
        (h, m) => format!("{sign}PT{h}H{m}M"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_escaped_and_long_lines_folded() {
        assert_eq!(text("a, b; c\\d\nnext"), "a\\, b\\; c\\\\d\\nnext");
        let mut c = Calendar::new(
            "x",
            DateTime::<Utc>::MIN_UTC,
            NaiveTime::from_hms_opt(9, 0, 0).unwrap(),
        );
        c.out.clear();
        let long = format!("SUMMARY:{}", "ä".repeat(60));
        c.line(&long);
        for l in c.out.split(CRLF).filter(|l| !l.is_empty()) {
            assert!(l.len() <= 75, "{} octets", l.len());
        }
        let unfolded = c.out.replace("\r\n ", "");
        assert_eq!(unfolded, format!("{long}{CRLF}"));
    }

    #[test]
    fn durations() {
        assert_eq!(duration(-15), "-PT15M");
        assert_eq!(duration(540), "PT9H");
        assert_eq!(duration(-1440), "-P1D");
        assert_eq!(duration(-90), "-PT1H30M");
        assert_eq!(duration(0), "PT0S");
    }
}
