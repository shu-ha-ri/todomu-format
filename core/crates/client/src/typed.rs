//! Dates, times and repeats typed in a task's title (docs/adr/0037):
//! "Call mum tomorrow 5pm" is the task "Call mum", planned for tomorrow
//! at 17:00. English and German.
//!
//! One reader for every app, on the device: the entry field asks it as
//! the text changes to highlight what it found ([`typed_task`]), and adding
//! the task asks it again ([`Client::add_typed_task`]). Siri, Shortcuts and
//! tasks shared into the app read the same way
//! ([`Client::add_task_from_outside`]).
//!
//! Each part found is one field: a planned day or time, a deadline ("by
//! Friday"), a repeat ("every Monday"). A part the person chose to keep as
//! plain text (`keep`, by its text) is left in the title. Only the first
//! part of each field counts; later ones stay text. A bare number is never
//! a date ("Read 1984", "Buy 2 apples"), and words that leave no title
//! stay the title ("Tomorrow").

use crate::text::*;
use crate::{Client, ClientError, Env, MonthDay, Recurrence, RecurrenceRule, convert};
use chrono::{Datelike, Days, Months, NaiveDate, NaiveDateTime, NaiveTime, Weekday as W};
use serde::Serialize;
use todomu_model::{When, WhenChoice};

/// Which field a part of the text sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
pub enum TypedKind {
    /// The planned day, or its time.
    Planned,
    /// The deadline, or its time: "by Friday", "bis morgen".
    Deadline,
    /// How the task repeats: "every Monday", "täglich".
    Repeat,
}

/// A part of the text that sets a field, to highlight.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct TypedPart {
    /// Where it starts and ends in the text, in UTF-16 code units (as
    /// Swift's `NSRange`, Kotlin and JavaScript count).
    pub start: u32,
    /// Where it ends, not included.
    pub end: u32,
    /// The words as typed: what to pass in `keep` to keep them as text.
    pub text: String,
    /// Which field it sets.
    pub kind: TypedKind,
}

/// What a typed title means.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct TypedTask {
    /// The title without the parts, trimmed.
    pub title: String,
    /// The text forms of [`crate::text`]: a day, or a local time.
    pub planned_for: Option<String>,
    /// The deadline, in the same forms.
    pub deadline: Option<String>,
    /// How it repeats, when the text says so.
    pub recurrence: Option<Recurrence>,
    /// In the text's order.
    pub parts: Vec<TypedPart>,
}

/// What `text` means, typed at `now` (the device's wall time,
/// `YYYY-MM-DDTHH:MM`). `keep` holds the texts of parts to leave as
/// plain text (compared case- and accent-blind).
pub fn typed_task(text: &str, now: &str, keep: Vec<String>) -> Result<TypedTask, ClientError> {
    let When::Floating(now) = parse_when(now)? else {
        return Err(ClientError::invalid(format!(
            "not a local time (YYYY-MM-DDTHH:MM): {now:?}"
        )));
    };
    Ok(read(text, now, &keep, None).record())
}

// App shell, not the library's API: see the `todomu` crate's docs.
#[doc(hidden)]
impl<E: Env> Client<E> {
    /// Adds a task to `list` from what was typed in the entry field; returns
    /// its id. The title is read as [`typed_task`] reads it, on this
    /// device's clock and zone. When nothing in it plans the task,
    /// `default_planned_for` does (Today passes today).
    pub fn add_typed_task(
        &mut self,
        list: &str,
        text: &str,
        keep: Vec<String>,
        default_planned_for: Option<&str>,
    ) -> Result<String, ClientError> {
        let default = default_planned_for.map(parse_when).transpose()?;
        let read = read(text, self.local_now(), &keep, None);
        let title = read.title.trim();
        if title.is_empty() {
            return Err(ClientError::invalid("an empty title"));
        }
        let id = self.add_task(list, title)?;
        let planned = read.planned.or(default);
        self.set_typed(&id, planned, &read)?;
        Ok(id)
    }

    /// The device's wall time now.
    pub(crate) fn local_now(&mut self) -> NaiveDateTime {
        let tz = self.tz;
        self.now().with_timezone(&tz).naive_local()
    }

    /// The fields a reading found, on a task just added.
    pub(crate) fn set_typed(
        &mut self,
        id: &str,
        planned: Option<When>,
        read: &Read,
    ) -> Result<(), ClientError> {
        if let Some(p) = planned {
            self.set_planned_for(id, Some(&when_text(&p)))?;
        }
        if let Some(d) = read.deadline {
            self.set_deadline(id, Some(&when_text(&d)))?;
        }
        if let Some(r) = &read.recurrence {
            self.set_recurrence(id, Some(r.clone()))?;
        }
        Ok(())
    }
}

/// A reading, in the model's types.
#[derive(Debug)]
pub(crate) struct Read {
    pub title: String,
    pub planned: Option<When>,
    pub deadline: Option<When>,
    pub recurrence: Option<Recurrence>,
    pub parts: Vec<TypedPart>,
}

impl Read {
    fn record(self) -> TypedTask {
        TypedTask {
            title: self.title,
            planned_for: self.planned.as_ref().map(when_text),
            deadline: self.deadline.as_ref().map(when_text),
            recurrence: self.recurrence,
            parts: self.parts,
        }
    }
}

/// One word: what is left of a run of non-spaces without the punctuation
/// around it.
#[derive(Debug)]
struct Word {
    /// Bytes of the word in the text, and the end after its trailing dots.
    start: usize,
    end: usize,
    dot_end: usize,
    /// Folded (lower case, no accents).
    w: String,
    /// It had a dot after it: "28." or "Nov.".
    dot: bool,
}

fn words(text: &str) -> Vec<Word> {
    const LEAD: &[char] = &['(', '[', '{', '"', '\'', '«', '„', '“', '‘'];
    const TRAIL: &[char] = &[
        ',', ';', ':', '!', '?', ')', ']', '}', '"', '\'', '»', '“', '”', '’',
    ];
    let mut out = Vec::new();
    let mut i = 0;
    for run in text.split_inclusive(char::is_whitespace) {
        let at = i;
        i += run.len();
        let run = run.trim_end_matches(char::is_whitespace);
        let lead = run.len() - run.trim_start_matches(LEAD).len();
        let rest = run[lead..].trim_end_matches(TRAIL);
        let core = rest.trim_end_matches('.');
        if core.is_empty() {
            continue;
        }
        out.push(Word {
            start: at + lead,
            end: at + lead + core.len(),
            dot_end: at + lead + rest.len(),
            w: fold(core),
            dot: rest.len() > core.len(),
        });
    }
    out
}

/// What a part means.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Piece {
    Day(NaiveDate),
    Time(NaiveTime),
    Repeat(Rule),
}

/// A repeat before its start is known.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Rule {
    Daily(u32),
    /// On these days; none means the start's weekday.
    Weekly(u32, Vec<W>),
    Monthly(u32),
    Yearly(u32),
}

/// A part found: words `from..to`, and whether it ends with the last
/// word's dot ("28.11.", "Nov.").
#[derive(Debug)]
struct Found {
    from: usize,
    to: usize,
    with_dot: bool,
    piece: Piece,
    deadline: bool,
}

/// A match at a word: how many words it takes, whether it takes the last
/// one's dot, and what it means.
type Hit = (usize, bool, Piece);

/// Reads `text` typed at `now`. With `planned` (a day given from outside),
/// the text plans nothing, and a repeat starts there.
pub(crate) fn read(text: &str, now: NaiveDateTime, keep: &[String], planned: Option<When>) -> Read {
    let words = words(text);
    let today = now.date();
    let r = Reader {
        words: &words,
        today,
    };
    let mut found = Vec::new();
    let mut i = 0;
    while i < words.len() {
        match r.at(i) {
            Some(f) => {
                i = f.to;
                found.push(f);
            }
            None => i += 1 + r.not_a_repeat(i),
        }
    }

    let kept: Vec<String> = keep.iter().map(|k| norm(k)).collect();
    let span = |f: &Found| {
        let end = if f.with_dot {
            words[f.to - 1].dot_end
        } else {
            words[f.to - 1].end
        };
        (words[f.from].start, end)
    };
    let mut slots = Slots::default();
    let mut taken: Vec<(Found, TypedKind)> = Vec::new();
    for f in found {
        let (a, b) = span(&f);
        if kept.contains(&norm(&text[a..b])) {
            continue;
        }
        // A day or time next to a deadline is the deadline's.
        let after_deadline = taken
            .last()
            .is_some_and(|(p, k)| *k == TypedKind::Deadline && p.to == f.from);
        let kind = match f.piece {
            Piece::Repeat(_) => TypedKind::Repeat,
            _ if f.deadline => TypedKind::Deadline,
            Piece::Day(_) if after_deadline && slots.deadline_day.is_none() => TypedKind::Deadline,
            Piece::Time(_) if after_deadline && slots.deadline_time.is_none() => {
                TypedKind::Deadline
            }
            _ if planned.is_some() => continue,
            _ => TypedKind::Planned,
        };
        if slots.fill(kind, &f.piece) {
            taken.push((f, kind));
        }
    }

    let mut title = String::new();
    let mut from = 0;
    for (f, _) in &taken {
        let (a, b) = span(f);
        title.push_str(&text[from..a]);
        title.push(' ');
        from = b;
    }
    title.push_str(&text[from..]);
    let title = if taken.is_empty() {
        text.trim().to_string()
    } else {
        // What a part leaves behind: "Call mum, tomorrow." is "Call mum".
        let stray = |c: char| ",.;:!?-–—()[]{}\"'«»„“”".contains(c);
        title
            .split_whitespace()
            .filter(|w| !w.chars().all(stray))
            .collect::<Vec<_>>()
            .join(" ")
            .trim_end_matches(|c: char| ",;:-–—".contains(c))
            .to_string()
    };
    // Words that leave no title stay the title.
    if title.is_empty() {
        return Read {
            title: text.trim().to_string(),
            planned,
            deadline: None,
            recurrence: None,
            parts: Vec::new(),
        };
    }

    let parts = taken
        .iter()
        .map(|(f, kind)| {
            let (a, b) = span(f);
            TypedPart {
                start: utf16(&text[..a]),
                end: utf16(&text[..b]),
                text: text[a..b].to_string(),
                kind: *kind,
            }
        })
        .collect();

    let when = |day: Option<NaiveDate>, time: Option<NaiveTime>| match (day, time) {
        (Some(d), Some(t)) => Some(When::Floating(d.and_time(t))),
        (Some(d), None) => Some(When::Date(d)),
        // A time alone is its next one: today, or tomorrow once it's past.
        (None, Some(t)) => {
            let d = if t > now.time() {
                today
            } else {
                today.succ_opt().unwrap_or(today)
            };
            Some(When::Floating(d.and_time(t)))
        }
        (None, None) => None,
    };
    let mut planned = planned.or_else(|| when(slots.planned_day, slots.planned_time));
    let deadline = when(slots.deadline_day, slots.deadline_time);
    let recurrence = slots.repeat.map(|rule| {
        let base = planned.map_or(today, |p| p.date());
        let (rec, start) = recurrence(rule, base);
        planned = Some(planned.unwrap_or(When::Date(start)).with_date(start));
        rec
    });
    Read {
        title,
        planned,
        deadline,
        recurrence,
        parts,
    }
}

/// The fields filled so far; only the first of each counts.
#[derive(Default)]
struct Slots {
    planned_day: Option<NaiveDate>,
    planned_time: Option<NaiveTime>,
    deadline_day: Option<NaiveDate>,
    deadline_time: Option<NaiveTime>,
    repeat: Option<Rule>,
}

impl Slots {
    fn fill(&mut self, kind: TypedKind, piece: &Piece) -> bool {
        fn put<T: Clone>(slot: &mut Option<T>, v: &T) -> bool {
            if slot.is_some() {
                return false;
            }
            *slot = Some(v.clone());
            true
        }
        match (kind, piece) {
            (TypedKind::Planned, Piece::Day(d)) => put(&mut self.planned_day, d),
            (TypedKind::Planned, Piece::Time(t)) => put(&mut self.planned_time, t),
            (TypedKind::Deadline, Piece::Day(d)) => put(&mut self.deadline_day, d),
            (TypedKind::Deadline, Piece::Time(t)) => put(&mut self.deadline_time, t),
            (_, Piece::Repeat(r)) => put(&mut self.repeat, r),
            _ => false,
        }
    }
}

/// The repeat starting at its first date on or after `base`.
fn recurrence(rule: Rule, base: NaiveDate) -> (Recurrence, NaiveDate) {
    let mut start = base;
    let rule = match rule {
        Rule::Daily(interval) => RecurrenceRule::Daily { interval },
        Rule::Weekly(interval, days) => {
            if !days.is_empty() {
                while !days.contains(&start.weekday()) {
                    start = start.succ_opt().unwrap_or(start);
                }
            }
            let days = if days.is_empty() {
                vec![start.weekday()]
            } else {
                days
            };
            RecurrenceRule::Weekly {
                interval,
                weekdays: days.into_iter().map(convert::weekday).collect(),
            }
        }
        Rule::Monthly(interval) => RecurrenceRule::Monthly {
            interval,
            day: MonthDay::Day {
                day: start.day() as u8,
            },
        },
        Rule::Yearly(interval) => RecurrenceRule::Yearly {
            interval,
            month: start.month(),
            day: MonthDay::Day {
                day: start.day() as u8,
            },
        },
    };
    (
        Recurrence {
            rule,
            start: date_text(start),
            from_completion: false,
            ends: None,
        },
        start,
    )
}

/// Text to compare with `keep`: folded, single spaces.
fn norm(s: &str) -> String {
    fold(s).split_whitespace().collect::<Vec<_>>().join(" ")
}

fn utf16(s: &str) -> u32 {
    u32::try_from(s.encode_utf16().count()).unwrap_or(u32::MAX)
}

struct Reader<'a> {
    words: &'a [Word],
    today: NaiveDate,
}

impl Reader<'_> {
    fn w(&self, i: usize) -> &str {
        self.words.get(i).map_or("", |w| w.w.as_str())
    }

    fn is(&self, i: usize, options: &[&str]) -> bool {
        options.contains(&self.w(i))
    }

    /// The part starting at word `i`, if any.
    fn at(&self, i: usize) -> Option<Found> {
        let found = |n: usize, with_dot: bool, piece: Piece, deadline: bool| Found {
            from: i,
            to: i + n,
            with_dot,
            piece,
            deadline,
        };
        if let Some((n, rule)) = self.repeat(i) {
            return Some(found(n, false, Piece::Repeat(rule), false));
        }
        // "by Friday", "bis zum 28.11.", "by 5pm".
        if self.is(i, &["by", "bis"]) {
            let skip = usize::from(self.w(i) == "bis" && self.is(i + 1, &["zum", "am"]));
            let j = i + 1 + skip;
            if let Some((n, dot, piece)) = self.day(j).or_else(|| self.time(j)) {
                return Some(found(1 + skip + n, dot, piece, true));
            }
        }
        // "on Monday", "am Freitag".
        if self.is(i, &["on", "am"]) {
            if let Some((n, dot, piece)) = self.day(i + 1) {
                return Some(found(1 + n, dot, piece, false));
            }
        }
        // "at 5pm", "um 17 Uhr".
        if self.is(i, &["at", "um", "@"]) {
            if let Some((n, dot, piece)) = self.time(i + 1) {
                return Some(found(1 + n, dot, piece, false));
            }
        }
        let (n, dot, piece) = self.day(i).or_else(|| self.time(i))?;
        Some(found(n, dot, piece, false))
    }

    // ---- days ----

    fn day(&self, i: usize) -> Option<Hit> {
        let today = self.today;
        let day = |n: usize, d: NaiveDate| Some((n, false, Piece::Day(d)));
        let w = self.w(i);
        match w {
            "today" | "heute" => return day(1 + self.part_of_day(i + 1), today),
            "tomorrow" | "morgen" => {
                return day(1 + self.part_of_day(i + 1), today.succ_opt()?);
            }
            "ubermorgen" | "uebermorgen" => return day(1, today.checked_add_days(Days::new(2))?),
            _ => {}
        }
        if w == "day" && self.w(i + 1) == "after" && self.w(i + 2) == "tomorrow" {
            return day(3, today.checked_add_days(Days::new(2))?);
        }
        if let Some(d) = weekday(w) {
            return day(1, coming(today, d));
        }
        // "next Friday", "nächsten Freitag": the coming one, as "Friday".
        let next = [
            "next",
            "this",
            "nachsten",
            "nachster",
            "nachste",
            "naechsten",
            "naechster",
            "naechste",
            "kommenden",
            "kommender",
            "diesen",
        ];
        if self.is(i, &next) {
            if let Some(d) = weekday(self.w(i + 1)) {
                return day(2, coming(today, d));
            }
        }
        // "next week", "nächste Woche": Monday.
        if self.is(i, &["next", "nachste", "naechste", "kommende"])
            && self.is(i + 1, &["week", "woche"])
        {
            return day(2, WhenChoice::NextWeek.day(today));
        }
        if (w == "this" && self.w(i + 1) == "weekend")
            || (self.is(i, &["am", "dieses"]) && self.w(i + 1) == "wochenende")
        {
            return day(2, WhenChoice::Weekend.day(today));
        }
        // "in 3 days", "in einer Woche".
        if w == "in" {
            if let (Some(n), Some(unit)) = (number(self.w(i + 1)), unit(self.w(i + 2))) {
                let d = match unit {
                    Unit::Day => today.checked_add_days(Days::new(n.into())),
                    Unit::Week => today.checked_add_days(Days::new(u64::from(n) * 7)),
                    Unit::Month => today.checked_add_months(Months::new(n)),
                    Unit::Year => today.checked_add_months(Months::new(n.checked_mul(12)?)),
                };
                return day(3, d?);
            }
        }
        self.date(i)
    }

    /// "morning", "Abend" after today or tomorrow: part of the day, no time.
    fn part_of_day(&self, i: usize) -> usize {
        let parts = [
            "morning",
            "afternoon",
            "evening",
            "night",
            "fruh",
            "morgen",
            "vormittag",
            "mittag",
            "nachmittag",
            "abend",
            "nacht",
        ];
        usize::from(self.is(i, &parts))
    }

    /// A written date: "Nov 28", "28 November 2026", "28. Nov", "28.11.",
    /// "28.11.2026", "2026-11-28".
    fn date(&self, i: usize) -> Option<Hit> {
        let word = self.words.get(i)?;
        let w = word.w.as_str();
        if let Ok(d) = NaiveDate::parse_from_str(w, "%Y-%m-%d") {
            return (w.len() == 10).then_some((1, false, Piece::Day(d)));
        }
        let numbers: Vec<&str> = w.split('.').collect();
        if numbers.len() > 1
            && numbers
                .iter()
                .all(|p| p.bytes().all(|b| b.is_ascii_digit()))
        {
            let n = |s: &str| s.parse::<u32>().ok();
            let short = |s: &str| (1..=2).contains(&s.len());
            return match numbers[..] {
                // "28.11." needs its dot: "2.5" is a number.
                [d, m] if word.dot && short(d) && short(m) => {
                    Some((1, true, Piece::Day(self.next_date(n(m)?, n(d)?)?)))
                }
                [d, m, y] if short(d) && short(m) && y.len() == 4 => {
                    let date = NaiveDate::from_ymd_opt(n(y)? as i32, n(m)?, n(d)?)?;
                    Some((1, false, Piece::Day(date)))
                }
                _ => None,
            };
        }
        // "Nov 28", "November 28th 2026".
        if let Some(m) = month(w) {
            let d = day_number(self.w(i + 1))?;
            if let Some(y) = year(self.w(i + 2)) {
                let date = NaiveDate::from_ymd_opt(y, m, d)?;
                return Some((3, self.dot(i + 2), Piece::Day(date)));
            }
            return Some((2, false, Piece::Day(self.next_date(m, d)?)));
        }
        // "28 Nov", "28. November", "28th of November 2026".
        let d = day_number(w)?;
        let of = usize::from(self.w(i + 1) == "of");
        let m = month(self.w(i + 1 + of))?;
        let n = 2 + of;
        if let Some(y) = year(self.w(i + n)) {
            let date = NaiveDate::from_ymd_opt(y, m, d)?;
            return Some((n + 1, false, Piece::Day(date)));
        }
        Some((n, self.dot(i + n - 1), Piece::Day(self.next_date(m, d)?)))
    }

    /// Word `i` ends with an abbreviation's dot ("Nov."): part of the date.
    fn dot(&self, i: usize) -> bool {
        self.words
            .get(i)
            .is_some_and(|w| w.dot && month(&w.w).is_some() && w.w.len() <= 4)
    }

    /// Month and day without a year: the next such date, today included.
    fn next_date(&self, m: u32, d: u32) -> Option<NaiveDate> {
        let y = self.today.year();
        let this = NaiveDate::from_ymd_opt(y, m, d);
        match this {
            Some(date) if date >= self.today => Some(date),
            _ => NaiveDate::from_ymd_opt(y + 1, m, d),
        }
    }

    // ---- times ----

    /// "5pm", "5 pm", "9:30am", "17:00", "17 Uhr", "17.30 Uhr". A bare
    /// number is not a time.
    fn time(&self, i: usize) -> Option<Hit> {
        let word = self.words.get(i)?;
        let w = word.w.as_str();
        let digits = w.bytes().take_while(u8::is_ascii_digit).count();
        if !(1..=2).contains(&digits) {
            return None;
        }
        let h: u32 = w[..digits].parse().ok()?;
        let mut rest = &w[digits..];
        let mut minutes = None;
        let mut sep = None;
        if let Some(c) = rest.chars().next().filter(|c| *c == ':' || *c == '.') {
            let m = &rest[1..];
            if m.len() < 2 || !m.as_bytes()[..2].iter().all(u8::is_ascii_digit) {
                return None;
            }
            minutes = Some(m[..2].parse::<u32>().ok()?);
            sep = Some(c);
            rest = &m[2..];
        }
        let m = minutes.unwrap_or(0);
        let twelve = |pm: bool| -> Option<NaiveTime> {
            if !(1..=12).contains(&h) {
                return None;
            }
            let h = match (h, pm) {
                (12, false) => 0,
                (12, true) => 12,
                (h, true) => h + 12,
                (h, false) => h,
            };
            NaiveTime::from_hms_opt(h, m, 0)
        };
        let meridiem = |s: &str| match s {
            "am" | "a.m" => Some(false),
            "pm" | "p.m" => Some(true),
            _ => None,
        };
        let time = |n: usize, dot: bool, t: Option<NaiveTime>| Some((n, dot, Piece::Time(t?)));
        if sep == Some('.') {
            // "17.30" is a time only before "Uhr".
            return match (rest, self.w(i + 1)) {
                ("", "uhr") => time(2, false, NaiveTime::from_hms_opt(h, m, 0)),
                ("uhr", _) => time(1, false, NaiveTime::from_hms_opt(h, m, 0)),
                _ => None,
            };
        }
        if let Some(pm) = meridiem(rest) {
            return time(1, word.dot && rest.contains('.'), twelve(pm));
        }
        if rest == "uhr" {
            return time(1, false, NaiveTime::from_hms_opt(h, m, 0));
        }
        if !rest.is_empty() {
            return None;
        }
        let next = self.words.get(i + 1);
        if let Some(pm) = meridiem(self.w(i + 1)) {
            let dot = next.is_some_and(|n| n.dot && n.w.contains('.'));
            return time(2, dot, twelve(pm));
        }
        if self.w(i + 1) == "uhr" {
            return time(2, false, NaiveTime::from_hms_opt(h, m, 0));
        }
        if sep == Some(':') {
            return time(1, false, NaiveTime::from_hms_opt(h, m, 0));
        }
        None
    }

    // ---- repeats ----

    /// "every Monday", "daily", "alle 2 Wochen", "werktags".
    fn repeat(&self, i: usize) -> Option<(usize, Rule)> {
        const WORKDAYS: [W; 5] = [W::Mon, W::Tue, W::Wed, W::Thu, W::Fri];
        let w = self.w(i);
        let one = |r: Rule| Some((1, r));
        match w {
            "daily" | "taglich" => return one(Rule::Daily(1)),
            "weekly" | "wochentlich" => return one(Rule::Weekly(1, Vec::new())),
            "monthly" | "monatlich" => return one(Rule::Monthly(1)),
            "yearly" | "annually" | "jahrlich" => return one(Rule::Yearly(1)),
            "weekdays" | "werktags" | "wochentags" => {
                return one(Rule::Weekly(1, WORKDAYS.to_vec()));
            }
            _ => {}
        }
        // "Mondays", "montags".
        if let Some(d) = w.strip_suffix('s').and_then(weekday) {
            let (to, rule) = self.more_days(i + 1, 1, vec![d]);
            return Some((to - i, rule));
        }
        let every = ["every", "jeden", "jede", "jedes", "jeder"];
        let (mut j, mut interval) = if self.is(i, &every) {
            (i + 1, None)
        } else if w == "alle" {
            // "alle 2 Wochen" needs its number.
            let n = number(self.w(i + 1))?;
            (i + 2, Some(n))
        } else {
            return None;
        };
        if interval.is_none() {
            if let Some(n) = ordinal(self.w(j)).or_else(|| number(self.w(j)).filter(|n| *n > 1)) {
                interval = Some(n);
                j += 1;
            }
        }
        let n = interval.unwrap_or(1);
        if !(1..=todomu_model::REPEAT_MAX_INTERVAL).contains(&n) {
            return None;
        }
        let used = j + 1 - i;
        let x = self.w(j);
        if let Some(u) = unit(x) {
            let rule = match u {
                Unit::Day => Rule::Daily(n),
                Unit::Week => Rule::Weekly(n, Vec::new()),
                Unit::Month => Rule::Monthly(n),
                Unit::Year => Rule::Yearly(n),
            };
            return Some((used, rule));
        }
        if matches!(x, "weekday" | "werktag" | "wochentag") {
            return Some((used, Rule::Weekly(n, WORKDAYS.to_vec())));
        }
        if matches!(x, "weekend" | "wochenende") {
            return Some((used, Rule::Weekly(n, vec![W::Sat, W::Sun])));
        }
        let d = weekday(x)?;
        let (to, rule) = self.more_days(j + 1, n, vec![d]);
        Some((to - i, rule))
    }

    /// After "every" that isn't a repeat ("every 2nd Tuesday"): how many
    /// words go with it, so none of them is read on its own.
    fn not_a_repeat(&self, i: usize) -> usize {
        if !self.is(i, &["every", "jeden", "jede", "jedes", "jeder", "alle"]) {
            return 0;
        }
        let mut n = 0;
        while let Some(w) = self.words.get(i + 1 + n).map(|w| w.w.as_str()) {
            let part = number(w).is_some()
                || ordinal(w).is_some()
                || day_number(w).is_some()
                || weekday(w).is_some()
                || unit(w).is_some()
                || matches!(w, "and" | "und");
            if !part {
                break;
            }
            n += 1;
        }
        n
    }

    /// More weekdays after the first: "Monday and Thursday", "Mo, Mi und
    /// Fr" (full names). Returns the word after the last and the rule.
    fn more_days(&self, mut i: usize, interval: u32, mut days: Vec<W>) -> (usize, Rule) {
        loop {
            let and = usize::from(self.is(i, &["and", "und"]));
            let Some(d) = weekday(self.w(i + and)) else {
                break;
            };
            if !days.contains(&d) {
                days.push(d);
            }
            i += and + 1;
        }
        days.sort_by_key(W::num_days_from_monday);
        (i, Rule::Weekly(interval, days))
    }
}

/// The coming `day`: never today.
fn coming(today: NaiveDate, day: W) -> NaiveDate {
    let ahead = (7 + day.num_days_from_monday() - today.weekday().num_days_from_monday()) % 7;
    let ahead = if ahead == 0 { 7 } else { ahead };
    today
        .checked_add_days(Days::new(ahead.into()))
        .unwrap_or(today)
}

fn weekday(w: &str) -> Option<W> {
    Some(match w {
        "monday" | "montag" => W::Mon,
        "tuesday" | "dienstag" => W::Tue,
        "wednesday" | "mittwoch" => W::Wed,
        "thursday" | "donnerstag" => W::Thu,
        "friday" | "freitag" => W::Fri,
        "saturday" | "samstag" | "sonnabend" => W::Sat,
        "sunday" | "sonntag" => W::Sun,
        _ => return None,
    })
}

fn month(w: &str) -> Option<u32> {
    Some(match w {
        "january" | "jan" | "januar" | "janner" => 1,
        "february" | "feb" | "februar" => 2,
        "march" | "mar" | "marz" | "maerz" => 3,
        "april" | "apr" => 4,
        "may" | "mai" => 5,
        "june" | "jun" | "juni" => 6,
        "july" | "jul" | "juli" => 7,
        "august" | "aug" => 8,
        "september" | "sep" | "sept" => 9,
        "october" | "oct" | "oktober" | "okt" => 10,
        "november" | "nov" => 11,
        "december" | "dec" | "dezember" | "dez" => 12,
        _ => return None,
    })
}

/// A day of the month: "28", "28th", "1st".
fn day_number(w: &str) -> Option<u32> {
    let digits = w.bytes().take_while(u8::is_ascii_digit).count();
    if !(1..=2).contains(&digits) || !matches!(&w[digits..], "" | "st" | "nd" | "rd" | "th") {
        return None;
    }
    w[..digits].parse().ok().filter(|d| (1..=31).contains(d))
}

fn year(w: &str) -> Option<i32> {
    (w.len() == 4 && w.bytes().all(|b| b.is_ascii_digit()))
        .then(|| w.parse().ok())
        .flatten()
        .filter(|y| (2000..=2999).contains(y))
}

/// A count: "3", "a", "two", "einer", "zwei".
fn number(w: &str) -> Option<u32> {
    if !w.is_empty() && w.len() <= 3 && w.bytes().all(|b| b.is_ascii_digit()) {
        return w.parse().ok().filter(|n| *n > 0);
    }
    Some(match w {
        "a" | "an" | "one" | "ein" | "eine" | "einen" | "einem" | "einer" | "eins" => 1,
        "two" | "zwei" => 2,
        "three" | "drei" => 3,
        "four" | "vier" => 4,
        "five" | "funf" | "fuenf" => 5,
        "six" | "sechs" => 6,
        "seven" | "sieben" => 7,
        "eight" | "acht" => 8,
        "nine" | "neun" => 9,
        "ten" | "zehn" => 10,
        "eleven" | "elf" => 11,
        "twelve" | "zwolf" | "zwoelf" => 12,
        _ => return None,
    })
}

/// "every other week", "jede zweite Woche".
fn ordinal(w: &str) -> Option<u32> {
    Some(match w {
        "other" | "second" | "zweite" | "zweiten" | "zweites" => 2,
        "third" | "dritte" | "dritten" | "drittes" => 3,
        "fourth" | "vierte" | "vierten" | "viertes" => 4,
        _ => return None,
    })
}

#[derive(Clone, Copy)]
enum Unit {
    Day,
    Week,
    Month,
    Year,
}

fn unit(w: &str) -> Option<Unit> {
    Some(match w {
        "day" | "days" | "tag" | "tage" | "tagen" => Unit::Day,
        "week" | "weeks" | "woche" | "wochen" => Unit::Week,
        "month" | "months" | "monat" | "monate" | "monaten" => Unit::Month,
        "year" | "years" | "jahr" | "jahre" | "jahren" => Unit::Year,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RecurrenceRule as R, Weekday as D};

    /// Friday 20 November 2026, 10:00 on the device.
    const NOW: &str = "2026-11-20T10:00";

    fn t(text: &str) -> TypedTask {
        typed_task(text, NOW, Vec::new()).unwrap()
    }

    fn keep(text: &str, keep: &[&str]) -> TypedTask {
        typed_task(text, NOW, keep.iter().map(|k| k.to_string()).collect()).unwrap()
    }

    fn title(text: &str) -> String {
        t(text).title
    }

    fn day(text: &str) -> Option<String> {
        t(&format!("Call mum {text}")).planned_for
    }

    fn rule(text: &str) -> (R, String) {
        let r = t(&format!("Water plants {text}")).recurrence.expect(text);
        assert_eq!(r.ends, None);
        assert!(!r.from_completion);
        (r.rule, r.start)
    }

    fn weekly(interval: u32, weekdays: &[D]) -> R {
        R::Weekly {
            interval,
            weekdays: weekdays.to_vec(),
        }
    }

    fn monthly(interval: u32, day: u8) -> R {
        R::Monthly {
            interval,
            day: MonthDay::Day { day },
        }
    }

    fn untouched(text: &str) {
        let r = t(text);
        assert_eq!(r.title, text, "{text}");
        assert!(r.parts.is_empty(), "{text}: {:?}", r.parts);
        assert_eq!(
            (r.planned_for, r.deadline, r.recurrence),
            (None, None, None),
            "{text}"
        );
    }

    #[test]
    fn the_issue_example() {
        let r = t("Call mum tomorrow 5pm");
        assert_eq!(r.title, "Call mum");
        assert_eq!(r.planned_for.as_deref(), Some("2026-11-21T17:00"));
        let parts: Vec<_> = r.parts.iter().map(|p| (p.text.as_str(), p.kind)).collect();
        assert_eq!(
            parts,
            [
                ("tomorrow", TypedKind::Planned),
                ("5pm", TypedKind::Planned)
            ]
        );
        assert_eq!((r.parts[0].start, r.parts[0].end), (9, 17));
    }

    #[test]
    fn relative_days() {
        for (text, want) in [
            ("today", "2026-11-20"),
            ("tomorrow", "2026-11-21"),
            ("day after tomorrow", "2026-11-22"),
            // A weekday is the coming one, never today.
            ("Monday", "2026-11-23"),
            ("on Monday", "2026-11-23"),
            ("friday", "2026-11-27"),
            ("next Friday", "2026-11-27"),
            ("this Sunday", "2026-11-22"),
            ("next week", "2026-11-23"),
            ("this weekend", "2026-11-21"),
            ("in 3 days", "2026-11-23"),
            ("in two weeks", "2026-12-04"),
            ("in a month", "2026-12-20"),
            ("in 1 year", "2027-11-20"),
            ("tomorrow morning", "2026-11-21"),
            ("heute", "2026-11-20"),
            ("morgen", "2026-11-21"),
            ("Übermorgen", "2026-11-22"),
            ("am Montag", "2026-11-23"),
            ("nächsten Dienstag", "2026-11-24"),
            ("nächste Woche", "2026-11-23"),
            ("am Wochenende", "2026-11-21"),
            ("in einer Woche", "2026-11-27"),
            ("in 2 Tagen", "2026-11-22"),
            ("heute Abend", "2026-11-20"),
        ] {
            assert_eq!(day(text).as_deref(), Some(want), "{text}");
            assert_eq!(title(&format!("Call mum {text}")), "Call mum", "{text}");
        }
    }

    #[test]
    fn written_dates() {
        for (text, want) in [
            ("Nov 28", "2026-11-28"),
            ("Nov. 28", "2026-11-28"),
            ("November 28th", "2026-11-28"),
            ("28 Nov", "2026-11-28"),
            ("28th of November", "2026-11-28"),
            ("on 28 November 2027", "2027-11-28"),
            ("Nov 28 2027", "2027-11-28"),
            ("28. November", "2026-11-28"),
            ("28. Nov.", "2026-11-28"),
            ("28.11.", "2026-11-28"),
            ("am 28.11.", "2026-11-28"),
            ("28.11.2027", "2027-11-28"),
            ("2026-11-28", "2026-11-28"),
            ("1. März", "2027-03-01"),
            // Today is still this year's; a day gone by is next year's.
            ("Nov 20", "2026-11-20"),
            ("Nov 3", "2027-11-03"),
            ("3.11.", "2027-11-03"),
        ] {
            assert_eq!(day(text).as_deref(), Some(want), "{text}");
            assert_eq!(title(&format!("Call mum {text}")), "Call mum", "{text}");
        }
        // Days that don't exist aren't dates.
        for text in ["Pay Feb 30", "Pay 31.11.", "Pay 2026-02-30", "Pay 32 Nov"] {
            untouched(text);
        }
    }

    #[test]
    fn times() {
        for (text, want) in [
            ("5pm", "2026-11-20T17:00"),
            ("5 pm", "2026-11-20T17:00"),
            ("at 5PM", "2026-11-20T17:00"),
            ("9:30am", "2026-11-21T09:30"),
            ("5 p.m.", "2026-11-20T17:00"),
            ("12pm", "2026-11-20T12:00"),
            ("12am", "2026-11-21T00:00"),
            ("17:00", "2026-11-20T17:00"),
            ("at 17:45", "2026-11-20T17:45"),
            ("um 17 Uhr", "2026-11-20T17:00"),
            ("17:30 Uhr", "2026-11-20T17:30"),
            ("17.30 Uhr", "2026-11-20T17:30"),
            ("um 8uhr", "2026-11-21T08:00"),
            // A time alone is its next one: past 10:00, so tomorrow.
            ("9:30", "2026-11-21T09:30"),
            ("10:00", "2026-11-21T10:00"),
            ("10:01", "2026-11-20T10:01"),
            ("tomorrow at 9am", "2026-11-21T09:00"),
            ("5pm tomorrow", "2026-11-21T17:00"),
            ("morgen um 17 Uhr", "2026-11-21T17:00"),
            ("Monday 8:15", "2026-11-23T08:15"),
            ("Nov 28 at 2pm", "2026-11-28T14:00"),
            // A day typed with it keeps a time that's past.
            ("today 9am", "2026-11-20T09:00"),
        ] {
            assert_eq!(day(text).as_deref(), Some(want), "{text}");
            assert_eq!(title(&format!("Call mum {text}")), "Call mum", "{text}");
        }
        for text in [
            "Meet at 5",
            "Meet 13pm",
            "Meet 25:00",
            "Meet 9:75",
            "Treffen um 5",
        ] {
            untouched(text);
        }
    }

    #[test]
    fn by_sets_the_deadline() {
        let r = t("Send report by Friday");
        assert_eq!(r.title, "Send report");
        assert_eq!(r.deadline.as_deref(), Some("2026-11-27"));
        assert_eq!(r.planned_for, None);
        assert_eq!(r.parts[0].kind, TypedKind::Deadline);
        assert_eq!(r.parts[0].text, "by Friday");

        // A time next to it is the deadline's.
        let r = t("Send report by Friday 5pm");
        assert_eq!(r.deadline.as_deref(), Some("2026-11-27T17:00"));
        assert_eq!(r.planned_for, None);
        assert!(r.parts.iter().all(|p| p.kind == TypedKind::Deadline));
        let r = t("Send report by 5pm Friday");
        assert_eq!(r.deadline.as_deref(), Some("2026-11-27T17:00"));

        // Both: planned for one day, due another.
        let r = t("Pay rent tomorrow by Dec 1");
        assert_eq!(r.title, "Pay rent");
        assert_eq!(r.planned_for.as_deref(), Some("2026-11-21"));
        assert_eq!(r.deadline.as_deref(), Some("2026-12-01"));

        let deadline = |text: &str| t(text).deadline;
        assert_eq!(
            deadline("Steuer bis Freitag").as_deref(),
            Some("2026-11-27")
        );
        assert_eq!(
            deadline("Steuer bis zum 28.11.").as_deref(),
            Some("2026-11-28")
        );
        assert_eq!(
            deadline("Steuer bis morgen 12 Uhr").as_deref(),
            Some("2026-11-21T12:00")
        );
        assert_eq!(deadline("Book by 6pm").as_deref(), Some("2026-11-20T18:00"));
        untouched("Stand by me");
        untouched("Pay by card");
    }

    #[test]
    fn repeats() {
        use D::*;
        let today = || "2026-11-20".to_string();
        let monday = || "2026-11-23".to_string();
        let daily = |interval| R::Daily { interval };
        let workdays = [Mon, Tue, Wed, Thu, Fri];
        for (text, want) in [
            ("every day", (daily(1), today())),
            ("daily", (daily(1), today())),
            ("täglich", (daily(1), today())),
            ("jeden Tag", (daily(1), today())),
            ("every other day", (daily(2), today())),
            ("every 3 days", (daily(3), today())),
            ("alle 3 Tage", (daily(3), today())),
            // A weekday series starts on its first day.
            ("every Monday", (weekly(1, &[Mon]), monday())),
            ("jeden Montag", (weekly(1, &[Mon]), monday())),
            ("Mondays", (weekly(1, &[Mon]), monday())),
            ("montags", (weekly(1, &[Mon]), monday())),
            ("every other Monday", (weekly(2, &[Mon]), monday())),
            (
                "every Thursday and Monday",
                (weekly(1, &[Mon, Thu]), monday()),
            ),
            (
                "jeden Montag, Mittwoch und Freitag",
                (weekly(1, &[Mon, Wed, Fri]), today()),
            ),
            ("weekly", (weekly(1, &[Fri]), today())),
            ("every week", (weekly(1, &[Fri]), today())),
            ("every 2 weeks", (weekly(2, &[Fri]), today())),
            ("alle zwei Wochen", (weekly(2, &[Fri]), today())),
            ("jede zweite Woche", (weekly(2, &[Fri]), today())),
            ("weekdays", (weekly(1, &workdays), today())),
            ("werktags", (weekly(1, &workdays), today())),
            ("every weekday", (weekly(1, &workdays), today())),
            (
                "every weekend",
                (weekly(1, &[Sat, Sun]), "2026-11-21".into()),
            ),
            ("every month", (monthly(1, 20), today())),
            ("monthly", (monthly(1, 20), today())),
            ("monatlich", (monthly(1, 20), today())),
            ("every 3 months", (monthly(3, 20), today())),
            (
                "every year",
                (
                    R::Yearly {
                        interval: 1,
                        month: 11,
                        day: MonthDay::Day { day: 20 },
                    },
                    today(),
                ),
            ),
            (
                "jährlich",
                (
                    R::Yearly {
                        interval: 1,
                        month: 11,
                        day: MonthDay::Day { day: 20 },
                    },
                    today(),
                ),
            ),
        ] {
            assert_eq!(rule(text), want, "{text}");
            assert_eq!(
                title(&format!("Water plants {text}")),
                "Water plants",
                "{text}"
            );
        }
    }

    #[test]
    fn a_repeat_plans_its_first_date() {
        let r = t("Gym every Monday 7am");
        assert_eq!(r.title, "Gym");
        assert_eq!(r.planned_for.as_deref(), Some("2026-11-23T07:00"));
        assert_eq!(r.recurrence.unwrap().start, "2026-11-23");

        let r = t("Water plants every day");
        assert_eq!(r.planned_for.as_deref(), Some("2026-11-20"));

        // 9:00 has passed today: from tomorrow.
        let r = t("Stretch every day 9am");
        assert_eq!(r.planned_for.as_deref(), Some("2026-11-21T09:00"));
        assert_eq!(r.recurrence.unwrap().start, "2026-11-21");

        // A typed day starts the series.
        let r = t("Pay rent every month Dec 1");
        assert_eq!(r.title, "Pay rent");
        assert_eq!(r.planned_for.as_deref(), Some("2026-12-01"));
        let rec = r.recurrence.unwrap();
        assert_eq!(
            (rec.rule, rec.start.as_str()),
            (monthly(1, 1), "2026-12-01")
        );
    }

    #[test]
    fn repeats_it_cannot_express_stay_text() {
        for text in [
            "Water plants every 2nd Tuesday",
            "Every little thing",
            "Call every now and then",
            "Cut hair every 0 days",
            "Lunch every 200 days",
        ] {
            untouched(text);
        }
    }

    #[test]
    fn words_that_only_look_like_dates() {
        for text in [
            "Read 1984",
            "Buy 2 apples",
            "Room 101",
            "Pay 12.50",
            "Update to 2.5",
            "Call 555-1234",
            "Mayday",
            "Read March of the Penguins",
            "Ask May about it",
            "Sun cream",
            "Plan weekend trip",
            "Fix 5th floor door",
            "Put 3 bags in 2 boxes",
            "Buy 2 kg in 1 shop",
            "Season 3 episode 12",
        ] {
            untouched(text);
        }
    }

    #[test]
    fn kept_parts_stay_text() {
        let r = keep("Call mum tomorrow 5pm", &["tomorrow"]);
        assert_eq!(r.title, "Call mum tomorrow");
        assert_eq!(r.planned_for.as_deref(), Some("2026-11-20T17:00"));
        assert_eq!(r.parts.len(), 1);

        // Case and accents aside.
        let r = keep("Report bis Übermorgen", &["BIS UBERMORGEN"]);
        assert_eq!(r.title, "Report bis Übermorgen");
        assert_eq!(r.deadline, None);

        // Keeping the deadline's day leaves its time a planned one.
        let r = keep("Report by Friday 5pm", &["by Friday"]);
        assert_eq!(r.title, "Report by Friday");
        assert_eq!(r.deadline, None);
        assert_eq!(r.planned_for.as_deref(), Some("2026-11-20T17:00"));
    }

    #[test]
    fn the_first_of_each_field_counts() {
        let r = t("Call Monday or Tuesday");
        assert_eq!(r.title, "Call or Tuesday");
        assert_eq!(r.planned_for.as_deref(), Some("2026-11-23"));
        assert_eq!(r.parts.len(), 1);
    }

    #[test]
    fn words_alone_stay_the_title() {
        for text in ["Tomorrow", "every day", "Friday 5pm", "  morgen  "] {
            let r = t(text);
            assert_eq!(r.title, text.trim(), "{text}");
            assert!(r.parts.is_empty(), "{text}");
            assert_eq!(r.planned_for, None, "{text}");
        }
    }

    #[test]
    fn punctuation_around_parts() {
        assert_eq!(title("Call mum, tomorrow."), "Call mum");
        assert_eq!(title("Tomorrow: call mum"), "call mum");
        assert_eq!(title("Call mum (tomorrow)"), "Call mum");
        assert_eq!(title("Call mum - Friday!"), "Call mum");
        // The dot of "28.11." is the date's.
        assert_eq!(t("Call mum 28.11.").parts[0].text, "28.11.");
    }

    #[test]
    fn spans_count_utf16() {
        let text = "Über 🎉 morgen kaufen";
        let r = t(text);
        assert_eq!(r.title, "Über 🎉 kaufen");
        let p = &r.parts[0];
        // "Über " is 5 units, the emoji 2, the space 1.
        assert_eq!((p.start, p.end), (8, 14));
        let units: Vec<u16> = text.encode_utf16().collect();
        assert_eq!(
            String::from_utf16(&units[p.start as usize..p.end as usize]).unwrap(),
            "morgen"
        );
    }

    #[test]
    fn the_device_day_decides() {
        let at = |text: &str, now: &str| typed_task(text, now, Vec::new()).unwrap().planned_for;
        // Either side of midnight, "tomorrow" is a different day.
        assert_eq!(
            at("Call tomorrow", "2026-11-20T23:59").as_deref(),
            Some("2026-11-21")
        );
        assert_eq!(
            at("Call tomorrow", "2026-11-21T00:01").as_deref(),
            Some("2026-11-22")
        );
        // Typed values follow the device: a local time, no zone.
        assert_eq!(
            at("Call 9am", "2026-11-20T23:59").as_deref(),
            Some("2026-11-21T09:00")
        );
        assert!(typed_task("Call", "2026-11-20", Vec::new()).is_err());
    }
}
