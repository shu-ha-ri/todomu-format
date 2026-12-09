//! Todoist's export: a project as a CSV file, or a backup zip of them, in
//! the format Todoist documents ("Format a CSV file to import into
//! Todoist"): columns `TYPE, CONTENT, DESCRIPTION, PRIORITY, INDENT,
//! AUTHOR, RESPONSIBLE, DATE, DATE_LANG, TIMEZONE, DURATION,
//! DURATION_UNIT`, newer files also `DEADLINE, DEADLINE_LANG`.
//!
//! - `TYPE` is `task`, `section` or `note` (a comment on the task above).
//! - `CONTENT` is the title; `@label` words in it are labels.
//! - `PRIORITY` 1 is p1, the highest; 4 is p4, no priority.
//! - `INDENT` 1 is a task, 2 and more a sub-task.
//! - `DATE` is Todoist's own words for the date, such as `Nov 20`,
//!   `tomorrow at 9am` or `every monday`. English is read
//!   ([`due`]); in another `DATE_LANG` only ISO dates are.

use super::zip;
use super::{
    ImportData, ImportFrequency, ImportLeftOut, ImportList, ImportReason, ImportRepeat,
    ImportSource, ImportTask, ImportWeekday,
};
use crate::text::*;
use crate::{ClientError, Weekday};
use chrono::{Datelike, Days, Months, NaiveDate, NaiveTime};

/// Reads a Todoist export: one project's CSV file, or a backup zip with
/// one CSV file per project. Each project becomes a list named after its
/// file. `today` (`YYYY-MM-DD`) is what "tomorrow" and dates without a
/// year count from.
pub fn todoist_import(
    file_name: &str,
    bytes: &[u8],
    today: &str,
) -> Result<ImportData, ClientError> {
    let today = parse_date(today)?;
    let mut lists = Vec::new();
    if zip::is_zip(bytes) {
        for (name, content) in zip::files(bytes)? {
            let base = name.rsplit('/').next().unwrap_or(&name);
            if !base.to_ascii_lowercase().ends_with(".csv") || name.starts_with("__MACOSX") {
                continue;
            }
            // A file that isn't a Todoist project is skipped.
            if let Ok(list) = project(base, &content, today) {
                lists.push(list);
            }
        }
        if lists.is_empty() {
            return Err(ClientError::invalid("no Todoist projects in this zip file"));
        }
    } else {
        lists.push(project(file_name, bytes, today)?);
    }
    Ok(ImportData {
        source: ImportSource::Todoist,
        lists,
    })
}

/// The list's name from the file's: `Groceries [2203306141].csv` is
/// "Groceries". Todoist's Inbox is "Todoist Inbox", so it can't be taken
/// for Todomu's own.
fn list_name(file_name: &str) -> String {
    let base = file_name.rsplit(['/', '\\']).next().unwrap_or(file_name);
    let mut name = base;
    if name.to_ascii_lowercase().ends_with(".csv") {
        name = &name[..name.len() - 4];
    }
    if let Some(open) = name.rfind(" [")
        && name.ends_with(']')
        && name[open + 2..name.len() - 1]
            .chars()
            .all(|c| c.is_ascii_alphanumeric())
    {
        name = &name[..open];
    }
    let name = name.trim();
    if name.eq_ignore_ascii_case("inbox") {
        "Todoist Inbox".to_string()
    } else {
        name.to_string()
    }
}

/// One project's CSV file as a list.
fn project(file_name: &str, bytes: &[u8], today: NaiveDate) -> Result<ImportList, ClientError> {
    let not_todoist = || ClientError::invalid("not a Todoist CSV export");
    let text = std::str::from_utf8(bytes).map_err(|_| not_todoist())?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut rows = csv(text).into_iter();
    let header = rows.next().ok_or_else(not_todoist)?;
    let col = |name: &str| {
        header
            .iter()
            .position(|h| h.trim().eq_ignore_ascii_case(name))
    };
    let (Some(type_col), Some(content_col)) = (col("TYPE"), col("CONTENT")) else {
        return Err(not_todoist());
    };
    let [
        description,
        priority,
        indent,
        date,
        date_lang,
        deadline,
        deadline_lang,
    ] = [
        "DESCRIPTION",
        "PRIORITY",
        "INDENT",
        "DATE",
        "DATE_LANG",
        "DEADLINE",
        "DEADLINE_LANG",
    ]
    .map(col);

    let name = list_name(file_name);
    let mut list = ImportList {
        name: name.clone(),
        tasks: Vec::new(),
        left_out: Vec::new(),
    };
    for row in rows {
        let cell = |c: Option<usize>| c.and_then(|c| row.get(c)).map_or("", |s| s.trim());
        let content = cell(Some(content_col));
        match cell(Some(type_col)) {
            "task" => {}
            "note" => {
                if let Some(t) = list.tasks.last_mut()
                    && !content.is_empty()
                {
                    t.comments.push(content.to_string());
                }
                continue;
            }
            "section" => {
                list.left_out.push(ImportLeftOut {
                    reason: ImportReason::Section,
                    list: name.clone(),
                    task: None,
                    detail: Some(content.to_string()),
                });
                continue;
            }
            // `meta` rows, empty rows and what newer exports may add.
            _ => continue,
        }
        let (title, labels) = labels(content);
        let mut t = ImportTask::titled(title);
        t.labels = labels;
        t.notes = Some(cell(description).to_string()).filter(|n| !n.is_empty());
        t.level = cell(indent).parse::<u32>().unwrap_or(1).saturating_sub(1);
        t.priority = match cell(priority) {
            "1" => 3,
            "2" => 2,
            "3" => 1,
            _ => 0,
        };
        let mut note = |reason, detail: &str| {
            list.left_out.push(ImportLeftOut {
                reason,
                list: name.clone(),
                task: Some(t.title.clone()),
                detail: Some(detail.to_string()),
            });
        };
        let date_text = cell(date);
        if !date_text.is_empty() {
            match due(date_text, cell(date_lang), today) {
                Some(Due::Once(w)) => t.planned_for = Some(w),
                Some(Due::Repeat { at, repeat }) => {
                    t.planned_for = at;
                    t.repeat = Some(repeat);
                }
                None if looks_repeating(date_text) => note(ImportReason::Repeat, date_text),
                None => note(ImportReason::Date, date_text),
            }
        }
        let deadline_text = cell(deadline);
        if !deadline_text.is_empty() {
            match due(deadline_text, cell(deadline_lang), today) {
                Some(Due::Once(w)) => t.deadline = Some(w),
                _ => note(ImportReason::Date, deadline_text),
            }
        }
        list.tasks.push(t);
    }
    Ok(list)
}

/// The title without its `@labels`, and the labels.
fn labels(content: &str) -> (String, Vec<String>) {
    let mut labels = Vec::new();
    let mut words = Vec::new();
    for w in content.split(' ') {
        match w.strip_prefix('@') {
            Some(l) if !l.is_empty() && !l.contains('@') => labels.push(l.to_string()),
            _ => words.push(w),
        }
    }
    let title = words
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    (title, labels)
}

/// RFC 4180 CSV: fields in quotes may hold commas, line breaks and `""`.
fn csv(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match (quoted, c) {
            (true, '"') if chars.peek() == Some(&'"') => {
                chars.next();
                field.push('"');
            }
            (true, '"') => quoted = false,
            (true, c) => field.push(c),
            (false, '"') if field.is_empty() => quoted = true,
            (false, ',') => row.push(std::mem::take(&mut field)),
            (false, '\r') if chars.peek() == Some(&'\n') => {}
            (false, '\n' | '\r') => {
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
            }
            (false, c) => field.push(c),
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

/// A Todoist date: once, or repeating.
#[derive(Debug, PartialEq)]
pub(super) enum Due {
    /// A date in the core's text form.
    Once(String),
    /// A repeat, and the time of day as a planned date-time on its first
    /// day, if it has one.
    Repeat {
        at: Option<String>,
        repeat: ImportRepeat,
    },
}

fn looks_repeating(s: &str) -> bool {
    let s = s.trim().to_lowercase();
    [
        "every", "ev ", "ev!", "after", "daily", "weekly", "monthly", "yearly", "annually",
    ]
    .iter()
    .any(|w| s.starts_with(w))
}

/// Reads a Todoist date in `lang` (English for any other than ISO dates).
/// `None` when it can't.
pub(super) fn due(s: &str, lang: &str, today: NaiveDate) -> Option<Due> {
    let english = lang.is_empty() || lang.eq_ignore_ascii_case("en") || lang.starts_with("en");
    let lower = s.trim().to_lowercase().replace(',', " , ");
    let mut words: Vec<&str> = Vec::new();
    for w in lower.split_whitespace() {
        match w {
            "and" | "&" => words.push(","),
            // `2026-11-20t14:00:00`: the date and the time.
            w if w.len() > 11 && w.as_bytes()[10] == b't' && iso_date(&w[..10]).is_some() => {
                words.push(&w[..10]);
                words.push(&w[11..]);
            }
            w => words.push(w),
        }
    }
    if !english {
        // Only what any language writes the same: 2026-11-20, 14:00.
        let time = take_time(&mut words);
        let d = iso_date(words.first()?)?;
        return (words.len() == 1).then(|| Due::Once(when(d, time)));
    }
    let repeating = matches!(
        words.first().copied(),
        Some(
            "every"
                | "every!"
                | "ev"
                | "ev!"
                | "after"
                | "daily"
                | "weekly"
                | "monthly"
                | "yearly"
                | "annually"
        )
    );
    if !repeating {
        let time = take_time(&mut words);
        let d = if words.is_empty() {
            today
        } else {
            once(&words, today)?
        };
        return Some(Due::Once(when(d, time)));
    }

    // Repeats: "every <rule> [at <time>] [starting <date>] [until <date>]".
    let mut until = None;
    let mut start = None;
    for (keys, slot) in [
        (&["until", "ending", "ends", "end"][..], &mut until),
        (&["starting", "from", "start"][..], &mut start),
    ] {
        if let Some(i) = words.iter().position(|w| keys.contains(w)) {
            let mut tail: Vec<&str> = words.split_off(i).into_iter().skip(1).collect();
            // A time or the other keyword may follow.
            let other = tail
                .iter()
                .position(|w| ["until", "ending", "ends", "starting", "from", "at"].contains(w));
            if let Some(o) = other {
                words.extend(tail.split_off(o));
            }
            *slot = Some(once(&tail, today)?);
        }
    }
    let time = take_time(&mut words);
    let mut repeat = rule(&words)?;
    repeat.text = s.trim().to_string();
    repeat.start = start.map(date_text);
    repeat.until = until.map(date_text);
    let at = time.map(|t| when(start.unwrap_or(today), Some(t)));
    Some(Due::Repeat { at, repeat })
}

fn when(d: NaiveDate, time: Option<NaiveTime>) -> String {
    match time {
        Some(t) => when_text(&todomu_model::When::Floating(d.and_time(t))),
        None => date_text(d),
    }
}

/// Takes the time of day out of `words`: `at 9am`, `9:30 pm`, `14:00`,
/// `noon`, at the end or after `at`/`@`.
fn take_time(words: &mut Vec<&str>) -> Option<NaiveTime> {
    let mut at = words
        .iter()
        .position(|w| *w == "at" || *w == "@")
        .map(|i| (i, i + 1));
    if at.is_none() {
        // A time at the end without "at": "tomorrow 9am", "nov 20 14:00".
        let n = words.len();
        for len in [2, 1] {
            if n >= len && time(&words[n - len..]).is_some() && n > 0 {
                at = Some((n - len, n - len));
                break;
            }
        }
    }
    let (cut, from) = at?;
    let end = (from + 1..=words.len().min(from + 2))
        .rev()
        .find(|&e| time(&words[from..e]).is_some())?;
    let t = time(&words[from..end])?;
    words.drain(cut..end);
    Some(t)
}

/// `9am`, `9 am`, `9:30pm`, `14:00`, `14:00:00`, `noon`, `midnight`.
fn time(words: &[&str]) -> Option<NaiveTime> {
    let joined = words.concat();
    match joined.as_str() {
        "noon" => return NaiveTime::from_hms_opt(12, 0, 0),
        "midnight" => return NaiveTime::from_hms_opt(0, 0, 0),
        _ => {}
    }
    let (clock, half) = if let Some(c) = joined.strip_suffix("am") {
        (c, Some(false))
    } else if let Some(c) = joined.strip_suffix("pm") {
        (c, Some(true))
    } else {
        (joined.as_str(), None)
    };
    let mut parts = clock.split([':', '.']);
    let h: u32 = parts.next()?.parse().ok()?;
    let m: u32 = match parts.next() {
        Some(m) if m.len() == 2 => m.parse().ok()?,
        Some(_) => return None,
        None if half.is_some() => 0,
        // A bare number isn't a time ("every 2 days").
        None => return None,
    };
    let _seconds = parts.next();
    let h = match half {
        Some(pm) if (1..=12).contains(&h) => h % 12 + if pm { 12 } else { 0 },
        Some(_) => return None,
        None => h,
    };
    NaiveTime::from_hms_opt(h, m, 0)
}

fn iso_date(w: &str) -> Option<NaiveDate> {
    NaiveDate::parse_from_str(w, "%Y-%m-%d").ok()
}

fn weekday(w: &str) -> Option<Weekday> {
    Some(match w {
        "mon" | "monday" | "mondays" => Weekday::Mon,
        "tue" | "tues" | "tuesday" | "tuesdays" => Weekday::Tue,
        "wed" | "wednesday" | "wednesdays" => Weekday::Wed,
        "thu" | "thur" | "thurs" | "thursday" | "thursdays" => Weekday::Thu,
        "fri" | "friday" | "fridays" => Weekday::Fri,
        "sat" | "saturday" | "saturdays" => Weekday::Sat,
        "sun" | "sunday" | "sundays" => Weekday::Sun,
        _ => return None,
    })
}

fn chrono_weekday(w: Weekday) -> chrono::Weekday {
    match w {
        Weekday::Mon => chrono::Weekday::Mon,
        Weekday::Tue => chrono::Weekday::Tue,
        Weekday::Wed => chrono::Weekday::Wed,
        Weekday::Thu => chrono::Weekday::Thu,
        Weekday::Fri => chrono::Weekday::Fri,
        Weekday::Sat => chrono::Weekday::Sat,
        Weekday::Sun => chrono::Weekday::Sun,
    }
}

fn month(w: &str) -> Option<u32> {
    const NAMES: [&str; 12] = [
        "january",
        "february",
        "march",
        "april",
        "may",
        "june",
        "july",
        "august",
        "september",
        "october",
        "november",
        "december",
    ];
    let w = w.trim_end_matches('.');
    if w.len() < 3 {
        return None;
    }
    let m = NAMES.iter().position(|n| n.starts_with(w))?;
    u32::try_from(m + 1).ok()
}

/// `15`, `15th`, `1st`, `first` … as a number; `last` as -1.
fn ordinal(w: &str) -> Option<i8> {
    let n = match w {
        "first" => 1,
        "second" | "other" => 2,
        "third" => 3,
        "fourth" => 4,
        "fifth" => 5,
        "last" => -1,
        _ => {
            let digits = w
                .strip_suffix("st")
                .or_else(|| w.strip_suffix("nd"))
                .or_else(|| w.strip_suffix("rd"))
                .or_else(|| w.strip_suffix("th"))
                .unwrap_or(w);
            digits.parse::<i8>().ok().filter(|n| (1..=31).contains(n))?
        }
    };
    Some(n)
}

/// A day and month in either order: `nov 20`, `20th november`.
fn day_month(words: &[&str]) -> Option<(u32, u32)> {
    match words {
        [a, b] => {
            if let (Some(m), Some(d)) = (month(a), ordinal(b)) {
                return (d > 0).then_some((m, d as u32));
            }
            let (d, m) = (ordinal(a)?, month(b)?);
            (d > 0).then_some((m, d as u32))
        }
        _ => None,
    }
}

/// A date said once: `today`, `tomorrow`, `monday`, `next week`,
/// `in 3 days`, `2026-11-20`, `nov 20`, `20 nov 2026`.
fn once(words: &[&str], today: NaiveDate) -> Option<NaiveDate> {
    let words: Vec<&str> = words
        .iter()
        .copied()
        .filter(|w| *w != "," && *w != "on")
        .collect();
    match words.as_slice() {
        ["today" | "tod"] => return Some(today),
        ["tomorrow" | "tom" | "tmr"] => return today.checked_add_days(Days::new(1)),
        ["yesterday"] => return today.checked_sub_days(Days::new(1)),
        ["next", "week"] => {
            let to_monday = 7 - u64::from(today.weekday().num_days_from_monday());
            return today.checked_add_days(Days::new(to_monday));
        }
        ["next", "month"] => {
            return today.with_day(1)?.checked_add_months(Months::new(1));
        }
        ["in", n, unit] => {
            let n: u32 = n.parse().ok()?;
            return match unit.trim_end_matches('s') {
                "day" => today.checked_add_days(Days::new(u64::from(n))),
                "week" => today.checked_add_days(Days::new(7 * u64::from(n))),
                "month" => today.checked_add_months(Months::new(n)),
                "year" => today.checked_add_months(Months::new(12 * n)),
                _ => None,
            };
        }
        [w] if weekday(w).is_some() => return next_weekday(today, weekday(w)?, false),
        ["next", w] if weekday(w).is_some() => return next_weekday(today, weekday(w)?, true),
        [w] => return iso_date(w),
        _ => {}
    }
    // A day and month, with or without a year.
    let (dm, year) = match words.as_slice() {
        [a, b, y] if y.len() == 4 => (day_month(&[a, b])?, Some(y.parse::<i32>().ok()?)),
        [a, b] => (day_month(&[a, b])?, None),
        _ => return None,
    };
    let (m, d) = dm;
    match year {
        Some(y) => NaiveDate::from_ymd_opt(y, m, d),
        None => {
            // Without a year: this year's, unless that was over three
            // months ago (then it's next year's).
            let this = NaiveDate::from_ymd_opt(today.year(), m, d)?;
            if this < today.checked_sub_days(Days::new(92))? {
                NaiveDate::from_ymd_opt(today.year() + 1, m, d)
            } else {
                Some(this)
            }
        }
    }
}

/// The next `w` from `today` on (`after`: not today).
fn next_weekday(today: NaiveDate, w: Weekday, after: bool) -> Option<NaiveDate> {
    let want = chrono_weekday(w).num_days_from_monday();
    let now = today.weekday().num_days_from_monday();
    let mut ahead = (7 + want - now) % 7;
    if ahead == 0 && after {
        ahead = 7;
    }
    today.checked_add_days(Days::new(u64::from(ahead)))
}

/// The rule of a repeat, from its words without time, start and end:
/// `every 2 weeks on mon, fri`, `every! 3 days`, `every last friday`,
/// `every month on the 15th`, `every year on nov 20`, `daily`.
fn rule(words: &[&str]) -> Option<ImportRepeat> {
    let (first, rest) = words.split_first()?;
    let from_completion = matches!(*first, "every!" | "ev!" | "after");
    let mut r = ImportRepeat {
        frequency: ImportFrequency::Daily,
        interval: 1,
        weekdays: Vec::new(),
        month_days: Vec::new(),
        months: Vec::new(),
        set_position: None,
        from_completion,
        start: None,
        until: None,
        count: None,
        text: String::new(),
    };
    let rest_all: Vec<&str> = rest.to_vec();
    let simple = match *first {
        "daily" => Some(ImportFrequency::Daily),
        "weekly" => Some(ImportFrequency::Weekly),
        "monthly" => Some(ImportFrequency::Monthly),
        "yearly" | "annually" => Some(ImportFrequency::Yearly),
        _ => None,
    };
    if let Some(f) = simple {
        r.frequency = f;
        return rest_all.is_empty().then_some(r);
    }

    // An interval: "every 3 days", "every other week".
    let mut ws: &[&str] = &rest_all;
    if let Some((n, tail)) = ws.split_first() {
        if *n == "other" {
            r.interval = 2;
            ws = tail;
        } else if let Ok(n) = n.parse::<u32>()
            && tail.first().is_some_and(|u| unit(u).is_some())
        {
            r.interval = n;
            ws = tail;
        }
    }
    if let Some((u, tail)) = ws.split_first()
        && let Some(f) = unit(u)
    {
        r.frequency = f;
        let tail: Vec<&str> = tail
            .iter()
            .copied()
            .filter(|w| !["on", "the", ","].contains(w))
            .collect();
        return match (f, tail.as_slice()) {
            (_, []) => Some(r),
            (ImportFrequency::Weekly, days) => {
                r.weekdays = weekdays(days)?;
                Some(r)
            }
            (ImportFrequency::Monthly, days) => {
                month_rule(&mut r, days)?;
                Some(r)
            }
            (ImportFrequency::Yearly, [a, b]) => {
                let (m, d) = day_month(&[a, b])?;
                r.months = vec![u8::try_from(m).ok()?];
                r.month_days = vec![i8::try_from(d).ok()?];
                Some(r)
            }
            _ => None,
        };
    }

    // No unit: weekdays, a day of the month, or a day of the year.
    let ws: Vec<&str> = ws
        .iter()
        .copied()
        .filter(|w| !["on", "the", "of", "month", "every"].contains(w))
        .collect();
    match ws.as_slice() {
        ["weekday" | "weekdays" | "workday" | "workdays"] if r.interval == 1 => {
            r.frequency = ImportFrequency::Weekly;
            r.weekdays = [
                Weekday::Mon,
                Weekday::Tue,
                Weekday::Wed,
                Weekday::Thu,
                Weekday::Fri,
            ]
            .map(|weekday| ImportWeekday { weekday, n: 0 })
            .to_vec();
            Some(r)
        }
        ["weekend" | "weekends"] if r.interval == 1 => {
            r.frequency = ImportFrequency::Weekly;
            r.weekdays = [Weekday::Sat, Weekday::Sun]
                .map(|weekday| ImportWeekday { weekday, n: 0 })
                .to_vec();
            Some(r)
        }
        [a, b] if day_month(&[a, b]).is_some() => {
            let (m, d) = day_month(&[a, b])?;
            r.frequency = ImportFrequency::Yearly;
            r.months = vec![u8::try_from(m).ok()?];
            r.month_days = vec![i8::try_from(d).ok()?];
            Some(r)
        }
        days if !days.is_empty() && days.iter().all(|w| *w == "," || weekday(w).is_some()) => {
            r.frequency = ImportFrequency::Weekly;
            r.weekdays = weekdays(days)?;
            Some(r)
        }
        days => {
            r.frequency = ImportFrequency::Monthly;
            month_rule(&mut r, days)?;
            Some(r)
        }
    }
}

fn unit(w: &str) -> Option<ImportFrequency> {
    Some(match w {
        "day" | "days" => ImportFrequency::Daily,
        "week" | "weeks" => ImportFrequency::Weekly,
        "month" | "months" => ImportFrequency::Monthly,
        "year" | "years" => ImportFrequency::Yearly,
        _ => return None,
    })
}

/// `mon , wed , fri` as weekdays.
fn weekdays(words: &[&str]) -> Option<Vec<ImportWeekday>> {
    let days: Vec<ImportWeekday> = words
        .iter()
        .filter(|w| **w != ",")
        .map(|w| weekday(w).map(|weekday| ImportWeekday { weekday, n: 0 }))
        .collect::<Option<_>>()?;
    (!days.is_empty()).then_some(days)
}

/// The day of a monthly repeat: `15th`, `1st , 15th`, `last day`,
/// `first monday`, `last friday`. Several days are kept as they are; the
/// import leaves out what Todomu can't repeat.
fn month_rule(r: &mut ImportRepeat, words: &[&str]) -> Option<()> {
    let words: Vec<&str> = words
        .iter()
        .copied()
        .filter(|w| !["the", "of", "month", "every", "on"].contains(w))
        .collect();
    match words.as_slice() {
        ["last", "day"] | ["last", "day", ..] => r.month_days = vec![-1],
        [n, w] if ordinal(n).is_some() && weekday(w).is_some() => {
            r.weekdays = vec![ImportWeekday {
                weekday: weekday(w)?,
                n: ordinal(n)?,
            }];
        }
        days => {
            let days: Vec<i8> = days
                .iter()
                .filter(|w| **w != "," && **w != "day")
                .map(|w| ordinal(w).filter(|n| *n > 0))
                .collect::<Option<_>>()?;
            if days.is_empty() {
                return None;
            }
            r.month_days = days;
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // A Friday.
    fn today() -> NaiveDate {
        parse_date("2026-11-20").unwrap()
    }

    fn once_text(s: &str) -> Option<String> {
        match due(s, "en", today())? {
            Due::Once(w) => Some(w),
            Due::Repeat { .. } => None,
        }
    }

    fn repeat(s: &str) -> Option<(Option<String>, ImportRepeat)> {
        match due(s, "en", today())? {
            Due::Repeat { at, repeat } => Some((at, repeat)),
            Due::Once(_) => None,
        }
    }

    #[test]
    fn dates_said_once() {
        for (s, want) in [
            ("today", "2026-11-20"),
            ("Tomorrow", "2026-11-21"),
            ("tomorrow at 9am", "2026-11-21T09:00"),
            ("tomorrow 9:30 pm", "2026-11-21T21:30"),
            ("monday", "2026-11-23"),
            ("friday", "2026-11-20"),
            ("next friday", "2026-11-27"),
            ("next week", "2026-11-23"),
            ("in 3 days", "2026-11-23"),
            ("2026-12-01", "2026-12-01"),
            ("2026-12-01 14:00", "2026-12-01T14:00"),
            ("2026-12-01T14:00:00", "2026-12-01T14:00"),
            ("Nov 25", "2026-11-25"),
            ("25 Nov", "2026-11-25"),
            ("November 25th, 2027", "2027-11-25"),
            ("Jan 5", "2027-01-05"),
            ("Jan 5 at 12:00", "2027-01-05T12:00"),
            ("Oct 1", "2026-10-01"),
            ("Aug 1", "2027-08-01"),
            ("Dec 3 noon", "2026-12-03T12:00"),
            ("9am", "2026-11-20T09:00"),
        ] {
            assert_eq!(once_text(s).as_deref(), Some(want), "{s}");
        }
        for s in ["whenever", "Nov 31", "13pm", "the day after"] {
            assert_eq!(due(s, "en", today()), None, "{s}");
        }
        // Another language: only ISO dates.
        assert_eq!(
            due("2026-12-01", "de", today()),
            Some(Due::Once("2026-12-01".into()))
        );
        assert_eq!(due("morgen", "de", today()), None);
    }

    #[test]
    fn repeats() {
        let (at, r) = repeat("every day").unwrap();
        assert_eq!(
            (at, r.frequency, r.interval),
            (None, ImportFrequency::Daily, 1)
        );

        let (at, r) = repeat("every monday at 9am").unwrap();
        assert_eq!(at.as_deref(), Some("2026-11-20T09:00"));
        assert_eq!(r.frequency, ImportFrequency::Weekly);
        assert_eq!(r.weekdays[0].weekday, Weekday::Mon);
        assert_eq!(r.text, "every monday at 9am");

        let (_, r) = repeat("every 2 weeks on mon, fri").unwrap();
        assert_eq!(
            (r.frequency, r.interval, r.weekdays.len()),
            (ImportFrequency::Weekly, 2, 2)
        );

        let (_, r) = repeat("every tue and thu").unwrap();
        assert_eq!(r.weekdays.len(), 2);

        let (_, r) = repeat("every! 3 days").unwrap();
        assert!(r.from_completion);
        assert_eq!(r.interval, 3);

        let (_, r) = repeat("after 2 weeks").unwrap();
        assert!(r.from_completion);
        assert_eq!(r.frequency, ImportFrequency::Weekly);

        let (_, r) = repeat("every other month").unwrap();
        assert_eq!((r.frequency, r.interval), (ImportFrequency::Monthly, 2));

        let (_, r) = repeat("every 15th").unwrap();
        assert_eq!(
            (r.frequency, r.month_days.clone()),
            (ImportFrequency::Monthly, vec![15])
        );

        let (_, r) = repeat("every month on the 1st").unwrap();
        assert_eq!(r.month_days, vec![1]);

        let (_, r) = repeat("every last day").unwrap();
        assert_eq!(r.month_days, vec![-1]);

        let (_, r) = repeat("every last friday").unwrap();
        assert_eq!((r.weekdays[0].weekday, r.weekdays[0].n), (Weekday::Fri, -1));

        let (_, r) = repeat("every 2nd tuesday of the month").unwrap();
        assert_eq!((r.weekdays[0].weekday, r.weekdays[0].n), (Weekday::Tue, 2));

        let (_, r) = repeat("every 1st, 15th").unwrap();
        assert_eq!(r.month_days, vec![1, 15]);

        let (_, r) = repeat("every year on jan 31").unwrap();
        assert_eq!(
            (r.frequency, r.months.clone(), r.month_days.clone()),
            (ImportFrequency::Yearly, vec![1], vec![31])
        );

        let (_, r) = repeat("every nov 20").unwrap();
        assert_eq!(r.frequency, ImportFrequency::Yearly);

        let (_, r) = repeat("every weekday").unwrap();
        assert_eq!(r.weekdays.len(), 5);

        let (at, r) = repeat("every week starting dec 1 until 2027-06-30").unwrap();
        assert_eq!(at, None);
        assert_eq!(r.start.as_deref(), Some("2026-12-01"));
        assert_eq!(r.until.as_deref(), Some("2027-06-30"));

        let (at, r) = repeat("every day at 7:00 starting dec 1").unwrap();
        assert_eq!(at.as_deref(), Some("2026-12-01T07:00"));
        assert_eq!(r.start.as_deref(), Some("2026-12-01"));

        assert_eq!(
            repeat("weekly").unwrap().1.frequency,
            ImportFrequency::Weekly
        );
        for s in ["every hour", "every 3 hours", "every workday at the office"] {
            assert_eq!(due(s, "en", today()), None, "{s}");
        }
    }

    #[test]
    fn csv_quotes_commas_and_line_breaks() {
        let rows = csv("A,B\r\n\"one, two\",\"say \"\"hi\"\"\nthere\"\nx,\n");
        assert_eq!(
            rows,
            vec![
                vec!["A", "B"],
                vec!["one, two", "say \"hi\"\nthere"],
                vec!["x", ""],
            ]
        );
    }

    #[test]
    fn names_and_labels() {
        assert_eq!(list_name("Groceries [2203306141].csv"), "Groceries");
        assert_eq!(list_name("Work.CSV"), "Work");
        assert_eq!(list_name("Inbox [12].csv"), "Todoist Inbox");
        assert_eq!(list_name("dir/Home"), "Home");
        assert_eq!(
            labels("Buy milk @errands @home for mail@example.com"),
            (
                "Buy milk for mail@example.com".to_string(),
                vec!["errands".to_string(), "home".to_string()]
            )
        );
    }
}
