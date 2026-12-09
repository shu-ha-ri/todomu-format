//! Reading a scanned letter (docs/adr/0048): the letter's date, sender,
//! subject and kind, its dates and what each is for, and the one task it
//! asks for. English and German.
//!
//! One reader for every app, on the device: an app recognises the text
//! (Vision, Tesseract, a PDF's own text) and asks [`read_letter`] what it
//! means, to show in the review sheet. Nothing is saved here: the sheet
//! saves what the person confirms, with the Vault's calls.
//!
//! Rules, not guesses: a date needs a month name, two dots, slashes or the
//! ISO form (a number alone is never a date, as in docs/adr/0037), and
//! what it is for comes from the words around it in its sentence.

use crate::text::{date_text, fold, parse_date};
use crate::{ClientError, DocumentDate, DocumentDateItem, DocumentKind};
use chrono::{Datelike, Days, Months, NaiveDate};
use serde::Serialize;

/// What a date in a letter is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
pub enum LetterDatePurpose {
    /// The letter's own date.
    Written,
    /// Something has to be done by then: "bis zum", "by", "fällig".
    Deadline,
    /// Something is valid until then: "gültig bis", "valid until".
    ValidUntil,
    /// A contract renews then: "verlängert sich", "renews".
    RenewsOn,
    /// The last day to cancel: "Kündigung", "cancel".
    CancelBy,
    /// A date, nothing more.
    Other,
}

/// A date found in a letter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct LetterDate {
    /// `YYYY-MM-DD`.
    pub date: String,
    /// What it is for, from the words around it.
    pub purpose: LetterDatePurpose,
    /// Counted from the letter's date ("innerhalb eines Monats"), not
    /// written: the sheet says so.
    pub worked_out: bool,
    /// Where its words are in the text, in UTF-16 code units (as Swift's
    /// `NSRange`, Kotlin and JavaScript count).
    pub start: u32,
    /// Where its words end, not included.
    pub end: u32,
    /// The sentence it stands in, on one line, at most 240 characters.
    pub sentence: String,
}

/// The task a letter asks for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct LetterTask {
    /// "Pay: …", "Object: …", "Cancel: …", "Send: …", "Reply: …",
    /// "Deadline: …".
    pub title: String,
    /// `YYYY-MM-DD`.
    pub deadline: String,
    /// Which of [`LetterReading::dates`] it is.
    pub date_index: u32,
}

/// What a letter's text means.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "ts", derive(tsify::Tsify), tsify(missing_as_null))]
#[serde(rename_all = "camelCase")]
pub struct LetterReading {
    /// A title for the document: the subject, else "{kind} from {sender}".
    pub title: String,
    /// What kind of document it is, from its words; `Letter` when
    /// nothing says more.
    pub kind: DocumentKind,
    /// Who sent it: the return-address line, else the first line naming
    /// an organisation. `None` when neither is found.
    pub sender: Option<String>,
    /// The text after "Betreff:", "Subject:" or "Re:", if there is one.
    pub subject: Option<String>,
    /// The letter's date, `YYYY-MM-DD`.
    pub written: Option<String>,
    /// Every date found, in the text's order.
    pub dates: Vec<LetterDate>,
    /// The document's dates it suggests: the first valid until, renews on
    /// and cancel by found.
    pub document_dates: Vec<DocumentDateItem>,
    /// One task, for the earliest deadline from `today` on.
    pub task: Option<LetterTask>,
}

/// What a letter's `text` means, read on `today` (`YYYY-MM-DD`).
pub fn read_letter(text: &str, today: &str) -> Result<LetterReading, ClientError> {
    Ok(read(text, parse_date(today)?))
}

/// One word: a run of non-spaces without the punctuation around it.
#[derive(Debug)]
struct Word {
    /// Bytes in the text.
    start: usize,
    end: usize,
    /// Folded (lower case, no accents).
    w: String,
    /// A dot came right after it: "12." or "Nr.".
    dot: bool,
    /// The sentence it is in.
    sentence: usize,
    /// The line it is on.
    line: usize,
}

fn words(text: &str) -> Vec<Word> {
    const LEAD: &[char] = &['(', '[', '{', '"', '\'', '«', '„', '“', '‘', '‚', '*'];
    const TRAIL: &[char] = &[
        ',', ';', ':', '!', '?', ')', ']', '}', '"', '\'', '»', '“', '”', '’', '*',
    ];
    let mut out: Vec<Word> = Vec::new();
    let mut sentence = 0;
    let mut line = 0;
    // Words on this line, and whether the last thing was a line break.
    let mut on_line = 0;
    let mut broke = false;
    let mut i = 0;
    for run in text.split_inclusive(char::is_whitespace) {
        let at = i;
        i += run.len();
        let newline = run.ends_with('\n');
        let run = run.trim_end_matches(char::is_whitespace);
        let lead = run.len() - run.trim_start_matches(LEAD).len();
        let rest = run[lead..].trim_end_matches(TRAIL);
        let core = rest.trim_end_matches('.');
        if !core.is_empty() {
            let dot = rest.len() > core.len();
            let stop = run.ends_with(['!', '?'])
                || (dot && ends_sentence(core) && next_starts_sentence(&text[i..]));
            out.push(Word {
                start: at + lead,
                end: at + lead + core.len(),
                w: fold(core),
                dot,
                sentence,
                line,
            });
            on_line += 1;
            broke = false;
            if stop {
                sentence += 1;
            }
        }
        if newline {
            // A blank line, or a short line (a heading, an address line),
            // ends a sentence.
            let comma = out.last().is_some_and(|w| text[w.end..].starts_with(','));
            if broke || (on_line > 0 && on_line <= 4 && !comma) {
                sentence += usize::from(out.last().is_some_and(|w| w.sentence == sentence));
            }
            line += 1;
            on_line = 0;
            broke = true;
        }
    }
    out
}

/// Whether a word with a dot after it ends a sentence: "2027.", "€.",
/// "Konto." do; a day ("12."), an abbreviation ("Nr.", "z.B.", "inkl.")
/// doesn't.
fn ends_sentence(core: &str) -> bool {
    const ABBREVIATIONS: &[&str] = &[
        "inkl", "bzw", "evtl", "ggf", "usw", "vgl", "zzgl", "abzgl", "geb", "gem", "sog", "tel",
        "str", "etc", "approx", "incl", "dept",
    ];
    if core.bytes().all(|b| b.is_ascii_digit()) {
        return core.len() >= 3;
    }
    if core.chars().all(|c| c.is_alphabetic() || c == '.') {
        let letters = core.chars().filter(|c| c.is_alphabetic()).count();
        return !core.contains('.') && letters > 3 && !ABBREVIATIONS.contains(&fold(core).as_str());
    }
    true
}

fn next_starts_sentence(rest: &str) -> bool {
    rest.trim_start()
        .chars()
        .next()
        .is_none_or(|c| c.is_uppercase() || c.is_ascii_digit())
}

fn utf16(s: &str) -> u32 {
    u32::try_from(s.encode_utf16().count()).unwrap_or(u32::MAX)
}

/// A date at a word: how many words it takes, and the year (if written),
/// month and day.
type DateHit = (usize, Option<i32>, u32, u32);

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

/// "12", "12th", "1st".
fn day_number(w: &str) -> Option<u32> {
    let digits = w.bytes().take_while(u8::is_ascii_digit).count();
    if !(1..=2).contains(&digits) || !matches!(&w[digits..], "" | "st" | "nd" | "rd" | "th") {
        return None;
    }
    w[..digits].parse().ok().filter(|d| (1..=31).contains(d))
}

/// "2026", or "26" where `short` allows it.
fn year(w: &str, short: bool) -> Option<i32> {
    if !w.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match w.len() {
        4 => w.parse().ok().filter(|y| (1900..=2999).contains(y)),
        2 if short => w.parse::<i32>().ok().map(|y| 2000 + y),
        _ => None,
    }
}

/// The day, or without a year the next one on or after `from`.
fn dated(y: Option<i32>, m: u32, d: u32, from: NaiveDate) -> Option<NaiveDate> {
    match y {
        Some(y) => NaiveDate::from_ymd_opt(y, m, d),
        None => {
            let this = NaiveDate::from_ymd_opt(from.year(), m, d);
            match this {
                Some(day) if day >= from => Some(day),
                _ => NaiveDate::from_ymd_opt(from.year() + 1, m, d),
            }
        }
    }
}

/// A date in one word: "12.03.2026", "12.03.26", "12.03.", "2026-03-12",
/// "12/03/2026" (day first unless that can't be).
fn numeric_date(w: &str, dot: bool) -> Option<(Option<i32>, u32, u32)> {
    if let Some((y, rest)) = w.split_once('-') {
        let (m, d) = rest.split_once('-')?;
        if y.len() == 4 && m.len() == 2 && d.len() == 2 {
            let ymd = (y.parse().ok()?, m.parse().ok()?, d.parse().ok()?);
            NaiveDate::from_ymd_opt(ymd.0, ymd.1, ymd.2)?;
            return Some((Some(ymd.0), ymd.1, ymd.2));
        }
        return None;
    }
    let sep = if w.contains('.') {
        '.'
    } else if w.contains('/') {
        '/'
    } else {
        return None;
    };
    let parts: Vec<&str> = w.split(sep).collect();
    let small =
        |s: &str| (1..=2).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()) && s != "0";
    let (a, b, y) = match parts.as_slice() {
        [a, b, y] if small(a) && small(b) => (a, b, Some(year(y, true)?)),
        // "12.03." — the dot after it is the second one.
        [a, b] if sep == '.' && dot && small(a) && small(b) => (a, b, None),
        _ => return None,
    };
    let (a, b): (u32, u32) = (a.parse().ok()?, b.parse().ok()?);
    let (d, m) = if sep == '/' && b > 12 && a <= 12 {
        (b, a)
    } else {
        (a, b)
    };
    if !(1..=12).contains(&m) {
        return None;
    }
    valid(y, m, d)
}

/// `(y, m, d)` if such a day exists (any leap year for no year).
fn valid(y: Option<i32>, m: u32, d: u32) -> Option<(Option<i32>, u32, u32)> {
    NaiveDate::from_ymd_opt(y.unwrap_or(2028), m, d).map(|_| (y, m, d))
}

/// A date at word `i`.
fn date_at(words: &[Word], i: usize) -> Option<DateHit> {
    let w = |k: usize| words.get(i + k).map_or("", |x| x.w.as_str());
    // Words of a date are on one line.
    let same_line = |k: usize| words.get(i + k).is_some_and(|x| x.line == words[i].line);
    if let Some((y, m, d)) = numeric_date(w(0), words[i].dot) {
        return Some((1, y, m, d));
    }
    // "12. März 2026", "12 March 2026", "12th of March", "1st March".
    if let Some(d) = day_number(w(0)) {
        let of = usize::from(w(1) == "of");
        if same_line(1 + of)
            && let Some(m) = month(w(1 + of))
        {
            let y = same_line(2 + of).then(|| year(w(2 + of), false)).flatten();
            let n = 2 + of + usize::from(y.is_some());
            return valid(y, m, d).map(|(y, m, d)| (n, y, m, d));
        }
    }
    // "March 12, 2026", "March 12th".
    if let Some(m) = month(w(0))
        && same_line(1)
        && let Some(d) = day_number(w(1))
    {
        let y = same_line(2).then(|| year(w(2), false)).flatten();
        let n = 2 + usize::from(y.is_some());
        return valid(y, m, d).map(|(y, m, d)| (n, y, m, d));
    }
    None
}

/// Words that say what a date is for. A deadline's are the plainest:
/// they count only when no other cue is near.
const PURPOSES: &[(LetterDatePurpose, &[&str])] = &[
    (
        LetterDatePurpose::CancelBy,
        &[
            "kundbar bis",
            "kundigung",
            "kundigen",
            "kundigungsfrist",
            "cancel",
            "cancellation",
            "notice",
            "termination",
            "terminate",
        ],
    ),
    (
        LetterDatePurpose::RenewsOn,
        &[
            "verlangert sich",
            "verlangerung",
            "hauptfalligkeit",
            "renews",
            "renewal",
            "renewed",
        ],
    ),
    (
        LetterDatePurpose::ValidUntil,
        &[
            "gultig bis",
            "lauft ab",
            "ablaufdatum",
            "gultigkeit",
            "valid until",
            "valid to",
            "valid through",
            "expires",
            "expiry",
            "expiration",
        ],
    ),
    (
        LetterDatePurpose::Deadline,
        &[
            "bis zum",
            "bis spatestens",
            "spatestens",
            "bis",
            "frist",
            "fristende",
            "einspruchsfrist",
            "zahlungsfrist",
            "zahlungsziel",
            "zahlbar",
            "fallig",
            "faellig",
            "einzureichen",
            "by",
            "no later than",
            "due",
            "deadline",
            "payable",
            "before",
        ],
    ),
];

/// How far a cue may be from a date, in words: before it, and after it
/// ("am 15.12.2026 fällig").
const BEFORE: usize = 8;
const AFTER: usize = 4;

/// What the date at words `from..to` is for, from the words around it in
/// its sentence: the nearest cue that says cancel, renew or valid, else a
/// deadline's ("bis", "by") if any. A cue before the date wins a tie.
fn purpose(words: &[Word], from: usize, to: usize) -> LetterDatePurpose {
    let sentence = words[from].sentence;
    let lo = from.saturating_sub(BEFORE);
    let hi = (to + AFTER).min(words.len());
    let fits = |k: usize, n: usize| {
        k + n <= hi
            && (k + n <= from || k >= to)
            && words[k..k + n].iter().all(|w| w.sentence == sentence)
    };
    let matches = |k: usize, cue: &[&str]| {
        words[k..k + cue.len()]
            .iter()
            .zip(cue)
            .all(|(a, b)| a.w == *b || (b.len() > 6 && a.w.starts_with(b)))
    };
    let mut best: Option<(usize, LetterDatePurpose)> = None;
    let mut deadline = false;
    for (purpose, cues) in PURPOSES {
        for cue in *cues {
            let cue: Vec<&str> = cue.split(' ').collect();
            for k in lo..hi {
                if !fits(k, cue.len()) || !matches(k, &cue) {
                    continue;
                }
                if *purpose == LetterDatePurpose::Deadline {
                    deadline = true;
                    continue;
                }
                let score = if k < from {
                    (from - (k + cue.len())) * 2
                } else {
                    (k - to) * 2 + 1
                };
                if best.is_none_or(|(b, _)| score < b) {
                    best = Some((score, *purpose));
                }
            }
        }
    }
    match best {
        Some((_, p)) => p,
        None if deadline => LetterDatePurpose::Deadline,
        None => LetterDatePurpose::Other,
    }
}

/// "eines", "einem", "one", "a", "14", "zwei".
fn count(w: &str) -> Option<u32> {
    if !w.is_empty() && w.len() <= 3 && w.bytes().all(|b| b.is_ascii_digit()) {
        return w.parse().ok().filter(|n| *n > 0);
    }
    Some(match w {
        "a" | "an" | "one" | "ein" | "eine" | "eines" | "einem" | "einer" | "einen" => 1,
        "two" | "zwei" => 2,
        "three" | "drei" => 3,
        "four" | "vier" => 4,
        "six" | "sechs" => 6,
        _ => return None,
    })
}

/// A time span: "eines Monats", "14 Tagen", "two weeks". In days or months.
enum Span {
    Days(u64),
    Months(u32),
}

fn span(n: u32, unit: &str) -> Option<Span> {
    Some(match unit {
        "day" | "days" | "tag" | "tage" | "tagen" | "tages" => Span::Days(n.into()),
        "week" | "weeks" | "woche" | "wochen" => Span::Days(u64::from(n) * 7),
        "month" | "months" | "monat" | "monats" | "monate" | "monaten" => Span::Months(n),
        _ => return None,
    })
}

/// "innerhalb eines Monats", "within 14 days" at word `i`: the words it
/// takes and the time.
fn within_at(words: &[Word], i: usize) -> Option<(usize, Span)> {
    let w = |k: usize| words.get(i + k).map_or("", |x| x.w.as_str());
    if !matches!(w(0), "innerhalb" | "binnen" | "within") {
        return None;
    }
    // "innerhalb von 14 Tagen".
    let von = usize::from(w(1) == "von");
    // "within one (1) month": OCR keeps "(1)" as a word "1".
    let n = count(w(1 + von))?;
    let paren = usize::from(count(w(2 + von)).is_some());
    let s = span(n, w(2 + von + paren))?;
    Some((3 + von + paren, s))
}

fn add(day: NaiveDate, s: &Span) -> Option<NaiveDate> {
    match s {
        Span::Days(n) => day.checked_add_days(Days::new(*n)),
        Span::Months(n) => day.checked_add_months(Months::new(*n)),
    }
}

/// The sentence of word `k`, on one line, around the words `from..to`
/// when it's long.
fn sentence_of(text: &str, words: &[Word], from: usize, to: usize) -> String {
    let s = words[from].sentence;
    let first = words[..from]
        .iter()
        .rposition(|w| w.sentence != s)
        .map_or(0, |p| p + 1);
    let last = words[to.max(from + 1) - 1..]
        .iter()
        .position(|w| w.sentence != s)
        .map_or(words.len(), |p| to.max(from + 1) - 1 + p);
    // At most 40 words: 25 before, the rest after.
    let first = first.max(from.saturating_sub(25));
    let last = last.min(first + 40).max(to);
    let raw = &text[words[first].start..words[last - 1].end];
    let one: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out: String = one.chars().take(240).collect();
    if words.get(last).is_some_and(|w| w.sentence == s) || out.len() < one.len() {
        out.push('…');
    } else if text[words[last - 1].end..].starts_with(['.', '!', '?']) {
        out.push_str(&text[words[last - 1].end..=words[last - 1].end]);
    }
    if first > 0 && words[first - 1].sentence == s {
        out.insert(0, '…');
    }
    out
}

/// Words that mark the letter's own date.
fn is_written_cue(w: &str) -> bool {
    matches!(w, "datum" | "date" | "dated")
}

/// Organisations, to tell the sender's line.
const ORGANISATIONS: &[&str] = &[
    "gmbh",
    "ag",
    "kg",
    "ohg",
    "ev",
    "e.v",
    "se",
    "finanzamt",
    "versicherung",
    "versicherungen",
    "bank",
    "sparkasse",
    "volksbank",
    "krankenkasse",
    "aok",
    "barmer",
    "dak",
    "stadt",
    "gemeinde",
    "landratsamt",
    "burgeramt",
    "amt",
    "behorde",
    "praxis",
    "klinik",
    "ltd",
    "limited",
    "inc",
    "llc",
    "plc",
    "council",
    "insurance",
    "hmrc",
    "university",
    "universitat",
];

/// The sender: the return-address line above the address, up to its first
/// separator; else the first line naming an organisation. Within the first
/// 15 lines.
fn sender(text: &str) -> Option<String> {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(15)
        .collect();
    let clean = |s: &str| {
        let s = s.trim().trim_end_matches([',', '.', ':']).trim();
        (s.chars().any(char::is_alphabetic) && s.chars().count() >= 2)
            .then(|| s.chars().take(80).collect::<String>())
    };
    for l in &lines {
        for sep in [" · ", " • ", " | ", " – ", " - "] {
            if l.matches(sep).count() >= 1 && has_postcode(l) {
                if let Some(s) = clean(l.split(sep).next()?) {
                    return Some(s);
                }
            }
        }
        if l.len() <= 120 && l.matches(", ").count() >= 2 && has_postcode(l) {
            if let Some(s) = clean(l.split(", ").next()?) {
                return Some(s);
            }
        }
    }
    lines.iter().find_map(|l| {
        let ws: Vec<String> = l
            .split(|c: char| c.is_whitespace() || c == ',')
            .map(|w| fold(w.trim_matches(['(', ')', '.', '&'])))
            .collect();
        ws.iter()
            .any(|w| ORGANISATIONS.contains(&w.as_str()) || w.ends_with("versicherung"))
            .then(|| clean(l))
            .flatten()
    })
}

/// A German five-digit or UK-style postcode, or a street number and town.
fn has_postcode(l: &str) -> bool {
    l.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| w.len() == 5 && w.bytes().all(|b| b.is_ascii_digit()))
        || l.split_whitespace()
            .collect::<Vec<_>>()
            .windows(2)
            .any(|p| {
                let (a, b) = (p[0], p[1].trim_end_matches(','));
                (2..=4).contains(&a.len())
                    && (3..=3).contains(&b.len())
                    && a.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                    && a.chars().any(|c| c.is_ascii_digit())
                    && b.chars().next().is_some_and(|c| c.is_ascii_digit())
            })
}

/// The subject: after "Betreff:", "Betr.:", "Subject:", "Re:".
fn subject(text: &str) -> Option<String> {
    let mut lines = text.lines().map(str::trim);
    while let Some(l) = lines.next() {
        let lower = fold(l);
        for cue in ["betreff", "betr.", "betr", "subject", "re"] {
            if let Some(rest) = lower.strip_prefix(cue)
                && let Some(rest) = rest.strip_prefix(':').or_else(|| rest.strip_prefix(" :"))
            {
                // The same words in the original line, from the colon on.
                let at = l.len() - rest.len();
                let s = l.get(at..).unwrap_or(rest).trim();
                let s = if s.is_empty() {
                    lines.next().unwrap_or("").trim()
                } else {
                    s
                };
                return (!s.is_empty()).then(|| s.chars().take(200).collect());
            }
        }
    }
    None
}

/// Words that tell a document's kind, by kind, most specific first. A word
/// with `*` matches inside a word (German compounds: "Einkommensteuer").
const KINDS: &[(DocumentKind, &[&str])] = &[
    (
        DocumentKind::Tax,
        &[
            "*steuer",
            "finanzamt",
            "*steuerbescheid",
            "tax",
            "hmrc",
            "irs",
            "taxes",
        ],
    ),
    (
        DocumentKind::Insurance,
        &[
            "*versicherung",
            "*versicherungsschein",
            "police",
            "insurance",
            "policy",
            "insurer",
        ],
    ),
    (
        DocumentKind::Contract,
        &[
            "*vertrag",
            "contract",
            "agreement",
            "tenancy",
            "mietvertrag",
        ],
    ),
    (
        DocumentKind::Medical,
        &[
            "krankenkasse",
            "arzt",
            "*arztin",
            "befund",
            "*praxis",
            "klinik",
            "patient",
            "medical",
            "hospital",
            "diagnose",
            "diagnosis",
        ],
    ),
    (
        DocumentKind::Warranty,
        &["garantie", "*gewahrleistung", "warranty", "guarantee"],
    ),
    (
        DocumentKind::Id,
        &[
            "personalausweis",
            "reisepass",
            "passport",
            "*fuhrerschein",
            "aufenthaltstitel",
        ],
    ),
];

fn kind(words: &[Word]) -> DocumentKind {
    let mut best = (0, DocumentKind::Letter);
    for (kind, cues) in KINDS {
        let hits = words
            .iter()
            .filter(|w| {
                cues.iter().any(|c| match c.strip_prefix('*') {
                    Some(inner) => w.w.contains(inner),
                    None => w.w == *c,
                })
            })
            .count();
        if hits > best.0 {
            best = (hits, *kind);
        }
    }
    best.1
}

fn kind_label(kind: DocumentKind) -> &'static str {
    match kind {
        DocumentKind::Contract => "Contract",
        DocumentKind::Insurance => "Insurance letter",
        DocumentKind::Tax => "Tax letter",
        DocumentKind::Id => "ID",
        DocumentKind::Medical => "Medical letter",
        DocumentKind::Warranty => "Warranty",
        DocumentKind::Letter | DocumentKind::Other => "Letter",
    }
}

/// What a deadline's sentence asks for, by its words; else "Deadline".
const ACTIONS: &[(&str, &[&str])] = &[
    (
        "Object",
        &["einspruch", "widerspruch", "objection", "object", "appeal"],
    ),
    (
        "Cancel",
        &["kundigen", "kundigung", "cancel", "cancellation"],
    ),
    (
        "Pay",
        &[
            "zahlen",
            "zahlung",
            "bezahlen",
            "uberweisen",
            "uberweisung",
            "zahlbar",
            "betrag",
            "pay",
            "payment",
            "payable",
            "amount",
        ],
    ),
    (
        "Send",
        &[
            "einreichen",
            "einzureichen",
            "zusenden",
            "senden",
            "vorlegen",
            "nachweis",
            "unterlagen",
            "send",
            "submit",
            "provide",
            "return",
        ],
    ),
    (
        "Reply",
        &[
            "antworten",
            "antwort",
            "ruckmeldung",
            "stellungnahme",
            "reply",
            "respond",
            "response",
        ],
    ),
];

fn action(words: &[Word], sentence: usize) -> &'static str {
    let in_it: Vec<&str> = words
        .iter()
        .filter(|w| w.sentence == sentence)
        .map(|w| w.w.as_str())
        .collect();
    ACTIONS
        .iter()
        .find(|(_, cues)| {
            in_it.iter().any(|w| {
                cues.iter()
                    .any(|c| w == c || (c.len() > 5 && w.starts_with(c)))
            })
        })
        .map_or("Deadline", |(a, _)| a)
}

fn read(text: &str, today: NaiveDate) -> LetterReading {
    let words = words(text);
    let top = text.len() / 3;

    // The letter's date first, so dates without a year and spans count
    // from it.
    let mut found: Vec<(usize, usize, Option<i32>, u32, u32)> = Vec::new();
    let mut i = 0;
    while i < words.len() {
        if let Some((n, y, m, d)) = date_at(&words, i) {
            found.push((i, i + n, y, m, d));
            i += n;
        } else {
            i += 1;
        }
    }
    let written_at = found
        .iter()
        .position(|&(from, to, y, _, _)| {
            // The letter's own date has its year.
            if y.is_none() {
                return false;
            }
            let cue = |k: usize| from >= k && is_written_cue(&words[from - k].w);
            // "Datum: 12.02.2026", "Date 12 Feb 2026", "den 12.02.2026".
            let after_cue = cue(1) || (cue(2) && words[from - 1].w == "den");
            // "München, 12.02.2026": a place, a comma and the date, ending
            // a short line, wherever it is.
            let line = words[from].line;
            let on_line = words.iter().filter(|w| w.line == line).count();
            let ends_line = words.get(to).is_none_or(|w| w.line != line);
            let place = from > 0
                && words[from - 1].line == line
                && text[words[from - 1].end..words[from].start].contains(',')
                && ends_line
                && on_line <= to - from + 3;
            // Or the date alone on its line near the top, about nothing.
            let heading = words[from].start < top
                && on_line <= to - from + 2
                && purpose(&words, from, to) == LetterDatePurpose::Other;
            after_cue || place || heading
        })
        .or_else(|| {
            found.iter().position(|&(from, to, y, _, _)| {
                y.is_some()
                    && words[from].start < top
                    && purpose(&words, from, to) == LetterDatePurpose::Other
            })
        });
    let written = written_at.and_then(|k| {
        let (_, _, y, m, d) = found[k];
        dated(y, m, d, today)
    });
    let base = written.unwrap_or(today);

    let mut dates: Vec<(usize, LetterDate)> = Vec::new();
    for (k, &(from, to, y, m, d)) in found.iter().enumerate() {
        // Without a year: on or after the letter's date.
        let Some(day) = dated(y, m, d, base) else {
            continue;
        };
        let purpose = if Some(k) == written_at {
            LetterDatePurpose::Written
        } else {
            purpose(&words, from, to)
        };
        dates.push((
            from,
            LetterDate {
                date: date_text(day),
                purpose,
                worked_out: false,
                start: utf16(&text[..words[from].start]),
                end: utf16(&text[..words[to - 1].end]),
                sentence: sentence_of(text, &words, from, to),
            },
        ));
    }
    let mut i = 0;
    while i < words.len() {
        if let Some((n, s)) = within_at(&words, i) {
            if let Some(day) = add(base, &s) {
                dates.push((
                    i,
                    LetterDate {
                        date: date_text(day),
                        purpose: LetterDatePurpose::Deadline,
                        worked_out: true,
                        start: utf16(&text[..words[i].start]),
                        end: utf16(&text[..words[(i + n).min(words.len()) - 1].end]),
                        sentence: sentence_of(text, &words, i, (i + n).min(words.len())),
                    },
                ));
            }
            i += n;
        } else {
            i += 1;
        }
    }
    dates.sort_by_key(|(w, _)| *w);

    let kind = kind(&words);
    let sender = sender(text);
    let subject = subject(text);
    let title = subject.clone().unwrap_or_else(|| match &sender {
        Some(s) => format!("{} from {s}", kind_label(kind)),
        None => kind_label(kind).to_string(),
    });
    let title: String = title.chars().take(200).collect();

    let mut document_dates = Vec::new();
    for (purpose, which) in [
        (LetterDatePurpose::ValidUntil, DocumentDate::ValidUntil),
        (LetterDatePurpose::RenewsOn, DocumentDate::RenewsOn),
        (LetterDatePurpose::CancelBy, DocumentDate::CancelBy),
    ] {
        if let Some((_, d)) = dates.iter().find(|(_, d)| d.purpose == purpose) {
            document_dates.push(DocumentDateItem {
                which,
                date: d.date.clone(),
            });
        }
    }

    let task = dates
        .iter()
        .enumerate()
        .filter(|(_, (_, d))| d.purpose == LetterDatePurpose::Deadline)
        .filter(|(_, (_, d))| parse_date(&d.date).is_ok_and(|day| day >= today))
        .min_by(|a, b| a.1.1.date.cmp(&b.1.1.date).then(a.0.cmp(&b.0)))
        .map(|(k, (w, d))| LetterTask {
            title: format!("{}: {title}", action(&words, words[*w].sentence)),
            deadline: d.date.clone(),
            date_index: u32::try_from(k).unwrap_or(u32::MAX),
        });

    LetterReading {
        title,
        kind,
        sender,
        subject,
        written: written.map(date_text),
        dates: dates.into_iter().map(|(_, d)| d).collect(),
        document_dates,
        task,
    }
}
