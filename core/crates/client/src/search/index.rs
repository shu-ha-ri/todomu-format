//! The search index (docs/adr/0049): each folded word of the device's
//! text, with its German and English stems, says which items and fields
//! hold it. In memory only: built from the snapshot at the first search,
//! then, before each search, kept current by indexing again only the items
//! whose text changed (a hash of each item's text tells; hashing all of it
//! takes a few milliseconds, and nothing that changes the data can be
//! missed).
//!
//! Nothing here records what it holds: no `Debug` of words or text.

use super::SearchField;
use crate::text::fold;
use rust_stemmers::{Algorithm, Stemmer};
use std::collections::hash_map::{DefaultHasher, Entry};
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hash, Hasher};
use todomu_model::{DocumentId, ListId, TaskId};

/// What an indexed item is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Key {
    Task(TaskId),
    Document(DocumentId),
    List(ListId),
}

/// One item's text, as the index reads it.
pub(crate) struct Item<'a> {
    pub key: Key,
    pub fields: Vec<(SearchField, &'a str)>,
}

/// How well a query word matched a word of the text, best first
/// (docs/adr/0049).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Grade {
    Word,
    Start,
    Form,
    Inside,
    Typo,
}

/// A word of the query, folded, with what matching it needs.
pub(crate) struct QueryWord {
    word: String,
    chars: Vec<char>,
    /// The last word of the query, still being typed: it matches the start
    /// of a word even when short.
    last: bool,
    has_digit: bool,
    stems: Stems,
}

#[derive(Clone, PartialEq, Eq)]
struct Stems {
    de: String,
    en: String,
}

struct Term {
    word: String,
    chars: Vec<char>,
    has_digit: bool,
    stems: Stems,
    /// (slot, field), each once.
    postings: Vec<(u32, SearchField)>,
}

struct Slot {
    key: Key,
    hash: u64,
    terms: Vec<u32>,
}

/// A found item: its worst word's grade and its best field.
pub(crate) struct Found {
    pub key: Key,
    pub grade: Grade,
    pub field: SearchField,
}

pub(crate) struct Index {
    terms: Vec<Term>,
    by_word: FxMap<String, u32>,
    slots: Vec<Option<Slot>>,
    by_key: HashMap<Key, u32>,
    free: Vec<u32>,
    de: Stemmer,
    en: Stemmer,
}

impl std::fmt::Debug for Index {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Index")
            .field("terms", &self.terms.len())
            .field("items", &self.by_key.len())
            .finish()
    }
}

impl Default for Index {
    fn default() -> Self {
        Index {
            terms: Vec::new(),
            by_word: FxMap::default(),
            slots: Vec::new(),
            by_key: HashMap::new(),
            free: Vec::new(),
            de: Stemmer::create(Algorithm::German),
            en: Stemmer::create(Algorithm::English),
        }
    }
}

/// The words of `s`: runs of letters and digits, with their byte span in
/// `s` and their folded form.
pub(crate) fn words(s: &str) -> impl Iterator<Item = (usize, usize, String)> + '_ {
    let mut it = s.char_indices().peekable();
    std::iter::from_fn(move || {
        while let Some(&(_, c)) = it.peek() {
            if c.is_alphanumeric() {
                break;
            }
            it.next();
        }
        let (start, _) = *it.peek()?;
        let mut end = start;
        while let Some(&(i, c)) = it.peek() {
            if !c.is_alphanumeric() {
                break;
            }
            end = i + c.len_utf8();
            it.next();
        }
        Some((start, end, fold(&s[start..end])))
    })
}

/// The longest word indexed; longer runs (hashes, encoded data) are
/// skipped.
const MAX_WORD: usize = 64;

/// A fast hash for the word table (the words are the device's own, so
/// no one can choose them to make lookups slow).
#[derive(Default, Clone, Copy)]
struct Fx(u64);

impl Hasher for Fx {
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for c in &mut chunks {
            self.add(u64::from_le_bytes(c.try_into().unwrap_or([0; 8])));
        }
        for &b in chunks.remainder() {
            self.add(u64::from(b));
        }
    }

    fn write_u8(&mut self, b: u8) {
        self.add(u64::from(b));
    }

    fn write_u32(&mut self, n: u32) {
        self.add(u64::from(n));
    }

    fn write_u64(&mut self, n: u64) {
        self.add(n);
    }

    fn write_usize(&mut self, n: usize) {
        self.add(n as u64);
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

impl Fx {
    fn add(&mut self, n: u64) {
        self.0 = (self.0.rotate_left(5) ^ n).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
}

type FxMap<K, V> = HashMap<K, V, BuildHasherDefault<Fx>>;

/// Calls `f` with each word of `s` (as [`words`]), folded into a buffer
/// it reuses: no allocation per word.
fn each_word(s: &str, mut f: impl FnMut(&str)) {
    let mut buf = String::new();
    let mut start = None;
    let mut flush = |from: usize, to: usize, buf: &mut String| {
        let w = &s[from..to];
        buf.clear();
        if w.is_ascii() {
            buf.push_str(w);
            buf.make_ascii_lowercase();
        } else {
            buf.push_str(&fold(w));
        }
        f(buf);
    };
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        let (word, len) = if b < 0x80 {
            (b.is_ascii_alphanumeric(), 1)
        } else {
            let c = s[i..].chars().next().unwrap_or(' ');
            (c.is_alphanumeric(), c.len_utf8())
        };
        let at = i;
        i += len;
        match (word, start) {
            (true, None) => start = Some(at),
            (false, Some(from)) => {
                flush(from, at, &mut buf);
                start = None;
            }
            _ => {}
        }
    }
    if let Some(from) = start {
        flush(from, s.len(), &mut buf);
    }
}

impl Index {
    fn stems(&self, word: &str) -> Stems {
        Stems {
            de: self.de.stem(word).into_owned(),
            en: self.en.stem(word).into_owned(),
        }
    }

    /// The query's words, folded, each once. Empty for a query with none.
    pub fn query(&self, query: &str) -> Vec<QueryWord> {
        let mut seen = HashSet::new();
        let all: Vec<String> = words(query)
            .map(|(_, _, w)| w)
            .filter(|w| seen.insert(w.clone()))
            .collect();
        let n = all.len();
        all.into_iter()
            .enumerate()
            .map(|(i, word)| QueryWord {
                chars: word.chars().collect(),
                last: i + 1 == n,
                has_digit: word.chars().any(|c| c.is_numeric()),
                stems: self.stems(&word),
                word,
            })
            .collect()
    }

    /// Brings the index up to date with `items`, every item there is:
    /// items whose text changed are indexed again, items gone are dropped.
    pub fn update<'a>(&mut self, items: impl Iterator<Item = Item<'a>>) {
        let mut seen = HashSet::new();
        for item in items {
            let hash = hash(&item);
            seen.insert(item.key);
            if let Some(&slot) = self.by_key.get(&item.key) {
                if self.slots[slot as usize]
                    .as_ref()
                    .is_some_and(|s| s.hash == hash)
                {
                    continue;
                }
                self.remove(slot);
            }
            self.insert(item, hash);
        }
        let gone: Vec<u32> = self
            .by_key
            .iter()
            .filter(|(k, _)| !seen.contains(*k))
            .map(|(_, s)| *s)
            .collect();
        for slot in gone {
            self.remove(slot);
        }
    }

    fn insert(&mut self, item: Item<'_>, hash: u64) {
        let slot = match self.free.pop() {
            Some(s) => s,
            None => {
                self.slots.push(None);
                (self.slots.len() - 1) as u32
            }
        };
        let mut pairs: Vec<(u32, SearchField)> = Vec::new();
        for (field, text) in &item.fields {
            each_word(text, |w| {
                if w.len() <= MAX_WORD {
                    pairs.push((self.term(w), *field));
                }
            });
        }
        pairs.sort_unstable();
        pairs.dedup();
        let mut terms: Vec<u32> = Vec::with_capacity(pairs.len());
        for &(term, field) in &pairs {
            self.terms[term as usize].postings.push((slot, field));
            terms.push(term);
        }
        terms.dedup();
        self.by_key.insert(item.key, slot);
        self.slots[slot as usize] = Some(Slot {
            key: item.key,
            hash,
            terms,
        });
    }

    fn term(&mut self, word: &str) -> u32 {
        if let Some(&t) = self.by_word.get(word) {
            return t;
        }
        let id = self.terms.len() as u32;
        let stems = self.stems(word);
        self.terms.push(Term {
            chars: word.chars().collect(),
            has_digit: word.chars().any(|c| c.is_numeric()),
            stems,
            word: word.to_string(),
            postings: Vec::new(),
        });
        self.by_word.insert(word.to_string(), id);
        id
    }

    fn remove(&mut self, slot: u32) {
        let Some(s) = self.slots[slot as usize].take() else {
            return;
        };
        for t in s.terms {
            self.terms[t as usize].postings.retain(|p| p.0 != slot);
        }
        self.by_key.remove(&s.key);
        self.free.push(slot);
    }

    /// The items holding every query word, each with its worst word's grade
    /// and the best field it matched in. Unordered.
    pub fn find(&self, query: &[QueryWord]) -> Vec<Found> {
        let mut found: Option<HashMap<u32, (Grade, SearchField)>> = None;
        for q in query {
            // Each item's best (grade, field) for this word.
            let mut best: HashMap<u32, (Grade, SearchField)> = HashMap::new();
            for t in &self.terms {
                if t.postings.is_empty() {
                    continue;
                }
                let Some(g) = grade(q, &t.word, &t.chars, t.has_digit, &t.stems) else {
                    continue;
                };
                for &(slot, field) in &t.postings {
                    if found.as_ref().is_some_and(|f| !f.contains_key(&slot)) {
                        continue;
                    }
                    match best.entry(slot) {
                        Entry::Vacant(e) => {
                            e.insert((g, field));
                        }
                        Entry::Occupied(mut e) => {
                            if (g, field) < *e.get() {
                                e.insert((g, field));
                            }
                        }
                    }
                }
            }
            found = Some(match found {
                None => best,
                Some(prev) => best
                    .into_iter()
                    .filter_map(|(slot, (g, f))| {
                        let (pg, pf) = prev.get(&slot)?;
                        Some((slot, (g.max(*pg), f.min(*pf))))
                    })
                    .collect(),
            });
            if found.as_ref().is_some_and(HashMap::is_empty) {
                break;
            }
        }
        found
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(slot, (grade, field))| {
                Some(Found {
                    key: self.slots[slot as usize].as_ref()?.key,
                    grade,
                    field,
                })
            })
            .collect()
    }

    /// Whether `word` (folded) matches any query word, for highlighting.
    pub fn matches(&self, query: &[QueryWord], word: &str) -> bool {
        let chars: Vec<char> = word.chars().collect();
        let has_digit = chars.iter().any(|c| c.is_numeric());
        let mut stems = None;
        query.iter().any(|q| {
            let s = stems.get_or_insert_with(|| self.stems(word));
            grade(q, word, &chars, has_digit, s).is_some()
        })
    }

    #[cfg(test)]
    pub fn distinct_words(&self) -> usize {
        self.terms.iter().filter(|t| !t.postings.is_empty()).count()
    }
}

fn hash(item: &Item<'_>) -> u64 {
    let mut h = DefaultHasher::new();
    for (f, text) in &item.fields {
        f.hash(&mut h);
        text.hash(&mut h);
    }
    h.finish()
}

/// How `q` matches the folded word `w`, if it does (docs/adr/0049).
fn grade(q: &QueryWord, w: &str, chars: &[char], has_digit: bool, stems: &Stems) -> Option<Grade> {
    let n = q.chars.len();
    if q.word == w {
        return Some(Grade::Word);
    }
    if (q.last || n >= 3) && w.starts_with(&q.word) {
        return Some(Grade::Start);
    }
    if !q.has_digit && !has_digit && (stems.de == q.stems.de || stems.en == q.stems.en) {
        return Some(Grade::Form);
    }
    if n >= 3 && w.contains(&q.word) {
        return Some(Grade::Inside);
    }
    let max = match n {
        0..=3 => return None,
        4..=7 => 1,
        _ => 2,
    };
    if q.has_digit || has_digit || chars.len().abs_diff(n) > max {
        return None;
    }
    (distance(&q.chars, chars, max) <= max).then_some(Grade::Typo)
}

/// The optimal string alignment distance between `a` and `b` (a letter
/// wrong, missing, extra, or two swapped), or more than `max` once it is
/// sure to be.
fn distance(a: &[char], b: &[char], max: usize) -> usize {
    let (n, m) = (a.len(), b.len());
    let mut prev2 = vec![0usize; m + 1];
    let mut prev: Vec<usize> = (0..=m).collect();
    let mut cur = vec![0usize; m + 1];
    for i in 1..=n {
        cur[0] = i;
        let mut row_min = cur[0];
        for j in 1..=m {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut d = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                d = d.min(prev2[j - 2] + 1);
            }
            cur[j] = d;
            row_min = row_min.min(d);
        }
        if row_min > max {
            return max + 1;
        }
        std::mem::swap(&mut prev2, &mut prev);
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[m]
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn task(n: u128) -> Key {
        Key::Task(TaskId(Uuid::from_u128(n)))
    }

    fn index(items: &[(Key, &[(SearchField, &str)])]) -> Index {
        let mut ix = Index::default();
        ix.update(items.iter().map(|(k, f)| Item {
            key: *k,
            fields: f.to_vec(),
        }));
        ix
    }

    fn find(ix: &Index, q: &str) -> Vec<(Key, Grade, SearchField)> {
        let mut out: Vec<_> = ix
            .find(&ix.query(q))
            .into_iter()
            .map(|f| (f.key, f.grade, f.field))
            .collect();
        out.sort_by_key(|(k, g, f)| (*g, *f, format!("{k:?}")));
        out
    }

    fn grade_of(text: &str, q: &str) -> Option<Grade> {
        let ix = index(&[(task(1), &[(SearchField::Notes, text)])]);
        find(&ix, q).first().map(|(_, g, _)| *g)
    }

    #[test]
    fn each_grade() {
        assert_eq!(grade_of("Rechnung bezahlen", "rechnung"), Some(Grade::Word));
        assert_eq!(grade_of("Rechnung bezahlen", "Rechn"), Some(Grade::Start));
        assert_eq!(
            grade_of("Rechnungen bezahlen", "Rechnung"),
            Some(Grade::Start)
        );
        assert_eq!(grade_of("die Rechnungen", "rechnung bezahlte"), None);
        assert_eq!(
            grade_of("Rechnung bezahlen", "Rechnungen"),
            Some(Grade::Form)
        );
        assert_eq!(grade_of("paying the bills", "payment bill"), None);
        assert_eq!(grade_of("payments due", "payment"), Some(Grade::Start));
        assert_eq!(grade_of("connected", "connection"), Some(Grade::Form));
        assert_eq!(
            grade_of("Ihr Steuerbescheid", "bescheid"),
            Some(Grade::Inside)
        );
        assert_eq!(grade_of("Versicherung", "versicherunng"), Some(Grade::Typo));
        assert_eq!(grade_of("Versicherung", "vresicherung"), Some(Grade::Typo));
        assert_eq!(grade_of("Versicherung", "vrsichrung"), Some(Grade::Typo));
        assert_eq!(grade_of("Versicherung", "vrsichrng"), None);
        assert_eq!(grade_of("Konto", "knto"), Some(Grade::Typo));
        assert_eq!(grade_of("Konto", "knot"), None);
        assert_eq!(
            grade_of("Bus", "bsu"),
            None,
            "under 4 letters must be spelt right"
        );
    }

    #[test]
    fn case_accents_and_sharp_s_aside() {
        assert_eq!(
            grade_of("Über die Straße", "uber strasse"),
            Some(Grade::Word)
        );
        assert_eq!(grade_of("ÜBER", "über"), Some(Grade::Word));
        assert_eq!(grade_of("München", "muenchen"), Some(Grade::Typo));
    }

    #[test]
    fn short_words_match_whole_unless_last() {
        assert_eq!(grade_of("am Montag", "a montag"), None);
        assert_eq!(grade_of("am Montag", "montag a"), Some(Grade::Start));
        assert_eq!(
            grade_of("am Montag", "ag"),
            None,
            "not inside a word under 3 letters"
        );
    }

    #[test]
    fn numbers_match_as_written_never_as_typos() {
        assert_eq!(grade_of("bis 15.12.2026", "2026"), Some(Grade::Word));
        assert_eq!(grade_of("bis 15.12.2026", "2025"), None);
        assert_eq!(grade_of("Konto 12345678", "1234567"), Some(Grade::Start));
    }

    #[test]
    fn every_word_must_match_and_the_worst_word_ranks() {
        let ix = index(&[
            (
                task(1),
                &[
                    (SearchField::Title, "Steuer erklären"),
                    (SearchField::Notes, "Belege"),
                ],
            ),
            (task(2), &[(SearchField::Title, "Steuer")]),
            (task(3), &[(SearchField::FileText, "die Stuer und Belege")]),
        ]);
        assert_eq!(
            find(&ix, "steuer belege"),
            vec![
                (task(1), Grade::Word, SearchField::Title),
                (task(3), Grade::Typo, SearchField::FileText),
            ]
        );
    }

    #[test]
    fn a_changed_item_is_indexed_again_and_a_gone_one_dropped() {
        let mut ix = index(&[
            (task(1), &[(SearchField::Title, "Milch kaufen")]),
            (task(2), &[(SearchField::Title, "Brot kaufen")]),
        ]);
        assert_eq!(find(&ix, "kaufen").len(), 2);
        ix.update(
            [Item {
                key: task(1),
                fields: vec![(SearchField::Title, "Käse holen")],
            }]
            .into_iter(),
        );
        assert!(
            find(&ix, "kaufen").is_empty(),
            "task 2 is gone, task 1 changed"
        );
        assert!(find(&ix, "milch").is_empty());
        assert_eq!(find(&ix, "kase").len(), 1);
        assert_eq!(ix.distinct_words(), 2);
    }

    #[test]
    fn words_are_runs_of_letters_and_digits_with_their_spans() {
        let s = "Hallo, Straße 12/b — e.V.";
        let w: Vec<_> = words(s).collect();
        assert_eq!(
            w.iter().map(|(_, _, f)| f.as_str()).collect::<Vec<_>>(),
            ["hallo", "strasse", "12", "b", "e", "v"]
        );
        let (a, b, _) = w[1];
        assert_eq!(&s[a..b], "Straße");
    }

    /// ADR 0049's target: 5,000 tasks and 300 documents with 32 KiB of
    /// text each. Run with `--release --ignored`; prints the times.
    #[test]
    #[ignore]
    fn speed() {
        use std::time::Instant;
        // A deterministic vocabulary of 40,000 made-up words, used with a
        // skew so a few are common, as in real text.
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let syll = [
            "be", "rech", "nung", "steu", "er", "ver", "si", "che", "rung", "frist", "an", "trag",
            "zah", "lung", "kon", "to", "mel", "dung", "amt", "brief",
        ];
        let vocab: Vec<String> = (0..40_000)
            .map(|_| {
                (0..2 + next() % 3)
                    .map(|_| syll[(next() % 20) as usize])
                    .collect()
            })
            .collect();
        let mut text = |bytes: usize| {
            let mut s = String::with_capacity(bytes + 16);
            while s.len() < bytes {
                let r = (next() % 1_000_000) as f64 / 1_000_000.0;
                s.push_str(&vocab[(r * r * r * 40_000.0) as usize]);
                s.push(if next() % 12 == 0 { '\n' } else { ' ' });
            }
            s
        };
        let tasks: Vec<(String, String)> = (0..5_000).map(|_| (text(40), text(200))).collect();
        let docs: Vec<(String, String)> = (0..300).map(|_| (text(30), text(32 * 1024))).collect();
        let items = || {
            tasks
                .iter()
                .enumerate()
                .map(|(i, (t, n))| Item {
                    key: task(i as u128),
                    fields: vec![
                        (SearchField::Title, t.as_str()),
                        (SearchField::Notes, n.as_str()),
                    ],
                })
                .chain(docs.iter().enumerate().map(|(i, (t, x))| Item {
                    key: Key::Document(DocumentId(Uuid::from_u128(i as u128))),
                    fields: vec![
                        (SearchField::Title, t.as_str()),
                        (SearchField::FileText, x.as_str()),
                    ],
                }))
        };
        let mut ix = Index::default();
        let t = Instant::now();
        ix.update(items());
        let build = t.elapsed();
        let t = Instant::now();
        ix.update(items());
        let unchanged = t.elapsed();
        let t = Instant::now();
        let mut n = 0;
        for q in [
            "rechnung",
            "frist zahlung",
            "versicherunng",
            "st",
            "kontoamt",
        ] {
            n += ix.find(&ix.query(q)).len();
        }
        let five = t.elapsed();
        println!(
            "{} distinct words; build {build:?}; refresh, nothing changed {unchanged:?}; five queries {five:?} ({n} hits)",
            ix.distinct_words()
        );
    }

    #[test]
    fn distance_counts_a_swap_as_one() {
        let c = |s: &str| s.chars().collect::<Vec<_>>();
        assert_eq!(distance(&c("abcd"), &c("abdc"), 2), 1);
        assert_eq!(distance(&c("abcd"), &c("abcd"), 2), 0);
        assert_eq!(distance(&c("abcd"), &c("xycd"), 2), 2);
        assert_eq!(distance(&c("abcd"), &c("wxyz"), 1), 2);
    }
}
