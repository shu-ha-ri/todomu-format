//! Reading scanned letters (docs/adr/0048): sample letters in German and
//! English, laid out as text recognition gives them (line by line, in
//! reading order). Every name, number and address here is made up.

use todomu_client::{
    DocumentDate, DocumentDateItem, DocumentKind, LetterDatePurpose as P, LetterReading,
    read_letter,
};

fn read(text: &str, today: &str) -> LetterReading {
    read_letter(text, today).unwrap()
}

/// The dates found: day, purpose, worked out.
fn dates(r: &LetterReading) -> Vec<(&str, P, bool)> {
    r.dates
        .iter()
        .map(|d| (d.date.as_str(), d.purpose, d.worked_out))
        .collect()
}

const TAX: &str = "\
Finanzamt Musterstadt · Postfach 20 12 34 · 80012 Musterstadt
Herrn
Max Mustermann
Beispielstraße 1
80331 Musterstadt

Musterstadt, 12.02.2027
Steuernummer 143/123/45678

Bescheid für 2025
über Einkommensteuer

Sehr geehrter Herr Mustermann,
die Einkommensteuer wird festgesetzt auf 1.234,00 €. Bitte zahlen Sie den
Betrag bis zum 16.03.2027 auf das unten genannte Konto.

Rechtsbehelfsbelehrung
Gegen diesen Bescheid ist der Einspruch zulässig. Der Einspruch ist innerhalb eines
Monats nach Bekanntgabe dieses Bescheides beim Finanzamt Musterstadt einzulegen.
";

#[test]
fn a_tax_assessment_gives_the_objection_deadline() {
    let r = read(TAX, "2027-02-14");
    assert_eq!(r.sender.as_deref(), Some("Finanzamt Musterstadt"));
    assert_eq!(r.kind, DocumentKind::Tax);
    assert_eq!(r.written.as_deref(), Some("2027-02-12"));
    assert_eq!(r.subject, None);
    assert_eq!(r.title, "Tax letter from Finanzamt Musterstadt");
    assert_eq!(
        dates(&r),
        [
            ("2027-02-12", P::Written, false),
            ("2027-03-16", P::Deadline, false),
            // A month from the letter's date, worked out.
            ("2027-03-12", P::Deadline, true),
        ]
    );
    // The earliest deadline, and what its sentence asks for.
    let task = r.task.unwrap();
    assert_eq!(task.title, "Object: Tax letter from Finanzamt Musterstadt");
    assert_eq!(task.deadline, "2027-03-12");
    assert_eq!(task.date_index, 2);
    let pay = &r.dates[1];
    assert_eq!(
        pay.sentence,
        "Bitte zahlen Sie den Betrag bis zum 16.03.2027 auf das unten genannte Konto."
    );
    assert!(r.document_dates.is_empty());

    // Once the objection's day has passed, paying is next.
    let later = read(TAX, "2027-03-13").task.unwrap();
    assert_eq!(later.title, "Pay: Tax letter from Finanzamt Musterstadt");
    assert_eq!(later.deadline, "2027-03-16");
}

const INSURANCE: &str = "\
Musterversicherung AG, Königinstraße 28, 80802 Musterstadt
Frau Erika Musterfrau
Musterweg 5
10115 Berlin

Datum: 03.11.2026

Betreff: Ihre Kfz-Versicherung, Versicherungsschein-Nr. AS-1234567

Sehr geehrte Frau Musterfrau,
Ihr Vertrag verlängert sich am 01.01.2027 um ein weiteres Jahr, wenn Sie ihn nicht
bis zum 30.11.2026 kündigen. Ihr neuer Beitrag beträgt 456,78 € jährlich.
Ihre Versicherungskarte ist gültig bis 31.12.2027.
";

#[test]
fn an_insurance_letter_gives_the_documents_dates() {
    let r = read(INSURANCE, "2026-11-05");
    assert_eq!(r.sender.as_deref(), Some("Musterversicherung AG"));
    assert_eq!(r.kind, DocumentKind::Insurance);
    assert_eq!(r.written.as_deref(), Some("2026-11-03"));
    assert_eq!(
        r.subject.as_deref(),
        Some("Ihre Kfz-Versicherung, Versicherungsschein-Nr. AS-1234567")
    );
    assert_eq!(r.title, r.subject.clone().unwrap());
    assert_eq!(
        dates(&r),
        [
            ("2026-11-03", P::Written, false),
            ("2027-01-01", P::RenewsOn, false),
            ("2026-11-30", P::CancelBy, false),
            ("2027-12-31", P::ValidUntil, false),
        ]
    );
    assert_eq!(
        r.document_dates,
        [
            DocumentDateItem {
                which: DocumentDate::ValidUntil,
                date: "2027-12-31".into()
            },
            DocumentDateItem {
                which: DocumentDate::RenewsOn,
                date: "2027-01-01".into()
            },
            DocumentDateItem {
                which: DocumentDate::CancelBy,
                date: "2026-11-30".into()
            },
        ]
    );
    // No deadline: "Make a task" from the cancel-by date is the way.
    assert_eq!(r.task, None);
}

const BILL: &str = "\
Northwind Energy Ltd
PO Box 123, Leeds LS1 4AB

Dated 5 March 2027

Account number 12345678

Dear Mr Smith,

Your final bill is £84.20. Please pay the amount due by 26 March 2027.
If you wish to dispute this bill, please reply within 14 days of the date of this letter.

Yours sincerely
";

#[test]
fn an_english_bill_gives_the_reply_and_payment_deadlines() {
    let r = read(BILL, "2027-03-07");
    assert_eq!(r.sender.as_deref(), Some("Northwind Energy Ltd"));
    assert_eq!(r.kind, DocumentKind::Letter);
    assert_eq!(r.written.as_deref(), Some("2027-03-05"));
    assert_eq!(r.title, "Letter from Northwind Energy Ltd");
    assert_eq!(
        dates(&r),
        [
            ("2027-03-05", P::Written, false),
            ("2027-03-26", P::Deadline, false),
            ("2027-03-19", P::Deadline, true),
        ]
    );
    let task = r.task.unwrap();
    assert_eq!(task.title, "Reply: Letter from Northwind Energy Ltd");
    assert_eq!(task.deadline, "2027-03-19");
    let later = read(BILL, "2027-03-20").task.unwrap();
    assert_eq!(later.title, "Pay: Letter from Northwind Energy Ltd");
}

#[test]
fn renewal_and_notice_in_one_sentence_each_get_their_own() {
    let r = read(
        "Tenancy agreement\n\nThis agreement renews on 1 June 2027 unless you give notice by 1 May 2027.\n",
        "2027-01-10",
    );
    assert_eq!(r.kind, DocumentKind::Contract);
    assert_eq!(
        dates(&r),
        [
            ("2027-06-01", P::RenewsOn, false),
            ("2027-05-01", P::CancelBy, false),
        ]
    );
}

#[test]
fn numbers_alone_are_never_dates() {
    let r = read(
        "Read 1984. Room 101. Pay 12.50 now. Invoice 2026/0042, amount 1.234,56 €.\nRef 12/2026. Pay 12.50.\n",
        "2027-01-10",
    );
    assert!(r.dates.is_empty(), "{:?}", r.dates);
    assert_eq!(r.task, None);
    assert_eq!(r.written, None);
}

#[test]
fn every_way_to_write_a_date() {
    let today = "2027-01-10";
    for (text, day) in [
        ("Zahlbar bis 15.04.2027.", "2027-04-15"),
        ("Zahlbar bis 15.04.27.", "2027-04-15"),
        ("Zahlbar bis 5.4.2027.", "2027-04-05"),
        ("Zahlbar bis 15. April 2027.", "2027-04-15"),
        ("Zahlbar bis zum 15. März 2027.", "2027-03-15"),
        ("Payable by 15 April 2027.", "2027-04-15"),
        ("Payable by 15th of April 2027.", "2027-04-15"),
        ("Payable by April 15, 2027.", "2027-04-15"),
        ("Payable by April 15th, 2027.", "2027-04-15"),
        ("Payable by 2027-04-15.", "2027-04-15"),
        ("Payable by 15/04/2027.", "2027-04-15"),
        // Month first only where day first can't be.
        ("Payable by 04/15/2027.", "2027-04-15"),
        // No year: the next one from today (no letter date here).
        ("Frist: 15.04.", "2027-04-15"),
        ("Frist: 05.01.", "2028-01-05"),
        ("Due on 15 April.", "2027-04-15"),
    ] {
        let r = read(text, today);
        assert_eq!(
            dates(&r),
            [(day, P::Deadline, false)],
            "{text}: {:?}",
            r.dates
        );
    }
}

#[test]
fn a_date_without_a_year_counts_from_the_letters_date() {
    let r = read(
        "Datum: 20.12.2026\n\nBitte senden Sie uns die Unterlagen bis zum 15.01. zu.\n",
        "2026-12-28",
    );
    assert_eq!(r.written.as_deref(), Some("2026-12-20"));
    assert_eq!(r.dates[1].date, "2027-01-15");
    assert_eq!(r.task.unwrap().title, "Send: Letter");
}

#[test]
fn spans_count_from_the_letters_date_in_both_languages() {
    for (text, day) in [
        (
            "Datum: 10.01.2027\nBitte antworten Sie innerhalb von 14 Tagen.",
            "2027-01-24",
        ),
        (
            "Datum: 10.01.2027\nBitte antworten Sie binnen zwei Wochen.",
            "2027-01-24",
        ),
        (
            "Datum: 10.01.2027\nWiderspruch ist innerhalb eines Monats möglich.",
            "2027-02-10",
        ),
        (
            "Date: 10 January 2027\nPlease respond within one (1) month.",
            "2027-02-10",
        ),
        (
            "Date: 10 January 2027\nPlease respond within 30 days.",
            "2027-02-09",
        ),
    ] {
        let r = read(text, "2027-01-11");
        let d = r.dates.iter().find(|d| d.worked_out).unwrap_or_else(|| {
            panic!("{text}: {:?}", r.dates);
        });
        assert_eq!((d.date.as_str(), d.purpose), (day, P::Deadline), "{text}");
    }
}

#[test]
fn where_a_date_is_counts_in_utf16() {
    let text = "Grüße 👋 aus Köln\n\nBitte zahlen Sie bis zum 15. März 2027.";
    let r = read(text, "2027-01-10");
    let d = &r.dates[0];
    let units: Vec<u16> = text.encode_utf16().collect();
    let found = String::from_utf16(&units[d.start as usize..d.end as usize]).unwrap();
    assert_eq!(found, "15. März 2027");
}

#[test]
fn the_kind_comes_from_the_letters_words() {
    for (text, kind) in [
        (
            "Ihre Krankenkasse informiert: Befund vom Arzt liegt vor.",
            DocumentKind::Medical,
        ),
        (
            "Ihre Garantie für das Gerät gilt zwei Jahre.",
            DocumentKind::Warranty,
        ),
        (
            "Ihr Personalausweis ist gültig bis 01.02.2030.",
            DocumentKind::Id,
        ),
        ("Your passport expires on 3 May 2031.", DocumentKind::Id),
        ("Mietvertrag für die Wohnung", DocumentKind::Contract),
        ("Hello, just a note.", DocumentKind::Letter),
    ] {
        assert_eq!(read(text, "2027-01-10").kind, kind, "{text}");
    }
    let id = read("Your passport expires on 3 May 2031.", "2027-01-10");
    assert_eq!(dates(&id), [("2031-05-03", P::ValidUntil, false)]);
}

#[test]
fn empty_text_reads_as_nothing() {
    let r = read("", "2027-01-10");
    assert_eq!(r.title, "Letter");
    assert!(r.dates.is_empty() && r.task.is_none() && r.sender.is_none());
    assert!(read_letter("x", "not a day").is_err());
}

#[test]
fn a_place_and_a_date_is_the_letters_date_wherever_it_is() {
    // A short letter: the date line isn't in the top third.
    let text = "Muster GmbH\nHerrn Max Mustermann\nBeispielweg 1\n80331 München\n\n\
                Rechnung\n\nMünchen, 20.11.2026\n\nBitte zahlen Sie bis zum 04.12.2026.\n";
    let r = read(text, "2026-11-21");
    assert_eq!(r.written.as_deref(), Some("2026-11-20"));
    assert_eq!(r.task.unwrap().deadline, "2026-12-04");
}
