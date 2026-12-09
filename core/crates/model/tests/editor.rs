//! The task editors' rules: quick days, the day editor's form and what it
//! saves, repeat defaults and preview, reminder presets.
//!
//! These rules are tested here once. The apps and the device checks only
//! prove that one choice per editor reaches the core.

use chrono::{Datelike, NaiveDate, NaiveDateTime, NaiveTime, Weekday};
use todomu_model::recurrence::{
    OnMissed, RecurrenceAnchor, RecurrenceEnd, RecurrenceRule, resolve_local,
};
use todomu_model::*;

const BERLIN: Tz = Tz::Europe__Berlin;
const TOKYO: Tz = Tz::Asia__Tokyo;

fn date(s: &str) -> NaiveDate {
    NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
}

fn datetime(s: &str) -> NaiveDateTime {
    ["%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S"]
        .iter()
        .find_map(|f| NaiveDateTime::parse_from_str(s, f).ok())
        .unwrap()
}

fn time(s: &str) -> NaiveTime {
    NaiveTime::parse_from_str(s, "%H:%M").unwrap()
}

fn floating(s: &str) -> When {
    When::Floating(datetime(s))
}

fn zoned(s: &str, tz: Tz) -> When {
    When::Zoned {
        at: datetime(s),
        tz,
    }
}

/// Today, tomorrow, this weekend and next week on `today`, with its
/// weekday checked so a wrong date in a test can't pass by accident.
fn choices(today: &str, weekday: Weekday) -> [NaiveDate; 4] {
    let today = date(today);
    assert_eq!(today.weekday(), weekday, "{today}");
    WhenChoice::ALL.map(|c| c.day(today))
}

fn days(expected: [&str; 4]) -> [NaiveDate; 4] {
    expected.map(date)
}

// ---- quick choices ----

#[test]
fn the_choices_come_in_the_editors_order() {
    assert_eq!(
        WhenChoice::ALL,
        [
            WhenChoice::Today,
            WhenChoice::Tomorrow,
            WhenChoice::Weekend,
            WhenChoice::NextWeek
        ]
    );
}

#[test]
fn every_choice_on_every_weekday() {
    use Weekday::*;
    // The week of Monday 9 November 2026: today, days to the weekend, days
    // to next week.
    let week = [
        ("2026-11-09", Mon, 5, 7),
        ("2026-11-10", Tue, 4, 6),
        ("2026-11-11", Wed, 3, 5),
        ("2026-11-12", Thu, 2, 4),
        ("2026-11-13", Fri, 1, 3),
        ("2026-11-14", Sat, 0, 2),
        ("2026-11-15", Sun, 0, 1),
    ];
    for (today, weekday, to_weekend, to_next_week) in week {
        let day = date(today);
        let plus = |n: u64| day + chrono::Days::new(n);
        assert_eq!(
            choices(today, weekday),
            [day, plus(1), plus(to_weekend), plus(to_next_week)],
            "{today}"
        );
    }
    // The same week, as dates.
    assert_eq!(
        choices("2026-11-10", Tue),
        days(["2026-11-10", "2026-11-11", "2026-11-14", "2026-11-16"])
    );
    assert_eq!(
        choices("2026-11-14", Sat),
        days(["2026-11-14", "2026-11-15", "2026-11-14", "2026-11-16"])
    );
    assert_eq!(
        choices("2026-11-15", Sun),
        days(["2026-11-15", "2026-11-16", "2026-11-15", "2026-11-16"])
    );
}

#[test]
fn the_weekend_and_next_week_hold_on_every_day_of_two_years() {
    let mut today = date("2026-01-01");
    for _ in 0..800 {
        let weekend = WhenChoice::Weekend.day(today);
        let ahead = (weekend - today).num_days();
        let at_the_weekend = matches!(today.weekday(), Weekday::Sat | Weekday::Sun);
        assert!((0..=5).contains(&ahead), "{today}");
        assert_eq!(ahead == 0, at_the_weekend, "{today}");
        assert_eq!(
            weekend.weekday(),
            if today.weekday() == Weekday::Sun {
                Weekday::Sun
            } else {
                Weekday::Sat
            },
            "{today}"
        );

        let monday = WhenChoice::NextWeek.day(today);
        assert_eq!(monday.weekday(), Weekday::Mon, "{today}");
        assert!((1..=7).contains(&(monday - today).num_days()), "{today}");

        assert_eq!(WhenChoice::Today.day(today), today);
        assert_eq!(WhenChoice::Tomorrow.day(today), today.succ_opt().unwrap());
        today = today.succ_opt().unwrap();
    }
}

#[test]
fn choices_cross_the_end_of_a_month() {
    assert_eq!(
        choices("2027-01-29", Weekday::Fri),
        days(["2027-01-29", "2027-01-30", "2027-01-30", "2027-02-01"])
    );
    assert_eq!(
        choices("2027-02-28", Weekday::Sun),
        days(["2027-02-28", "2027-03-01", "2027-02-28", "2027-03-01"])
    );
    // A 30-day month.
    assert_eq!(
        choices("2026-04-30", Weekday::Thu),
        days(["2026-04-30", "2026-05-01", "2026-05-02", "2026-05-04"])
    );
}

#[test]
fn choices_cross_the_end_of_a_year() {
    assert_eq!(
        choices("2026-12-31", Weekday::Thu),
        days(["2026-12-31", "2027-01-01", "2027-01-02", "2027-01-04"])
    );
    assert_eq!(
        choices("2027-12-31", Weekday::Fri),
        days(["2027-12-31", "2028-01-01", "2028-01-01", "2028-01-03"])
    );
}

#[test]
fn choices_around_a_leap_day() {
    assert_eq!(
        choices("2028-02-28", Weekday::Mon),
        days(["2028-02-28", "2028-02-29", "2028-03-04", "2028-03-06"])
    );
    assert_eq!(
        choices("2028-02-29", Weekday::Tue),
        days(["2028-02-29", "2028-03-01", "2028-03-04", "2028-03-06"])
    );
    // No leap day in 2027.
    assert_eq!(
        choices("2027-02-26", Weekday::Fri),
        days(["2027-02-26", "2027-02-27", "2027-02-27", "2027-03-01"])
    );
}

#[test]
fn choices_are_calendar_days_across_daylight_saving() {
    // Berlin: clocks go forward on Sunday 29 March 2026 (a 23-hour day)
    // and back on Sunday 25 October 2026 (a 25-hour day).
    assert_eq!(
        choices("2026-03-28", Weekday::Sat),
        days(["2026-03-28", "2026-03-29", "2026-03-28", "2026-03-30"])
    );
    assert_eq!(
        choices("2026-03-29", Weekday::Sun),
        days(["2026-03-29", "2026-03-30", "2026-03-29", "2026-03-30"])
    );
    assert_eq!(
        choices("2026-03-27", Weekday::Fri),
        days(["2026-03-27", "2026-03-28", "2026-03-28", "2026-03-30"])
    );
    assert_eq!(
        choices("2026-10-24", Weekday::Sat),
        days(["2026-10-24", "2026-10-25", "2026-10-24", "2026-10-26"])
    );
    assert_eq!(
        choices("2026-10-25", Weekday::Sun),
        days(["2026-10-25", "2026-10-26", "2026-10-25", "2026-10-26"])
    );
}

#[test]
fn the_last_day_there_is_does_not_panic() {
    for choice in WhenChoice::ALL {
        assert!(choice.day(NaiveDate::MAX) <= NaiveDate::MAX);
    }
}

// ---- moving a value to a day ----

#[test]
fn nothing_and_an_all_day_date_become_the_day() {
    let day = date("2026-11-20");
    assert_eq!(move_to_day(None, day), When::Date(day));
    assert_eq!(
        move_to_day(Some(When::Date(date("2026-11-05"))), day),
        When::Date(day)
    );
}

#[test]
fn a_timed_value_keeps_its_time_and_zone() {
    let day = date("2026-11-20");
    assert_eq!(
        move_to_day(Some(floating("2026-11-05 09:30")), day),
        floating("2026-11-20 09:30")
    );
    assert_eq!(
        move_to_day(Some(zoned("2026-11-05 15:00", BERLIN)), day),
        zoned("2026-11-20 15:00", BERLIN)
    );
    // Seconds stay too.
    assert_eq!(
        move_to_day(Some(floating("2026-11-05 15:00:30")), day),
        floating("2026-11-20 15:00:30")
    );
}

#[test]
fn a_time_moved_into_a_daylight_saving_gap_stays_as_written() {
    // 02:30 doesn't exist in Berlin on 29 March 2026.
    let moved = move_to_day(Some(floating("2026-03-20 02:30")), date("2026-03-29"));
    assert_eq!(moved, floating("2026-03-29 02:30"));
    // It happens at 03:30 summer time.
    assert_eq!(
        moved.resolve(BERLIN),
        datetime("2026-03-29 01:30").and_utc()
    );
}

#[test]
fn a_pinned_value_gets_the_devices_day_as_written_in_its_zone() {
    // 03:00 on the 5th in Tokyo is 19:00 on the 4th in Berlin. "Tomorrow",
    // picked in Berlin on the 4th, writes the 5th in Tokyo: the same moment
    // again, not a day later. Kept as the apps always did it.
    let pinned = zoned("2026-11-05 03:00", TOKYO);
    assert_eq!(pinned.local_date(BERLIN), date("2026-11-04"));
    let tomorrow = WhenChoice::Tomorrow.day(date("2026-11-04"));
    assert_eq!(move_to_day(Some(pinned), tomorrow), pinned);
}

// ---- the day editor's form ----

#[test]
fn a_new_value_starts_at_now_without_a_time() {
    assert_eq!(
        when_form(None, datetime("2026-11-10 14:05:59"), BERLIN),
        WhenForm {
            day: date("2026-11-10"),
            time: time("14:05"),
            timed: false
        }
    );
}

#[test]
fn an_all_day_date_starts_at_midnight_without_a_time() {
    assert_eq!(
        when_form(
            Some(When::Date(date("2026-11-05"))),
            datetime("2026-11-10 14:05"),
            BERLIN
        ),
        WhenForm {
            day: date("2026-11-05"),
            time: time("00:00"),
            timed: false
        }
    );
}

#[test]
fn a_floating_time_shows_as_written() {
    let now = datetime("2026-11-10 14:05");
    for tz in [BERLIN, TOKYO] {
        assert_eq!(
            when_form(Some(floating("2026-11-05 09:30")), now, tz),
            WhenForm {
                day: date("2026-11-05"),
                time: time("09:30"),
                timed: true
            }
        );
    }
    // The editor works to the minute.
    assert_eq!(
        when_form(Some(floating("2026-11-05 09:30:45")), now, BERLIN).time,
        time("09:30")
    );
}

#[test]
fn a_pinned_time_shows_as_the_device_sees_it() {
    let now = datetime("2026-11-10 14:05");
    let form = |s: &str, tz: Tz, device: Tz| {
        let f = when_form(Some(zoned(s, tz)), now, device);
        assert!(f.timed);
        (f.day, f.time)
    };
    let at = |day: &str, t: &str| (date(day), time(t));

    assert_eq!(
        form("2026-11-05 15:00", TOKYO, BERLIN),
        at("2026-11-05", "07:00")
    );
    // The day moves too.
    assert_eq!(
        form("2026-11-05 03:00", TOKYO, BERLIN),
        at("2026-11-04", "19:00")
    );
    assert_eq!(
        form("2026-12-31 23:30", BERLIN, TOKYO),
        at("2027-01-01", "07:30")
    );
    // Pinned where the device is: as written.
    assert_eq!(
        form("2026-11-05 15:00", BERLIN, BERLIN),
        at("2026-11-05", "15:00")
    );
    // Winter time before 29 March and after 25 October, summer time between.
    assert_eq!(
        form("2026-03-28 15:00", TOKYO, BERLIN),
        at("2026-03-28", "07:00")
    );
    assert_eq!(
        form("2026-03-29 15:00", TOKYO, BERLIN),
        at("2026-03-29", "08:00")
    );
    assert_eq!(
        form("2026-10-24 15:00", TOKYO, BERLIN),
        at("2026-10-24", "08:00")
    );
    assert_eq!(
        form("2026-10-25 15:00", TOKYO, BERLIN),
        at("2026-10-25", "07:00")
    );
}

// ---- what the day editor saves ----

#[test]
fn without_a_time_the_day_is_saved() {
    let day = date("2026-11-20");
    for current in [
        None,
        Some(When::Date(date("2026-11-05"))),
        Some(floating("2026-11-05 09:30")),
        Some(zoned("2026-11-05 15:00", TOKYO)),
    ] {
        assert_eq!(when_picked(day, None, current, BERLIN), When::Date(day));
    }
}

#[test]
fn a_time_is_saved_floating_unless_the_value_was_pinned() {
    let day = date("2026-11-20");
    for current in [
        None,
        Some(When::Date(date("2026-11-05"))),
        Some(floating("2026-11-05 09:30")),
    ] {
        assert_eq!(
            when_picked(day, Some(time("18:15")), current, BERLIN),
            floating("2026-11-20 18:15")
        );
    }
    // As written, even in a daylight-saving gap. It resolves to 03:30.
    assert_eq!(
        when_picked(date("2026-03-29"), Some(time("02:30")), None, BERLIN),
        floating("2026-03-29 02:30")
    );
}

#[test]
fn a_pinned_value_stays_pinned_and_takes_the_picked_moment() {
    let current = Some(zoned("2026-01-01 12:00", TOKYO));
    let picked = |day: &str, t: &str| when_picked(date(day), Some(time(t)), current, BERLIN);

    assert_eq!(
        picked("2026-11-05", "07:00"),
        zoned("2026-11-05 15:00", TOKYO)
    );
    // In Berlin's gap: 02:30 is taken as 03:30 summer time, 01:30 UTC.
    assert_eq!(
        picked("2026-03-29", "02:30"),
        zoned("2026-03-29 10:30", TOKYO)
    );
    // In Berlin's overlap: the earlier 02:30, 00:30 UTC.
    assert_eq!(
        picked("2026-10-25", "02:30"),
        zoned("2026-10-25 09:30", TOKYO)
    );
    // Across the end of the year.
    assert_eq!(
        picked("2026-12-31", "23:30"),
        zoned("2027-01-01 07:30", TOKYO)
    );
    // The same moment either way.
    assert_eq!(
        picked("2026-11-05", "07:00").resolve(BERLIN),
        resolve_local(datetime("2026-11-05 07:00"), BERLIN)
    );
}

#[test]
fn saving_an_untouched_form_changes_nothing() {
    let now = datetime("2026-11-10 14:05");
    let values = [
        When::Date(date("2026-11-05")),
        floating("2026-11-05 09:30"),
        floating("2026-03-29 02:30"),
        zoned("2026-11-05 15:00", TOKYO),
        zoned("2026-11-05 03:00", TOKYO),
        zoned("2026-07-01 08:45", BERLIN),
        zoned("2026-12-31 23:30", Tz::America__Los_Angeles),
    ];
    for current in values {
        for device in [BERLIN, TOKYO, Tz::UTC] {
            let form = when_form(Some(current), now, device);
            let time = form.timed.then_some(form.time);
            assert_eq!(
                when_picked(form.day, time, Some(current), device),
                current,
                "{current:?} on a device in {device}"
            );
        }
    }
}

// ---- repeat ----

#[test]
fn a_new_rule_starts_on_the_planned_day() {
    use Weekday::*;
    let today = date("2026-11-10");
    let week = [
        ("2026-11-16", Mon),
        ("2026-11-17", Tue),
        ("2026-11-18", Wed),
        ("2026-11-19", Thu),
        ("2026-11-20", Fri),
        ("2026-11-21", Sat),
        ("2026-11-22", Sun),
    ];
    for (planned, weekday) in week {
        let d = repeat_defaults(today, Some(When::Date(date(planned))));
        assert_eq!(d.start, date(planned));
        assert_eq!(d.weekday, weekday, "{planned}");
        assert_eq!((d.day, d.month), (u8::try_from(d.start.day()).unwrap(), 11));
        assert_eq!(d.until, today);
    }

    let d = repeat_defaults(today, Some(floating("2027-01-31 09:00")));
    assert_eq!((d.day, d.month, d.weekday), (31, 1, Sun));
    let d = repeat_defaults(today, Some(When::Date(date("2028-02-29"))));
    assert_eq!((d.day, d.month, d.weekday), (29, 2, Tue));
    let d = repeat_defaults(today, Some(When::Date(date("2026-12-31"))));
    assert_eq!((d.day, d.month, d.weekday), (31, 12, Thu));
}

#[test]
fn a_new_rule_without_a_plan_starts_today() {
    let today = date("2026-11-10");
    let d = repeat_defaults(today, None);
    assert_eq!(
        d,
        RepeatDefaults {
            start: today,
            weekday: Weekday::Tue,
            day: 10,
            month: 11,
            nth_weekday: Weekday::Mon,
            until: today,
            count: 10,
            max_interval: 99,
            max_count: 999,
            nth: [1, 2, 3, 4, -1],
        }
    );
}

#[test]
fn a_pinned_plan_starts_on_its_date_as_written() {
    // 03:00 on Thursday the 5th in Tokyo is still Wednesday in Berlin. The
    // series is written in Tokyo days, like its occurrences.
    let d = repeat_defaults(date("2026-11-04"), Some(zoned("2026-11-05 03:00", TOKYO)));
    assert_eq!(d.start, date("2026-11-05"));
    assert_eq!(d.weekday, Weekday::Thu);
    assert_eq!(d.until, date("2026-11-04"));
}

fn every_day(start: &str) -> Recurrence {
    Recurrence {
        rule: RecurrenceRule::Daily { interval: 1 },
        start: date(start),
        anchor: RecurrenceAnchor::FromSchedule,
        on_missed: OnMissed::SkipToNext,
        ends: None,
    }
}

#[test]
fn the_preview_starts_today() {
    let today = date("2026-11-10");
    assert_eq!(REPEAT_PREVIEW_COUNT, 4);
    assert_eq!(
        repeat_preview(&every_day("2026-11-01"), today),
        days(["2026-11-10", "2026-11-11", "2026-11-12", "2026-11-13"])
    );
    // A series that starts later starts later.
    assert_eq!(
        repeat_preview(&every_day("2026-12-30"), today),
        days(["2026-12-30", "2026-12-31", "2027-01-01", "2027-01-02"])
    );
    // Weekly on Tuesday and Friday; today is a Tuesday.
    let weekly = Recurrence {
        rule: RecurrenceRule::Weekly {
            interval: 1,
            weekdays: vec![Weekday::Tue, Weekday::Fri],
        },
        ..every_day("2026-11-01")
    };
    assert_eq!(
        repeat_preview(&weekly, today),
        days(["2026-11-10", "2026-11-13", "2026-11-17", "2026-11-20"])
    );
}

#[test]
fn the_preview_stops_where_the_series_ends() {
    let today = date("2026-11-10");
    let twice = Recurrence {
        ends: Some(RecurrenceEnd::Count(2)),
        ..every_day("2026-11-10")
    };
    assert_eq!(
        repeat_preview(&twice, today),
        [date("2026-11-10"), date("2026-11-11")]
    );
    let over = Recurrence {
        ends: Some(RecurrenceEnd::Until(date("2026-11-09"))),
        ..every_day("2026-11-01")
    };
    assert_eq!(repeat_preview(&over, today), []);
    let last_day = Recurrence {
        ends: Some(RecurrenceEnd::Until(today)),
        ..every_day("2026-11-01")
    };
    assert_eq!(repeat_preview(&last_day, today), [today]);
}

#[test]
fn an_invalid_rule_previews_nothing() {
    let never = Recurrence {
        rule: RecurrenceRule::Daily { interval: 0 },
        ..every_day("2026-11-01")
    };
    assert_eq!(repeat_preview(&never, date("2026-11-10")), []);
}

// ---- reminders ----

fn rule(base: ReminderBase, minutes: u32) -> ReminderRule {
    ReminderRule {
        base,
        offset: ReminderOffset::from_minutes(minutes),
    }
}

#[test]
fn the_presets() {
    assert_eq!(
        REMINDER_PRESETS,
        [0, 5, 15, 30, 60, 2 * 60, 24 * 60, 2 * 24 * 60, 7 * 24 * 60]
    );
    assert!(REMINDER_PRESETS.iter().all(|m| *m <= MAX_MINUTES_BEFORE));
    // Every preset is a reminder the core accepts.
    let all = REMINDER_PRESETS
        .iter()
        .map(|m| rule(ReminderBase::PlannedFor, *m));
    assert!(normalize_reminders(all.take(MAX_REMINDERS).collect()).is_ok());
}

#[test]
fn a_task_without_a_date_has_nothing_to_remind_about() {
    assert_eq!(reminder_choices(None, None, &[]), []);
    // Not even when reminders were left on it.
    assert_eq!(
        reminder_choices(None, None, &[rule(ReminderBase::PlannedFor, 5)]),
        []
    );
}

#[test]
fn every_preset_for_every_date_the_task_has() {
    let planned = Some(When::Date(date("2026-11-20")));
    let deadline = Some(floating("2026-11-25 17:00"));
    let presets = |base| REMINDER_PRESETS.map(|m| rule(base, m)).to_vec();
    let rules = |choices: Vec<ReminderChoice>| {
        assert!(choices.iter().all(|c| !c.taken));
        choices.into_iter().map(|c| c.rule).collect::<Vec<_>>()
    };

    assert_eq!(
        rules(reminder_choices(planned, None, &[])),
        presets(ReminderBase::PlannedFor)
    );
    assert_eq!(
        rules(reminder_choices(None, deadline, &[])),
        presets(ReminderBase::Deadline)
    );
    // Planned-for first.
    let both = rules(reminder_choices(planned, deadline, &[]));
    assert_eq!(both.len(), 18);
    assert_eq!(both[..9], presets(ReminderBase::PlannedFor));
    assert_eq!(both[9..], presets(ReminderBase::Deadline));
}

#[test]
fn a_reminder_the_task_has_is_taken() {
    let planned = Some(When::Date(date("2026-11-20")));
    let deadline = Some(When::Date(date("2026-11-25")));
    let has = [
        rule(ReminderBase::PlannedFor, 30),
        rule(ReminderBase::Deadline, 1440),
        // Not a preset: taken by nothing.
        rule(ReminderBase::Deadline, 45),
    ];
    let taken: Vec<_> = reminder_choices(planned, deadline, &has)
        .into_iter()
        .filter(|c| c.taken)
        .map(|c| c.rule)
        .collect();
    // The same minutes on the other date stay free.
    assert_eq!(taken, [has[0], has[1]]);
}

#[test]
fn at_the_time_is_taken_however_it_is_written() {
    let planned = Some(When::Date(date("2026-11-20")));
    for offset in [
        ReminderOffset::AtTime,
        ReminderOffset::Before { minutes: 0 },
    ] {
        let has = [ReminderRule {
            base: ReminderBase::PlannedFor,
            offset,
        }];
        let choices = reminder_choices(planned, None, &has);
        assert!(choices[0].taken);
        assert_eq!(choices[0].rule.offset, ReminderOffset::AtTime);
        assert!(choices[1..].iter().all(|c| !c.taken));
    }
}
