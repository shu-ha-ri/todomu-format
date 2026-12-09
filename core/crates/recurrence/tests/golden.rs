//! Golden tests for the recurrence engine (brief §3 / §6.4: every listed edge
//! case has one).
//!
//! Every expected date and instant below is written out literally. They were
//! worked out by hand and cross-checked against Python's `zoneinfo` and
//! `calendar`, never computed by the code under test.
//!
//! Calendar crib sheet for 2026: 1 Jan is a Thursday, 1 Mar a Sunday, 1 Nov a
//! Sunday. Europe/Berlin springs forward 2026-03-29 02:00→03:00 and falls back
//! 2026-10-25 03:00→02:00. America/New_York springs forward 2026-03-08
//! 02:00→03:00 and falls back 2026-11-01 02:00→01:00.

use Weekday::*;
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc, Weekday};
use chrono_tz::America::{Los_Angeles, New_York};
use chrono_tz::Asia::Tokyo;
use chrono_tz::Europe::Berlin;
use chrono_tz::Pacific::Auckland;
use todomu_recurrence::*;

// ---------------------------------------------------------------- helpers

fn d(s: &str) -> NaiveDate {
    NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
}

fn dates(list: &[&str]) -> Vec<NaiveDate> {
    list.iter().map(|s| d(s)).collect()
}

fn local(s: &str) -> NaiveDateTime {
    NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M").unwrap()
}

/// An instant, written as `2026-03-29T01:30Z`.
fn utc(s: &str) -> DateTime<Utc> {
    NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%MZ")
        .unwrap()
        .and_utc()
}

fn series(rule: RecurrenceRule, start: &str) -> Recurrence {
    Recurrence {
        rule,
        start: d(start),
        anchor: RecurrenceAnchor::FromSchedule,
        on_missed: OnMissed::SkipToNext,
        ends: None,
    }
}

fn daily(interval: u32, start: &str) -> Recurrence {
    series(RecurrenceRule::Daily { interval }, start)
}

fn weekly(interval: u32, weekdays: &[Weekday], start: &str) -> Recurrence {
    series(
        RecurrenceRule::Weekly {
            interval,
            weekdays: weekdays.to_vec(),
        },
        start,
    )
}

fn monthly(interval: u32, day: MonthDay, start: &str) -> Recurrence {
    series(RecurrenceRule::Monthly { interval, day }, start)
}

fn yearly(interval: u32, month: u32, day: MonthDay, start: &str) -> Recurrence {
    series(
        RecurrenceRule::Yearly {
            interval,
            month,
            day,
        },
        start,
    )
}

fn from_completion(mut r: Recurrence) -> Recurrence {
    r.anchor = RecurrenceAnchor::FromCompletion;
    r
}

fn ending(mut r: Recurrence, end: RecurrenceEnd) -> Recurrence {
    r.ends = Some(end);
    r.validate().unwrap();
    r
}

/// The instants of the next `n` occurrences of a task planned as `planned`,
/// the way the model moves a recurring task along: series dates after the
/// day before `planned`, each with `planned`'s time of day and zone.
fn instants(r: &Recurrence, planned: When, n: usize, device_tz: Tz) -> Vec<DateTime<Utc>> {
    r.dates_after(planned.date().pred_opt().unwrap(), n)
        .into_iter()
        .map(|date| planned.with_date(date).resolve(device_tz))
        .collect()
}

// ------------------------------------------- 1. daylight saving transitions

#[test]
fn dst_berlin_spring_forward_daily_0230_nonexistent_time_moves_to_0330() {
    // 02:30 doesn't exist on 2026-03-29; it becomes 03:30 CEST (01:30Z).
    let r = daily(1, "2026-03-28");
    let planned = When::Zoned {
        at: local("2026-03-28 02:30"),
        tz: Berlin,
    };
    assert_eq!(
        instants(&r, planned, 3, Tokyo),
        vec![
            utc("2026-03-28T01:30Z"), // 02:30 CET
            utc("2026-03-29T01:30Z"), // 03:30 CEST (gap: 02:00-03:00 doesn't exist)
            utc("2026-03-30T00:30Z"), // 02:30 CEST
        ]
    );
    // The date itself is unaffected: the occurrence still happens that day.
    assert_eq!(
        r.dates_after(d("2026-03-27"), 3),
        dates(&["2026-03-28", "2026-03-29", "2026-03-30"])
    );
}

#[test]
fn dst_berlin_fall_back_daily_0230_ambiguous_time_fires_at_the_first_one() {
    // 02:30 occurs twice on 2026-10-25; we take the earlier (CEST) one.
    let r = daily(1, "2026-10-24");
    let planned = When::Floating(local("2026-10-24 02:30"));
    assert_eq!(
        instants(&r, planned, 3, Berlin),
        vec![
            utc("2026-10-24T00:30Z"), // 02:30 CEST
            utc("2026-10-25T00:30Z"), // first 02:30 (CEST), not the second (01:30Z)
            utc("2026-10-26T01:30Z"), // 02:30 CET
        ]
    );
}

#[test]
fn dst_berlin_zoned_0800_stays_0800_local_so_utc_shifts_by_an_hour() {
    let planned = When::Zoned {
        at: local("2026-03-28 08:00"),
        tz: Berlin,
    };
    assert_eq!(
        instants(&daily(1, "2026-03-28"), planned, 3, New_York),
        vec![
            utc("2026-03-28T07:00Z"),
            utc("2026-03-29T06:00Z"),
            utc("2026-03-30T06:00Z")
        ]
    );
    let planned = When::Zoned {
        at: local("2026-10-24 08:00"),
        tz: Berlin,
    };
    let autumn = instants(&daily(1, "2026-10-24"), planned, 3, New_York);
    assert_eq!(
        autumn,
        vec![
            utc("2026-10-24T06:00Z"),
            utc("2026-10-25T07:00Z"),
            utc("2026-10-26T07:00Z")
        ]
    );
    for instant in autumn {
        assert_eq!(
            instant.with_timezone(&Berlin).format("%H:%M").to_string(),
            "08:00"
        );
    }
}

#[test]
fn dst_weekly_sunday_0230_across_berlin_spring_forward() {
    let r = weekly(1, &[Sun], "2026-03-22");
    let planned = When::Floating(local("2026-03-22 02:30"));
    assert_eq!(
        instants(&r, planned, 3, Berlin),
        vec![
            utc("2026-03-22T01:30Z"),
            utc("2026-03-29T01:30Z"),
            utc("2026-04-05T00:30Z")
        ]
    );
}

#[test]
fn dst_new_york_spring_forward_daily_0230_nonexistent_time_moves_to_0330() {
    let planned = When::Floating(local("2026-03-07 02:30"));
    assert_eq!(
        instants(&daily(1, "2026-03-07"), planned, 3, New_York),
        vec![
            utc("2026-03-07T07:30Z"), // 02:30 EST
            utc("2026-03-08T07:30Z"), // 03:30 EDT
            utc("2026-03-09T06:30Z"), // 02:30 EDT
        ]
    );
}

#[test]
fn dst_new_york_fall_back_daily_0130_ambiguous_time_fires_at_the_first_one() {
    let planned = When::Zoned {
        at: local("2026-10-31 01:30"),
        tz: New_York,
    };
    assert_eq!(
        instants(&daily(1, "2026-10-31"), planned, 3, Berlin),
        vec![
            utc("2026-10-31T05:30Z"), // 01:30 EDT
            utc("2026-11-01T05:30Z"), // first 01:30 (EDT), not 06:30Z
            utc("2026-11-02T06:30Z"), // 01:30 EST
        ]
    );
}

// ------------------------------------------- 2. 29th, 30th, 31st, 29 February

#[test]
fn month_end_31st_monthly_clamps_through_leap_year_2028_and_never_drifts() {
    let r = monthly(1, MonthDay::Day(31), "2028-01-31");
    assert_eq!(
        r.dates_after(d("2028-01-30"), 14),
        dates(&[
            "2028-01-31",
            "2028-02-29", // leap year
            "2028-03-31", // back to the 31st, not stuck on the 29th
            "2028-04-30",
            "2028-05-31",
            "2028-06-30",
            "2028-07-31",
            "2028-08-31",
            "2028-09-30",
            "2028-10-31",
            "2028-11-30",
            "2028-12-31",
            "2029-01-31",
            "2029-02-28", // common year
        ])
    );
}

#[test]
fn month_end_30th_and_29th_monthly_clamp_only_in_february() {
    let r30 = monthly(1, MonthDay::Day(30), "2027-01-01");
    assert_eq!(
        r30.dates_after(d("2026-12-31"), 4),
        dates(&["2027-01-30", "2027-02-28", "2027-03-30", "2027-04-30"])
    );
    let r29 = monthly(1, MonthDay::Day(29), "2027-12-01");
    assert_eq!(
        r29.dates_after(d("2027-11-30"), 4),
        dates(&["2027-12-29", "2028-01-29", "2028-02-29", "2028-03-29"])
    );
    let r29_common = monthly(1, MonthDay::Day(29), "2027-01-29");
    assert_eq!(
        r29_common.dates_after(d("2027-01-29"), 2),
        dates(&["2027-02-28", "2027-03-29"])
    );
}

#[test]
fn month_end_31st_every_2_months_from_january() {
    let r = monthly(2, MonthDay::Day(31), "2026-01-15");
    assert_eq!(
        r.dates_after(d("2026-01-01"), 6),
        dates(&[
            "2026-01-31",
            "2026-03-31",
            "2026-05-31",
            "2026-07-31",
            "2026-09-30",
            "2026-11-30"
        ])
    );
}

#[test]
fn month_end_last_day_of_month() {
    let r = monthly(1, MonthDay::Last, "2028-01-01");
    assert_eq!(
        r.dates_after(d("2027-12-31"), 4),
        dates(&["2028-01-31", "2028-02-29", "2028-03-31", "2028-04-30"])
    );
}

#[test]
fn february_29_yearly_from_2028_falls_on_28th_in_common_years() {
    let r = yearly(1, 2, MonthDay::Day(29), "2028-02-29");
    assert_eq!(
        r.dates_after(d("2028-02-28"), 6),
        dates(&[
            "2028-02-29",
            "2029-02-28",
            "2030-02-28",
            "2031-02-28",
            "2032-02-29",
            "2033-02-28"
        ])
    );
    assert_eq!(r.first_on_or_after(d("2029-03-01")), Some(d("2030-02-28")));
}

#[test]
fn february_29_yearly_every_4_years_starting_in_a_common_year() {
    let r = yearly(4, 2, MonthDay::Day(29), "2027-01-01");
    assert_eq!(
        r.dates_after(d("2026-12-31"), 3),
        dates(&["2027-02-28", "2031-02-28", "2035-02-28"])
    );
}

#[test]
fn month_end_start_after_the_day_in_its_own_month_begins_next_month() {
    // Created on 2026-04-10 for "the 5th": April 5 is before start.
    let r = monthly(1, MonthDay::Day(5), "2026-04-10");
    assert_eq!(
        r.dates_after(d("2026-01-01"), 2),
        dates(&["2026-05-05", "2026-06-05"])
    );
}

// ------------------------------------------- 3. nth weekday and last weekday

#[test]
fn nth_weekday_second_tuesday_through_2026() {
    // 2026 has 5 Tuesdays in March, June, September and December.
    let r = monthly(1, MonthDay::Nth { n: 2, weekday: Tue }, "2026-01-01");
    assert_eq!(
        r.dates_after(d("2025-12-31"), 12),
        dates(&[
            "2026-01-13",
            "2026-02-10",
            "2026-03-10",
            "2026-04-14",
            "2026-05-12",
            "2026-06-09",
            "2026-07-14",
            "2026-08-11",
            "2026-09-08",
            "2026-10-13",
            "2026-11-10",
            "2026-12-08",
        ])
    );
}

#[test]
fn nth_weekday_last_friday_through_2026_in_4_and_5_friday_months() {
    // 5 Fridays: January, May, July, October. 4 elsewhere.
    let last = monthly(
        1,
        MonthDay::Nth {
            n: -1,
            weekday: Fri,
        },
        "2026-01-01",
    );
    assert_eq!(
        last.dates_after(d("2025-12-31"), 12),
        dates(&[
            "2026-01-30",
            "2026-02-27",
            "2026-03-27",
            "2026-04-24",
            "2026-05-29",
            "2026-06-26",
            "2026-07-31",
            "2026-08-28",
            "2026-09-25",
            "2026-10-30",
            "2026-11-27",
            "2026-12-25",
        ])
    );
    // "4th Friday" is the same date in 4-Friday months, a week earlier in
    // 5-Friday months.
    let fourth = monthly(1, MonthDay::Nth { n: 4, weekday: Fri }, "2026-01-01");
    assert_eq!(
        fourth.dates_after(d("2025-12-31"), 7),
        dates(&[
            "2026-01-23",
            "2026-02-27",
            "2026-03-27",
            "2026-04-24",
            "2026-05-22",
            "2026-06-26",
            "2026-07-24"
        ])
    );
}

#[test]
fn nth_weekday_fourth_thursday_of_november_yearly() {
    let r = yearly(1, 11, MonthDay::Nth { n: 4, weekday: Thu }, "2026-11-04");
    assert_eq!(
        r.dates_after(d("2026-11-04"), 4),
        dates(&["2026-11-26", "2027-11-25", "2028-11-23", "2029-11-22"])
    );
}

#[test]
fn nth_weekday_first_monday_when_the_month_starts_on_monday() {
    // 2026-06-01 is a Monday.
    let r = monthly(1, MonthDay::Nth { n: 1, weekday: Mon }, "2026-05-15");
    assert_eq!(
        r.dates_after(d("2026-05-15"), 2),
        dates(&["2026-06-01", "2026-07-06"])
    );
}

// ------------------------------------------- 4. weekly with interval

#[test]
fn every_3_weeks_on_tuesday_starting_on_that_tuesday() {
    let r = weekly(3, &[Tue], "2026-11-10");
    assert_eq!(
        r.dates_after(d("2026-11-09"), 4),
        dates(&["2026-11-10", "2026-12-01", "2026-12-22", "2027-01-12"])
    );
}

#[test]
fn every_3_weeks_on_tuesday_created_on_a_wednesday_skips_week_0() {
    // Week 0 is Mon 2026-11-02; its Tuesday (11-03) is before start, so the
    // first occurrence is in week 3. The model should set `start` to the
    // first intended occurrence if the user means "from next Tuesday".
    let r = weekly(3, &[Tue], "2026-11-04");
    assert_eq!(
        r.dates_after(d("2026-11-01"), 4),
        dates(&["2026-11-24", "2026-12-15", "2027-01-05", "2027-01-26"])
    );
    // Asking from far in the future lands on the same 3-week grid.
    assert_eq!(r.first_on_or_after(d("2027-01-06")), Some(d("2027-01-26")));
    assert_eq!(r.first_on_or_after(d("2027-01-26")), Some(d("2027-01-26")));
}

#[test]
fn every_2_weeks_on_monday_and_thursday_starting_midweek() {
    // Start Wed 2026-11-04: Mon 11-02 is before start, Thu 11-05 is in.
    let r = weekly(2, &[Thu, Mon], "2026-11-04");
    assert_eq!(
        r.dates_after(d("2026-11-03"), 9),
        dates(&[
            "2026-11-05",
            "2026-11-16",
            "2026-11-19",
            "2026-11-30",
            "2026-12-03",
            "2026-12-14",
            "2026-12-17",
            "2026-12-28",
            "2026-12-31",
        ])
    );
    // Across the new year (2026 has an ISO week 53; we don't care).
    assert_eq!(
        r.dates_after(d("2026-12-31"), 2),
        dates(&["2027-01-11", "2027-01-14"])
    );
}

#[test]
fn weekly_without_weekdays_uses_the_start_weekday() {
    let r = weekly(2, &[], "2026-12-21"); // a Monday
    assert_eq!(
        r.dates_after(d("2026-12-20"), 3),
        dates(&["2026-12-21", "2027-01-04", "2027-01-18"])
    );
}

#[test]
fn far_future_queries_jump_instead_of_walking() {
    // Correct answers a century after start (and fast, by construction).
    let r = weekly(1, &[Thu], "2026-01-01");
    // 2125-12-31 is a Monday; 2126-01-03 the Thursday after.
    assert_eq!(r.first_on_or_after(d("2125-12-31")), Some(d("2126-01-03")));
    // 2000-01-01 + 36524 days = 2099-12-31, the 36525th date.
    let r = ending(daily(1, "2000-01-01"), RecurrenceEnd::Count(36526));
    assert_eq!(
        r.dates_after(d("2099-12-30"), 5),
        dates(&["2099-12-31", "2100-01-01"])
    );
    let r = ending(daily(1, "2000-01-01"), RecurrenceEnd::Count(36525));
    assert_eq!(r.dates_after(d("2099-12-30"), 5), dates(&["2099-12-31"]));
}

// ------------------------------------------- 5. FromCompletion vs FromSchedule

#[test]
fn from_schedule_vs_from_completion_every_3_days_completed_late() {
    // Series: Mon 11-02, Thu 11-05, Sun 11-08, ...
    let schedule = daily(3, "2026-11-02");
    let completion = from_completion(daily(3, "2026-11-02"));
    // Due Monday, done Wednesday.
    assert_eq!(
        schedule.next_after_completion(d("2026-11-02"), d("2026-11-04")),
        Some(d("2026-11-05"))
    );
    assert_eq!(
        completion.next_after_completion(d("2026-11-02"), d("2026-11-04")),
        Some(d("2026-11-07"))
    );
}

#[test]
fn from_schedule_vs_from_completion_every_3_days_completed_early() {
    let schedule = daily(3, "2026-11-02");
    let completion = from_completion(daily(3, "2026-11-02"));
    // Due Thursday 11-05, done Tuesday 11-03.
    assert_eq!(
        schedule.next_after_completion(d("2026-11-05"), d("2026-11-03")),
        Some(d("2026-11-08"))
    );
    assert_eq!(
        completion.next_after_completion(d("2026-11-05"), d("2026-11-03")),
        Some(d("2026-11-06"))
    );
}

#[test]
fn from_schedule_vs_from_completion_weekly_ignores_weekdays_when_from_completion() {
    let schedule = weekly(1, &[Mon], "2026-11-02");
    let completion = from_completion(weekly(1, &[Mon], "2026-11-02"));
    // Due Mon 11-02, done Thu 11-05.
    assert_eq!(
        schedule.next_after_completion(d("2026-11-02"), d("2026-11-05")),
        Some(d("2026-11-09"))
    );
    assert_eq!(
        completion.next_after_completion(d("2026-11-02"), d("2026-11-05")),
        Some(d("2026-11-12"))
    );
}

#[test]
fn from_completion_monthly_and_yearly_clamp_to_month_end() {
    let monthly31 = from_completion(monthly(1, MonthDay::Day(31), "2027-01-31"));
    assert_eq!(
        monthly31.next_after_completion(d("2027-01-31"), d("2027-01-31")),
        Some(d("2027-02-28"))
    );
    // Measured from the completion, so it then stays on the 28th.
    assert_eq!(
        monthly31.next_after_completion(d("2027-02-28"), d("2027-02-28")),
        Some(d("2027-03-28"))
    );
    // The schedule-anchored version goes back to the 31st.
    let schedule = monthly(1, MonthDay::Day(31), "2027-01-31");
    assert_eq!(
        schedule.next_after_completion(d("2027-02-28"), d("2027-02-28")),
        Some(d("2027-03-31"))
    );

    let yearly = from_completion(yearly(1, 2, MonthDay::Day(29), "2028-02-29"));
    assert_eq!(
        yearly.next_after_completion(d("2028-02-29"), d("2028-02-29")),
        Some(d("2029-02-28"))
    );
    let every_2_years = from_completion(series(
        RecurrenceRule::Yearly {
            interval: 2,
            month: 2,
            day: MonthDay::Day(29),
        },
        "2028-02-29",
    ));
    assert_eq!(
        every_2_years.next_after_completion(d("2028-02-29"), d("2028-03-10")),
        Some(d("2030-03-10"))
    );
}

// ------------------------------------------- 6. travelling across time zones

#[test]
fn travel_floating_0800_is_0800_wherever_you_are() {
    let meds = When::Floating(local("2026-11-04 08:00"));
    assert_eq!(meds.resolve(Tokyo), utc("2026-11-03T23:00Z"));
    assert_eq!(meds.resolve(New_York), utc("2026-11-04T13:00Z"));
    assert_eq!(meds.local_date(Tokyo), d("2026-11-04"));
    assert_eq!(meds.local_date(New_York), d("2026-11-04"));
    // The next daily occurrence is 08:00 local in whatever zone you're in then.
    let r = daily(1, "2026-11-04");
    let next = meds.with_date(
        r.next_after_completion(d("2026-11-04"), d("2026-11-04"))
            .unwrap(),
    );
    assert_eq!(next.resolve(Tokyo), utc("2026-11-04T23:00Z"));
    assert_eq!(next.resolve(New_York), utc("2026-11-05T13:00Z"));
}

#[test]
fn travel_zoned_0800_berlin_is_the_same_instant_from_every_device_zone() {
    let call = When::Zoned {
        at: local("2026-11-04 08:00"),
        tz: Berlin,
    };
    for device in [Berlin, Tokyo, New_York, Auckland, Los_Angeles] {
        assert_eq!(call.resolve(device), utc("2026-11-04T07:00Z"), "{device}");
    }
    assert_eq!(call.local_date(Auckland), d("2026-11-04")); // 20:00 NZDT
    assert_eq!(call.local_date(Los_Angeles), d("2026-11-03")); // 23:00 PST the evening before
    let late_call = When::Zoned {
        at: local("2026-11-04 15:00"),
        tz: Berlin,
    };
    assert_eq!(late_call.resolve(Los_Angeles), utc("2026-11-04T14:00Z"));
    assert_eq!(late_call.local_date(Auckland), d("2026-11-05")); // 03:00 NZDT the next day
    assert_eq!(late_call.local_date(Los_Angeles), d("2026-11-04")); // 06:00 PST
}

#[test]
fn travel_zoned_series_dates_are_in_the_task_zone_not_the_device_zone() {
    // A daily 15:00 Berlin call. Seen from Auckland on its 2026-11-05 morning,
    // the 2026-11-04 occurrence is still ahead (03:00 NZDT). The caller must
    // pass "today" in the task's zone (Berlin: 2026-11-04), so it isn't
    // skipped as missed.
    let r = daily(1, "2026-11-01");
    let current = When::Zoned {
        at: local("2026-11-04 15:00"),
        tz: Berlin,
    };
    let now = utc("2026-11-04T13:30Z"); // 14:30 Berlin, 02:30 NZDT on the 5th
    let today_in_task_zone = now.with_timezone(&Berlin).date_naive();
    assert_eq!(today_in_task_zone, d("2026-11-04"));
    assert_eq!(
        r.effective_occurrence(current.date(), today_in_task_zone),
        d("2026-11-04")
    );
    // Passing the device's date instead would skip it: the pitfall.
    let today_on_device = now.with_timezone(&Auckland).date_naive();
    assert_eq!(today_on_device, d("2026-11-05"));
    assert_eq!(
        r.effective_occurrence(current.date(), today_on_device),
        d("2026-11-05")
    );
}

// ------------------------------------------- 7. missed occurrence, SkipToNext

#[test]
fn skip_to_next_daily_missed_for_three_days_shows_today_once() {
    let r = daily(1, "2026-10-01");
    assert_eq!(
        r.effective_occurrence(d("2026-11-01"), d("2026-11-04")),
        d("2026-11-04")
    );
}

#[test]
fn skip_to_next_weekly_monday_missed_moves_to_next_monday() {
    let r = weekly(1, &[Mon], "2026-10-05");
    // Open since Mon 10-19; on Wed 11-04 it shows on Mon 11-09, not as a
    // backlog of 10-19, 10-26 and 11-02.
    assert_eq!(
        r.effective_occurrence(d("2026-10-19"), d("2026-11-04")),
        d("2026-11-09")
    );
    // On a Monday it's today.
    assert_eq!(
        r.effective_occurrence(d("2026-10-19"), d("2026-11-09")),
        d("2026-11-09")
    );
}

#[test]
fn skip_to_next_not_yet_due_or_due_today_is_unchanged() {
    let r = weekly(1, &[Mon], "2026-10-05");
    assert_eq!(
        r.effective_occurrence(d("2026-11-09"), d("2026-11-04")),
        d("2026-11-09")
    );
    assert_eq!(
        r.effective_occurrence(d("2026-11-04"), d("2026-11-04")),
        d("2026-11-04")
    );
}

#[test]
fn skip_to_next_ended_series_carries_the_last_missed_instance_over() {
    let until = ending(
        daily(1, "2026-10-01"),
        RecurrenceEnd::Until(d("2026-10-31")),
    );
    assert_eq!(
        until.effective_occurrence(d("2026-10-30"), d("2026-11-04")),
        d("2026-10-30")
    );
    let count = ending(weekly(1, &[Mon], "2026-10-05"), RecurrenceEnd::Count(3)); // 10-05, 10-12, 10-19
    assert_eq!(
        count.effective_occurrence(d("2026-10-19"), d("2026-11-04")),
        d("2026-10-19")
    );
    // Missed occurrences still count towards Count: open since 10-12, the
    // last one (10-19) has passed too, so 10-12 carries over.
    assert_eq!(
        count.effective_occurrence(d("2026-10-12"), d("2026-11-04")),
        d("2026-10-12")
    );
    // Before the end there's still a next one to skip to.
    assert_eq!(
        count.effective_occurrence(d("2026-10-05"), d("2026-10-13")),
        d("2026-10-19")
    );
}

#[test]
fn skip_to_next_from_completion_carries_over_unchanged() {
    let r = from_completion(daily(3, "2026-10-01"));
    assert_eq!(
        r.effective_occurrence(d("2026-10-20"), d("2026-11-04")),
        d("2026-10-20")
    );
}

#[test]
fn skip_to_next_then_complete_uses_the_effective_occurrence() {
    // The view shows the Mon 10-19 task on Mon 11-09 (effective). Completing
    // that on Wed 11-04 must move the task to 11-16, so the model passes the
    // effective date as `current`.
    let r = weekly(1, &[Mon], "2026-10-05");
    let effective = r.effective_occurrence(d("2026-10-19"), d("2026-11-04"));
    assert_eq!(effective, d("2026-11-09"));
    assert_eq!(
        r.next_after_completion(effective, d("2026-11-04")),
        Some(d("2026-11-16"))
    );
}

// ------------------------------------------- 8. completing early and late

#[test]
fn complete_weekly_tuesday_early_on_time_late_and_very_late() {
    let r = weekly(1, &[Tue], "2026-11-03");
    let current = d("2026-11-10");
    assert_eq!(
        r.next_after_completion(current, d("2026-11-09")),
        Some(d("2026-11-17"))
    ); // early (Mon)
    assert_eq!(
        r.next_after_completion(current, d("2026-11-10")),
        Some(d("2026-11-17"))
    ); // on time
    assert_eq!(
        r.next_after_completion(current, d("2026-11-12")),
        Some(d("2026-11-17"))
    ); // late (Thu)
    assert_eq!(
        r.next_after_completion(current, d("2026-11-25")),
        Some(d("2026-12-01"))
    ); // two weeks late
}

#[test]
fn complete_daily_late_on_thursday_gives_friday() {
    let r = daily(1, "2026-11-01");
    assert_eq!(
        r.next_after_completion(d("2026-11-02"), d("2026-11-05")),
        Some(d("2026-11-06"))
    );
}

#[test]
fn complete_daily_early_does_not_bring_the_next_one_forward() {
    let r = daily(1, "2026-11-01");
    assert_eq!(
        r.next_after_completion(d("2026-11-05"), d("2026-11-03")),
        Some(d("2026-11-06"))
    );
}

#[test]
fn complete_monthly_31st_early_in_january_gives_february_28th() {
    let r = monthly(1, MonthDay::Day(31), "2027-01-31");
    assert_eq!(
        r.next_after_completion(d("2027-01-31"), d("2027-01-20")),
        Some(d("2027-02-28"))
    );
}

#[test]
fn complete_every_3_weeks_tuesday_early_and_late() {
    let r = weekly(3, &[Tue], "2026-11-10"); // 11-10, 12-01, 12-22, 2027-01-12
    assert_eq!(
        r.next_after_completion(d("2026-12-01"), d("2026-11-27")),
        Some(d("2026-12-22"))
    );
    assert_eq!(
        r.next_after_completion(d("2026-12-01"), d("2026-12-23")),
        Some(d("2027-01-12"))
    );
}

// ------------------------------------------- 9. Until and Count

#[test]
fn until_is_inclusive() {
    let r = ending(
        daily(1, "2026-11-04"),
        RecurrenceEnd::Until(d("2026-11-06")),
    );
    assert_eq!(
        r.dates_after(d("2026-11-01"), 10),
        dates(&["2026-11-04", "2026-11-05", "2026-11-06"])
    );
    assert_eq!(r.dates_after(d("2026-11-06"), 10), dates(&[]));
    assert_eq!(r.first_on_or_after(d("2026-11-06")), Some(d("2026-11-06")));
    assert_eq!(r.first_on_or_after(d("2026-11-07")), None);
    assert_eq!(
        r.next_after_completion(d("2026-11-06"), d("2026-11-06")),
        None
    );
}

#[test]
fn until_between_occurrences_and_until_in_the_past() {
    let r = ending(
        weekly(1, &[Tue], "2026-11-03"),
        RecurrenceEnd::Until(d("2026-11-16")),
    );
    assert_eq!(
        r.dates_after(d("2026-11-01"), 10),
        dates(&["2026-11-03", "2026-11-10"])
    );
    let past = ending(
        daily(1, "2026-11-04"),
        RecurrenceEnd::Until(d("2026-01-01")),
    );
    assert_eq!(past.dates_after(d("2000-01-01"), 10), dates(&[]));
    assert_eq!(past.first_on_or_after(d("2000-01-01")), None);
}

#[test]
fn until_with_from_completion() {
    let r = ending(
        from_completion(daily(7, "2026-11-01")),
        RecurrenceEnd::Until(d("2026-11-30")),
    );
    assert_eq!(
        r.next_after_completion(d("2026-11-20"), d("2026-11-23")),
        Some(d("2026-11-30"))
    );
    assert_eq!(
        r.next_after_completion(d("2026-11-20"), d("2026-11-24")),
        None
    );
}

#[test]
fn count_with_clamped_month_end_dates() {
    let r = ending(
        monthly(1, MonthDay::Day(31), "2027-01-31"),
        RecurrenceEnd::Count(3),
    );
    assert_eq!(
        r.dates_after(d("2020-01-01"), 10),
        dates(&["2027-01-31", "2027-02-28", "2027-03-31"])
    );
    assert_eq!(r.dates_after(d("2027-02-28"), 10), dates(&["2027-03-31"]));
    assert_eq!(r.first_on_or_after(d("2027-04-01")), None);
    assert_eq!(
        r.next_after_completion(d("2027-02-28"), d("2027-02-28")),
        Some(d("2027-03-31"))
    );
    assert_eq!(
        r.next_after_completion(d("2027-03-31"), d("2027-03-31")),
        None
    );
}

#[test]
fn count_with_february_29_yearly() {
    let r = ending(
        yearly(1, 2, MonthDay::Day(29), "2028-02-29"),
        RecurrenceEnd::Count(2),
    );
    assert_eq!(
        r.dates_after(d("2028-01-01"), 10),
        dates(&["2028-02-29", "2029-02-28"])
    );
}

#[test]
fn count_starts_at_the_first_matching_date_not_at_start() {
    // Start Wed 11-04 doesn't match Mon/Thu, so it isn't counted.
    let r = ending(
        weekly(1, &[Mon, Thu], "2026-11-04"),
        RecurrenceEnd::Count(3),
    );
    assert_eq!(
        r.dates_after(d("2026-11-01"), 10),
        dates(&["2026-11-05", "2026-11-09", "2026-11-12"])
    );
    // Every 2 weeks, multi-day, counting into later periods.
    let r = ending(
        weekly(2, &[Mon, Thu], "2026-11-04"),
        RecurrenceEnd::Count(4),
    );
    assert_eq!(
        r.dates_after(d("2026-11-01"), 10),
        dates(&["2026-11-05", "2026-11-16", "2026-11-19", "2026-11-30"])
    );
    // A monthly start after the day in its own month.
    let r = ending(
        monthly(
            1,
            MonthDay::Nth {
                n: -1,
                weekday: Fri,
            },
            "2026-01-31",
        ),
        RecurrenceEnd::Count(2),
    );
    assert_eq!(
        r.dates_after(d("2026-01-01"), 10),
        dates(&["2026-02-27", "2026-03-27"])
    );
}

#[test]
fn count_is_only_valid_from_schedule_and_at_least_one() {
    let mut r = from_completion(daily(1, "2026-11-04"));
    r.ends = Some(RecurrenceEnd::Count(3));
    assert_eq!(r.validate(), Err(RecurrenceError::CountWithFromCompletion));
    assert_eq!(
        r.next_after_completion(d("2026-11-04"), d("2026-11-04")),
        None
    );
    let mut r = daily(1, "2026-11-04");
    r.ends = Some(RecurrenceEnd::Count(0));
    assert_eq!(r.validate(), Err(RecurrenceError::ZeroCount));
    assert_eq!(r.dates_after(d("2026-11-01"), 3), dates(&[]));
}
