//! Between the app-facing records and the model's types.

use crate::ClientError;
use crate::records as r;
use crate::text::*;
use todomu_model as m;
use todomu_model::recurrence as rec;

pub(crate) fn role(role: m::Role) -> r::MemberRole {
    match role {
        m::Role::Owner => r::MemberRole::Owner,
        m::Role::Editor => r::MemberRole::Editor,
        m::Role::Viewer => r::MemberRole::Viewer,
    }
}

pub(crate) fn model_role(role: r::MemberRole) -> m::Role {
    match role {
        r::MemberRole::Owner => m::Role::Owner,
        r::MemberRole::Editor => m::Role::Editor,
        r::MemberRole::Viewer => m::Role::Viewer,
    }
}

pub(crate) fn assignee(a: &m::Assignee) -> r::Assignee {
    match a {
        m::Assignee::Member(u) => r::Assignee::Member {
            user_id: user_id_text(u),
        },
        m::Assignee::Guest(l) => r::Assignee::Guest {
            link_id: l.to_string(),
        },
    }
}

pub(crate) fn model_assignee(a: &r::Assignee) -> Result<m::Assignee, ClientError> {
    Ok(match a {
        r::Assignee::Member { user_id } => m::Assignee::Member(parse_user_id(user_id)?),
        r::Assignee::Guest { link_id } => m::Assignee::Guest(parse_link_id(link_id)?),
    })
}

pub(crate) fn weekday(d: chrono::Weekday) -> r::Weekday {
    use chrono::Weekday as W;
    match d {
        W::Mon => r::Weekday::Mon,
        W::Tue => r::Weekday::Tue,
        W::Wed => r::Weekday::Wed,
        W::Thu => r::Weekday::Thu,
        W::Fri => r::Weekday::Fri,
        W::Sat => r::Weekday::Sat,
        W::Sun => r::Weekday::Sun,
    }
}

fn model_weekday(d: r::Weekday) -> chrono::Weekday {
    use chrono::Weekday as W;
    match d {
        r::Weekday::Mon => W::Mon,
        r::Weekday::Tue => W::Tue,
        r::Weekday::Wed => W::Wed,
        r::Weekday::Thu => W::Thu,
        r::Weekday::Fri => W::Fri,
        r::Weekday::Sat => W::Sat,
        r::Weekday::Sun => W::Sun,
    }
}

fn month_day(d: rec::MonthDay) -> r::MonthDay {
    match d {
        rec::MonthDay::Day(day) => r::MonthDay::Day { day },
        rec::MonthDay::Last => r::MonthDay::Last,
        rec::MonthDay::Nth { n, weekday: w } => r::MonthDay::Nth {
            n,
            weekday: weekday(w),
        },
    }
}

fn model_month_day(d: r::MonthDay) -> rec::MonthDay {
    match d {
        r::MonthDay::Day { day } => rec::MonthDay::Day(day),
        r::MonthDay::Last => rec::MonthDay::Last,
        r::MonthDay::Nth { n, weekday: w } => rec::MonthDay::Nth {
            n,
            weekday: model_weekday(w),
        },
    }
}

pub(crate) fn recurrence(x: &rec::Recurrence) -> r::Recurrence {
    r::Recurrence {
        rule: match &x.rule {
            rec::RecurrenceRule::Daily { interval } => r::RecurrenceRule::Daily {
                interval: *interval,
            },
            rec::RecurrenceRule::Weekly { interval, weekdays } => r::RecurrenceRule::Weekly {
                interval: *interval,
                weekdays: weekdays.iter().copied().map(weekday).collect(),
            },
            rec::RecurrenceRule::Monthly { interval, day } => r::RecurrenceRule::Monthly {
                interval: *interval,
                day: month_day(*day),
            },
            rec::RecurrenceRule::Yearly {
                interval,
                month,
                day,
            } => r::RecurrenceRule::Yearly {
                interval: *interval,
                month: *month,
                day: month_day(*day),
            },
        },
        start: date_text(x.start),
        from_completion: x.anchor == rec::RecurrenceAnchor::FromCompletion,
        ends: x.ends.map(|e| match e {
            rec::RecurrenceEnd::Until(d) => r::RecurrenceEnd::Until { date: date_text(d) },
            rec::RecurrenceEnd::Count(count) => r::RecurrenceEnd::Count { count },
        }),
    }
}

/// Parses and validates a recurrence from the app.
pub(crate) fn model_recurrence(x: &r::Recurrence) -> Result<rec::Recurrence, ClientError> {
    let out = rec::Recurrence {
        rule: match &x.rule {
            r::RecurrenceRule::Daily { interval } => rec::RecurrenceRule::Daily {
                interval: *interval,
            },
            r::RecurrenceRule::Weekly { interval, weekdays } => rec::RecurrenceRule::Weekly {
                interval: *interval,
                weekdays: weekdays.iter().copied().map(model_weekday).collect(),
            },
            r::RecurrenceRule::Monthly { interval, day } => rec::RecurrenceRule::Monthly {
                interval: *interval,
                day: model_month_day(*day),
            },
            r::RecurrenceRule::Yearly {
                interval,
                month,
                day,
            } => rec::RecurrenceRule::Yearly {
                interval: *interval,
                month: *month,
                day: model_month_day(*day),
            },
        },
        start: parse_date(&x.start)?,
        anchor: if x.from_completion {
            rec::RecurrenceAnchor::FromCompletion
        } else {
            rec::RecurrenceAnchor::FromSchedule
        },
        on_missed: rec::OnMissed::SkipToNext,
        ends: x
            .ends
            .as_ref()
            .map(|e| match e {
                r::RecurrenceEnd::Until { date } => parse_date(date).map(rec::RecurrenceEnd::Until),
                r::RecurrenceEnd::Count { count } => Ok(rec::RecurrenceEnd::Count(*count)),
            })
            .transpose()?,
    };
    out.validate()
        .map_err(|e| ClientError::invalid(format!("invalid recurrence: {e}")))?;
    Ok(out)
}
