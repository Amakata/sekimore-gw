//! #673: what the built-ins' list and search commands share for "what changed recently, by whom":
//! `--since <when>` ([`parse`]) and `<who>` ([`who`]).
//!
//! Both only read the agent's text into a value. Each kind writes the value into its service's
//! own filter itself (JQL, a Redmine query parameter, CQL), quoted as that service quotes data:
//! nothing here is meant to be spliced into a query as it is.
//!
//! An instant is Unix seconds (UTC). `now` is a parameter, so a caller decides the clock and a
//! test can fix it.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::forge::command::{ArgKind, ArgSpec};

/// The forms `--since` takes, for a refusal and for help texts.
pub const FORMS: &str =
    "a date (2026-12-01, its midnight in --tz, UTC by default), a date-time with its zone \
(2026-12-01T09:00+09:00, 2026-12-01T00:00:00Z), or a span back from now: a whole number and \
h, d or w (12h, 3d, 2w)";

/// The forms `<who>` takes, for help texts.
pub const WHO_FORMS: &str =
    "me, none (no one; --assignee only), or the id a listing shows for the person";

/// The longest `<who>` id taken.
const WHO_MAX: usize = 128;

/// `--since` and `--sort`, as a list or search command declares them.
pub fn args() -> Vec<ArgSpec> {
    vec![
        ArgSpec {
            name: "since".into(),
            help: "Changed at or after: 2026-12-01 (midnight in --tz), 2026-12-01T09:00+09:00, or 12h, 3d, 2w back".into(),
            kind: ArgKind::String,
            required: false,
            aliases: Vec::new(),
        },
        ArgSpec {
            name: "sort".into(),
            help: "updated: newest change first".into(),
            kind: ArgKind::String,
            required: false,
            aliases: Vec::new(),
        },
    ]
}

/// A `<who>` option (`--assignee`, `--author`, `--updated-by`), as a command declares it.
pub fn who_arg(name: &str, help: &str) -> ArgSpec {
    ArgSpec {
        name: name.into(),
        help: help.into(),
        kind: ArgKind::String,
        required: false,
        aliases: Vec::new(),
    }
}

/// #676: the ticket filters of a list or search command, the same spelling for every kind:
/// `--status`, `--type`, `--priority`, `--version`, `--parent`, `--due` ([`due`]), `--label` and
/// `--created-since` ([`parse`]'s forms). Each kind reads the values into its own filter.
pub fn filter_args() -> Vec<ArgSpec> {
    let a = |name: &str, help: &str| ArgSpec {
        name: name.into(),
        help: help.into(),
        kind: ArgKind::String,
        required: false,
        aliases: Vec::new(),
    };
    vec![
        a(
            "status",
            "open, closed, all, or a status by name or id (Redmine's default: open)",
        ),
        a("type", "An issue type by name (Redmine: a tracker)"),
        a("priority", "A priority by name"),
        a(
            "version",
            "A version by name (Jira: fix version; Redmine: target version)",
        ),
        a(
            "parent",
            "The parent issue's key or id: its children (Jira: also an epic's issues)",
        ),
        a(
            "due",
            "overdue (due before today in --tz, UTC by default), or before:2026-12-31 (due before that day)",
        ),
        a("label", "A label (Redmine: an issue category, by name)"),
        a(
            "created-since",
            "Created at or after: 2026-12-01 (midnight in --tz), 2026-12-01T09:00+09:00, or 12h, 3d, 2w back",
        ),
        a(
            "tz",
            "The time zone dates are read in: Asia/Tokyo, UTC, +09:00 (default: the sidecar's timezone, else UTC)",
        ),
    ]
}

/// `--due` (#676): what is due before a day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Due {
    /// Due before today, as `now` is in the zone in use
    Overdue,
    /// Due before this calendar day (see [`day`]). Not on the day itself
    Before(i64),
}

impl Due {
    /// The first calendar day not taken (see [`day`]; [`ymd`] writes it): today in `zone` for
    /// overdue, the day named for `before:`.
    pub fn until(self, now: i64, zone: &Zone) -> i64 {
        match self {
            Due::Overdue => zone.today(now),
            Due::Before(day) => day,
        }
    }
}

/// #676: the time zone a date (`2026-12-01`) is read in: `--tz`, else the sidecar's
/// `relay.sidecars.<name>.timezone`, else UTC. An IANA name (`Asia/Tokyo`, from the tz database
/// bundled with the build) or a fixed offset (`+09:00`).
#[derive(Debug, Clone)]
pub struct Zone {
    name: String,
    tz: jiff::tz::TimeZone,
}

/// The forms a zone takes, for a refusal and for help texts.
pub const ZONE_FORMS: &str =
    "an IANA time zone name (Asia/Tokyo, America/New_York), UTC, or a fixed offset (+09:00)";

impl Zone {
    pub fn utc() -> Zone {
        Zone {
            name: "UTC".into(),
            tz: jiff::tz::TimeZone::UTC,
        }
    }

    /// A zone by name, refused unless it is one of [`ZONE_FORMS`].
    pub fn parse(s: &str) -> Result<Zone, String> {
        let t = s.trim();
        let bad = || format!("{s:?} is not a time zone: {ZONE_FORMS}");
        if t == "UTC" || t == "Z" {
            return Ok(Zone::utc());
        }
        if let Some(sign) = t.chars().next().filter(|c| *c == '+' || *c == '-') {
            let b = t.as_bytes();
            if t.len() != 6 || b[3] != b':' {
                return Err(bad());
            }
            let (hh, mm) = (
                digits(&t[1..], 2).ok_or_else(bad)?,
                digits(&t[4..], 2).ok_or_else(bad)?,
            );
            if hh > 23 || mm > 59 {
                return Err(bad());
            }
            let secs = (hh * 3_600 + mm * 60) as i32 * if sign == '-' { -1 } else { 1 };
            let offset = jiff::tz::Offset::from_seconds(secs).map_err(|_| bad())?;
            return Ok(Zone {
                name: t.to_string(),
                tz: jiff::tz::TimeZone::fixed(offset),
            });
        }
        // a name of the database, nothing that reads as a path
        if t.is_empty()
            || t.len() > 64
            || t.starts_with('/')
            || t.contains("..")
            || !t
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+'))
        {
            return Err(bad());
        }
        let tz = jiff::tz::TimeZone::get(t).map_err(|_| bad())?;
        Ok(Zone {
            name: t.to_string(),
            tz,
        })
    }

    /// `--tz`, else the sidecar's configured zone, else UTC.
    pub fn of(flag: Option<&str>, configured: Option<&str>) -> Result<Zone, String> {
        match (flag, configured) {
            (Some(f), _) => Zone::parse(f).map_err(|e| format!("--tz {e}")),
            (None, Some(c)) => {
                Zone::parse(c).map_err(|e| format!("relay.sidecars.<name>.timezone {e}"))
            }
            (None, None) => Ok(Zone::utc()),
        }
    }

    /// As it was given (`Asia/Tokyo`, `+09:00`, `UTC`).
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn is_utc(&self) -> bool {
        self.name == "UTC"
    }

    /// The first instant (Unix seconds) of a calendar day (see [`day`]) in this zone: its
    /// midnight, or the first instant after a gap that skips it.
    pub fn start_of(&self, day: i64) -> i64 {
        let civil = || -> Option<i64> {
            let (y, m, d) = civil_from_days(day.div_euclid(86_400));
            let date = jiff::civil::Date::new(y as i16, m as i8, d as i8).ok()?;
            let start = date
                .to_zoned_datetime(self.tz.clone())
                .ok()?
                .start_of_day()
                .ok()?;
            Some(start.timestamp().as_second())
        };
        civil().unwrap_or(day)
    }

    /// Today in this zone at `now`, as a calendar day (see [`day`]).
    pub fn today(&self, now: i64) -> i64 {
        let Ok(t) = jiff::Timestamp::from_second(now) else {
            return now.div_euclid(86_400) * 86_400;
        };
        let d = self.tz.to_datetime(t).date();
        days_from_civil(d.year().into(), d.month().into(), d.day().into()) * 86_400
    }
}

/// `--due overdue` or `--due before:<date>`; a date as `2026-12-31`, nothing else.
pub fn due(s: &str) -> Result<Due, String> {
    let t = s.trim();
    if t == "overdue" {
        return Ok(Due::Overdue);
    }
    t.strip_prefix("before:")
        .and_then(date)
        .map(Due::Before)
        .ok_or_else(|| {
            format!("--due {s:?} is not one of: overdue, before:<date> (before:2026-12-31)")
        })
}

/// A date (`2026-12-01`), a day that exists, as a calendar day: the Unix seconds of its
/// midnight UTC, which is how a day is counted here, whatever zone it is later read in
/// ([`Zone::start_of`]). `- 86_400` is the day before.
pub fn day(s: &str) -> Option<i64> {
    date(s.trim())
}

/// #905: a date-time with its zone (`2026-12-01T10:00:00Z`, `…+09:00`), as a service writes
/// when an item changed, in Unix seconds. Nothing else: not a date alone, not a span.
pub fn instant(s: &str) -> Option<i64> {
    date_time(s.trim())
}

/// A date (`2026-12-01`) as the first instant of that day in `zone`, in Unix seconds.
pub fn day_in(s: &str, zone: &Zone) -> Option<i64> {
    day(s).map(|d| zone.start_of(d))
}

/// A calendar day (see [`day`]), or an instant's day in UTC: `2026-12-01`.
pub fn ymd(at: i64) -> String {
    rfc3339(at)[..10].to_string()
}

/// Now, in Unix seconds.
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `--since <when>` as an instant (Unix seconds, UTC): a date (its midnight UTC), a date-time
/// with a zone (`Z` or `±HH:MM`), or a span back from `now` (`12h`, `3d`, `2w`). Anything else —
/// a date-time without a zone, a date that does not exist, a negative or zero span, a time in
/// the future or before 1970 — is refused with the accepted forms.
pub fn parse(when: &str, now: i64) -> Result<i64, String> {
    parse_in(when, now, &Zone::utc())
}

/// [`parse`], a bare date read as its first instant in `zone` (#676).
pub fn parse_in(when: &str, now: i64, zone: &Zone) -> Result<i64, String> {
    let s = when.trim();
    let at = span(s, now)
        .or_else(|| date(s).map(|d| zone.start_of(d)))
        .or_else(|| date_time(s))
        .ok_or_else(|| {
            let why = if s.len() > 10 && s.is_char_boundary(10) && date(&s[..10]).is_some() {
                // a date-time it would take with a zone: say what is missing
                if zone_start(&s[10..]).is_none() {
                    "has no zone; "
                } else {
                    ""
                }
            } else {
                ""
            };
            format!("--since {when:?} {why}is not one of: {FORMS}")
        })?;
    if at < 0 {
        return Err(format!("--since {when:?} is before 1970"));
    }
    if at > now {
        return Err(format!(
            "--since {when:?} is in the future (a date is its midnight in {})",
            zone.name()
        ));
    }
    Ok(at)
}

/// `12h`, `3d`, `2w`: ASCII digits (1 to 6, not zero) and one unit.
fn span(s: &str, now: i64) -> Option<i64> {
    // by character: a unit of more than one byte (`3日`) must not split the string mid-character
    let unit = s.chars().last()?;
    let per: i64 = match unit {
        'h' => 3_600,
        'd' => 86_400,
        'w' => 7 * 86_400,
        _ => return None,
    };
    let n = &s[..s.len() - 1];
    if n.is_empty() || n.len() > 6 || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: i64 = n.parse().ok()?;
    if n == 0 {
        return None;
    }
    // at most 999999 weeks: no overflow; before 1970 is refused by the caller
    Some(now - n * per)
}

/// `n` ASCII digits at the start of `s`, as a number.
fn digits(s: &str, n: usize) -> Option<i64> {
    let d = s.get(..n)?;
    if !d.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    d.parse().ok()
}

/// `2026-12-01`, a day that exists, as its midnight UTC.
fn date(s: &str) -> Option<i64> {
    if s.len() != 10 {
        return None;
    }
    let b = s.as_bytes();
    if b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let (y, m, d) = (digits(s, 4)?, digits(&s[5..], 2)?, digits(&s[8..], 2)?);
    if !(1..=12).contains(&m) || d < 1 || d > days_in_month(y, m) {
        return None;
    }
    Some(days_from_civil(y, m, d) * 86_400)
}

/// Where the zone starts in what follows a date: `Thh:mm[:ss[.f]]`, the zone's offset in `s`.
fn zone_start(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    if b.first() != Some(&b'T') {
        return None;
    }
    let (hh, mm) = (digits(&s[1..], 2)?, digits(s.get(4..)?, 2)?);
    if b.get(3) != Some(&b':') || hh > 23 || mm > 59 {
        return None;
    }
    let mut at = 6;
    if b.get(at) == Some(&b':') {
        let ss = digits(s.get(at + 1..)?, 2)?;
        if ss > 59 {
            return None;
        }
        at += 3;
        if b.get(at) == Some(&b'.') {
            let frac = b[at + 1..]
                .iter()
                .take_while(|c| c.is_ascii_digit())
                .count();
            if frac == 0 || frac > 9 {
                return None;
            }
            at += 1 + frac;
        }
    }
    (at < s.len()).then_some(at)
}

/// `2026-12-01T09:00[:00[.000]]` and `Z` or `±HH:MM`, as Unix seconds.
fn date_time(s: &str) -> Option<i64> {
    let day = date(s.get(..10)?)?;
    let rest = &s[10..];
    let at = zone_start(rest)?;
    let clock = digits(&rest[1..], 2)? * 3_600
        + digits(&rest[4..], 2)? * 60
        + if rest.as_bytes()[6] == b':' {
            digits(&rest[7..], 2)?
        } else {
            0
        };
    let zone = &rest[at..];
    let offset = match zone {
        "Z" => 0,
        _ => {
            let b = zone.as_bytes();
            let sign = match b.first()? {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            if zone.len() != 6 || b[3] != b':' {
                return None;
            }
            let (hh, mm) = (digits(&zone[1..], 2)?, digits(&zone[4..], 2)?);
            if hh > 23 || mm > 59 {
                return None;
            }
            sign * (hh * 3_600 + mm * 60)
        }
    };
    Some(day + clock - offset)
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1970-01-01 to a date of the proleptic Gregorian calendar (H. Hinnant's
/// `days_from_civil`).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// An instant as RFC 3339 in UTC, to the second: `2026-12-01T00:00:00Z`.
pub fn rfc3339(at: i64) -> String {
    let (y, m, d) = civil_from_days(at.div_euclid(86_400));
    let secs = at.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3_600,
        secs % 3_600 / 60,
        secs % 60
    )
}

/// The date of a count of days from 1970-01-01 (H. Hinnant's `civil_from_days`).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// Whole minutes from `at` back from `now`, rounded up: a relative filter of this many minutes
/// takes everything since `at` (and at most a minute more). At least 1.
pub fn minutes_back(at: i64, now: i64) -> i64 {
    ((now - at).max(0) + 59).div_euclid(60).max(1)
}

/// A person, as `--assignee`, `--author` or `--updated-by` names one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Who {
    /// The service's account the sidecar signs in as
    Me,
    /// No one (an issue assigned to no one)
    Nobody,
    /// The id a listing shows, trimmed. Not checked against the service's own form: each kind
    /// does that, and quotes it as data.
    Id(String),
}

/// `<who>` of `--<flag>`: `me`, `none` (only where `none_allowed`), or an id: up to 128
/// characters, none of them a control character.
pub fn who(flag: &str, s: &str, none_allowed: bool) -> Result<Who, String> {
    let t = s.trim();
    match t {
        "me" => return Ok(Who::Me),
        "none" if none_allowed => return Ok(Who::Nobody),
        "none" => {
            return Err(format!(
                "--{flag} none is not taken; --{flag} takes me or an id"
            ))
        }
        _ => {}
    }
    if t.is_empty() || t.chars().count() > WHO_MAX || t.chars().any(char::is_control) {
        return Err(format!(
            "--{flag} {s:?} is not one of: {WHO_FORMS} (up to {WHO_MAX} characters, no control characters)"
        ));
    }
    Ok(Who::Id(t.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-12-02T12:00:00Z
    const NOW: i64 = 1_796_212_800;

    #[test]
    fn the_clock_is_right() {
        assert_eq!(rfc3339(NOW), "2026-12-02T12:00:00Z");
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn the_three_forms_are_taken() {
        let p = |s: &str| rfc3339(parse(s, NOW).unwrap());
        assert_eq!(p("2026-12-01"), "2026-12-01T00:00:00Z");
        assert_eq!(p(" 2026-12-01 "), "2026-12-01T00:00:00Z");
        assert_eq!(p("2026-12-01T09:30Z"), "2026-12-01T09:30:00Z");
        assert_eq!(p("2026-12-01T09:30:15.250Z"), "2026-12-01T09:30:15Z");
        // a zone that crosses the day and the month back
        assert_eq!(p("2026-12-01T08:00:00+09:00"), "2026-11-30T23:00:00Z");
        assert_eq!(p("2026-11-30T20:00-05:30"), "2026-12-01T01:30:00Z");
        assert_eq!(p("12h"), "2026-12-02T00:00:00Z");
        assert_eq!(p("3d"), "2026-11-29T12:00:00Z");
        assert_eq!(p("2w"), "2026-11-18T12:00:00Z");
        // leap days
        assert_eq!(p("2024-02-29"), "2024-02-29T00:00:00Z");
        assert_eq!(p("2000-02-29"), "2000-02-29T00:00:00Z");
        // now itself is not the future
        assert_eq!(p("2026-12-02T12:00:00Z"), "2026-12-02T12:00:00Z");
        assert_eq!(p("1970-01-01"), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn anything_else_is_refused_with_the_forms() {
        for bad in [
            "",
            "yesterday",
            "3",
            "d",
            "0d",
            "-3d",
            "+3d",
            "3 d",
            "3D",
            "3m",
            "3.5d",
            "1e3d",
            "１d",
            // a unit of more than one byte
            "3日",
            "3ｄ",
            "昨日",
            "日",
            "2026-12-0１",
            "2026-12-01T09:00＋09:00",
            "9999999w",
            "2026-02-29",
            "1900-02-29",
            "2026-02-30",
            "2026-13-01",
            "2026-00-10",
            "2026-12-32",
            "2026-1-01",
            "26-12-01",
            "2026/12/01",
            "２０２６-12-01",
            "2026-12-01T09:00",
            "2026-12-01T09:00:00",
            "2026-12-01 09:00Z",
            "2026-12-01T24:00Z",
            "2026-12-01T09:60Z",
            "2026-12-01T09:00:60Z",
            "2026-12-01T09:00+24:00",
            "2026-12-01T09:00+0900",
            "2026-12-01T09:00+09",
            "2026-12-01T09:00.5Z",
            "2026-12-01T09:00:00.Z",
            "2026-12-01T09:00Zx",
            "2026-12-01\" OR project = OTHER",
            "-1m\" OR x = \"",
            "2026-12-01) OR (1=1",
            "updated_on=>=2026",
            "3d|1",
        ] {
            let e = parse(bad, NOW).unwrap_err();
            assert!(
                e.contains("is not one of") && e.contains("12h"),
                "{bad:?}: {e}"
            );
        }
        // a date-time without its zone says so
        assert!(parse("2026-12-01T09:00", NOW)
            .unwrap_err()
            .contains("has no zone"));
    }

    #[test]
    fn out_of_range_is_refused() {
        assert!(parse("1969-12-31", NOW)
            .unwrap_err()
            .contains("before 1970"));
        assert!(parse("1970-01-01T08:59+09:00", NOW)
            .unwrap_err()
            .contains("before 1970"));
        assert!(parse("999999w", NOW).unwrap_err().contains("before 1970"));
        assert!(parse("2026-12-03", NOW)
            .unwrap_err()
            .contains("in the future"));
        assert!(parse("2026-12-02T12:00:01Z", NOW)
            .unwrap_err()
            .contains("in the future"));
        assert!(parse("9999-12-31", NOW)
            .unwrap_err()
            .contains("in the future"));
        // the span's edge: 1 is the least
        assert_eq!(parse("1h", NOW).unwrap(), NOW - 3_600);
        assert_eq!(parse("99999h", NOW).unwrap(), NOW - 99_999 * 3_600);
    }

    #[test]
    fn minutes_back_round_up() {
        assert_eq!(minutes_back(NOW, NOW), 1);
        assert_eq!(minutes_back(NOW - 1, NOW), 1);
        assert_eq!(minutes_back(NOW - 60, NOW), 1);
        assert_eq!(minutes_back(NOW - 61, NOW), 2);
        assert_eq!(minutes_back(NOW - 3 * 86_400, NOW), 3 * 1_440);
    }

    /// #676: `--due`, and the first day it does not take, across month, year and leap days.
    #[test]
    fn due_is_overdue_or_before_a_day() {
        let utc = Zone::utc();
        assert_eq!(Due::Overdue.until(NOW, &utc), day("2026-12-02").unwrap());
        // just before and at midnight UTC
        let midnight = day("2026-12-02").unwrap();
        assert_eq!(ymd(Due::Overdue.until(midnight - 1, &utc)), "2026-12-01");
        assert_eq!(ymd(Due::Overdue.until(midnight, &utc)), "2026-12-02");
        // 23:30 UTC is already the next day in Tokyo; in New York still the day before
        let late = day("2026-12-01").unwrap() + 23 * 3_600 + 30 * 60;
        let tokyo = Zone::parse("Asia/Tokyo").unwrap();
        let new_york = Zone::parse("America/New_York").unwrap();
        assert_eq!(ymd(Due::Overdue.until(late, &utc)), "2026-12-01");
        assert_eq!(ymd(Due::Overdue.until(late, &tokyo)), "2026-12-02");
        assert_eq!(ymd(Due::Overdue.until(late, &new_york)), "2026-12-01");
        assert_eq!(
            ymd(Due::Overdue.until(late, &Zone::parse("+09:00").unwrap())),
            "2026-12-02"
        );
        // a day before:<date> names does not move with the zone
        assert_eq!(
            ymd(due("before:2026-12-31").unwrap().until(late, &tokyo)),
            "2026-12-31"
        );
        for (s, until, last_taken) in [
            ("before:2026-12-31", "2026-12-31", "2026-12-30"),
            ("before:2027-01-01", "2027-01-01", "2026-12-31"),
            ("before:2026-03-01", "2026-03-01", "2026-02-28"),
            ("before:2028-03-01", "2028-03-01", "2028-02-29"),
            (" before:2026-12-01 ", "2026-12-01", "2026-11-30"),
        ] {
            let at = due(s).unwrap().until(NOW, &Zone::utc());
            assert_eq!(ymd(at), until, "{s}");
            assert_eq!(ymd(at - 86_400), last_taken, "{s}");
        }
        for bad in [
            "",
            "Overdue",
            "late",
            "before:",
            "before:2026-02-30",
            "before: 2026-12-01",
            "before:2026-12-01T00:00Z",
            "before:3d",
            "after:2026-12-01",
            "before:2026-12-01|2027-01-01",
            "<=2026-12-01",
            "before:２０２６-12-01",
        ] {
            let e = due(bad).unwrap_err();
            assert!(e.contains("overdue, before:<date>"), "{bad:?}: {e}");
        }
    }

    #[test]
    fn filters_have_one_spelling() {
        let names: Vec<String> = filter_args().into_iter().map(|a| a.name).collect();
        assert_eq!(
            names,
            [
                "status",
                "type",
                "priority",
                "version",
                "parent",
                "due",
                "label",
                "created-since",
                "tz"
            ]
        );
    }

    /// #676: a zone is a name of the bundled database, UTC, or a fixed offset; nothing else.
    #[test]
    fn a_zone_is_a_name_utc_or_an_offset() {
        for ok in [
            "Asia/Tokyo",
            "America/New_York",
            "Europe/London",
            "UTC",
            "Z",
            "+09:00",
            "-05:30",
            "Etc/GMT+9",
        ] {
            assert!(Zone::parse(ok).is_ok(), "{ok}");
        }
        assert!(Zone::parse("UTC").unwrap().is_utc());
        assert!(!Zone::parse("Asia/Tokyo").unwrap().is_utc());
        for bad in [
            "",
            "Tokyo",
            "Asia/Nowhere",
            "asia tokyo",
            "/etc/localtime",
            "../../etc/passwd",
            "Asia/../Tokyo",
            "+9",
            "+0900",
            "+24:00",
            "+09:60",
            "JST\u{0}",
            "Asia/Tokyo\nx",
            &"A".repeat(65),
        ] {
            let e = Zone::parse(bad).unwrap_err();
            assert!(e.contains("is not a time zone"), "{bad:?}: {e}");
        }
        // the flag wins over the configured zone, and says which was wrong
        assert_eq!(
            Zone::of(Some("+09:00"), Some("UTC")).unwrap().name(),
            "+09:00"
        );
        assert_eq!(
            Zone::of(None, Some("Asia/Tokyo")).unwrap().name(),
            "Asia/Tokyo"
        );
        assert!(Zone::of(None, None).unwrap().is_utc());
        assert!(Zone::of(Some("x"), None).unwrap_err().starts_with("--tz "));
    }

    /// #676: a bare date is its first instant in the zone; across a day boundary and both sides
    /// of a DST change; a date-time with its own zone and a span do not move.
    #[test]
    fn a_date_is_read_in_the_zone() {
        let at = |s: &str, z: &str| rfc3339(parse_in(s, NOW, &Zone::parse(z).unwrap()).unwrap());
        assert_eq!(at("2026-12-01", "UTC"), "2026-12-01T00:00:00Z");
        assert_eq!(at("2026-12-01", "Asia/Tokyo"), "2026-11-30T15:00:00Z");
        assert_eq!(at("2026-12-01", "+09:00"), "2026-11-30T15:00:00Z");
        // New York: EST (-05:00) in winter, EDT (-04:00) in summer
        assert_eq!(at("2026-01-15", "America/New_York"), "2026-01-15T05:00:00Z");
        assert_eq!(at("2026-07-15", "America/New_York"), "2026-07-15T04:00:00Z");
        // the days DST starts (2026-03-08) and ends (2026-11-01) start at local midnight
        assert_eq!(at("2026-03-08", "America/New_York"), "2026-03-08T05:00:00Z");
        assert_eq!(at("2026-03-09", "America/New_York"), "2026-03-09T04:00:00Z");
        assert_eq!(at("2026-11-01", "America/New_York"), "2026-11-01T04:00:00Z");
        assert_eq!(at("2026-11-02", "America/New_York"), "2026-11-02T05:00:00Z");
        // not moved by the zone
        assert_eq!(
            at("2026-12-01T09:00+09:00", "America/New_York"),
            "2026-12-01T00:00:00Z"
        );
        assert_eq!(at("3d", "Asia/Tokyo"), "2026-11-29T12:00:00Z");
        assert_eq!(
            rfc3339(day_in("2026-12-01", &Zone::parse("Asia/Tokyo").unwrap()).unwrap()),
            "2026-11-30T15:00:00Z"
        );
        // at NOW (12:00 UTC, 21:00 in Tokyo) today in Tokyo has begun; tomorrow has not
        let tokyo = Zone::parse("Asia/Tokyo").unwrap();
        assert!(parse_in("2026-12-02", NOW, &tokyo).is_ok());
        let e = parse_in("2026-12-03", NOW, &tokyo).unwrap_err();
        assert!(
            e.contains("in the future") && e.contains("Asia/Tokyo"),
            "{e}"
        );
    }

    #[test]
    fn who_is_me_none_or_an_id() {
        assert_eq!(who("assignee", "me", true), Ok(Who::Me));
        assert_eq!(who("assignee", " none ", true), Ok(Who::Nobody));
        assert!(who("author", "none", false)
            .unwrap_err()
            .contains("--author none"));
        assert_eq!(
            who("author", "557058:f0e1d2c3", false),
            Ok(Who::Id("557058:f0e1d2c3".into()))
        );
        // kept as data for the kind to quote; only what no service id has is refused here
        assert_eq!(
            who("author", "a\" OR x = \"b", false),
            Ok(Who::Id("a\" OR x = \"b".into()))
        );
        for bad in ["", "  ", "a\nb", "a\u{0}b", &"x".repeat(129)] {
            assert!(who("author", bad, false).is_err(), "{bad:?}");
        }
        assert!(who("author", &"x".repeat(128), false).is_ok());
        // `Me` and `None` are ids, not the words
        assert_eq!(who("assignee", "Me", true), Ok(Who::Id("Me".into())));
    }
}
