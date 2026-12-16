//! #903: Redmine's spent time — time entries listed, shown, logged and changed, and a summary
//! built as Redmine's spent-time report (Spent time → Report) builds it.
//!
//! Two permissions of their own, neither implied by another: `time_read` (`time list`,
//! `time show`, `time summary`) and `time_log` (`time log`, `time update`).
//!
//! Every entry is placed by its own project, and an entry on an issue by the issue's project
//! too: an entry outside the target is left out of a listing, refused by id, and never counted in
//! a total. Time is logged only as the Redmine account the API key signs in as (no `user_id` is
//! ever sent), and only that account's own entries are changed.
//!
//! Redmine's report has no JSON API (the HTML page and `report.csv` only), so `time summary`
//! reads `/time_entries.json` to its end, within a budget of requests and time per call
//! ([`Walk`]); past it the call fails rather than answer with part of the hours.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

use hyper::{Method, StatusCode};
use serde_json::{json, Map, Value};

use super::{arg, command, fail, int, item, next_offset, since, valid_user_id, Redmine_, PAGE_MAX};
use crate::forge::builtin::{Call, Outcome};
use crate::forge::command::{ArgKind, ArgSpec, CommandSpec};
use crate::forge::sidecar::WireError;
use crate::forge::target::ItemScope;

/// The permission `time list`, `time show` and `time summary` need
pub const TIME_READ: &str = "time_read";
/// The permission `time log` and `time update` need
pub const TIME_LOG: &str = "time_log";

/// The upstream requests one call may spend reading time entries and the issues they are on
/// (`time list`'s page, `time summary`'s every page). 100 requests are 5000 entries at Redmine's
/// page of 100, each page with its issues read in one more.
pub const WALK_REQUESTS: u32 = 100;
/// And for how long it may start new ones: a walk ends well inside the 60 s the agent CLI waits
/// for the gateway, the last request included (the client waits 30 s at most).
pub const WALK_TIME: Duration = Duration::from_secs(20);

/// Redmine's report stops at 100 columns; past it the summary is refused, not cut.
const PERIODS_MAX: usize = 100;
/// The longest comment Redmine keeps on a time entry
const COMMENT_MAX: usize = 1024;
/// Redmine takes hours from 0 to under 1000
const HOURS_MAX: f64 = 1000.0;
/// The criteria of `--by`, as Redmine's report names them
const CRITERIA: &[(&str, &str)] = &[
    ("project", "Project"),
    ("status", "Status"),
    ("version", "Version"),
    ("category", "Category"),
    ("user", "User"),
    ("tracker", "Tracker"),
    ("activity", "Activity"),
    ("issue", "Issue"),
];
/// What a criterion that does not apply is called, as Redmine calls it
const NONE: &str = "[none]";
/// The label of the total row and column, as Redmine's
const TOTAL: &str = "Total time";
/// The order the entries are paged in: the latest day first, then the newest id, one order from
/// page to page
const SORT: &str = "spent_on:desc,id:desc";
/// [`SORT`] for a Redmine that refuses `id` as a sort key: its own order within a day
const SORT_BY_DAY: &str = "spent_on:desc";
/// #903 (H1): the criteria `time_read` alone may group by: what the entry itself says. Every
/// other one is read from the entry's issue and needs `read` too
const TIME_READ_CRITERIA: &[&str] = &["user", "activity", "project"];
/// The criteria read from the entry's issue, shown only on a target that grants `read`: what
/// the gate does not list, named so a test holds the two lists to [`CRITERIA`]
#[cfg(test)]
const ISSUE_CRITERIA: &[&str] = &["issue", "version", "tracker", "category", "status"];

/// What one call may still spend: every request the call makes counts (the entries' pages, the
/// issues and projects they are placed by, the account and the activities), and a deadline.
struct Walk {
    deadline: Instant,
}

impl Walk {
    fn new() -> Self {
        Walk {
            deadline: Instant::now() + WALK_TIME,
        }
    }

    /// One more request, or the refusal that says the budget is spent and nothing is answered.
    /// How far it got goes to the audit only: a count is no answer to act on.
    fn take(&self, r: &Redmine_<'_>, read: usize) -> Result<(), WireError> {
        let made = r.call.upstream.calls().len();
        if made < WALK_REQUESTS as usize && Instant::now() < self.deadline {
            return Ok(());
        }
        r.call.upstream.note(&format!(
            "the call's budget is spent after {made} requests; {read} time entries were read"
        ));
        Err(fail(
            StatusCode::BAD_GATEWAY,
            format!(
                "it would take more requests to Redmine than the sidecar makes for one call ({WALK_REQUESTS} requests or {} s), so there is no answer. Narrow it: --from/--to, --user, --issue, --activity or --project",
                WALK_TIME.as_secs()
            ),
        ))
    }
}

/// `--id` of `time show` and `time update`.
fn entry_id(call: &Call<'_>) -> Result<u64, WireError> {
    call.args
        .get("id")
        .and_then(Value::as_i64)
        .filter(|i| *i > 0)
        .map(|i| i as u64)
        .ok_or_else(|| fail(StatusCode::BAD_REQUEST, "--id: a time entry id, 1 or more"))
}

/// `--issue`, when given.
fn issue_arg(call: &Call<'_>) -> Result<Option<u64>, WireError> {
    match call.args.get("issue").and_then(Value::as_i64) {
        None => Ok(None),
        Some(n) if n > 0 => Ok(Some(n as u64)),
        Some(_) => Err(fail(
            StatusCode::BAD_REQUEST,
            "--issue: an issue number, 1 or more",
        )),
    }
}

/// A day as `--from`, `--to` and `--date` take it: `2026-12-01`, `today` or `yesterday` (in the
/// zone in use). Written back as Redmine takes it.
fn date_arg(call: &Call<'_>, flag: &str) -> Result<Option<String>, WireError> {
    let Some(s) = call.arg_str(flag) else {
        return Ok(None);
    };
    let zone = super::zone(call)?;
    let day = match s.trim() {
        "today" => zone.today(since::now()),
        "yesterday" => zone.today(since::now()) - 86_400,
        d => since::day(d).ok_or_else(|| {
            fail(
                StatusCode::BAD_REQUEST,
                format!("--{flag} {s:?}: a date (2026-12-01), today or yesterday"),
            )
        })?,
    };
    Ok(Some(since::ymd(day)))
}

/// `--user` of a listing: `me` or a Redmine user id.
fn user_filter(call: &Call<'_>) -> Result<Option<String>, WireError> {
    match call.arg_str("user").map(str::trim) {
        None => Ok(None),
        Some("me") => Ok(Some("me".into())),
        Some(id) if valid_user_id(id) => Ok(Some(id.to_string())),
        Some(other) => Err(fail(
            StatusCode::BAD_REQUEST,
            format!("--user {other:?}: me, or a Redmine user id (digits), as an entry's user_id shows it"),
        )),
    }
}

/// `--hours`: `1.5` or `1:30`, more than 0 and under 1000.
fn hours_arg(call: &Call<'_>) -> Result<Option<f64>, WireError> {
    let Some(s) = call.arg_str("hours") else {
        return Ok(None);
    };
    match super::hours(s.trim()) {
        Some(h) if h.is_finite() && h > 0.0 && h < HOURS_MAX => Ok(Some(h)),
        _ => Err(fail(
            StatusCode::BAD_REQUEST,
            format!("--hours {s:?}: hours as 1.5 or 1:30, more than 0 and under 1000"),
        )),
    }
}

/// `--comment`: at most what Redmine keeps.
fn comment_arg(call: &Call<'_>) -> Result<Option<String>, WireError> {
    let Some(c) = call.arg_str("comment") else {
        return Ok(None);
    };
    if c.chars().count() > COMMENT_MAX {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            format!("--comment: at most {COMMENT_MAX} characters, as Redmine keeps"),
        ));
    }
    Ok(Some(c.to_string()))
}

/// The filters of `time list` and `time summary`, read without asking Redmine anything.
#[derive(Debug, Default)]
struct TimeFilters {
    issue: Option<u64>,
    user: Option<String>,
    from: Option<String>,
    to: Option<String>,
    activity: Option<String>,
}

fn time_filters(call: &Call<'_>) -> Result<TimeFilters, WireError> {
    let f = TimeFilters {
        issue: issue_arg(call)?,
        user: user_filter(call)?,
        from: date_arg(call, "from")?,
        to: date_arg(call, "to")?,
        activity: call
            .arg_str("activity")
            .map(|a| super::name_arg("activity", a))
            .transpose()?,
    };
    if let (Some(a), Some(b)) = (&f.from, &f.to) {
        if a > b {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                format!("--from {a} is after --to {b}"),
            ));
        }
    }
    Ok(f)
}

/// The period columns of `time summary`.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Columns {
    Day,
    Week,
    Month,
    Year,
}

impl Columns {
    fn of(call: &Call<'_>) -> Result<Columns, WireError> {
        // Redmine's report defaults to months
        match call.arg_str("columns").map(str::trim).unwrap_or("month") {
            "day" => Ok(Columns::Day),
            "week" => Ok(Columns::Week),
            "month" => Ok(Columns::Month),
            "year" => Ok(Columns::Year),
            o => Err(fail(
                StatusCode::BAD_REQUEST,
                format!("--columns {o:?}: one of day, week, month, year"),
            )),
        }
    }

    /// A day's column, as Redmine's report heads it: `2026-12-01`, `2026-49` (the ISO week and
    /// its year), `2026-12` / `2026-1` (the month, not padded), `2026`.
    fn label(self, d: jiff::civil::Date) -> String {
        match self {
            Columns::Day => d.to_string(),
            Columns::Week => {
                let w = d.iso_week_date();
                format!("{}-{}", w.year(), w.week())
            }
            Columns::Month => format!("{}-{}", d.year(), d.month()),
            Columns::Year => d.year().to_string(),
        }
    }

    /// The first day of the next column after the one `d` is in.
    fn next(self, d: jiff::civil::Date) -> Option<jiff::civil::Date> {
        use jiff::ToSpan;
        match self {
            Columns::Day => d.tomorrow().ok(),
            Columns::Week => {
                let back = i64::from(d.weekday().to_monday_zero_offset());
                d.checked_add((7 - back).days()).ok()
            }
            Columns::Month => d.first_of_month().checked_add(1.month()).ok(),
            Columns::Year => d.first_of_year().checked_add(1.year()).ok(),
        }
    }
}

/// `--by`: the criteria, outermost first, each once.
fn criteria(call: &Call<'_>) -> Result<Vec<&'static str>, WireError> {
    let Some(by) = call.arg_str("by") else {
        return Ok(Vec::new());
    };
    let mut out: Vec<&'static str> = Vec::new();
    for c in by.split(',').map(str::trim) {
        let Some((name, _)) = CRITERIA.iter().find(|(n, _)| *n == c) else {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                format!(
                    "--by {c:?}: one or more of {}, separated by commas",
                    CRITERIA
                        .iter()
                        .map(|(n, _)| *n)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ));
        };
        if out.contains(name) {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                format!("--by names {name} twice"),
            ));
        }
        out.push(name);
    }
    // what an issue is, is read's to show: the target says what it grants in effect
    if let Some(c) = out.iter().find(|c| !TIME_READ_CRITERIA.contains(c)) {
        let t = call.target()?;
        if !t.grants(super::READ) {
            return Err(fail(
                StatusCode::FORBIDDEN,
                format!(
                    "--by {c}: the issue's {} is read from the issue, and the target {} does not grant read; group by user, activity or project, or ask a human for a target that grants read",
                    if *c == "issue" { "subject" } else { c },
                    t.name
                ),
            ));
        }
    }
    Ok(out)
}

/// What `locate` checks of a time command before Redmine is asked anything.
pub(super) fn check_args(call: &Call<'_>) -> Result<(), WireError> {
    match call.command {
        "time list" | "time summary" => {
            time_filters(call)?;
            if call.command == "time list" {
                super::page(call)?;
            } else {
                criteria(call)?;
                Columns::of(call)?;
            }
        }
        "time show" => {
            entry_id(call)?;
        }
        "time log" => {
            if issue_arg(call)?.is_some() && call.arg_str("project").is_some() {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "time log: give --issue or --project, not both: an issue's time goes to the issue's project",
                ));
            }
            if hours_arg(call)?.is_none() {
                return Err(fail(StatusCode::BAD_REQUEST, "--hours is required"));
            }
            date_arg(call, "date")?;
            comment_arg(call)?;
            log_user(call)?;
        }
        "time update" => {
            entry_id(call)?;
            hours_arg(call)?;
            date_arg(call, "date")?;
            comment_arg(call)?;
            if ["hours", "date", "activity", "comment"]
                .iter()
                .all(|f| call.args.get(*f).is_none())
            {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "time update: give at least one of --hours, --date, --activity, --comment",
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

/// `--user` of `time log`: only `me`, or an id checked against the account's own once it is read.
/// Anything else is refused here.
fn log_user(call: &Call<'_>) -> Result<Option<u64>, WireError> {
    match call.arg_str("user").map(str::trim) {
        None | Some("me") => Ok(None),
        Some(id) if valid_user_id(id) => Ok(id.parse().ok()),
        Some(other) => Err(fail(
            StatusCode::BAD_REQUEST,
            format!("--user {other:?}: time log logs as the API key's own Redmine account; give me, or leave it out"),
        )),
    }
}

/// The time entry activities, active ones only (Redmine lists the active ones; an older one
/// may say `active`).
async fn activities(r: &mut Redmine_<'_>) -> Result<Vec<Value>, WireError> {
    let xs = r
        .list_of(
            "/enumerations/time_entry_activities.json",
            "/time_entry_activities",
            "the time entry activities",
            None,
        )
        .await?;
    Ok(xs.into_iter().filter(|x| x["active"] != false).collect())
}

async fn activity_id(r: &mut Redmine_<'_>, wanted: &str) -> Result<u64, WireError> {
    Ok(activity(r, wanted).await?.0)
}

/// An activity's id and name. A project may have an activity of its own in place of the site's
/// of the same name (another id), so a filter takes either.
async fn activity(r: &mut Redmine_<'_>, wanted: &str) -> Result<(u64, String), WireError> {
    let xs = activities(r).await?;
    let id = super::pick_in(&xs, "activity", "the time entry activities", wanted)?;
    let name = xs
        .iter()
        .find(|x| int(&x["id"]) == Some(id))
        .and_then(|x| x["name"].as_str())
        .unwrap_or_default()
        .to_string();
    Ok((id, name))
}

/// #903 (L3): `time activities`: the site's activities (`/enumerations/time_entry_activities.json`,
/// not a project's own) `--activity` takes, one a line, for a target that has `time_read`
/// without `read` (`meta --kind activity` is read's).
pub(super) async fn activities_cmd(r: &mut Redmine_<'_>) -> Result<Outcome, WireError> {
    let project = r.named_project().await?;
    let scope = r.scope_of_project(project.id).await?;
    let items = activities(r)
        .await?
        .iter()
        .filter_map(|x| {
            let id = int(&x["id"])?;
            let name: String = x["name"]
                .as_str()?
                .chars()
                .filter(|c| !c.is_control())
                .take(255)
                .collect();
            Some(item(
                scope.clone(),
                json!({"kind": "activity", "id": id.to_string(), "name": name, "line": format!("activity {id} {name}")}),
            ))
        })
        .collect();
    Ok(Outcome {
        items,
        ..Outcome::default()
    })
}

/// The id of the account the API key signs in as.
async fn me(r: &Redmine_<'_>) -> Result<u64, WireError> {
    let v = r
        .get("/users/current.json", "the API key's account")
        .await?;
    int(&v["user"]["id"]).ok_or_else(|| {
        fail(
            StatusCode::BAD_GATEWAY,
            format!(
                "{} answered /users/current.json without the account's id",
                r.host()
            ),
        )
    })
}

/// A time entry by id, as Redmine has it now.
async fn entry(r: &Redmine_<'_>, id: u64) -> Result<Value, WireError> {
    let v = r
        .get(
            &format!("/time_entries/{id}.json"),
            &format!("time entry #{id}"),
        )
        .await?;
    match v.get("time_entry") {
        Some(e) if int(&e["id"]) == Some(id) => Ok(e.clone()),
        _ => Err(fail(
            StatusCode::BAD_GATEWAY,
            format!("{} answered time entry #{id} with something else", r.host()),
        )),
    }
}

/// The issues `ids` names, by id: read a hundred at a time from `/issues.json?issue_id=…`, and
/// one by one for any that listing did not answer (a Redmine without the filter). `None`: an
/// issue the account cannot see, which cannot be placed.
async fn issues_of(
    r: &mut Redmine_<'_>,
    ids: &[u64],
    walk: &Walk,
    read: usize,
) -> Result<HashMap<u64, Option<Value>>, WireError> {
    let mut out: HashMap<u64, Option<Value>> = HashMap::new();
    for chunk in ids.chunks(PAGE_MAX as usize) {
        walk.take(r, read)?;
        let list = chunk
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let v = r
            .get(
                &format!("/issues.json?issue_id={list}&status_id=*&limit={PAGE_MAX}"),
                "the issues of the time entries",
            )
            .await?;
        for i in v["issues"].as_array().into_iter().flatten() {
            if let Some(id) = int(&i["id"]).filter(|id| chunk.contains(id)) {
                out.insert(id, Some(i.clone()));
            }
        }
    }
    for id in ids {
        if out.contains_key(id) {
            continue;
        }
        walk.take(r, read)?;
        let got = match r.issue(*id, "").await {
            Ok(i) => Some(i),
            Err(e) if e.status == StatusCode::NOT_FOUND.as_u16() => None,
            Err(e) if e.status == StatusCode::FORBIDDEN.as_u16() => None,
            Err(e) => return Err(e),
        };
        out.insert(*id, got);
    }
    Ok(out)
}

/// Where an entry is, and whether the target takes it: its own project, and for an entry on an
/// issue, the issue's project too. When the entry is outside, the scope returned is the one that
/// puts it outside, so the gateway leaves it out as well.
async fn place(
    r: &mut Redmine_<'_>,
    e: &Value,
    issues: &HashMap<u64, Option<Value>>,
    walk: Option<(&Walk, usize)>,
) -> Result<(ItemScope, bool), WireError> {
    // the projects above each place are read too: within the walk's budget, checked before
    let check = |r: &Redmine_<'_>| match walk {
        Some((w, read)) => w.take(r, read),
        None => Ok(()),
    };
    check(r)?;
    let own = match int(&e["project"]["id"]) {
        Some(p) => r.scope_of_project(p).await?,
        None => ItemScope::default(),
    };
    if r.admit(&own, "").is_err() {
        return Ok((own, false));
    }
    let Some(issue) = int(&e["issue"]["id"]) else {
        return Ok((own, true));
    };
    check(r)?;
    let scope = match issues.get(&issue) {
        Some(Some(i)) => r.scope_of_issue(i).await?,
        _ => ItemScope::default(),
    };
    if r.admit(&scope, "").is_err() {
        return Ok((scope, false));
    }
    Ok((own, true))
}

/// One time entry as an item: short, and a line to read.
fn listed(e: &Value) -> Value {
    let s = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let hours = e["hours"].as_f64().unwrap_or(0.0);
    let issue = int(&e["issue"]["id"]);
    let mut line = format!(
        "{} {} {:.2}h | {} ({}) | {}",
        e["id"],
        s(&e["spent_on"]),
        hours,
        s(&e["user"]["name"]),
        e["user"]["id"],
        s(&e["activity"]["name"]),
    );
    line.push_str(&match issue {
        Some(i) => format!(" | #{i}"),
        None => " | no issue".into(),
    });
    let comment = s(&e["comments"]);
    if !comment.is_empty() {
        line.push_str(&format!(" | {comment}"));
    }
    let line = line.replace(|c: char| c.is_control(), " ");
    json!({
        "id": e["id"],
        "date": e["spent_on"],
        "hours": hours,
        "user": e["user"]["name"],
        "user_id": e["user"]["id"],
        "activity": e["activity"]["name"],
        "activity_id": e["activity"]["id"],
        "issue": issue,
        "project": e["project"]["name"],
        "comment": comment,
        "line": line,
    })
}

/// Whether an entry is one the filters asked for: Redmine is asked with them, and what it
/// answers is held to them again, so a Redmine that ignores one does not widen the listing.
fn matches(
    e: &Value,
    f: &TimeFilters,
    user: Option<u64>,
    activity: Option<&(u64, String)>,
) -> bool {
    let date = e["spent_on"].as_str().unwrap_or_default();
    f.issue.is_none_or(|i| int(&e["issue"]["id"]) == Some(i))
        && user.is_none_or(|u| int(&e["user"]["id"]) == Some(u))
        && activity.is_none_or(|(id, name)| {
            int(&e["activity"]["id"]) == Some(*id)
                || (!name.is_empty() && e["activity"]["name"].as_str() == Some(name.as_str()))
        })
        && f.from.as_deref().is_none_or(|from| date >= from)
        && f.to.as_deref().is_none_or(|to| date <= to)
}

/// The listing's query, and the user and activity ids it was narrowed to.
struct Query {
    pairs: Vec<(String, String)>,
    /// [`SORT`], or [`SORT_BY_DAY`] once Redmine refused it
    sort: &'static str,
    user: Option<u64>,
    activity: Option<(u64, String)>,
}

async fn query(r: &mut Redmine_<'_>, f: &TimeFilters, project: u64) -> Result<Query, WireError> {
    let subprojects =
        crate::forge::target::flag(&r.call.target()?.settings, "subprojects").unwrap_or(false);
    let mut pairs: Vec<(String, String)> = vec![
        ("project_id".into(), project.to_string()),
        // without subprojects unless the target takes them, as the issue listing asks
        (
            "subproject_id".into(),
            if subprojects { "*" } else { "!*" }.into(),
        ),
    ];
    let user = match f.user.as_deref() {
        None => None,
        Some("me") => Some(me(r).await?),
        Some(id) => id.parse().ok(),
    };
    if let Some(u) = user {
        pairs.push(("user_id".into(), u.to_string()));
    }
    let activity = match &f.activity {
        Some(a) => Some(activity(r, a).await?),
        None => None,
    };
    if let Some((a, _)) = &activity {
        pairs.push(("activity_id".into(), a.to_string()));
    }
    if let Some(i) = f.issue {
        pairs.push(("issue_id".into(), i.to_string()));
    }
    if let Some(d) = &f.from {
        pairs.push(("from".into(), d.clone()));
    }
    if let Some(d) = &f.to {
        pairs.push(("to".into(), d.clone()));
    }
    Ok(Query {
        pairs,
        sort: SORT,
        user,
        activity,
    })
}

/// Whether a listing's refusal may be its sort's: Redmine's 4xx or 5xx on the request
/// ([`Redmine_::refusal`]: 422 as it is, any other but 401, 403 and 404 as 502), not the API key,
/// the account's reach, a redirect or the pace.
fn sort_refused(e: &WireError) -> bool {
    match e.status {
        422 => true,
        502 => !e.message.contains("refused the API key") && !e.message.contains("has moved"),
        _ => false,
    }
}

fn page_path(q: &Query, limit: i64, offset: i64) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in &q.pairs {
        s.append_pair(k, v);
    }
    s.append_pair("sort", q.sort);
    s.append_pair("limit", &limit.to_string());
    s.append_pair("offset", &offset.to_string());
    format!("/time_entries.json?{}", s.finish())
}

/// `--issue` held to the target like any issue read: an issue outside it is refused as such,
/// whether or not Redmine shows it.
async fn admitted_filter_issue(r: &mut Redmine_<'_>, id: u64) -> Result<(), WireError> {
    let outside = |r: &Redmine_<'_>| {
        fail(
            StatusCode::FORBIDDEN,
            format!(
                "--issue {id}: not an issue in the target {}",
                r.call.target().map(|t| t.name.clone()).unwrap_or_default()
            ),
        )
    };
    let issue = match r.issue(id, "").await {
        Ok(i) => i,
        Err(e) if e.status == StatusCode::NOT_FOUND.as_u16() => return Err(outside(r)),
        Err(e) => return Err(e),
    };
    let scope = r.scope_of_issue(&issue).await?;
    if r.admit(&scope, "").is_err() {
        return Err(outside(r));
    }
    Ok(())
}

/// The message of a time command: the zone its dates were read in, when not UTC.
fn zone_line(call: &Call<'_>) -> Result<Option<String>, WireError> {
    let z = super::zone(call)?;
    let dated = ["from", "to", "date"].iter().any(|f| {
        call.arg_str(f)
            .is_some_and(|d| matches!(d.trim(), "today" | "yesterday"))
    });
    Ok((!z.is_utc() && dated).then(|| format!("dates read in {}", z.name())))
}

/// A sum of hours without the float's noise (`0.1 + 0.2`), for `--json`: Redmine keeps hours
/// to far fewer places.
fn round(x: f64) -> f64 {
    (x * 1e6).round() / 1e6
}

fn rounded(hours: &BTreeMap<String, f64>) -> BTreeMap<String, f64> {
    hours.iter().map(|(k, v)| (k.clone(), round(*v))).collect()
}

/// Hours as the tables print them.
fn h(x: f64) -> String {
    format!("{x:.2}")
}

/// One read page of entries, the entries the target takes, and where to go on.
struct Page {
    /// Every entry Redmine answered, by id, before anything was left out
    ids: Vec<u64>,
    taken: Vec<(Value, ItemScope)>,
    left_out: Vec<(Value, ItemScope)>,
    got: i64,
    total: Option<i64>,
}

async fn read_page(
    r: &mut Redmine_<'_>,
    q: &mut Query,
    f: &TimeFilters,
    limit: i64,
    offset: i64,
    walk: &Walk,
    read: usize,
) -> Result<Page, WireError> {
    walk.take(r, read)?;
    let v = match r
        .get(&page_path(q, limit, offset), "the time entries")
        .await
    {
        Ok(v) => v,
        // a Redmine that does not take id as a sort key: once more by the day alone, and so on
        // for the pages after it. Not for what the key, the account or the pace refused
        Err(e) if q.sort == SORT && sort_refused(&e) => {
            walk.take(r, read)?;
            q.sort = SORT_BY_DAY;
            let v = r
                .get(&page_path(q, limit, offset), "the time entries")
                .await?;
            r.call.upstream.note(&format!(
                "sort={SORT} was refused ({}); asked again with sort={SORT_BY_DAY}",
                e.status
            ));
            v
        }
        Err(e) => return Err(e),
    };
    let entries = v["time_entries"].as_array().cloned().unwrap_or_default();
    let mut ids: Vec<u64> = entries
        .iter()
        .filter_map(|e| int(&e["issue"]["id"]))
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    ids.sort_unstable();
    let issues = issues_of(r, &ids, walk, read).await?;
    let mut page = Page {
        ids: entries.iter().filter_map(|e| int(&e["id"])).collect(),
        taken: Vec::new(),
        left_out: Vec::new(),
        got: entries.len() as i64,
        total: v["total_count"].as_i64(),
    };
    for mut e in entries {
        if !matches(&e, f, q.user, q.activity.as_ref()) {
            continue;
        }
        let (scope, ok) = place(r, &e, &issues, Some((walk, read))).await?;
        if !ok {
            page.left_out.push((e, scope));
            continue;
        }
        // what the summary groups an entry by needs its issue: kept beside it
        if let Some(Some(i)) = int(&e["issue"]["id"]).and_then(|i| issues.get(&i)) {
            e["_issue"] = i.clone();
        }
        page.taken.push((e, scope));
    }
    Ok(page)
}

pub(super) async fn list(r: &mut Redmine_<'_>) -> Result<Outcome, WireError> {
    let walk = Walk::new();
    let (limit, offset) = super::page(r.call)?;
    let f = time_filters(r.call)?;
    let project = r.named_project().await?;
    if let Some(i) = f.issue {
        admitted_filter_issue(r, i).await?;
    }
    let mut q = query(r, &f, project.id).await?;
    let page = read_page(r, &mut q, &f, limit, offset, &walk, 0).await?;
    let next = next_offset(offset, limit, page.got, page.total);
    let hours: f64 = page
        .taken
        .iter()
        .map(|(e, _)| e["hours"].as_f64().unwrap_or(0.0))
        .sum();
    let mut lines: Vec<String> = Vec::new();
    if !page.taken.is_empty() {
        lines.push(format!(
            "total {} h in {} entries on this page",
            h(hours),
            page.taken.len()
        ));
    }
    lines.extend(zone_line(r.call)?);
    if let Some(n) = next {
        lines.push(format!("more: --offset {n}"));
    }
    let mut items: Vec<_> = page
        .taken
        .iter()
        .map(|(e, s)| item(s.clone(), listed(e)))
        .collect();
    // the gateway leaves these out too, and records that it did
    items.extend(
        page.left_out
            .into_iter()
            .map(|(e, s)| item(s, json!({"id": e["id"]}))),
    );
    Ok(Outcome {
        items,
        message: (!lines.is_empty()).then(|| lines.join("\n")),
        ..Outcome::default()
    })
}

pub(super) async fn show(r: &mut Redmine_<'_>) -> Result<Outcome, WireError> {
    let id = entry_id(r.call)?;
    let e = entry(r, id).await?;
    let issues = issues_for(r, &e).await?;
    let (scope, ok) = place(r, &e, &issues, None).await?;
    if !ok {
        return Err(outside(r, id));
    }
    let mut data = e.clone();
    data["line"] = listed(&e)["line"].clone();
    Ok(Outcome {
        items: vec![item(scope, data)],
        ..Outcome::default()
    })
}

/// The issue of one entry, read for [`place`].
async fn issues_for(
    r: &mut Redmine_<'_>,
    e: &Value,
) -> Result<HashMap<u64, Option<Value>>, WireError> {
    let mut out = HashMap::new();
    if let Some(i) = int(&e["issue"]["id"]) {
        let got = match r.issue(i, "").await {
            Ok(v) => Some(v),
            Err(x) if x.status == StatusCode::NOT_FOUND.as_u16() => None,
            Err(x) => return Err(x),
        };
        out.insert(i, got);
    }
    Ok(out)
}

fn outside(r: &Redmine_<'_>, id: u64) -> WireError {
    fail(
        StatusCode::FORBIDDEN,
        format!(
            "time entry #{id} is not in the target {}; nothing was done",
            r.call.target().map(|t| t.name.clone()).unwrap_or_default()
        ),
    )
}

/// Where `time list`, `time summary`, `time show`, `time log` and `time update` act, for the
/// gateway's locate.
pub(super) async fn locate(r: &mut Redmine_<'_>) -> Result<Vec<ItemScope>, WireError> {
    let call = r.call;
    check_args(call)?;
    match call.command {
        "time show" | "time update" => {
            let id = entry_id(call)?;
            let e = entry(r, id).await?;
            let mut out = vec![match int(&e["project"]["id"]) {
                Some(p) => r.scope_of_project(p).await?,
                None => ItemScope::default(),
            }];
            if let Some(i) = int(&e["issue"]["id"]) {
                let issue = r.issue(i, "").await?;
                out.push(r.scope_of_issue(&issue).await?);
            }
            Ok(out)
        }
        "time log" if issue_arg(call)?.is_some() => {
            let id = issue_arg(call)?.unwrap_or_default();
            let issue = r.issue(id, "").await?;
            Ok(vec![r.scope_of_issue(&issue).await?])
        }
        _ => {
            let p = r.named_project().await?;
            Ok(vec![r.scope_of_project(p.id).await?])
        }
    }
}

pub(super) async fn log(r: &mut Redmine_<'_>) -> Result<Outcome, WireError> {
    check_args(r.call)?;
    let hours = hours_arg(r.call)?.unwrap_or_default();
    let comment = comment_arg(r.call)?;
    let wanted_user = log_user(r.call)?;
    let me = me(r).await?;
    if let Some(u) = wanted_user.filter(|u| *u != me) {
        return Err(fail(
            StatusCode::FORBIDDEN,
            format!("--user {u}: time log logs time only as the API key's own Redmine account (user {me}); nothing was done"),
        ));
    }
    // today in the zone in use, not in Redmine's: the day the agent means
    let date = match date_arg(r.call, "date")? {
        Some(d) => d,
        None => since::ymd(super::zone(r.call)?.today(since::now())),
    };
    let mut body = Map::new();
    let (scope, on) = match issue_arg(r.call)? {
        Some(id) => {
            let (_, scope) = r.admitted_issue(id, "").await?;
            body.insert("issue_id".into(), Value::from(id));
            (scope, format!("issue #{id}"))
        }
        None => {
            let p = r.named_project().await?;
            let scope = r.scope_of_project(p.id).await?;
            r.admit(&scope, &format!("project {}", p.identifier))?;
            body.insert("project_id".into(), Value::from(p.id));
            (scope, format!("project {}", p.identifier))
        }
    };
    if let Some(a) = r.call.arg_str("activity") {
        let a = super::name_arg("activity", a)?;
        body.insert("activity_id".into(), Value::from(activity_id(r, &a).await?));
    }
    body.insert("spent_on".into(), Value::from(date.clone()));
    body.insert("hours".into(), Value::from(hours));
    if let Some(c) = &comment {
        body.insert("comments".into(), Value::from(c.clone()));
    }
    // no user_id, ever: Redmine logs it as the API key's account
    let (_, v) = r
        .send(
            Method::POST,
            "/time_entries.json",
            Some(&json!({ "time_entry": body })),
            &on,
        )
        .await?;
    // from here the entry exists: a failure is said as such, so that it is not logged twice
    let Some(created) = int(&v["time_entry"]["id"]) else {
        return Ok(Outcome {
            message: Some(format!(
                "Redmine took {} h on {on} for {date}, but answered without the entry's id; find it with time list before logging it again",
                h(hours)
            )),
            items: vec![item(scope, json!({}))],
            ..Outcome::default()
        });
    };
    let mut message = format!(
        "logged {} h on {on} for {date} as time entry #{created}",
        h(hours)
    );
    if let Some(u) = int(&v["time_entry"]["user"]["id"]).filter(|u| *u != me) {
        message.push_str(&format!(
            "; Redmine recorded it for user {u}, not the API key's account (user {me}): tell a human"
        ));
    }
    Ok(Outcome {
        message: Some(message),
        items: vec![item(scope, json!({"id": created}))],
        ..Outcome::default()
    })
}

pub(super) async fn update(r: &mut Redmine_<'_>) -> Result<Outcome, WireError> {
    check_args(r.call)?;
    let id = entry_id(r.call)?;
    let hours = hours_arg(r.call)?;
    let date = date_arg(r.call, "date")?;
    let comment = comment_arg(r.call)?;
    let me = me(r).await?;
    // read again now: held to the target and to the account, just before it is written
    let e = entry(r, id).await?;
    let issues = issues_for(r, &e).await?;
    let (scope, ok) = place(r, &e, &issues, None).await?;
    if !ok {
        return Err(outside(r, id));
    }
    let owner = int(&e["user"]["id"]);
    if owner != Some(me) {
        return Err(fail(
            StatusCode::FORBIDDEN,
            format!(
                "time entry #{id} is user {}'s; time update changes only the API key's own Redmine account's entries (user {me}); nothing was done",
                owner.map_or("?".to_string(), |o| o.to_string())
            ),
        ));
    }
    let mut body = Map::new();
    if let Some(x) = hours {
        body.insert("hours".into(), Value::from(x));
    }
    if let Some(d) = &date {
        body.insert("spent_on".into(), Value::from(d.clone()));
    }
    let activity = match r.call.arg_str("activity") {
        Some(a) => {
            let a = super::name_arg("activity", a)?;
            Some(activity_id(r, &a).await?)
        }
        None => None,
    };
    if let Some(a) = activity {
        body.insert("activity_id".into(), Value::from(a));
    }
    if let Some(c) = &comment {
        body.insert("comments".into(), Value::from(c.clone()));
    }
    r.send(
        Method::PUT,
        &format!("/time_entries/{id}.json"),
        Some(&json!({ "time_entry": body })),
        &format!("time entry #{id}"),
    )
    .await?;
    // what Redmine now has, compared with what was sent
    let after = match entry(r, id).await {
        Ok(a) => a,
        Err(x) => {
            return Ok(Outcome {
                message: Some(format!(
                    "time entry #{id}: the change was sent and Redmine took it, but reading it back failed ({}); check it with time show before doing it again",
                    x.message
                )),
                items: vec![item(scope, json!({"id": id}))],
                ..Outcome::default()
            })
        }
    };
    // what time update never sets: an entry that now names another user, project or issue was
    // moved by someone, or by Redmine, while it was written
    let moved: Vec<&str> = [
        ("user", &e["user"]["id"], &after["user"]["id"]),
        ("project", &e["project"]["id"], &after["project"]["id"]),
        ("issue", &e["issue"]["id"], &after["issue"]["id"]),
    ]
    .into_iter()
    .filter(|(_, was, now)| was != now)
    .map(|(what, _, _)| what)
    .collect();
    if !moved.is_empty() {
        r.call.upstream.note(&format!(
            "time entry #{id}: its {} changed while time update wrote it",
            moved.join(", ")
        ));
        return Err(fail(
            StatusCode::CONFLICT,
            format!(
                "time entry #{id}: the change was written, and Redmine now has another {} for it than it had just before; tell a human",
                moved.join(", ")
            ),
        ));
    }
    let mut taken: Vec<&str> = Vec::new();
    let mut not_taken: Vec<&str> = Vec::new();
    let mut check = |name: &'static str, ok: bool| {
        if ok {
            taken.push(name);
        } else {
            not_taken.push(name);
        }
    };
    if let Some(x) = hours {
        check(
            "hours",
            after["hours"]
                .as_f64()
                // Redmine may keep 1:20 as 1.33
                .is_some_and(|y| (x - y).abs() < 0.005 + 1e-9),
        );
    }
    if let Some(d) = &date {
        check("date", after["spent_on"].as_str() == Some(d.as_str()));
    }
    if let Some(a) = activity {
        check("activity", int(&after["activity"]["id"]) == Some(a));
    }
    if let Some(c) = &comment {
        check(
            "comment",
            after["comments"].as_str().map(|s| s.replace("\r\n", "\n"))
                == Some(c.replace("\r\n", "\n")),
        );
    }
    if taken.is_empty() {
        return Err(fail(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!(
                "time entry #{id}: Redmine answered, and took none of {}; nothing changed",
                not_taken.join(", ")
            ),
        ));
    }
    let mut message = format!("time entry #{id}: set {}", taken.join(", "));
    if !not_taken.is_empty() {
        message.push_str(&format!("; Redmine did not take {}", not_taken.join(", ")));
    }
    Ok(Outcome {
        message: Some(message),
        items: vec![item(scope, json!({"id": id}))],
        ..Outcome::default()
    })
}

// ---- the summary --------------------------------------------------------------------------

/// A criterion's value of one entry: a key that tells values apart, and its label.
fn value_of(e: &Value, criterion: &str, groups: &ActivityGroups) -> (String, String) {
    let named = |v: &Value| -> (String, String) {
        match (int(&v["id"]), v["name"].as_str()) {
            (Some(id), Some(n)) => (id.to_string(), n.to_string()),
            (Some(id), None) => (id.to_string(), id.to_string()),
            _ => (String::new(), NONE.to_string()),
        }
    };
    let issue = &e["_issue"];
    match criterion {
        "project" => named(&e["project"]),
        "user" => named(&e["user"]),
        // a project's own activity counts with the site's it stands in for
        "activity" => match groups.of(&e["activity"]) {
            Some((site, name)) => (site.to_string(), name),
            None => named(&e["activity"]),
        },
        "status" => named(&issue["status"]),
        "version" => named(&issue["fixed_version"]),
        "category" => named(&issue["category"]),
        "tracker" => named(&issue["tracker"]),
        "issue" => match int(&e["issue"]["id"]) {
            None => (String::new(), NONE.to_string()),
            Some(i) => (
                i.to_string(),
                match (issue["tracker"]["name"].as_str(), issue["subject"].as_str()) {
                    (Some(t), Some(s)) => format!("{t} #{i}: {s}"),
                    (None, Some(s)) => format!("#{i}: {s}"),
                    _ => format!("#{i}"),
                },
            ),
        },
        _ => (String::new(), NONE.to_string()),
    }
}

/// #903 (M2): an activity of a project's own → the site's it stands in for, so the two make one
/// row as in Redmine's report: by its `parent_id` where Redmine says it, else by the site's
/// activity of the same name (Redmine's project listing may give `{id, name}` alone).
#[derive(Default)]
struct ActivityGroups {
    /// A project's activity → the site's id and name, by `parent_id`
    by_parent: HashMap<u64, (u64, String)>,
    /// The site's activities: id → name
    site: HashMap<u64, String>,
}

impl ActivityGroups {
    /// The site activity an entry's `activity` counts in, when it is not one of the site's.
    fn of(&self, a: &Value) -> Option<(u64, String)> {
        let id = int(&a["id"])?;
        if let Some(g) = self.by_parent.get(&id) {
            return Some(g.clone());
        }
        if self.site.contains_key(&id) {
            return None;
        }
        let name = a["name"].as_str()?;
        // only a name that is one site activity's: two of the same name say nothing
        let mut same = self.site.iter().filter(|(_, n)| n.as_str() == name);
        match (same.next(), same.next()) {
            (Some((site, n)), None) => Some((*site, n.clone())),
            _ => None,
        }
    }
}

/// The parent an activity names, as a number or as `{id}`.
fn parent_of(x: &Value) -> Option<u64> {
    int(&x["parent_id"]).or_else(|| int(&x["parent"]["id"]))
}

/// The activity groups of the projects `projects`: the site's activities, and each project's
/// own (`/projects/<id>.json?include=time_entry_activities`, where Redmine has them), counted
/// against the walk.
async fn activity_groups(
    r: &mut Redmine_<'_>,
    projects: &[u64],
    walk: &Walk,
    read: usize,
) -> Result<ActivityGroups, WireError> {
    walk.take(r, read)?;
    let site = r
        .list_of(
            "/enumerations/time_entry_activities.json",
            "/time_entry_activities",
            "the time entry activities",
            None,
        )
        .await?;
    let names: HashMap<u64, String> = site
        .iter()
        .filter_map(|x| Some((int(&x["id"])?, x["name"].as_str()?.to_string())))
        .collect();
    let mut all = site.clone();
    for p in projects {
        walk.take(r, read)?;
        let v = r
            .get(
                &format!("/projects/{p}.json?include=time_entry_activities"),
                "a project's time entry activities",
            )
            .await?;
        all.extend(
            v["project"]["time_entry_activities"]
                .as_array()
                .cloned()
                .unwrap_or_default(),
        );
    }
    let mut out = ActivityGroups {
        site: names.clone(),
        ..ActivityGroups::default()
    };
    for x in &all {
        let (Some(id), Some(parent)) = (int(&x["id"]), parent_of(x)) else {
            continue;
        };
        let name = names
            .get(&parent)
            .cloned()
            .or_else(|| x["name"].as_str().map(String::from))
            .unwrap_or_default();
        out.by_parent.insert(id, (parent, name));
    }
    Ok(out)
}

/// One row of the summary: its depth, its label at that depth, and its hours by column.
struct Row {
    level: usize,
    label: String,
    /// The labels of the rows above it and its own, outermost first
    path: Vec<String>,
    hours: BTreeMap<String, f64>,
    total: f64,
}

/// One entry, as the summary counts it: its column and hours.
struct Counted<'a> {
    entry: &'a Value,
    period: String,
    hours: f64,
}

/// The rows under one level, outermost first: each value with its hours, then the rows under it.
fn rows(
    entries: &[&Counted<'_>],
    by: &[&str],
    activity: &ActivityGroups,
    above: &[String],
    out: &mut Vec<Row>,
) {
    let level = above.len();
    if level >= by.len() {
        return;
    }
    let mut groups: BTreeMap<String, (String, Vec<&Counted<'_>>)> = BTreeMap::new();
    for c in entries {
        let (key, label) = value_of(c.entry, by[level], activity);
        groups
            .entry(key)
            .or_insert_with(|| (label, Vec::new()))
            .1
            .push(c);
    }
    let mut groups: Vec<(String, Vec<&Counted<'_>>)> = groups.into_values().collect();
    // by name, as Redmine sorts them; [none] last
    groups.sort_by(|(a, _), (b, _)| {
        (a == NONE, a.to_lowercase(), a).cmp(&(b == NONE, b.to_lowercase(), b))
    });
    for (label, members) in groups {
        let mut hours: BTreeMap<String, f64> = BTreeMap::new();
        let mut total = 0.0;
        for c in &members {
            *hours.entry(c.period.clone()).or_default() += c.hours;
            total += c.hours;
        }
        let mut path = above.to_vec();
        path.push(label.clone());
        out.push(Row {
            level,
            label,
            path: path.clone(),
            hours,
            total,
        });
        rows(&members, by, activity, &path, out);
    }
}

/// The columns from `from` to `to`, each period once, as Redmine's report heads them; past
/// [`PERIODS_MAX`], refused.
fn periods_of(
    columns: Columns,
    from: jiff::civil::Date,
    to: jiff::civil::Date,
) -> Result<Vec<String>, WireError> {
    let mut periods: Vec<String> = Vec::new();
    let mut d = Some(from);
    while let Some(day) = d.filter(|day| *day <= to) {
        if periods.len() == PERIODS_MAX {
            return Err(fail(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!(
                    "more than {PERIODS_MAX} columns from {from} to {to}, past what Redmine's report shows; narrow --from/--to or take wider --columns"
                ),
            ));
        }
        periods.push(columns.label(day));
        d = columns.next(day);
    }
    Ok(periods)
}

/// The header: a column per criterion, a column per period, the total.
fn header_of(by: &[&str], periods: &[String]) -> Vec<String> {
    by.iter()
        .map(|c| {
            CRITERIA
                .iter()
                .find(|(n, _)| n == c)
                .map_or(*c, |(_, l)| *l)
                .to_string()
        })
        .chain(periods.iter().cloned())
        .chain([TOTAL.to_string()])
        .collect()
}

/// A CSV field, on one line (a control character is a space): quoted when it holds a comma or a
/// quote, or starts or ends with a space, its quotes doubled.
fn csv_field(s: &str) -> String {
    let s = s.replace(|c: char| c.is_control(), " ");
    if s.contains([',', '"']) || s.starts_with(' ') || s.ends_with(' ') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

pub(super) async fn summary(r: &mut Redmine_<'_>) -> Result<Outcome, WireError> {
    // from the first request: the lookups before the pages count too
    let walk = Walk::new();
    let f = time_filters(r.call)?;
    let by = criteria(r.call)?;
    let columns = Columns::of(r.call)?;
    let csv = r.call.args.get("csv").and_then(Value::as_bool) == Some(true);
    let project = r.named_project().await?;
    let listed_scope = r.scope_of_project(project.id).await?;
    if let Some(i) = f.issue {
        admitted_filter_issue(r, i).await?;
    }
    let mut q = query(r, &f, project.id).await?;
    let mut taken: Vec<Value> = Vec::new();
    let mut left_out = 0usize;
    let mut read = 0usize;
    let mut offset = 0i64;
    let mut first_total: Option<i64> = None;
    let mut seen: HashSet<u64> = HashSet::new();
    let changed = |why: String| {
        fail(
            StatusCode::CONFLICT,
            format!("the time entries changed while they were read ({why}); run it again"),
        )
    };
    loop {
        let page = read_page(r, &mut q, &f, PAGE_MAX, offset, &walk, read).await?;
        // M1: without Redmine's count, the end of the walk cannot be told from a short page
        if page.total.is_none() {
            return Err(fail(
                StatusCode::BAD_GATEWAY,
                format!(
                    "{} answered the time entries without total_count, so whether every page was read cannot be told, and there is no answer",
                    r.host()
                ),
            ));
        }
        // an entry on two pages: Redmine's order moved under the walk, and one may be missed
        if let Some(twice) = page.ids.iter().find(|id| !seen.insert(**id)) {
            return Err(changed(format!("time entry #{twice} came on two pages")));
        }
        read += page.got as usize;
        first_total = first_total.or(page.total);
        left_out += page.left_out.len();
        taken.extend(page.taken.into_iter().map(|(e, _)| e));
        match next_offset(offset, PAGE_MAX, page.got, page.total) {
            Some(n) => offset = n,
            None => {
                // every page read: Redmine's count and what was read agree, or the entries
                // changed while they were read and no total is given
                if let Some(t) = page.total.or(first_total) {
                    if t != read as i64 || first_total != page.total {
                        r.call.upstream.note(&format!(
                            "Redmine counted {t} time entries, {read} were read"
                        ));
                        return Err(changed("Redmine's count and what was read differ".into()));
                    }
                }
                break;
            }
        }
    }
    let groups = if by.contains(&"activity") {
        let mut projects: Vec<u64> = taken
            .iter()
            .filter_map(|e| int(&e["project"]["id"]))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        projects.sort_unstable();
        activity_groups(r, &projects, &walk, read).await?
    } else {
        ActivityGroups::default()
    };
    if left_out > 0 {
        // for the audit: what the target left out of the sums
        r.call.upstream.note(&format!(
            "{left_out} time entries outside the target left out of the summary"
        ));
    }
    if taken.is_empty() {
        // CSV is a table to read, empty or not: its header, and nothing after it
        if csv {
            let parse = |d: &Option<String>| d.as_deref().and_then(|s| s.parse().ok());
            let periods = match (parse(&f.from), parse(&f.to)) {
                (Some(a), Some(b)) => periods_of(columns, a, b)?,
                _ => Vec::new(),
            };
            let header: Vec<String> = header_of(&by, &periods);
            let line = header
                .iter()
                .map(|c| csv_field(c))
                .collect::<Vec<_>>()
                .join(",");
            return Ok(Outcome {
                items: vec![item(
                    listed_scope,
                    json!({"kind": "header", "columns": header, "line": line}),
                )],
                ..Outcome::default()
            });
        }
        return Ok(Outcome {
            message: zone_line(r.call)?,
            ..Outcome::default()
        });
    }
    let dates: Vec<jiff::civil::Date> = taken
        .iter()
        .map(|e| {
            e["spent_on"]
                .as_str()
                .and_then(|d| d.parse::<jiff::civil::Date>().ok())
                .ok_or_else(|| {
                    fail(
                        StatusCode::BAD_GATEWAY,
                        format!(
                            "{} answered time entry #{} without a date it spent",
                            r.host(),
                            e["id"]
                        ),
                    )
                })
        })
        .collect::<Result<_, _>>()?;
    let parse = |d: &Option<String>| {
        d.as_deref()
            .and_then(|s| s.parse::<jiff::civil::Date>().ok())
    };
    let from = parse(&f.from).unwrap_or_else(|| *dates.iter().min().expect("not empty"));
    let to = parse(&f.to).unwrap_or_else(|| *dates.iter().max().expect("not empty"));
    let periods = periods_of(columns, from, to)?;
    let counted: Vec<Counted<'_>> = taken
        .iter()
        .zip(&dates)
        .map(|(e, d)| Counted {
            entry: e,
            period: columns.label(*d),
            hours: e["hours"].as_f64().unwrap_or(0.0),
        })
        .collect();
    let refs: Vec<&Counted<'_>> = counted.iter().collect();
    let mut body: Vec<Row> = Vec::new();
    rows(&refs, &by, &groups, &[], &mut body);
    let mut total_hours: BTreeMap<String, f64> = BTreeMap::new();
    for c in &counted {
        *total_hours.entry(c.period.clone()).or_default() += c.hours;
    }
    let grand: f64 = counted.iter().map(|c| c.hours).sum();

    // the table: a column per criterion, a column per period, the total
    let header = header_of(&by, &periods);
    let cells = |level: Option<usize>, label: &str, hours: &BTreeMap<String, f64>, total: f64| {
        // the total row says so in the first criterion's column; without one, the header does
        let mut row: Vec<String> = vec![String::new(); by.len()];
        if let Some(cell) = row.get_mut(level.unwrap_or(0)) {
            *cell = label.to_string();
        }
        row.extend(
            periods
                .iter()
                .map(|p| hours.get(p).map(|x| h(*x)).unwrap_or_default()),
        );
        row.push(h(total));
        row
    };
    let mut table: Vec<(Value, Vec<String>)> = Vec::new();
    table.push((json!({"kind": "header", "columns": header}), header.clone()));
    for row in &body {
        let mut crit = Map::new();
        // the whole path, so a row is read without the rows above it
        for (c, label) in by.iter().zip(&row.path) {
            crit.insert(c.to_string(), Value::from(label.clone()));
        }
        table.push((
            json!({"kind": "row", "level": row.level, "criteria": crit, "hours": rounded(&row.hours), "total": round(row.total)}),
            cells(Some(row.level), &row.label, &row.hours, row.total),
        ));
    }
    table.push((
        json!({"kind": "total", "hours": rounded(&total_hours), "total": round(grand)}),
        cells(None, TOTAL, &total_hours, grand),
    ));
    let lines: Vec<String> = if csv {
        table
            .iter()
            .map(|(_, cells)| {
                cells
                    .iter()
                    .map(|c| csv_field(c))
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .collect()
    } else {
        let clean: Vec<Vec<String>> = table
            .iter()
            .map(|(_, cells)| {
                cells
                    .iter()
                    .map(|c| c.replace(|ch: char| ch.is_control(), " "))
                    .collect()
            })
            .collect();
        let n = header.len();
        let widths: Vec<usize> = (0..n)
            .map(|i| {
                clean
                    .iter()
                    .map(|r| r[i].chars().count())
                    .max()
                    .unwrap_or(0)
            })
            .collect();
        let crit = by.len();
        clean
            .iter()
            .map(|r| {
                r.iter()
                    .enumerate()
                    .map(|(i, c)| {
                        let pad = widths[i].saturating_sub(c.chars().count());
                        // the labels to the left, the hours to the right
                        if i < crit {
                            format!("{c}{}", " ".repeat(pad))
                        } else {
                            format!("{}{c}", " ".repeat(pad))
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("  ")
                    .trim_end()
                    .to_string()
            })
            .collect()
    };
    let items = table
        .into_iter()
        .zip(lines)
        .map(|((mut data, _), line)| {
            data["line"] = Value::from(line);
            item(listed_scope.clone(), data)
        })
        .collect();
    let mut message = vec![format!(
        "{} entries, {} h, every page read",
        counted.len(),
        h(grand)
    )];
    message.extend(zone_line(r.call)?);
    Ok(Outcome {
        items,
        // CSV is the rows alone: a line after them would be read as one more
        message: (!csv).then(|| message.join("\n")),
        ..Outcome::default()
    })
}

/// The commands, as [`super::Redmine::commands`] lists them.
pub(super) fn commands(project: impl Fn() -> ArgSpec) -> Vec<CommandSpec> {
    let s = |name: &str, help: &str| arg(name, help, ArgKind::String, false);
    let filters = || {
        vec![
            project(),
            arg(
                "issue",
                "Only the entries on this issue",
                ArgKind::Int,
                false,
            ),
            s("user", "me, or a Redmine user id (an entry's user_id)"),
            s("from", "Spent on or after: 2026-12-01, today or yesterday"),
            s("to", "Spent on or before: 2026-12-31, today or yesterday"),
            s("activity", "An activity by name or id (meta --kind activity)"),
            s(
                "tz",
                "The time zone today is read in: Asia/Tokyo, UTC, +09:00 (default: the sidecar's timezone, else UTC)",
            ),
        ]
    };
    let id = || arg("id", "The time entry id", ArgKind::Int, true);
    let mut list = filters();
    list.extend([
        arg(
            "limit",
            "At most this many, 1 to 100 (default 25)",
            ArgKind::Int,
            false,
        ),
        arg("offset", "Skip this many", ArgKind::Int, false).with_aliases(&["next"]),
    ]);
    let mut summary = filters();
    summary.extend([
        s(
            "by",
            "Criteria, outermost first: user, activity, issue, version, tracker, category, status, project (user,activity)",
        ),
        s("columns", "day, week, month (default) or year"),
        arg("csv", "Each line as CSV", ArgKind::Bool, false),
    ]);
    let entry_fields = |required: bool| {
        vec![
            arg(
                "hours",
                "Hours: 1.5 or 1:30",
                ArgKind::String,
                required,
            ),
            s("date", "The day spent: 2026-12-01, today or yesterday (default today)"),
            s("activity", "An activity by name or id (meta --kind activity)"),
            s("comment", "A comment, at most 1024 characters"),
            s(
                "tz",
                "The time zone today is read in: Asia/Tokyo, UTC, +09:00 (default: the sidecar's timezone, else UTC)",
            ),
        ]
    };
    let mut log = vec![
        arg(
            "issue",
            "The issue the time is on (else the project)",
            ArgKind::Int,
            false,
        ),
        project(),
        s(
            "user",
            "me only: time is logged as the API key's Redmine account",
        ),
    ];
    log.extend(entry_fields(true));
    let mut update = vec![id()];
    update.extend(entry_fields(false));
    vec![
        command("time list", "List time entries", TIME_READ, list),
        command("time show", "Show a time entry", TIME_READ, vec![id()]),
        command(
            "time activities",
            "List the site's time entry activities --activity takes, with their ids",
            TIME_READ,
            vec![project()],
        ),
        command(
            "time summary",
            "Hours by criteria and period, as Redmine's spent-time report",
            TIME_READ,
            summary,
        ),
        command(
            "time log",
            "Log time, as the API key's Redmine account",
            TIME_LOG,
            log,
        ),
        command(
            "time update",
            "Change a time entry of the API key's Redmine account",
            TIME_LOG,
            update,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> jiff::civil::Date {
        s.parse().unwrap()
    }

    /// The columns as Redmine heads them, and each next column's first day.
    #[test]
    fn columns_are_headed_and_stepped_as_redmine_s() {
        assert_eq!(Columns::Day.label(d("2026-01-05")), "2026-01-05");
        assert_eq!(Columns::Month.label(d("2026-01-05")), "2026-1");
        assert_eq!(Columns::Month.label(d("2026-12-05")), "2026-12");
        assert_eq!(Columns::Year.label(d("2026-12-05")), "2026");
        // the ISO week and its year: 2027-01-01 is a Friday of 2026's week 53
        assert_eq!(Columns::Week.label(d("2027-01-01")), "2026-53");
        assert_eq!(Columns::Week.label(d("2026-12-16")), "2026-51");
        assert_eq!(Columns::Week.next(d("2026-12-16")), Some(d("2026-12-21")));
        assert_eq!(Columns::Week.next(d("2026-12-21")), Some(d("2026-12-28")));
        assert_eq!(Columns::Month.next(d("2026-12-16")), Some(d("2027-01-01")));
        assert_eq!(Columns::Year.next(d("2026-12-16")), Some(d("2027-01-01")));
        assert_eq!(Columns::Day.next(d("2026-12-31")), Some(d("2027-01-01")));
    }

    /// Every criterion is either `time_read`'s own or read from the issue, never both, never
    /// neither: a new one is placed on purpose.
    #[test]
    fn every_criterion_is_in_exactly_one_list() {
        for (c, _) in CRITERIA {
            let n = [TIME_READ_CRITERIA, ISSUE_CRITERIA]
                .iter()
                .filter(|l| l.contains(c))
                .count();
            assert_eq!(n, 1, "{c}");
        }
        assert_eq!(
            TIME_READ_CRITERIA.len() + ISSUE_CRITERIA.len(),
            CRITERIA.len()
        );
    }

    #[test]
    fn a_csv_field_is_quoted_only_when_it_must_be() {
        assert_eq!(csv_field("Ann"), "Ann");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field("two\nlines"), "two lines");
    }
}
