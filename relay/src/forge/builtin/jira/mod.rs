//! `builtin: jira` (#651) — Jira Cloud and Jira Data Center, one kind; `deployment` says which.
//!
//! | | Cloud | Data Center |
//! |---|---|---|
//! | API | `/rest/api/3`, bodies in ADF | `/rest/api/2`, bodies as text |
//! | Credential | `email` + `api_token`, basic auth | `token`, a personal access token, bearer |
//! | Search | `POST /rest/api/3/search/jql`, `nextPageToken` | `POST /rest/api/2/search`, `startAt` |
//!
//! A target is one Jira project (`project: OPS`), narrowed by issue type and label for reading
//! and writing separately. An item's scope is `[project key]`, its labels and its issue type,
//! always read from the issue as Jira has it at the time of the call: an issue moved to another
//! project is where it is now. Before a write the issue is read again here and held to the
//! target's rule, and written by its id.

pub mod adf;
pub mod jql;

use base64::Engine;
use hyper::{Method, StatusCode};
use serde_json::{json, Map, Value};

use super::since::{self, Who};
use super::{Builtin, Call, Outcome};
use crate::forge::command::{ArgKind, ArgSpec, CommandSpec};
use crate::forge::sidecar::WireError;
use crate::forge::target::{
    known_keys, required_string, string_list, ItemScope, ScopeRule, ScopedItem,
};
use jql::Narrowing;

pub struct Jira;

pub const KIND: &str = "jira";
const CLOUD: &str = "cloud";
const DATACENTER: &str = "datacenter";

/// The settings of a target.
const SETTINGS: &[&str] = &[
    "project",
    "read_types",
    "read_labels",
    "read_exclude_types",
    "read_exclude_labels",
    "write_types",
    "write_labels",
    "write_exclude_types",
    "write_exclude_labels",
    "transitions",
    "fields",
    "create_types",
];

/// Fields `update` never changes, whatever `fields` says: where the issue is, what has a command
/// of its own, and its type (Jira may match a type name in another case than the target's
/// narrowing does, so the type an update leads to cannot be checked before it)
const NEVER_UPDATED: &[&str] = &[
    "project",
    "status",
    "comment",
    "issuekey",
    "key",
    "id",
    "issuetype",
];

/// The fields every read asks for: what an item's scope is made from, and what a listing shows.
const BASE_FIELDS: &[&str] = &[
    "project",
    "issuetype",
    "labels",
    "summary",
    "status",
    "updated",
    "assignee",
    "reporter",
];

const DEFAULT_LIMIT: i64 = 20;
const MAX_LIMIT: i64 = 100;

/// A target's settings, read.
#[derive(Debug, Clone, Default)]
struct Target {
    project: String,
    read: Narrowing,
    write: Narrowing,
    transitions: Vec<String>,
    fields: Vec<String>,
    create_types: Vec<String>,
}

fn narrowing(s: &Map<String, Value>, side: &str) -> Result<Narrowing, String> {
    Ok(Narrowing {
        types: string_list(s, &format!("{side}_types"))?,
        labels: string_list(s, &format!("{side}_labels"))?,
        exclude_types: string_list(s, &format!("{side}_exclude_types"))?,
        exclude_labels: string_list(s, &format!("{side}_exclude_labels"))?,
    })
}

impl Target {
    fn read(s: &Map<String, Value>) -> Result<Target, String> {
        known_keys(s, SETTINGS)?;
        let project = required_string(s, "project")?;
        if !valid_project_key(&project) {
            return Err(format!(
                "project {project:?} is not a Jira project key (letters, digits and _, starting with a letter)"
            ));
        }
        let fields = string_list(s, "fields")?;
        // they go into a query string as they are written
        if let Some(f) = fields.iter().find(|f| {
            f.is_empty()
                || !f
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
        }) {
            return Err(format!(
                "fields: {f:?} is not a Jira field id (summary, customfield_10010)"
            ));
        }
        if let Some(f) = fields
            .iter()
            .find(|f| NEVER_UPDATED.contains(&f.to_ascii_lowercase().as_str()))
        {
            return Err(format!(
                "fields: {f} cannot be updated through the sidecar (moving an issue or its status has a command of its own, or none)"
            ));
        }
        Ok(Target {
            project,
            read: narrowing(s, "read")?,
            write: narrowing(s, "write")?,
            transitions: string_list(s, "transitions")?,
            fields,
            create_types: string_list(s, "create_types")?,
        })
    }

    fn narrowing(&self, permission: &str) -> &Narrowing {
        if permission == READ {
            &self.read
        } else {
            &self.write
        }
    }

    /// The rule, its type and label names folded to lower case as an item's scope is
    /// ([`scope_of`]): a name written in another case than Jira's still excludes.
    fn rule(&self, permission: &str) -> ScopeRule {
        let n = self.narrowing(permission);
        let folded = |xs: &[String]| xs.iter().map(|x| fold(x)).collect();
        ScopeRule {
            root: self.project.clone(),
            subtree: false,
            labels_only: folded(&n.labels),
            labels_exclude: folded(&n.exclude_labels),
            kinds_only: folded(&n.types),
            kinds_exclude: folded(&n.exclude_types),
            ..ScopeRule::default()
        }
    }
}

/// A type or label name as it is compared: Jira's case and the configuration's may differ, and a
/// mismatch must not let an excluded issue through.
fn fold(s: &str) -> String {
    s.to_lowercase()
}

fn valid_project_key(k: &str) -> bool {
    let mut cs = k.chars();
    cs.next().is_some_and(|c| c.is_ascii_alphabetic())
        && cs.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// `OPS-12` or a numeric id: what may go into a path. Nothing else does.
fn valid_issue_key(k: &str) -> bool {
    if !k.is_empty() && k.len() <= 64 && k.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    match k.rsplit_once('-') {
        Some((p, n)) => {
            valid_project_key(p)
                && !n.is_empty()
                && n.len() <= 18
                && n.chars().all(|c| c.is_ascii_digit())
        }
        None => false,
    }
}

const READ: &str = "read";
const COMMENT: &str = "comment";
const TRANSITION: &str = "transition";
const UPDATE: &str = "update";
const CREATE: &str = "create";

fn err(status: StatusCode, message: impl Into<String>) -> WireError {
    WireError {
        status: status.as_u16(),
        message: message.into(),
    }
}

fn arg(name: &str, help: &str, kind: ArgKind, required: bool) -> ArgSpec {
    ArgSpec {
        name: name.into(),
        help: help.into(),
        kind,
        required,
    }
}

fn command(
    name: &str,
    about: &str,
    permission: &str,
    locate: bool,
    args: Vec<ArgSpec>,
) -> CommandSpec {
    CommandSpec {
        name: name.into(),
        about: about.into(),
        permission: permission.into(),
        args,
        target: true,
        locate,
    }
}

/// One deployment's API: its base path and how a call authenticates.
struct Api<'a> {
    call: &'a Call<'a>,
    cloud: bool,
    auth: String,
}

impl<'a> Api<'a> {
    fn new(call: &'a Call<'a>) -> Result<Api<'a>, WireError> {
        let cloud = match call.service.deployment.as_deref() {
            Some(CLOUD) => true,
            Some(DATACENTER) => false,
            other => {
                return Err(err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!(
                        "relay.sidecars.<name>.deployment is {other:?}; the jira sidecar takes cloud or datacenter"
                    ),
                ))
            }
        };
        let auth = if cloud {
            let pair = format!(
                "{}:{}",
                call.credential("email")?,
                call.credential("api_token")?
            );
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(pair)
            )
        } else {
            format!("Bearer {}", call.credential("token")?)
        };
        Ok(Api { call, cloud, auth })
    }

    fn base(&self) -> &'static str {
        if self.cloud {
            "/rest/api/3"
        } else {
            "/rest/api/2"
        }
    }

    /// A body text as the deployment takes it.
    fn body_text(&self, text: &str) -> Value {
        if self.cloud {
            adf::from_text(text)
        } else {
            Value::String(text.to_string())
        }
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Value), WireError> {
        let path = format!("{}{path}", self.base());
        self.call
            .upstream
            .send(
                method,
                &path,
                &[
                    ("Authorization", self.auth.as_str()),
                    ("Accept", "application/json"),
                    // DC refuses a write without it when XSRF checks are on
                    ("X-Atlassian-Token", "no-check"),
                ],
                body,
            )
            .await
    }

    /// A call that must succeed; any other answer is the agent's error, said in Jira's terms.
    async fn ok(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        what: &str,
    ) -> Result<Value, WireError> {
        let (status, v) = self.send(method, path, body).await?;
        if (200..300).contains(&status) {
            return Ok(v);
        }
        Err(upstream_error(status, &v, what))
    }

    /// The issue as Jira has it now, with `fields`.
    async fn issue(&self, key: &str, fields: &[String]) -> Result<Value, WireError> {
        let mut all: Vec<String> = BASE_FIELDS.iter().map(|s| s.to_string()).collect();
        for f in fields {
            if !all.contains(f) {
                all.push(f.clone());
            }
        }
        let path = format!("/issue/{key}?fields={}", all.join(","));
        self.ok(Method::GET, &path, None, &format!("issue {key}"))
            .await
    }
}

/// What Jira's refusal means for the agent. Jira's own messages are kept short; they are about the
/// request, not the data.
fn upstream_error(status: u16, v: &Value, what: &str) -> WireError {
    let said = jira_messages(v);
    match status {
        401 => err(
            StatusCode::SERVICE_UNAVAILABLE,
            "Jira refused the sidecar's credential (401); ask a human to check it with `sgw check` and set it again with `sgw var set jira/… --secret`",
        ),
        403 => err(
            StatusCode::FORBIDDEN,
            format!("Jira does not let the sidecar's account do this on {what} (403){said}"),
        ),
        404 => err(
            StatusCode::NOT_FOUND,
            format!("{what} does not exist, or the sidecar's account cannot see it (404)"),
        ),
        400 => err(StatusCode::BAD_REQUEST, format!("Jira refused the request for {what} (400){said}")),
        429 => err(StatusCode::TOO_MANY_REQUESTS, "Jira is rate limiting; wait and try again (429)"),
        s => err(StatusCode::BAD_GATEWAY, format!("Jira answered {s} for {what}{said}")),
    }
}

fn jira_messages(v: &Value) -> String {
    let mut out: Vec<String> = Vec::new();
    if let Some(xs) = v.get("errorMessages").and_then(Value::as_array) {
        out.extend(xs.iter().filter_map(Value::as_str).map(String::from));
    }
    if let Some(o) = v.get("errors").and_then(Value::as_object) {
        out.extend(
            o.iter()
                .map(|(k, m)| format!("{k}: {}", m.as_str().unwrap_or_default())),
        );
    }
    if out.is_empty() {
        return String::new();
    }
    let mut s = format!(": {}", out.join("; "));
    if s.len() > 500 {
        let mut cut = 500;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push('…');
    }
    s.chars().filter(|c| !c.is_control()).collect()
}

fn s<'v>(v: &'v Value, path: &[&str]) -> &'v str {
    let mut at = v;
    for p in path {
        at = &at[*p];
    }
    at.as_str().unwrap_or_default()
}

/// Where an issue is, from what Jira says of it, its labels and type folded ([`fold`]). Without a
/// project it cannot be placed: no scope.
fn scope_of(issue: &Value) -> Option<ItemScope> {
    let project = s(issue, &["fields", "project", "key"]);
    if project.is_empty() {
        return None;
    }
    Some(ItemScope {
        path: vec![project.to_string()],
        labels: labels_of(issue).iter().map(|l| fold(l)).collect(),
        kind: fold(s(issue, &["fields", "issuetype", "name"])),
        ..ItemScope::default()
    })
}

fn labels_of(issue: &Value) -> Vec<String> {
    issue["fields"]["labels"]
        .as_array()
        .map(|xs| {
            xs.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// One issue of a listing, as the agent gets it.
fn summary_of(issue: &Value) -> Value {
    json!({
        "key": s(issue, &["key"]),
        "summary": s(issue, &["fields", "summary"]),
        "status": s(issue, &["fields", "status", "name"]),
        "type": s(issue, &["fields", "issuetype", "name"]),
        "labels": labels_of(issue),
        "assignee": s(issue, &["fields", "assignee", "displayName"]),
        "assignee_id": user_id(&issue["fields"]["assignee"]),
        "reporter": s(issue, &["fields", "reporter", "displayName"]),
        "reporter_id": user_id(&issue["fields"]["reporter"]),
        "updated": s(issue, &["fields", "updated"]),
    })
}

/// A person as `--assignee` / `--author` / `--updated-by` take one back: Cloud's `accountId`,
/// Data Center's user name. Empty for no one.
fn user_id(user: &Value) -> &str {
    [&user["accountId"], &user["name"]]
        .into_iter()
        .find_map(|v| v.as_str().filter(|s| !s.is_empty()))
        .unwrap_or_default()
}

/// The person filters of a listing, read before anything is asked of Jira.
struct People {
    assignee: Option<Who>,
    author: Option<Who>,
    updated_by: Option<Who>,
}

/// `--since`, `--sort`, `--assignee`, `--author`, `--updated-by`: read and checked, nothing
/// asked of Jira yet. The instant comes back as minutes back from now.
fn recent(call: &Call<'_>) -> Result<(Option<i64>, bool, People), WireError> {
    let bad = |e: String| err(StatusCode::BAD_REQUEST, e);
    let minutes = match call.arg_str("since") {
        Some(w) => {
            let now = since::now();
            Some(since::minutes_back(since::parse(w, now).map_err(bad)?, now))
        }
        None => None,
    };
    let sort = match call.arg_str("sort") {
        None => false,
        Some("updated") => true,
        Some(o) => return Err(bad(format!("--sort {o:?}: the order taken is updated"))),
    };
    let person = |flag: &str, none: bool| -> Result<Option<Who>, WireError> {
        call.arg_str(flag)
            .map(|w| since::who(flag, w, none).map_err(bad))
            .transpose()
    };
    Ok((
        minutes,
        sort,
        People {
            assignee: person("assignee", true)?,
            author: person("author", false)?,
            updated_by: person("updated-by", false)?,
        },
    ))
}

/// The options of [`recent`], as the list and search commands declare them.
fn recent_args() -> Vec<ArgSpec> {
    let mut a = since::args();
    a.extend([
        since::who_arg("assignee", "me, none, or an assignee_id a listing shows"),
        since::who_arg(
            "author",
            "The reporter: me, or a reporter_id a listing shows",
        ),
        since::who_arg(
            "updated-by",
            "Has a change by them (within --since): me, or an id a listing shows",
        ),
    ]);
    a
}

/// `-90m`, as JQL takes a time relative to now: the account's time zone plays no part.
fn relative(minutes: i64) -> String {
    jql::quote(&format!("-{minutes}m"))
}

/// A field's value as a line of text.
fn field_text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Array(xs) => xs.iter().map(field_text).collect::<Vec<_>>().join(", "),
        Value::Object(o) => {
            if o.get("type").and_then(Value::as_str) == Some("doc") {
                return adf::to_text(v);
            }
            for k in ["displayName", "name", "value", "key"] {
                if let Some(s) = o.get(k).and_then(Value::as_str) {
                    return s.to_string();
                }
            }
            v.to_string()
        }
        other => other.to_string(),
    }
}

fn limit(call: &Call<'_>) -> Result<i64, WireError> {
    let n = call
        .args
        .get("limit")
        .and_then(Value::as_i64)
        .unwrap_or(DEFAULT_LIMIT);
    if !(1..=MAX_LIMIT).contains(&n) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            format!("--limit is 1 to {MAX_LIMIT}"),
        ));
    }
    Ok(n)
}

/// A page token as the agent may pass it back: an opaque word, never prose from the service.
fn usable_token(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 1024
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || "+/=_-.".contains(c))
}

impl Jira {
    fn target(call: &Call<'_>) -> Result<Target, WireError> {
        Target::read(&call.target()?.settings).map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("the target's settings: {e}"),
            )
        })
    }

    fn key(call: &Call<'_>) -> Result<String, WireError> {
        let k = call.arg_str("key").unwrap_or_default().trim();
        if !valid_issue_key(k) {
            return Err(err(
                StatusCode::BAD_REQUEST,
                format!("--key {k:?} is not an issue key (OPS-12) or id"),
            ));
        }
        Ok(k.to_string())
    }

    /// A search inside the target: the project and its read narrowing, then the agent's
    /// condition. Every issue comes back with its scope, and the gateway holds each to the target.
    async fn search(&self, call: &Call<'_>, agent_jql: &str) -> Result<Outcome, WireError> {
        let api = Api::new(call)?;
        let t = Self::target(call)?;
        let (minutes, sort, people) = recent(call)?;
        let user = |w: &Who| match w {
            Who::Id(id) => jql::quote(id),
            _ => "currentUser()".to_string(),
        };
        let mut extra: Vec<String> = Vec::new();
        if let Some(m) = minutes {
            extra.push(format!("updated >= {}", relative(m)));
        }
        match &people.assignee {
            Some(Who::Nobody) => extra.push("assignee is EMPTY".into()),
            Some(w) => extra.push(format!("assignee = {}", user(w))),
            None => {}
        }
        if let Some(w) = &people.author {
            extra.push(format!("reporter = {}", user(w)));
        }
        let constraint = jql::constraint(&t.project, &t.read);
        let wrap = |extra: &[String]| {
            jql::wrap_with(&constraint, agent_jql, extra, sort)
                .map_err(|e| err(StatusCode::BAD_REQUEST, format!("--jql: {e}")))
        };
        // the agent's query is checked before anything is asked of Jira, `/myself` included
        let mut jql = wrap(&extra)?;
        let max = limit(call)?;
        let next = call.arg_str("next").unwrap_or_default();
        if !next.is_empty() && !usable_token(next) {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "--next is the token a previous page gave",
            ));
        }
        if let Some(w) = &people.updated_by {
            // `updatedBy()` takes a user, not `currentUser()`: `me` is the sidecar's account
            let id = match w {
                Who::Id(id) => id.clone(),
                _ => {
                    let v = api
                        .ok(Method::GET, "/myself", None, "the sidecar's account")
                        .await?;
                    let id = user_id(&v);
                    if id.is_empty() {
                        return Err(err(
                            StatusCode::BAD_GATEWAY,
                            "Jira did not say who the sidecar's account is, so --updated-by me cannot be asked",
                        ));
                    }
                    id.to_string()
                }
            };
            // has a change by them: in the --since window when one is given
            extra.push(match minutes {
                Some(m) => format!("issue in updatedBy({}, {})", jql::quote(&id), relative(m)),
                None => format!("issue in updatedBy({})", jql::quote(&id)),
            });
            jql = wrap(&extra)?;
        }
        let fields: Vec<&str> = BASE_FIELDS.to_vec();
        let (v, more) = if api.cloud {
            let mut body = json!({"jql": jql, "maxResults": max, "fields": fields});
            if !next.is_empty() {
                body["nextPageToken"] = Value::from(next);
            }
            let v = api
                .ok(Method::POST, "/search/jql", Some(&body), "the search")
                .await?;
            let token = v["nextPageToken"].as_str().unwrap_or_default().to_string();
            let last = v["isLast"].as_bool().unwrap_or(token.is_empty());
            // a token the agent could not pass back is said, not dropped: a missing page would
            // read as the end of the results
            if !last && !usable_token(&token) {
                return Err(err(
                    StatusCode::BAD_GATEWAY,
                    "Jira gave a next-page token the sidecar does not pass on, so the results are not complete; narrow the search, and report it to a human",
                ));
            }
            let more = (!last).then_some(token);
            (v, more)
        } else {
            let start: i64 = if next.is_empty() {
                0
            } else {
                next.parse().map_err(|_| {
                    err(
                        StatusCode::BAD_REQUEST,
                        "--next is the token a previous page gave",
                    )
                })?
            };
            let body = json!({"jql": jql, "startAt": start, "maxResults": max, "fields": fields});
            let v = api
                .ok(Method::POST, "/search", Some(&body), "the search")
                .await?;
            let got = v["issues"].as_array().map_or(0, Vec::len) as i64;
            let total = v["total"].as_i64().unwrap_or(0);
            let more = (got > 0 && start + got < total).then(|| (start + got).to_string());
            (v, more)
        };
        let items = v["issues"]
            .as_array()
            .map(|xs| {
                xs.iter()
                    .map(|i| ScopedItem {
                        scope: scope_of(i),
                        data: summary_of(i),
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(Outcome {
            // a token only: the message is not held to the target
            message: more.map(|t| format!("more: --next {t}")),
            items,
            data: None,
        })
    }

    async fn show(&self, call: &Call<'_>) -> Result<Outcome, WireError> {
        let api = Api::new(call)?;
        let t = Self::target(call)?;
        let key = Self::key(call)?;
        let mut fields = vec![
            "description".to_string(),
            "priority".into(),
            "reporter".into(),
            "created".into(),
        ];
        fields.extend(t.fields.iter().cloned());
        let issue = match api.issue(&key, &fields).await {
            Ok(i) => i,
            // answered like an issue outside the target: a 404 here would tell the two apart
            Err(e) if e.status == StatusCode::NOT_FOUND.as_u16() => return Ok(Outcome::default()),
            Err(e) => return Err(e),
        };
        let scope = scope_of(&issue);
        // outside the target: no comments are read, and the gateway leaves the item out
        if scope
            .as_ref()
            .is_none_or(|sc| t.rule(READ).admits(sc).is_err())
        {
            return Ok(Outcome {
                items: vec![ScopedItem {
                    scope,
                    data: Value::Null,
                }],
                ..Outcome::default()
            });
        }
        let want = call
            .args
            .get("comments")
            .and_then(Value::as_i64)
            .unwrap_or(DEFAULT_LIMIT);
        if !(0..=MAX_LIMIT).contains(&want) {
            return Err(err(
                StatusCode::BAD_REQUEST,
                format!("--comments is 0 to {MAX_LIMIT}"),
            ));
        }
        let id = s(&issue, &["id"]).to_string();
        let id = if valid_issue_key(&id) {
            id
        } else {
            key.clone()
        };
        let mut comments: Vec<Value> = Vec::new();
        let mut total = 0;
        if want > 0 {
            let path =
                |start: i64| format!("/issue/{id}/comment?startAt={start}&maxResults={want}");
            let what = format!("the comments of {key}");
            let mut page = api.ok(Method::GET, &path(0), None, &what).await?;
            total = page["total"].as_i64().unwrap_or(0);
            // the last `want`: Jira lists the oldest first
            if total > want {
                page = api
                    .ok(Method::GET, &path(total - want), None, &what)
                    .await?;
            }
            comments = page["comments"].as_array().cloned().unwrap_or_default();
        }
        let f = &issue["fields"];
        let mut text = format!(
            "{}  [{}] {}\nstatus: {}  priority: {}\nassignee: {}  reporter: {}\nlabels: {}\ncreated: {}  updated: {}\n",
            s(&issue, &["key"]),
            s(f, &["issuetype", "name"]),
            s(f, &["summary"]),
            s(f, &["status", "name"]),
            s(f, &["priority", "name"]),
            s(f, &["assignee", "displayName"]),
            s(f, &["reporter", "displayName"]),
            labels_of(&issue).join(", "),
            s(f, &["created"]),
            s(f, &["updated"]),
        );
        for name in &t.fields {
            if BASE_FIELDS.contains(&name.as_str()) || name == "description" {
                continue;
            }
            text.push_str(&format!("{name}: {}\n", field_text(&f[name.as_str()])));
        }
        text.push_str(&format!(
            "\ndescription:\n{}\n",
            adf::to_text(&f["description"])
        ));
        if want > 0 {
            text.push_str(&format!("\ncomments ({} of {total}):\n", comments.len()));
            for c in &comments {
                text.push_str(&format!(
                    "\n--- {} at {}\n{}\n",
                    s(c, &["author", "displayName"]),
                    s(c, &["created"]),
                    adf::to_text(&c["body"])
                ));
            }
        }
        let mut data = summary_of(&issue);
        data["text"] = Value::String(text);
        Ok(Outcome {
            items: vec![ScopedItem { scope, data }],
            ..Outcome::default()
        })
    }

    /// The issue a write acts on, read now and held to the target's rule for `permission` by the
    /// sidecar itself as well: it may have moved since `/locate`.
    async fn writable(
        &self,
        api: &Api<'_>,
        t: &Target,
        permission: &str,
        key: &str,
    ) -> Result<(Value, ItemScope), WireError> {
        let issue = api.issue(key, &[]).await?;
        let Some(scope) = scope_of(&issue) else {
            return Err(err(
                StatusCode::BAD_GATEWAY,
                format!("Jira did not say which project {key} is in; nothing was done"),
            ));
        };
        if t.rule(permission).admits(&scope).is_err() {
            return Err(err(
                StatusCode::FORBIDDEN,
                format!(
                    "{key} is not in the target {}; nothing was done",
                    api.call.target()?.name
                ),
            ));
        }
        Ok((issue, scope))
    }

    fn id_of(issue: &Value, key: &str) -> String {
        let id = s(issue, &["id"]);
        if valid_issue_key(id) {
            id.to_string()
        } else {
            key.to_string()
        }
    }

    /// The transitions Jira offers now, those the target allows.
    async fn transitions(
        &self,
        api: &Api<'_>,
        t: &Target,
        id: &str,
        key: &str,
    ) -> Result<Vec<(String, String, String)>, WireError> {
        let v = api
            .ok(
                Method::GET,
                &format!("/issue/{id}/transitions"),
                None,
                &format!("the transitions of {key}"),
            )
            .await?;
        Ok(v["transitions"]
            .as_array()
            .map(|xs| {
                xs.iter()
                    .map(|x| {
                        (
                            s(x, &["id"]).to_string(),
                            s(x, &["name"]).to_string(),
                            s(x, &["to", "name"]).to_string(),
                        )
                    })
                    .filter(|(_, name, _)| {
                        t.transitions.is_empty()
                            || t.transitions.iter().any(|a| a.eq_ignore_ascii_case(name))
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    /// `--set name=value`, each a field the target names: what Jira's `fields` gets.
    fn updates(
        api: &Api<'_>,
        t: &Target,
        sets: &[String],
    ) -> Result<Map<String, Value>, WireError> {
        if t.fields.is_empty() {
            return Err(err(
                StatusCode::FORBIDDEN,
                format!(
                    "the target {} names no fields to update (fields: in its configuration)",
                    api.call.target()?.name
                ),
            ));
        }
        if sets.is_empty() {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "give --set <field>=<value> at least once",
            ));
        }
        let mut out = Map::new();
        for set in sets {
            let Some((name, value)) = set.split_once('=') else {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    format!("--set {set:?}: <field>=<value>"),
                ));
            };
            let name = name.trim();
            if !t.fields.iter().any(|f| f == name) {
                return Err(err(
                    StatusCode::FORBIDDEN,
                    format!(
                        "the target {} does not allow updating {name}; it allows {}",
                        api.call.target()?.name,
                        t.fields.join(", ")
                    ),
                ));
            }
            let v = match name {
                "description" | "environment" => api.body_text(value),
                "summary" => Value::String(value.to_string()),
                "labels" => Value::Array(
                    value
                        .split(',')
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(Value::from)
                        .collect(),
                ),
                "priority" => json!({"name": value}),
                "assignee" if api.cloud => json!({"accountId": value}),
                "assignee" => json!({"name": value}),
                // a custom field: JSON when it reads as JSON, a string otherwise
                _ => {
                    serde_json::from_str(value).unwrap_or_else(|_| Value::String(value.to_string()))
                }
            };
            out.insert(name.to_string(), v);
        }
        Ok(out)
    }

    /// Where an issue would be after an update: its labels as the update sets them (its type is
    /// never updated).
    fn after_update(scope: &ItemScope, fields: &Map<String, Value>) -> ItemScope {
        let mut after = scope.clone();
        if let Some(Value::Array(ls)) = fields.get("labels") {
            after.labels = ls.iter().filter_map(|l| l.as_str().map(fold)).collect();
        }
        after
    }

    /// An update may not take an issue out of what the target excludes: a label or a type
    /// excluded for reading or writing stays, and an issue the target does not let the agent read
    /// is not made readable by its labels or type.
    fn keeps_exclusions(
        t: &Target,
        before: &ItemScope,
        after: &ItemScope,
    ) -> Result<(), WireError> {
        let read = t.rule(READ);
        if read.admits(before).is_err() && read.admits(after).is_ok() {
            return Err(err(
                StatusCode::FORBIDDEN,
                "the update would make an issue the target does not let you read readable; nothing was done",
            ));
        }
        // the scopes are folded; so are the names they are compared with
        for n in [&t.read, &t.write] {
            let excluded = |xs: &[String], name: &str| xs.iter().any(|x| fold(x) == name);
            if let Some(l) = before
                .labels
                .iter()
                .find(|l| excluded(&n.exclude_labels, l) && !after.labels.contains(l))
            {
                return Err(err(StatusCode::FORBIDDEN, format!("the label {l} is excluded by the target and cannot be removed; nothing was done")));
            }
            if excluded(&n.exclude_types, &before.kind) && after.kind != before.kind {
                return Err(err(StatusCode::FORBIDDEN, "the issue type is excluded by the target and cannot be changed; nothing was done"));
            }
        }
        Ok(())
    }

    /// What `create` would make, and where (folded, as [`scope_of`]), with the type's name as the
    /// target writes it: refused before anything when its type is not one the target creates.
    fn to_create(call: &Call<'_>, t: &Target) -> Result<(ItemScope, String), WireError> {
        let kind = call.arg_str("type").unwrap_or_default().to_string();
        if !t.create_types.iter().any(|c| c.eq_ignore_ascii_case(&kind)) {
            return Err(err(
                StatusCode::FORBIDDEN,
                if t.create_types.is_empty() {
                    format!("the target {} names no issue types to create (create_types: in its configuration)", call.target()?.name)
                } else {
                    format!(
                        "the target {} creates {}, not {kind:?}",
                        call.target()?.name,
                        t.create_types.join(", ")
                    )
                },
            ));
        }
        let kind = t
            .create_types
            .iter()
            .find(|c| c.eq_ignore_ascii_case(&kind))
            .cloned()
            .unwrap_or(kind);
        Ok((
            ItemScope {
                path: vec![t.project.clone()],
                labels: call.arg_list("label").iter().map(|l| fold(l)).collect(),
                kind: fold(&kind),
                ..ItemScope::default()
            },
            kind,
        ))
    }

    /// The item a write answers with: the key and what was done, nothing of the issue's text.
    fn done(scope: ItemScope, key: &str, what: &str) -> Outcome {
        Outcome {
            message: Some(format!("{key}: {what}")),
            items: vec![ScopedItem {
                scope: Some(scope),
                data: json!({"key": key}),
            }],
            data: None,
        }
    }
}

#[async_trait::async_trait]
impl Builtin for Jira {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn resources(&self) -> &'static [&'static str] {
        &["jira"]
    }

    fn about(&self) -> &'static str {
        "Jira issues in the projects this project names (experimental)"
    }

    fn guide(&self, name: &str) -> String {
        format!(
            "## {name}\n\n\
             Jira issues, in the Jira projects this project's configuration names as targets. Each command acts on one target (`--target <name>`); each needs its own permission on that target.\n\n\
             - `sgw-agent {name} issue show --target <t> --key <KEY-1> [--comments <n>]` shows an issue: fields, description and the last comments, as text (target, read)\n\
             - `sgw-agent {name} issue list --target <t> [<recent>] [--limit <n>] [--next <token>]` lists the target's issues, most recently updated first (target, read)\n\
             - `sgw-agent {name} issue search --target <t> --jql <jql> [<recent>] [--limit <n>] [--next <token>]` searches the target with JQL; the query is run inside the target's project (target, read)\n\
             - `sgw-agent {name} issue comment --target <t> --key <KEY-1> --body <text>` adds a comment (target, comment)\n\
             - `sgw-agent {name} issue transitions --target <t> --key <KEY-1>` lists the transitions the issue can take now that the target allows (target, transition)\n\
             - `sgw-agent {name} issue transition --target <t> --key <KEY-1> --to <name>` moves the issue through its workflow (target, transition)\n\
             - `sgw-agent {name} issue update --target <t> --key <KEY-1> --set <field>=<value>...` changes fields the target allows; `labels=a,b` replaces the labels (target, update)\n\
             - `sgw-agent {name} issue create --target <t> --type <type> --summary <text> [--description <text>] [--label <l>]...` creates an issue of a type the target allows (target, create)\n\n\
             `<recent>`, any of: `--since <when>` (changed at or after it, to the minute: a date, midnight UTC, `2026-12-01`; a date-time with its zone, `2026-12-01T09:00+09:00`; or a span back from now, `12h`, `3d`, `2w`), `--sort updated` (newest change first, then by key; not with an `ORDER BY` in `--jql`), `--assignee <who>`, `--author <who>` (the reporter), `--updated-by <who>` (has a change by them, within `--since` when given; Jira's `updatedBy()`, not only the last change). `<who>` is `me`, `none` (`--assignee` only), or the `assignee_id` / `reporter_id` an item shows. Each item shows `updated`; Jira's listing does not say who made the last change.\n\n\
             `--next` takes the token the previous page printed (`more: --next <token>`); give the same options again with it. An issue that is not in the target is refused or left out, wherever it was before: an issue moved to another project follows its new project. Text is plain; Jira Cloud's rich text is shown as plain text.\n"
        )
    }

    fn commands(&self) -> Vec<CommandSpec> {
        let key = || arg("key", "The issue's key, like OPS-12", ArgKind::String, true);
        let lim = || arg("limit", "How many, 1 to 100 (20)", ArgKind::Int, false);
        let next = || {
            arg(
                "next",
                "The token of the next page, as the previous one printed it",
                ArgKind::String,
                false,
            )
        };
        let listing = |mut a: Vec<ArgSpec>| {
            a.extend(recent_args());
            a.extend([lim(), next()]);
            a
        };
        vec![
            command(
                "issue show",
                "Show an issue: fields, description and comments",
                READ,
                false,
                vec![
                    key(),
                    arg(
                        "comments",
                        "How many of the last comments, 0 to 100 (20)",
                        ArgKind::Int,
                        false,
                    ),
                ],
            ),
            command(
                "issue list",
                "List the target's issues, most recently updated first",
                READ,
                false,
                listing(vec![]),
            ),
            command(
                "issue search",
                "Search the target's issues with JQL",
                READ,
                false,
                listing(vec![arg(
                    "jql",
                    "A JQL condition, with ORDER BY if wanted",
                    ArgKind::String,
                    true,
                )]),
            ),
            command(
                "issue comment",
                "Add a comment to an issue",
                COMMENT,
                true,
                vec![
                    key(),
                    arg("body", "The comment, plain text", ArgKind::String, true),
                ],
            ),
            command(
                "issue transitions",
                "List the transitions an issue can take now",
                TRANSITION,
                true,
                vec![key()],
            ),
            command(
                "issue transition",
                "Move an issue through its workflow",
                TRANSITION,
                true,
                vec![
                    key(),
                    arg("to", "The transition's name (or id)", ArgKind::String, true),
                ],
            ),
            command(
                "issue update",
                "Change fields of an issue",
                UPDATE,
                true,
                vec![
                    key(),
                    arg(
                        "set",
                        "A field and its value, field=value; repeat for more",
                        ArgKind::List,
                        true,
                    ),
                ],
            ),
            command(
                "issue create",
                "Create an issue",
                CREATE,
                true,
                vec![
                    arg("type", "The issue type, like Task", ArgKind::String, true),
                    arg("summary", "Its summary", ArgKind::String, true),
                    arg(
                        "description",
                        "Its description, plain text",
                        ArgKind::String,
                        false,
                    ),
                    arg("label", "A label; repeat for more", ArgKind::List, false),
                ],
            ),
        ]
    }

    fn deployments(&self) -> &'static [&'static str] {
        &[CLOUD, DATACENTER]
    }

    fn credentials(&self, deployment: Option<&str>) -> Vec<&'static str> {
        match deployment {
            Some(DATACENTER) => vec!["token"],
            _ => vec!["api_token", "email"],
        }
    }

    fn scope_rule(
        &self,
        settings: &Map<String, Value>,
        permission: &str,
    ) -> Result<ScopeRule, String> {
        // every setting is checked whichever permission asks: this is the configuration's check
        Ok(Target::read(settings)?.rule(permission))
    }

    async fn locate(&self, call: &Call<'_>) -> Result<Vec<ItemScope>, WireError> {
        let api = Api::new(call)?;
        let t = Self::target(call)?;
        if call.command == "issue create" {
            return Ok(vec![Self::to_create(call, &t)?.0]);
        }
        let key = Self::key(call)?;
        let issue = match api.issue(&key, &[]).await {
            Ok(i) => i,
            // unplaceable, so refused like an issue outside the target: a 404 would tell the two
            // apart
            Err(e) if e.status == StatusCode::NOT_FOUND.as_u16() => {
                return Ok(vec![ItemScope::default()])
            }
            Err(e) => return Err(e),
        };
        let Some(scope) = scope_of(&issue) else {
            return Ok(vec![ItemScope::default()]);
        };
        let mut out = vec![scope.clone()];
        if call.command == "issue update" {
            let fields = Self::updates(&api, &t, &call.arg_list("set"))?;
            let after = Self::after_update(&scope, &fields);
            Self::keeps_exclusions(&t, &scope, &after)?;
            out.push(after);
        }
        Ok(out)
    }

    async fn run(&self, call: &Call<'_>) -> Result<Outcome, WireError> {
        match call.command {
            "issue show" => return self.show(call).await,
            "issue list" => return self.search(call, "").await,
            "issue search" => {
                let q = call.arg_str("jql").unwrap_or_default();
                if q.trim().is_empty() {
                    return Err(err(
                        StatusCode::BAD_REQUEST,
                        "--jql is empty; use issue list",
                    ));
                }
                return self.search(call, q).await;
            }
            _ => {}
        }
        let api = Api::new(call)?;
        let t = Self::target(call)?;
        let permission = call.permission;
        if call.command == "issue create" {
            let (scope, kind) = Self::to_create(call, &t)?;
            if t.rule(CREATE).admits(&scope).is_err() {
                return Err(err(
                    StatusCode::FORBIDDEN,
                    "the issue would not be in the target; nothing was done",
                ));
            }
            let mut fields = json!({
                "project": {"key": t.project},
                "issuetype": {"name": kind},
                "summary": call.arg_str("summary").unwrap_or_default(),
            });
            if let Some(d) = call.arg_str("description") {
                fields["description"] = api.body_text(d);
            }
            let labels = call.arg_list("label");
            if !labels.is_empty() {
                fields["labels"] = json!(labels);
            }
            let v = api
                .ok(
                    Method::POST,
                    "/issue",
                    Some(&json!({"fields": fields})),
                    &format!("a new issue in {}", t.project),
                )
                .await?;
            let key = s(&v, &["key"]).to_string();
            return Ok(Self::done(scope, &key, "created"));
        }
        let key = Self::key(call)?;
        let (issue, scope) = self.writable(&api, &t, permission, &key).await?;
        let id = Self::id_of(&issue, &key);
        let key = match s(&issue, &["key"]) {
            k if valid_issue_key(k) => k.to_string(),
            _ => key,
        };
        match call.command {
            "issue comment" => {
                let body = json!({"body": api.body_text(call.arg_str("body").unwrap_or_default())});
                api.ok(
                    Method::POST,
                    &format!("/issue/{id}/comment"),
                    Some(&body),
                    &key,
                )
                .await?;
                Ok(Self::done(scope, &key, "comment added"))
            }
            "issue transitions" => {
                let list = self.transitions(&api, &t, &id, &key).await?;
                let names: Vec<Value> = list
                    .iter()
                    .map(|(id, name, to)| json!({"id": id, "name": name, "to": to}))
                    .collect();
                Ok(Outcome {
                    items: vec![ScopedItem {
                        scope: Some(scope),
                        data: json!({"key": key, "transitions": names}),
                    }],
                    ..Outcome::default()
                })
            }
            "issue transition" => {
                let to = call.arg_str("to").unwrap_or_default();
                let list = self.transitions(&api, &t, &id, &key).await?;
                let Some((tid, name, _)) = list
                    .iter()
                    .find(|(tid, name, _)| name.eq_ignore_ascii_case(to) || tid == to)
                else {
                    return Err(err(
                        StatusCode::FORBIDDEN,
                        format!(
                            "{key} cannot take the transition {to:?} now, or the target does not allow it; it can take: {}",
                            list.iter().map(|(_, n, _)| n.as_str()).collect::<Vec<_>>().join(", ")
                        ),
                    ));
                };
                let body = json!({"transition": {"id": tid}});
                api.ok(
                    Method::POST,
                    &format!("/issue/{id}/transitions"),
                    Some(&body),
                    &key,
                )
                .await?;
                Ok(Self::done(scope, &key, &format!("transition {name} done")))
            }
            "issue update" => {
                let fields = Self::updates(&api, &t, &call.arg_list("set"))?;
                let after = Self::after_update(&scope, &fields);
                Self::keeps_exclusions(&t, &scope, &after)?;
                if t.rule(UPDATE).admits(&after).is_err() {
                    return Err(err(
                        StatusCode::FORBIDDEN,
                        format!("the update would take {key} out of the target; nothing was done"),
                    ));
                }
                let names: Vec<String> = fields.keys().cloned().collect();
                api.ok(
                    Method::PUT,
                    &format!("/issue/{id}"),
                    Some(&json!({"fields": fields})),
                    &key,
                )
                .await?;
                Ok(Self::done(
                    after,
                    &key,
                    &format!("updated {}", names.join(", ")),
                ))
            }
            other => Err(err(StatusCode::NOT_FOUND, format!("no command {other}"))),
        }
    }

    async fn verify(&self, call: &Call<'_>) -> Result<String, WireError> {
        let api = Api::new(call)?;
        let v = api
            .ok(Method::GET, "/myself", None, "the sidecar's account")
            .await?;
        let who = [
            s(&v, &["emailAddress"]),
            s(&v, &["name"]),
            s(&v, &["displayName"]),
            s(&v, &["accountId"]),
        ]
        .into_iter()
        .find(|w| !w.is_empty())
        .unwrap_or("an account")
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect::<String>();
        Ok(format!(
            "{} ({}): signed in as {who}",
            call.service.site(),
            call.service.deployment.as_deref().unwrap_or_default()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn a_target_s_settings_are_read_strictly() {
        let ok = settings(
            json!({"project": "OPS", "read_exclude_labels": ["secret"], "fields": ["summary"]}),
        );
        let r = Jira.scope_rule(&ok, READ).unwrap();
        assert_eq!(r.root, "OPS");
        assert_eq!(r.labels_exclude, ["secret"]);
        assert!(Jira
            .scope_rule(&ok, COMMENT)
            .unwrap()
            .labels_exclude
            .is_empty());
        for (bad, says) in [
            (
                json!({"read_exclude_label": ["x"], "project": "OPS"}),
                "not a setting",
            ),
            (json!({}), "project is required"),
            (json!({"project": "OPS AND x"}), "not a Jira project key"),
            (
                json!({"project": "OPS", "fields": ["IssueType"]}),
                "cannot be updated",
            ),
        ] {
            let e = Jira.scope_rule(&settings(bad), READ).unwrap_err();
            assert!(e.contains(says), "{says}: {e}");
        }
    }

    #[test]
    fn only_a_key_or_an_id_goes_into_a_path() {
        for ok in ["OPS-1", "ops_2-34", "10001"] {
            assert!(valid_issue_key(ok), "{ok}");
        }
        for bad in [
            "",
            "OPS",
            "OPS-",
            "OPS-1/comment",
            "../x-1",
            "OPS-1?x=1",
            "OPS-1#",
            "-1",
            "1OPS-1",
            "OPS-1 ",
        ] {
            assert!(!valid_issue_key(bad), "{bad}");
        }
    }

    #[test]
    fn credentials_follow_the_deployment() {
        assert_eq!(Jira.credentials(Some("cloud")), ["api_token", "email"]);
        assert_eq!(Jira.credentials(Some("datacenter")), ["token"]);
    }

    /// A name written in another case than Jira's still excludes, and still narrows: a mismatch
    /// can only refuse more.
    #[test]
    fn names_are_compared_without_case() {
        let t = Target::read(&settings(json!({
            "project": "OPS",
            "read_exclude_labels": ["SECRET"],
            "read_types": ["task"],
            "write_exclude_types": ["BUG"],
        })))
        .unwrap();
        let issue = |labels: &[&str], kind: &str| {
            scope_of(&json!({"fields": {"project": {"key": "OPS"}, "labels": labels, "issuetype": {"name": kind}}})).unwrap()
        };
        assert!(t.rule(READ).admits(&issue(&["Secret"], "Task")).is_err());
        assert!(t.rule(READ).admits(&issue(&["secret"], "Task")).is_err());
        assert!(t.rule(READ).admits(&issue(&["public"], "TASK")).is_ok());
        assert!(t.rule(READ).admits(&issue(&[], "Story")).is_err());
        assert!(t.rule(COMMENT).admits(&issue(&[], "Bug")).is_err());
        assert!(t.rule(COMMENT).admits(&issue(&[], "bug")).is_err());
        assert!(t.rule(COMMENT).admits(&issue(&[], "Task")).is_ok());
    }

    #[test]
    fn an_update_keeps_the_exclusions() {
        // scopes are folded, as scope_of makes them; the configuration's case does not matter
        let t = Target::read(&settings(json!({"project": "OPS", "read_exclude_labels": ["Secret"], "write_exclude_types": ["Epic"]}))).unwrap();
        let before = ItemScope {
            path: vec!["OPS".into()],
            labels: vec!["secret".into(), "a".into()],
            kind: "task".into(),
            ..ItemScope::default()
        };
        let strip = ItemScope {
            labels: vec!["a".into()],
            ..before.clone()
        };
        assert!(Jira::keeps_exclusions(&t, &before, &strip).is_err());
        assert!(Jira::keeps_exclusions(&t, &before, &before).is_ok());
        let epic = ItemScope {
            kind: "epic".into(),
            ..before.clone()
        };
        assert!(Jira::keeps_exclusions(&t, &epic, &before).is_err());
        // reading narrowed to a label: adding it would expose an issue the agent cannot read
        let only = Target::read(&settings(
            json!({"project": "OPS", "read_labels": ["public"]}),
        ))
        .unwrap();
        let hidden = ItemScope {
            labels: vec![],
            ..before.clone()
        };
        let shown = ItemScope {
            labels: vec!["public".into()],
            ..before.clone()
        };
        assert!(Jira::keeps_exclusions(&only, &hidden, &shown).is_err());
        assert!(Jira::keeps_exclusions(&only, &shown, &hidden).is_ok());
        assert!(Jira::keeps_exclusions(&only, &hidden, &hidden).is_ok());
    }
}
