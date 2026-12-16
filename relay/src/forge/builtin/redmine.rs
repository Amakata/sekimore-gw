//! `builtin: redmine` (#595): Redmine issues and wiki pages, per Redmine project.
//!
//! A target is one Redmine project, by its identifier: `project: ops`. It covers that project
//! only; `subprojects: true` widens it to every project under it, and `exclude: [x]` takes a
//! subproject (and what is under it) back out. Where an item is — its project and the projects
//! above it — is read from Redmine at the time of the call, so a project moved under another
//! follows its new parent.
//!
//! The permissions a target grants, none implying another: `read` (issues, wiki pages),
//! `comment` (add a note), `status` (change an issue's status, within the transitions the target
//! lists), `update` (the fields the target names), `create` (new issues), `time_read` and
//! `time_log` (spent time, #903: [`time`]).
//!
//! Every command locates first: the project it lists or creates in, the issue it shows or
//! writes. A write reads the issue's place again, and holds it to the target itself, just before
//! it writes. Listings ask Redmine without subprojects unless the target takes them; the gateway
//! drops what comes back outside anyway.
//!
//! The API key travels in `X-Redmine-API-Key`, only on the calls of the request it came with.

use std::collections::HashMap;

use hyper::{Method, StatusCode};
use serde_json::{json, Map, Value};

use super::since::{self, Who};
use super::{Builtin, Call, Outcome};
use crate::forge::command::{ArgKind, ArgSpec, CommandSpec};
use crate::forge::sidecar::WireError;
use crate::forge::target::{
    flag, known_keys, required_string, string_list, ItemScope, ScopeRule, ScopedItem, WireTarget,
};

/// `relay.sidecars.<name>.builtin`
pub const KIND: &str = "redmine";

/// The permission issues and wiki pages are read by
const READ: &str = "read";

/// The credential's name under `relay.sidecars.<name>.credentials`
const API_KEY: &str = "api_key";
const KEY_HEADER: &str = "X-Redmine-API-Key";

/// The settings of a target
const SETTINGS: &[&str] = &["project", "subprojects", "exclude", "transitions", "fields"];

/// The issue fields `issue update` may set when the target's `fields` names them. Never the
/// project (that would move the issue out of the target), the status (`status`), notes
/// (`comment`), or the parent (another project's issue). Custom fields are `cf_<id>`.
const FIELDS: &[&str] = &[
    "subject",
    "description",
    "tracker_id",
    "priority_id",
    "assigned_to_id",
    "category_id",
    "fixed_version_id",
    "start_date",
    "due_date",
    "done_ratio",
    "estimated_hours",
    "is_private",
];

/// The most items one page asks for (Redmine's own cap)
const PAGE_MAX: i64 = 100;
/// How far up the project tree a path is read before it is taken as broken
const DEPTH_MAX: usize = 32;

pub struct Redmine;

/// #903: time entries and the spent-time summary
mod time;

fn fail(status: StatusCode, message: impl Into<String>) -> WireError {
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
        aliases: Vec::new(),
    }
}

fn command(name: &str, about: &str, permission: &str, args: Vec<ArgSpec>) -> CommandSpec {
    CommandSpec {
        name: name.into(),
        about: about.into(),
        permission: permission.into(),
        args,
        target: true,
        locate: true,
        file: false,
    }
}

/// A Redmine project identifier: lower-case letters, digits, `-` and `_`, not digits only
/// (Redmine refuses an identifier of digits only, which is what tells it from an id).
fn valid_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && !s.bytes().all(|b| b.is_ascii_digit())
}

/// What `--project` may be: an identifier, or a numeric id.
fn valid_project_ref(s: &str) -> bool {
    valid_identifier(s) || (!s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit()))
}

/// A field `issue update` knows: one of [`FIELDS`], or `cf_<id>`.
fn known_field(f: &str) -> bool {
    FIELDS.contains(&f) || custom_field_id(f).is_some()
}

fn custom_field_id(f: &str) -> Option<u64> {
    f.strip_prefix("cf_")
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.parse().ok())
}

/// A path segment: everything but the unreserved characters percent-encoded.
fn segment(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A wiki page title Redmine can have: none of `, . / ? ; | :` (Redmine's own rule), no
/// control character.
fn valid_title(s: &str) -> bool {
    !s.trim().is_empty()
        && s.len() <= 255
        && !s
            .chars()
            .any(|c| c.is_control() || matches!(c, ',' | '.' | '/' | '?' | ';' | '|' | ':' | '\\'))
}

/// A target's transitions: each from-status (`*` for any) with the statuses it may go to, all
/// lower-case.
type Transitions = Vec<(String, Vec<String>)>;

/// `transitions` of a target: `{from status: [to status, …]}`, `*` for any from. Names compare
/// without case; a status may be written by its id (#716).
fn transitions(settings: &Map<String, Value>) -> Result<Option<Transitions>, String> {
    let Some(v) = settings.get("transitions") else {
        return Ok(None);
    };
    let Value::Object(m) = v else {
        return Err(
            "transitions: a map from a status to the statuses it may go to ({New: [In Progress]})"
                .into(),
        );
    };
    let mut out = Vec::new();
    for from in m.keys() {
        let to = string_list(m, from)
            .map_err(|_| format!("transitions.{from}: a list of the statuses {from} may go to"))?;
        out.push((
            from.trim().to_lowercase(),
            to.iter().map(|s| s.trim().to_lowercase()).collect(),
        ));
    }
    Ok(Some(out))
}

/// The target's `fields`, each one `issue update` knows.
fn fields(settings: &Map<String, Value>) -> Result<Vec<String>, String> {
    let fs = string_list(settings, "fields")?;
    if let Some(f) = fs.iter().find(|f| !known_field(f)) {
        return Err(format!(
            "fields: {f:?} is not a field issue update can set; the fields are {}, and cf_<id> for a custom field",
            FIELDS.join(", ")
        ));
    }
    Ok(fs)
}

/// One project, as the call read it.
#[derive(Clone)]
struct Project {
    id: u64,
    identifier: String,
    parent: Option<u64>,
}

/// The calls of one command: the key, and the projects read so far. Nothing outlives the call,
/// so a project moved since the last call is read where it is now.
struct Redmine_<'a> {
    call: &'a Call<'a>,
    key: &'a str,
    projects: HashMap<u64, Option<Project>>,
}

fn int(v: &Value) -> Option<u64> {
    v.as_u64()
}

fn project_of(v: &Value) -> Option<Project> {
    Some(Project {
        id: int(&v["id"])?,
        identifier: v["identifier"].as_str()?.to_string(),
        parent: v.get("parent").and_then(|p| int(&p["id"])),
    })
}

impl<'a> Redmine_<'a> {
    fn new(call: &'a Call<'a>) -> Result<Self, WireError> {
        Ok(Redmine_ {
            call,
            key: call.credential(API_KEY)?,
            projects: HashMap::new(),
        })
    }

    /// The host and its context path (#666), for what is said about the service
    fn host(&self) -> String {
        match self.call.service.host {
            Some(_) => self.call.service.site(),
            None => "Redmine".into(),
        }
    }

    /// One call; its status said as the agent can act on it. `what` names the thing asked for.
    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        what: &str,
    ) -> Result<(u16, Value), WireError> {
        let (status, v) = self
            .call
            .upstream
            .send(method, path, &[(KEY_HEADER, self.key)], body)
            .await?;
        match status {
            200..=299 => Ok((status, v)),
            s => Err(self.refusal(s, &v, what)),
        }
    }

    /// A status of 400 and above, said as the agent can act on it.
    fn refusal(&self, status: u16, v: &Value, what: &str) -> WireError {
        match status {
            401 => fail(
                StatusCode::BAD_GATEWAY,
                format!(
                    "{} refused the API key (401); ask a human to check it (sgw check) and set it again with sgw var set",
                    self.host()
                ),
            ),
            403 => fail(
                StatusCode::FORBIDDEN,
                format!("the Redmine account may not do this on {what} (403)"),
            ),
            404 => fail(
                StatusCode::NOT_FOUND,
                format!("{what} is not on Redmine, or the Redmine account cannot see it (404)"),
            ),
            422 => fail(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("Redmine did not take it: {}", errors_of(v)),
            ),
            // a wiki page renamed, or a page sent on to another project's wiki (#675)
            s @ 300..=399 => fail(
                StatusCode::BAD_GATEWAY,
                format!(
                    "{what} has moved: {} answered {s}, a redirect, which is not followed; it may now be outside the target. Look for it by its new name with wiki list",
                    self.host()
                ),
            ),
            s => fail(
                StatusCode::BAD_GATEWAY,
                format!("{} answered {s} for {what}", self.host()),
            ),
        }
    }

    async fn get(&self, path: &str, what: &str) -> Result<Value, WireError> {
        Ok(self.send(Method::GET, path, None, what).await?.1)
    }

    /// #676: the id of `wanted` in one of Redmine's lists (`GET path` → `[{id, name}]` at the
    /// JSON pointer `key`):
    /// by name as Redmine has it, the same case first, then any case if that is only one; else
    /// by an id the list has. Nothing outside the list is taken, so an id of another project's
    /// version or category is not.
    async fn pick_id(
        &mut self,
        path: &str,
        key: &str,
        flag: &str,
        what: &str,
        wanted: &str,
    ) -> Result<u64, WireError> {
        let v = self.get(path, what).await?;
        let xs = v
            .pointer(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        pick_in(&xs, flag, what, wanted)
    }

    /// #716: what `GET path` lists at the JSON pointer `key`; for the project's versions, only
    /// those the target lets the agent see ([`Redmine_::usable_versions`]).
    async fn list_of(
        &mut self,
        path: &str,
        key: &str,
        what: &str,
        versions_of: Option<u64>,
    ) -> Result<Vec<Value>, WireError> {
        let v = self.get(path, what).await?;
        let xs = v
            .pointer(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        match versions_of {
            Some(p) => self.usable_versions(p, xs).await,
            None => Ok(xs),
        }
    }

    /// #716: of the versions Redmine lists for `project`, those the target lets the agent see:
    /// the project's own; one shared from a project in the target; one shared system-wide from
    /// outside the target's tree. Not one owned by an excluded subproject, nor one shared from
    /// outside the tree to a part of it (its project, `hierarchy`, `tree`), whose project the
    /// target does not take.
    async fn usable_versions(
        &mut self,
        project: u64,
        xs: Vec<Value>,
    ) -> Result<Vec<Value>, WireError> {
        let root = required_string(&self.call.target()?.settings, "project").unwrap_or_default();
        let mut out = Vec::new();
        for x in xs {
            let keep = match int(&x["project"]["id"]) {
                None => true,
                Some(p) if p == project => true,
                Some(p) => {
                    let path = self.path(p).await?;
                    if path.contains(&root) {
                        let scope = ItemScope {
                            path,
                            ..ItemScope::default()
                        };
                        self.admit(&scope, "").is_ok()
                    } else {
                        x["sharing"] == "system"
                    }
                }
            };
            if keep {
                out.push(x);
            }
        }
        Ok(out)
    }
}

/// #676: the id of `wanted` among `xs` (`[{id, name}]`): by name as Redmine has it, the same
/// case first, then any case if that is only one; else by an id the list has.
fn pick_in(xs: &[Value], flag: &str, what: &str, wanted: &str) -> Result<u64, WireError> {
    let list: Vec<(u64, String)> = xs
        .iter()
        .filter_map(|x| Some((int(&x["id"])?, x["name"].as_str()?.to_string())))
        .collect();
    if let Some((id, _)) = list.iter().find(|(_, n)| n == wanted) {
        return Ok(*id);
    }
    let folded: Vec<&(u64, String)> = list
        .iter()
        .filter(|(_, n)| n.to_lowercase() == wanted.to_lowercase())
        .collect();
    match folded.as_slice() {
            [(id, _)] => return Ok(*id),
            [] => {}
            _ => {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "--{flag} {wanted:?} names more than one of {what} in another case; give it as Redmine writes it"
                    ),
                ))
            }
        }
    if let Some((id, _)) = list.iter().find(|(id, _)| id.to_string() == wanted) {
        return Ok(*id);
    }
    Err(fail(
        StatusCode::BAD_REQUEST,
        format!(
            "--{flag} {wanted:?}: not one of {what}; Redmine has: {}",
            if list.is_empty() {
                "none".to_string()
            } else {
                list.iter()
                    .map(|(_, n)| n.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        ),
    ))
}

impl<'a> Redmine_<'a> {
    /// A project by id, read once per call. `None`: Redmine does not show it to the account.
    async fn project(&mut self, id: u64) -> Result<Option<Project>, WireError> {
        if let Some(p) = self.projects.get(&id) {
            return Ok(p.clone());
        }
        let (status, v) = self
            .call
            .upstream
            .send(
                Method::GET,
                &format!("/projects/{id}.json"),
                &[(KEY_HEADER, self.key)],
                None,
            )
            .await?;
        let p = match status {
            200..=299 => project_of(&v["project"]).filter(|p| p.id == id),
            // a project the account cannot see: its items cannot be placed
            403 | 404 => None,
            // the key, the host: a fault of the call, not a place
            s => return Err(self.refusal(s, &v, "a project")),
        };
        self.projects.insert(id, p.clone());
        Ok(p)
    }

    /// A project as the agent or the configuration names it (an identifier or an id).
    async fn project_by_ref(&mut self, r: &str) -> Result<Project, WireError> {
        if !valid_project_ref(r) {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                format!("{r:?} is not a Redmine project identifier"),
            ));
        }
        let v = self
            .get(
                &format!("/projects/{}.json", segment(r)),
                &format!("project {r}"),
            )
            .await?;
        let p = project_of(&v["project"]).ok_or_else(|| {
            fail(
                StatusCode::BAD_GATEWAY,
                format!(
                    "{} answered project {r} without its id and identifier",
                    self.host()
                ),
            )
        })?;
        self.projects.insert(p.id, Some(p.clone()));
        Ok(p)
    }

    /// Where a project is: its identifier and those above it, top first. Empty when a project on
    /// the way up cannot be read: such an item is placed nowhere, so it is left out.
    async fn path(&mut self, id: u64) -> Result<Vec<String>, WireError> {
        let mut out: Vec<String> = Vec::new();
        let mut seen: Vec<u64> = Vec::new();
        let mut at = Some(id);
        while let Some(i) = at {
            if seen.contains(&i) || seen.len() >= DEPTH_MAX {
                return Ok(Vec::new());
            }
            seen.push(i);
            let Some(p) = self.project(i).await? else {
                return Ok(Vec::new());
            };
            out.push(p.identifier);
            at = p.parent;
        }
        out.reverse();
        Ok(out)
    }

    async fn scope_of_project(&mut self, id: u64) -> Result<ItemScope, WireError> {
        Ok(ItemScope {
            path: self.path(id).await?,
            ..ItemScope::default()
        })
    }

    /// Where an issue is, from its `project`.
    async fn scope_of_issue(&mut self, issue: &Value) -> Result<ItemScope, WireError> {
        match int(&issue["project"]["id"]) {
            Some(p) => self.scope_of_project(p).await,
            None => Ok(ItemScope::default()),
        }
    }

    /// The project a command lists or creates in: `--project`, or the target's own.
    async fn named_project(&mut self) -> Result<Project, WireError> {
        let r = match self.call.arg_str("project") {
            Some(p) => p.to_string(),
            None => required_string(&self.call.target()?.settings, "project")
                .map_err(|e| fail(StatusCode::BAD_REQUEST, e))?,
        };
        self.project_by_ref(&r).await
    }

    async fn issue(&self, id: u64, include: &str) -> Result<Value, WireError> {
        let q = if include.is_empty() {
            String::new()
        } else {
            format!("?include={include}")
        };
        let v = self
            .get(&format!("/issues/{id}.json{q}"), &format!("issue #{id}"))
            .await?;
        match v.get("issue") {
            Some(i) if int(&i["id"]) == Some(id) => Ok(i.clone()),
            _ => Err(fail(
                StatusCode::BAD_GATEWAY,
                format!("{} answered issue #{id} with something else", self.host()),
            )),
        }
    }

    /// The issue a write acts on, read again now and held to the target by this sidecar too:
    /// it may have moved since the gateway located it.
    async fn admitted_issue(
        &mut self,
        id: u64,
        include: &str,
    ) -> Result<(Value, ItemScope), WireError> {
        let issue = self.issue(id, include).await?;
        let scope = self.scope_of_issue(&issue).await?;
        self.admit(&scope, &format!("issue #{id}"))?;
        Ok((issue, scope))
    }

    fn admit(&self, scope: &ItemScope, what: &str) -> Result<(), WireError> {
        let t = self.call.target()?;
        let rule = Redmine
            .scope_rule(&t.settings, self.call.permission)
            .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        rule.admits(scope).map_err(|_| {
            fail(
                StatusCode::FORBIDDEN,
                format!("{what} is not in the target {}; nothing was done", t.name),
            )
        })
    }
}

fn errors_of(v: &Value) -> String {
    let said: Vec<&str> = v["errors"]
        .as_array()
        .map(|xs| xs.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if said.is_empty() {
        "no reason given".into()
    } else {
        said.join("; ")
    }
}

fn item(scope: ItemScope, data: Value) -> ScopedItem {
    ScopedItem {
        scope: Some(scope),
        data,
    }
}

fn arg_int(call: &Call<'_>, name: &str) -> Option<i64> {
    call.args.get(name).and_then(Value::as_i64)
}

fn id_arg(call: &Call<'_>) -> Result<u64, WireError> {
    arg_int(call, "id")
        .filter(|i| *i > 0)
        .map(|i| i as u64)
        .ok_or_else(|| fail(StatusCode::BAD_REQUEST, "--id: an issue number, 1 or more"))
}

/// `--limit` and `--offset` of a listing.
fn page(call: &Call<'_>) -> Result<(i64, i64), WireError> {
    let limit = arg_int(call, "limit").unwrap_or(25);
    let offset = arg_int(call, "offset").unwrap_or(0);
    if !(1..=PAGE_MAX).contains(&limit) || offset < 0 {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            format!("--limit is 1 to {PAGE_MAX}, --offset 0 or more"),
        ));
    }
    Ok((limit, offset))
}

/// `--status` of a listing: `open` (the default), `closed`, `all`, or a status id.
/// #676: `--status` a keyword wins over a status of the same name; a name (or an id) is looked
/// up in Redmine's statuses.
fn status_filter(call: &Call<'_>) -> Result<Pick, WireError> {
    match call.arg_str("status").unwrap_or("open").trim() {
        "open" => Ok(Pick::Value("open".into())),
        "closed" => Ok(Pick::Value("closed".into())),
        "all" => Ok(Pick::Value("*".into())),
        s => name_arg("status", s).map(Pick::Name),
    }
}

/// A filter's value: one Redmine takes as it is, or a name (or id) to look up first.
#[derive(Debug, Clone, PartialEq)]
enum Pick {
    Value(String),
    Name(String),
}

/// A name a filter looks up (#676): not empty, at most 255 characters, no control character.
/// It is compared with Redmine's list, never sent.
fn name_arg(flag: &str, s: &str) -> Result<String, WireError> {
    let t = s.trim();
    if t.is_empty() || t.chars().count() > 255 || t.chars().any(char::is_control) {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            format!("--{flag} {s:?}: a name (or an id) as Redmine shows it"),
        ));
    }
    Ok(t.to_string())
}

/// #716: the kinds of value `meta` lists, and where Redmine has each. `meta` lists the trackers
/// the project enables, though `--type` looks in the site's; versions (with those shared with
/// the project that the target lets it see) and categories are the project's, for both.
#[derive(Debug, Clone, Copy, PartialEq)]
enum MetaKind {
    Tracker,
    Status,
    Priority,
    Version,
    Category,
    /// #903: the time entry activities, the site's
    Activity,
}

impl MetaKind {
    const ALL: [MetaKind; 6] = [
        MetaKind::Tracker,
        MetaKind::Status,
        MetaKind::Priority,
        MetaKind::Version,
        MetaKind::Category,
        MetaKind::Activity,
    ];

    fn word(self) -> &'static str {
        match self {
            MetaKind::Tracker => "tracker",
            MetaKind::Status => "status",
            MetaKind::Priority => "priority",
            MetaKind::Version => "version",
            MetaKind::Category => "category",
            MetaKind::Activity => "activity",
        }
    }

    /// The path to `GET`, the JSON pointer of the list in the answer, and what it is called.
    fn source(self, project: u64) -> (String, &'static str, String) {
        let (path, key, what) = match self {
            MetaKind::Tracker => (
                format!("/projects/{project}.json?include=trackers"),
                "/project/trackers",
                "the project's trackers",
            ),
            MetaKind::Status => (
                "/issue_statuses.json".to_string(),
                "/issue_statuses",
                "the statuses",
            ),
            MetaKind::Priority => (
                "/enumerations/issue_priorities.json".to_string(),
                "/issue_priorities",
                "the priorities",
            ),
            MetaKind::Version => (
                format!("/projects/{project}/versions.json"),
                "/versions",
                "the project's versions",
            ),
            MetaKind::Category => (
                format!("/projects/{project}/issue_categories.json"),
                "/issue_categories",
                "the project's issue categories",
            ),
            MetaKind::Activity => (
                "/enumerations/time_entry_activities.json".to_string(),
                "/time_entry_activities",
                "the time entry activities",
            ),
        };
        (path, key, what.to_string())
    }
}

/// `--kind` of `meta`: the kinds it lists, all when not given. Read before Redmine is asked.
fn meta_kinds(call: &Call<'_>) -> Result<Vec<MetaKind>, WireError> {
    match call.arg_str("kind").map(str::trim) {
        None => Ok(MetaKind::ALL.to_vec()),
        Some(k) => MetaKind::ALL
            .into_iter()
            .find(|m| m.word() == k)
            .map(|m| vec![m])
            .ok_or_else(|| {
                fail(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "--kind {k:?}: one of {}",
                        MetaKind::ALL.map(MetaKind::word).join(", ")
                    ),
                )
            }),
    }
}

/// The ticket filters of a listing (#676), read without asking Redmine anything.
#[derive(Debug, Default)]
struct Filters {
    tracker: Option<String>,
    priority: Option<String>,
    version: Option<String>,
    category: Option<String>,
    parent: Option<u64>,
    due: Option<since::Due>,
    created: Option<i64>,
}

/// The zone a listing's dates are read in (#676): `--tz`, else the sidecar's `timezone`, else UTC.
fn zone(call: &Call<'_>) -> Result<since::Zone, WireError> {
    since::Zone::of(call.arg_str("tz"), call.service.timezone.as_deref())
        .map_err(|e| fail(StatusCode::BAD_REQUEST, e))
}

/// Whether a listing reads a date in its zone: what its message then names the zone for.
fn reads_a_date(call: &Call<'_>) -> bool {
    ["since", "created-since", "due"]
        .iter()
        .any(|f| call.arg_str(f).is_some())
}

/// A listing's message: the zone its dates were read in, when not UTC; the notes (#905); then
/// where to go on, last, as `more: --offset <n>`.
fn listing_message(
    call: &Call<'_>,
    notes: &[String],
    next: Option<i64>,
) -> Result<Option<String>, WireError> {
    let mut lines: Vec<String> = Vec::new();
    let z = zone(call)?;
    if !z.is_utc() && reads_a_date(call) {
        lines.push(format!("dates read in {}", z.name()));
    }
    lines.extend(notes.iter().cloned());
    if let Some(n) = next {
        lines.push(format!("more: --offset {n}"));
    }
    Ok((!lines.is_empty()).then(|| lines.join("\n")))
}

fn filters(call: &Call<'_>) -> Result<Filters, WireError> {
    let bad = |e: String| fail(StatusCode::BAD_REQUEST, e);
    let zone = zone(call)?;
    let name = |flag: &str| call.arg_str(flag).map(|s| name_arg(flag, s)).transpose();
    let parent = match call.arg_str("parent") {
        None => None,
        Some(p) => {
            let p = p.trim().trim_start_matches('#');
            Some(
                p.parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0 && p.bytes().all(|b| b.is_ascii_digit()))
                    .ok_or_else(|| bad(format!("--parent {p:?}: an issue number")))?,
            )
        }
    };
    Ok(Filters {
        tracker: name("type")?,
        priority: name("priority")?,
        version: name("version")?,
        category: name("label")?,
        parent,
        due: call
            .arg_str("due")
            .map(since::due)
            .transpose()
            .map_err(bad)?,
        created: call
            .arg_str("created-since")
            .map(|w| {
                since::parse_in(w, since::now(), &zone)
                    .map_err(|e| e.replacen("--since", "--created-since", 1))
            })
            .transpose()
            .map_err(bad)?,
    })
}

/// One issue of a listing (#676): short, the same keys as Jira's where they mean the same, and
/// a line to read. The whole issue is `issue show`'s.
fn listed(issue: &Value) -> Value {
    let s = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let who = |v: &Value| (s(&v["name"]), int(&v["id"]));
    let (assignee, assignee_id) = who(&issue["assigned_to"]);
    let (author, author_id) = who(&issue["author"]);
    let (status, priority, due, updated) = (
        s(&issue["status"]["name"]),
        s(&issue["priority"]["name"]),
        s(&issue["due_date"]),
        s(&issue["updated_on"]),
    );
    let mut line = format!("#{} {status} | {priority}", issue["id"]);
    line.push_str(&match assignee_id {
        Some(i) => format!(" | {assignee} ({i})"),
        None => " | unassigned".into(),
    });
    if !due.is_empty() {
        line.push_str(&format!(" | due {due}"));
    }
    line.push_str(&format!(
        " | updated {updated} | [{}] {}",
        s(&issue["tracker"]["name"]),
        s(&issue["subject"])
    ));
    // one line, whatever a subject or a name holds
    let line = line.replace(|c: char| c.is_control(), " ");
    json!({
        "id": issue["id"],
        "subject": issue["subject"],
        "type": issue["tracker"]["name"],
        "status": status,
        "priority": priority,
        "assignee": assignee,
        "assignee_id": assignee_id,
        "author": author,
        "author_id": author_id,
        "due": due,
        "updated": updated,
        "line": line,
    })
}

/// `--query` of `issue search`, trimmed. Not empty, and without `|`: Redmine splits a filter's
/// value at `|` into values of their own (#675).
fn query_arg(call: &Call<'_>) -> Result<String, WireError> {
    let text = call.arg_str("query").unwrap_or_default().trim().to_string();
    if text.is_empty() {
        return Err(fail(StatusCode::BAD_REQUEST, "--query is empty"));
    }
    if text.contains('|') {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "--query cannot hold |: Redmine reads it as between two texts; search for each part on its own",
        ));
    }
    Ok(text)
}

/// A listing's order without `--sort` (#675): the newest issue first. An id does not change while
/// the agent pages, so an issue does not move between pages as it would by its last change.
const SORT_DEFAULT: &str = "id:desc";

/// The `--offset` of the next page, when Redmine has more: judged from what Redmine answered,
/// before the gateway drops the issues outside the target, so a page whose issues were all left
/// out (an excluded subproject's) is not taken for the end. Past what this page answered, not
/// past `limit`: a Redmine that caps a page lower skips nothing. Without `total_count`, a full
/// page is taken to have more.
fn next_offset(offset: i64, limit: i64, got: i64, total: Option<i64>) -> Option<i64> {
    let more = match total {
        Some(total) => got > 0 && offset + got < total,
        None => got >= limit,
    };
    more.then_some(offset + got)
}

/// `--sort updated`: newest change first, then the highest id, so that issues changed in the same
/// second keep one order from page to page.
const SORT_UPDATED: &str = "updated_on:desc,id:desc";

/// `--since`, `--sort`, `--assignee`, `--author` of a listing: Redmine's own filters, each value
/// checked to a form Redmine reads as a value and not as an operator (`!*`, `|`, `>=`).
struct Recent {
    /// `--since`, as an instant: sent as `updated_on` ([`dated`])
    since: Option<i64>,
    filters: Vec<(&'static str, String)>,
    sort: bool,
}

/// An issue as the agent gets it (#675), without what names other issues and projects, which may
/// be outside the target: its `parent`, and the journal entries that record a move between
/// projects, a parent or a relation. Only the issue's own place is checked by the gateway.
fn scrub(mut issue: Value) -> Value {
    if let Some(o) = issue.as_object_mut() {
        o.remove("parent");
    }
    if let Some(js) = issue["journals"].as_array_mut() {
        for j in js {
            if let Some(ds) = j["details"].as_array_mut() {
                ds.retain(|d| {
                    let attr = |n: &str| d["property"] == "attr" && d["name"] == n;
                    !(attr("project_id") || attr("parent_id") || d["property"] == "relation")
                });
            }
        }
    }
    issue
}

/// A Redmine user id: digits, not zero.
fn valid_user_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 10
        && s.bytes().all(|b| b.is_ascii_digit())
        && s.bytes().any(|b| b != b'0')
}

fn recent(call: &Call<'_>, mine: bool) -> Result<Recent, WireError> {
    let bad = |e: String| fail(StatusCode::BAD_REQUEST, e);
    let mut filters = Vec::new();
    let since = call
        .arg_str("since")
        .map(|w| since::parse_in(w, since::now(), &zone(call)?).map_err(bad))
        .transpose()?;
    let sort = match call.arg_str("sort") {
        None => false,
        Some("updated") => true,
        Some(o) => return Err(bad(format!("--sort {o:?}: the order taken is updated"))),
    };
    if call.arg_str("updated-by").is_some() {
        return Err(bad(
            "--updated-by is not supported for Redmine: its API has no filter on who changed an issue that every Redmine takes; use --since and read the issue's notes (issue show)".into(),
        ));
    }
    for (flag, field, none) in [
        ("assignee", "assigned_to_id", true),
        ("author", "author_id", false),
    ] {
        let Some(s) = call.arg_str(flag) else {
            continue;
        };
        if flag == "assignee" && mine {
            return Err(bad(
                "--mine and --assignee both name the assignee; give one".into(),
            ));
        }
        let v = match since::who(flag, s, none).map_err(bad)? {
            Who::Me => "me".to_string(),
            Who::Nobody => "!*".to_string(),
            Who::Id(id) if valid_user_id(&id) => id,
            Who::Id(id) => {
                return Err(bad(format!(
                "--{flag} {id:?}: me{}, or a Redmine user id (digits), as an item's {} shows it",
                if none { ", none" } else { "" },
                if none { "assigned_to.id" } else { "author.id" }
            )))
            }
        };
        filters.push((field, v));
    }
    Ok(Recent {
        since,
        filters,
        sort,
    })
}

/// A value read back from an issue, as `--set` writes it, for a field of [`FIELDS`] or a
/// custom field.
fn current(issue: &Value, field: &str) -> Value {
    if let Some(cf) = custom_field_id(field) {
        issue["custom_fields"]
            .as_array()
            .and_then(|xs| xs.iter().find(|x| int(&x["id"]) == Some(cf)))
            .map(|x| x["value"].clone())
            .unwrap_or(Value::Null)
    } else if let Some(obj) = field.strip_suffix("_id") {
        issue[obj]["id"].clone()
    } else {
        issue[field].clone()
    }
}

/// A write Redmine took whose read-back failed (#675): said as done, so that it is not repeated
/// (a second note, a second issue), with what could not be checked.
fn written_unread(scope: ItemScope, id: u64, what: &str, e: &WireError) -> Outcome {
    Outcome {
        message: Some(format!(
            "issue #{id}: {what} was sent and Redmine took it, but reading the issue back failed ({}); check it with issue show before doing it again",
            e.message
        )),
        items: vec![item(scope, json!({"id": id}))],
        ..Outcome::default()
    }
}

/// The status id the latest journal that set `to` changed it from, as Redmine records it
/// (`details: [{property: attr, name: status_id, old_value, new_value}]`). `None` when the issue
/// has no such journal (Redmine read without them, or the change not recorded).
fn changed_from(issue: &Value, to: u64) -> Option<u64> {
    issue["journals"]
        .as_array()?
        .iter()
        .enumerate()
        .filter_map(|(at, j)| {
            let old = j["details"].as_array()?.iter().find_map(|d| {
                let is_status = d["property"] == "attr" && d["name"] == "status_id";
                let new = text_of(&d["new_value"]).parse::<u64>().ok();
                if is_status && new == Some(to) {
                    text_of(&d["old_value"]).parse::<u64>().ok()
                } else {
                    None
                }
            })?;
            // the latest by its id: the order of the list may follow the account's preference
            Some(((int(&j["id"]).unwrap_or(0), at), old))
        })
        .max_by_key(|(k, _)| *k)
        .map(|(_, old)| old)
}

/// One value as text, as `--set` writes it.
fn text_of(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// `1.5`, or `1:30` as Redmine also takes hours, as hours.
fn hours(s: &str) -> Option<f64> {
    match s.split_once(':') {
        Some((h, m)) => {
            let (h, m): (f64, f64) = (h.trim().parse().ok()?, m.trim().parse().ok()?);
            (0.0..60.0).contains(&m).then_some(h + m / 60.0)
        }
        None => s.parse().ok(),
    }
}

/// `true` / `1`, `false` / `0`, as Redmine takes a boolean field.
fn boolean(s: &str) -> Option<bool> {
    match s.trim() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

/// Whether what was set is what Redmine now has (#675): numbers as numbers (`2` and `2.0`),
/// hours in either form (`1:30` and `1.5`), a boolean as Redmine answers it, and a multi-value
/// custom field's list (`a,b`) as a set.
fn same(set: &str, now: &Value) -> bool {
    match now {
        Value::Bool(b) => return boolean(set) == Some(*b),
        Value::Array(xs) => {
            let mut want: Vec<String> = set
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let mut have: Vec<String> = xs.iter().map(|x| text_of(x).trim().to_string()).collect();
            want.sort();
            want.dedup();
            have.sort();
            have.dedup();
            return want == have;
        }
        _ => {}
    }
    // Redmine may keep a text field's line ends as \r\n
    let (a, b) = (
        set.replace("\r\n", "\n"),
        text_of(now).replace("\r\n", "\n"),
    );
    let (a, b) = (a.trim(), b.trim());
    if a == b {
        return true;
    }
    match (hours(a), hours(b)) {
        (Some(x), Some(y)) => (x - y).abs() < 1e-6,
        _ => false,
    }
}

/// #905: the day an older Redmine is asked from, when it takes a date filter (`>=2026-12-01`) but
/// not a date-time: the UTC day of twelve hours before `at`. Whatever zone Redmine reads the day
/// in (UTC-12 to UTC+14), it starts no later than `at`; the sidecar trims what is earlier.
fn covering_day(at: i64) -> String {
    since::ymd(at - 12 * 3_600)
}

/// A `>=` filter on when an issue changed or was made: a date-time, or (#905) [`covering_day`].
fn dated(at: i64, by_day: bool) -> String {
    if by_day {
        format!(">={}", covering_day(at))
    } else {
        format!(">={}", since::rfc3339(at))
    }
}

/// #905: what a listing asked Redmine to filter by, held again against each issue it answered.
/// A Redmine applies a filter it takes to every issue it answers, so one issue that fails it
/// shows that this Redmine ignored the filter. Not checked: `me` (Redmine's `assigned_to_id=me`
/// also takes the account's groups), `open` / `closed` where the issue's status does not say
/// `is_closed`, and `--query`.
#[derive(Default)]
struct Checks {
    /// (the option, the JSON pointer of an id in the issue, that id; `None`: none there)
    ids: Vec<(&'static str, &'static str, Option<u64>)>,
    /// `--status closed` (`true`) or `open` (`false`)
    closed: Option<bool>,
    /// `--due`: due on or before this day, as sent; the day after is taken too (see [`Checks::of`])
    due_by: Option<String>,
    /// (the option, the field, at or after this instant)
    after: Vec<(&'static str, &'static str, i64)>,
}

/// #905: when an issue changed or was made, as Redmine writes it: RFC 3339
/// (`2026-12-01T10:00:00Z`), or an older Redmine's `2026/12/01 10:00:00 +0900`.
fn redmine_time(s: &str) -> Option<i64> {
    let t = s.trim();
    if let Some(at) = since::instant(t) {
        return Some(at);
    }
    let b = t.as_bytes();
    let old = t.is_ascii()
        && b.len() == 25
        && b[4] == b'/'
        && b[7] == b'/'
        && b[10] == b' '
        && b[19] == b' '
        && matches!(b[20], b'+' | b'-');
    if !old {
        return None;
    }
    since::instant(&format!(
        "{}-{}-{}T{}{}:{}",
        &t[..4],
        &t[5..7],
        &t[8..10],
        &t[11..19],
        &t[20..23],
        &t[23..]
    ))
}

/// How an issue of a listing stands against [`Checks`].
#[derive(Debug, PartialEq)]
enum Fit {
    Fits,
    /// Asked by the day, it is before this option's time, on a day Redmine may have read as that
    /// day: the sidecar leaves it out
    Early(&'static str),
    /// It fails this option, which Redmine was asked to filter by
    Fails(&'static str),
}

/// #905: the earliest time a Redmine asked from [`covering_day`] answers, whatever zone it reads
/// the day in: the day's start in UTC+14.
fn earliest_by_day(at: i64) -> i64 {
    (at - 12 * 3_600).div_euclid(86_400) * 86_400 - 14 * 3_600
}

impl Checks {
    /// `by_day`: Redmine was asked the dates by the day ([`covering_day`]).
    fn of(&self, issue: &Value, by_day: bool) -> Result<Fit, String> {
        for (flag, at, want) in &self.ids {
            if issue.pointer(at).and_then(int) != *want {
                return Ok(Fit::Fails(flag));
            }
        }
        if let (Some(c), Some(is)) = (self.closed, issue["status"]["is_closed"].as_bool()) {
            if c != is {
                return Ok(Fit::Fails("--status"));
            }
        }
        if let Some(by) = &self.due_by {
            // Redmine reads `due_date<=D` in the account's time zone, so an issue due the day
            // after may come back; one due later, or with no due date, may not
            let last = since::day(by).map(|d| d + 86_400);
            match issue["due_date"].as_str().and_then(since::day) {
                Some(due) if Some(due) <= last => {}
                _ => return Ok(Fit::Fails("--due")),
            }
        }
        let mut fit = Fit::Fits;
        for (flag, field, from) in &self.after {
            let at = issue[*field].as_str().and_then(redmine_time).ok_or_else(|| {
                format!("an issue's {field} is not a date-time with its zone, so {flag} cannot be checked; leave out {flag} and use --sort updated (newest change first) instead")
            })?;
            // a date-time: Redmine compares to the second (`> at - 1s`) a time it may keep finer
            // than it writes
            let floor = if by_day {
                earliest_by_day(*from)
            } else {
                from - 1
            };
            if at < floor {
                return Ok(Fit::Fails(flag));
            }
            if at < *from && by_day && fit == Fit::Fits {
                fit = Fit::Early(flag);
            }
        }
        Ok(fit)
    }
}

/// #905: the options of `checks` as Redmine was sent them: the people of `--assignee`,
/// `--author` (not `me`) and the ids of `picked`.
fn checks_of(
    status: &str,
    recent: &Recent,
    picked: &[(&str, String)],
    due_by: Option<String>,
    created: Option<i64>,
) -> Checks {
    let mut c = Checks {
        due_by,
        ..Checks::default()
    };
    match status {
        "open" => c.closed = Some(false),
        "closed" => c.closed = Some(true),
        "*" => {}
        id => c.ids.push(("--status", "/status/id", id.parse().ok())),
    }
    for (field, v) in recent.filters.iter().chain(picked) {
        let (flag, at) = match *field {
            "assigned_to_id" => ("--assignee", "/assigned_to/id"),
            "author_id" => ("--author", "/author/id"),
            "tracker_id" => ("--type", "/tracker/id"),
            "priority_id" => ("--priority", "/priority/id"),
            "fixed_version_id" => ("--version", "/fixed_version/id"),
            "category_id" => ("--label", "/category/id"),
            "parent_id" => ("--parent", "/parent/id"),
            _ => continue,
        };
        match v.as_str() {
            "me" => {}
            "!*" => c.ids.push((flag, at, None)),
            id => c.ids.push((flag, at, id.parse().ok())),
        }
    }
    if let Some(at) = recent.since {
        c.after.push(("--since", "updated_on", at));
    }
    if let Some(at) = created {
        c.after.push(("--created-since", "created_on", at));
    }
    c
}

/// #905: the options a listing sent as dates, as `--since and --created-since`.
fn date_options(recent: &Recent, created: Option<i64>) -> String {
    [
        recent.since.map(|_| "--since"),
        created.map(|_| "--created-since"),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" and ")
}

/// #905: the note of a listing an older Redmine answered by the day.
fn by_day_note(recent: &Recent, created: Option<i64>, early: usize) -> String {
    let from: Vec<String> = [("--since", recent.since), ("--created-since", created)]
        .into_iter()
        .filter_map(|(o, at)| at.map(|at| format!("{o} {}", since::rfc3339(at))))
        .collect();
    let mut note = format!(
        "this Redmine filters by date only: it was asked by the day, and the sidecar left out issues before {}",
        from.join(" and ")
    );
    if early > 0 {
        note.push_str(&format!(" ({early} on this page)"));
    }
    note
}

/// #905: a Redmine that refused the dates as a date-time and as a date.
fn dates_refused(recent: &Recent, created: Option<i64>, e: &WireError) -> WireError {
    let mut instead = Vec::new();
    if let Some(at) = recent.since {
        instead.push(format!(
            "leave out --since and use --sort updated (newest change first), reading until the first issue changed before {}",
            since::rfc3339(at)
        ));
    }
    if let Some(at) = created {
        instead.push(format!(
            "leave out --created-since and read the default order (newest issue first) until the first issue created before {}",
            since::rfc3339(at)
        ));
    }
    fail(
        StatusCode::UNPROCESSABLE_ENTITY,
        format!(
            "this Redmine takes {} neither as a date-time nor as a date ({}). Instead, {}",
            date_options(recent, created),
            e.message,
            instead.join("; ")
        ),
    )
}

/// #905: whether Redmine's refusal names the date fields (`Updated`, `Created`, in English or
/// Japanese), so that a refusal of another filter is not taken for one of the dates.
fn names_a_date(e: &WireError) -> bool {
    let m = e.message.to_lowercase();
    ["updated", "created", "更新日", "作成日"]
        .iter()
        .any(|w| m.contains(w))
}

/// #905: a Redmine that answered issues failing `flag`'s filter: it ignores that filter.
fn ignored(r: &Redmine_<'_>, flag: &str) -> WireError {
    fail(
        StatusCode::BAD_GATEWAY,
        format!(
            "{} does not filter by {flag}: it answered issues that do not match it (an older Redmine ignores some filters). Nothing is listed rather than a page that is not what was asked; {}, or ask a human to check the Redmine",
            r.host(),
            match flag {
                "--status" => "use --status all and read each issue's status".to_string(),
                "--since" | "--created-since" => format!(
                    "leave out {flag} and use --sort updated (newest change first), reading until the first issue before the time"
                ),
                _ => format!("leave out {flag}"),
            }
        ),
    )
}

impl Redmine {
    async fn issue_list(&self, r: &mut Redmine_<'_>, search: bool) -> Result<Outcome, WireError> {
        let t = r.call.target()?;
        let subprojects = flag(&t.settings, "subprojects").unwrap_or(false);
        // the arguments first: nothing is asked of Redmine for a call that is refused
        let (limit, offset) = page(r.call)?;
        let status = status_filter(r.call)?;
        let text = if search {
            Some(query_arg(r.call)?)
        } else {
            None
        };
        let mine = r.call.args.get("mine").and_then(Value::as_bool) == Some(true);
        let recent = recent(r.call, mine)?;
        let f = filters(r.call)?;
        let project = r.named_project().await?;
        // #676: names to ids, in Redmine's own lists; versions and categories of the project
        // listed (a subproject's own are not among them)
        let status = match status {
            Pick::Value(v) => v,
            Pick::Name(n) => r
                .pick_id(
                    "/issue_statuses.json",
                    "/issue_statuses",
                    "status",
                    "the statuses",
                    &n,
                )
                .await?
                .to_string(),
        };
        let mut picked: Vec<(&str, String)> = Vec::new();
        for (flag, wanted, kind, field) in [
            // the site's trackers, as before #716: a tracker is not a project's own, and a
            // subproject a listing takes in may enable one its parent does not
            ("type", &f.tracker, None, "tracker_id"),
            (
                "priority",
                &f.priority,
                Some(MetaKind::Priority),
                "priority_id",
            ),
            (
                "version",
                &f.version,
                Some(MetaKind::Version),
                "fixed_version_id",
            ),
            (
                "label",
                &f.category,
                Some(MetaKind::Category),
                "category_id",
            ),
        ] {
            let (path, key, what) = match kind {
                Some(k) => k.source(project.id),
                None => (
                    "/trackers.json".to_string(),
                    "/trackers",
                    "the trackers".to_string(),
                ),
            };
            if let Some(w) = wanted {
                let versions = (kind == Some(MetaKind::Version)).then_some(project.id);
                let xs = r.list_of(&path, key, &what, versions).await?;
                let id = pick_in(&xs, flag, &what, w)?;
                picked.push((field, id.to_string()));
            }
        }
        if let Some(p) = f.parent {
            // the parent is held to the target like any issue read: a filter on one outside it
            // would tell which of the target's issues are its children
            let outside = || {
                fail(
                    StatusCode::FORBIDDEN,
                    format!(
                        "--parent {p}: not an issue in the target {}",
                        r.call.target().map(|t| t.name.clone()).unwrap_or_default()
                    ),
                )
            };
            let parent = match r.issue(p, "").await {
                Ok(i) => i,
                Err(e) if e.status == StatusCode::NOT_FOUND.as_u16() => return Err(outside()),
                Err(e) => return Err(e),
            };
            let scope = r.scope_of_issue(&parent).await?;
            if r.admit(&scope, "").is_err() {
                return Err(outside());
            }
            picked.push(("parent_id", p.to_string()));
        }
        // before that day: on or before the day before, as Redmine's <= takes a date
        let due_by = match f.due {
            Some(d) => Some(since::ymd(d.until(since::now(), &zone(r.call)?) - 86_400)),
            None => None,
        };
        if let Some(by) = &due_by {
            picked.push(("due_date", format!("<={by}")));
        }
        let checks = checks_of(&status, &recent, &picked, due_by, f.created);
        // #905: `by_day`: the dates as an older Redmine takes them, the day only
        let query = |by_day: bool| {
            let mut q = url::form_urlencoded::Serializer::new(String::new());
            q.append_pair("project_id", &project.id.to_string());
            // without subprojects unless the target takes them: Redmine's listing of a parent
            // includes them by default
            q.append_pair("subproject_id", if subprojects { "*" } else { "!*" });
            q.append_pair("status_id", &status);
            if mine {
                q.append_pair("assigned_to_id", "me");
            }
            if let Some(text) = &text {
                // subject, description and notes; a Redmine without this filter ignores it and
                // answers the plain listing, still within the project
                q.append_pair("any_searchable", &format!("~{text}"));
            }
            if let Some(at) = recent.since {
                q.append_pair("updated_on", &dated(at, by_day));
            }
            for (k, v) in recent.filters.iter().chain(&picked) {
                q.append_pair(k, v);
            }
            if let Some(at) = f.created {
                q.append_pair("created_on", &dated(at, by_day));
            }
            q.append_pair(
                "sort",
                if recent.sort {
                    SORT_UPDATED
                } else {
                    SORT_DEFAULT
                },
            );
            q.append_pair("limit", &limit.to_string());
            q.append_pair("offset", &offset.to_string());
            q.finish()
        };
        let what = format!("the issues of {}", project.identifier);
        let ask = |by_day: bool| format!("/issues.json?{}", query(by_day));
        let dates = recent.since.is_some() || f.created.is_some();
        // #905: an older Redmine refuses a date-time (422, in the account's language, naming the
        // field): ask again by the day, and trim the rest here. Each page is one call of its own,
        // with nothing kept between calls, so every page of such a listing asks the date-time
        // first and pays one refused request.
        let refused = |e: &WireError| {
            e.status == StatusCode::UNPROCESSABLE_ENTITY.as_u16() && names_a_date(e)
        };
        let (v, by_day) = match r.get(&ask(false), &what).await {
            Ok(v) => (v, false),
            Err(e) if dates && refused(&e) => match r.get(&ask(true), &what).await {
                Ok(v) => (v, true),
                Err(e) if refused(&e) => return Err(dates_refused(&recent, f.created, &e)),
                Err(e) => return Err(e),
            },
            Err(e) => return Err(e),
        };
        let issues = v["issues"].as_array().cloned().unwrap_or_default();
        let next = next_offset(
            offset,
            limit,
            issues.len() as i64,
            v["total_count"].as_i64(),
        );
        let mut items = Vec::new();
        let mut early = 0;
        for issue in issues {
            let fit = checks
                .of(&issue, by_day)
                .map_err(|e| fail(StatusCode::BAD_GATEWAY, format!("{}: {e}", r.host())))?;
            let scope = r.scope_of_issue(&issue).await?;
            match fit {
                Fit::Fits => items.push(item(scope, listed(&issue))),
                // asked by the day: one changed earlier that day is left out, and counted when
                // it is in the target (the target's leaving out is not counted)
                Fit::Early(_) => early += usize::from(r.admit(&scope, "").is_ok()),
                Fit::Fails(flag) => return Err(ignored(r, flag)),
            }
        }
        let mut notes = Vec::new();
        if by_day {
            notes.push(by_day_note(&recent, f.created, early));
        }
        // no count, only where to go on: Redmine's total_count counts what the target leaves out
        Ok(Outcome {
            items,
            message: listing_message(r.call, &notes, next)?,
            ..Outcome::default()
        })
    }

    /// #716: `meta`: the values the filters take, in the project listed, one line each: kind,
    /// id, name, and whether a status is closed or a version shared from another project.
    async fn meta(&self, r: &mut Redmine_<'_>) -> Result<Outcome, WireError> {
        let kinds = meta_kinds(r.call)?;
        let project = r.named_project().await?;
        let scope = r.scope_of_project(project.id).await?;
        let mut items = Vec::new();
        for kind in &kinds {
            let (path, key, what) = kind.source(project.id);
            let versions = (*kind == MetaKind::Version).then_some(project.id);
            for x in &r.list_of(&path, key, &what, versions).await? {
                let (Some(id), Some(name)) = (int(&x["id"]), x["name"].as_str()) else {
                    continue;
                };
                // #903: an activity no longer in use is not one to log time with
                if *kind == MetaKind::Activity && x["active"] == false {
                    continue;
                }
                let name: String = name.chars().filter(|c| !c.is_control()).take(255).collect();
                let word = kind.word();
                let mut line = format!("{word} {id} {name}");
                // a string, as Jira's: one shape for both
                let mut data = json!({"kind": word, "id": id.to_string(), "name": name});
                if *kind == MetaKind::Status && x["is_closed"] == true {
                    line.push_str(" (closed)");
                    data["closed"] = Value::Bool(true);
                }
                if *kind == MetaKind::Version
                    && int(&x["project"]["id"]).is_some_and(|p| p != project.id)
                {
                    // whose it is is not said: that project may be outside the target
                    line.push_str(" (shared)");
                    data["shared"] = Value::Bool(true);
                }
                data["line"] = Value::from(line);
                items.push(item(scope.clone(), data));
            }
        }
        Ok(Outcome {
            message: items.is_empty().then(|| {
                format!(
                    "no {} values in {}",
                    kinds
                        .iter()
                        .map(|k| k.word())
                        .collect::<Vec<_>>()
                        .join(", "),
                    project.identifier
                )
            }),
            items,
            ..Outcome::default()
        })
    }

    async fn wiki_list(&self, r: &mut Redmine_<'_>) -> Result<Outcome, WireError> {
        let project = r.named_project().await?;
        let scope = r.scope_of_project(project.id).await?;
        let v = r
            .get(
                &format!("/projects/{}/wiki/index.json", project.id),
                &format!("the wiki of {}", project.identifier),
            )
            .await?;
        let items = v["wiki_pages"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|p| item(scope.clone(), p))
            .collect();
        Ok(Outcome {
            items,
            ..Outcome::default()
        })
    }

    async fn wiki_show(&self, r: &mut Redmine_<'_>) -> Result<Outcome, WireError> {
        let title = r.call.arg_str("page").unwrap_or_default().to_string();
        if !valid_title(&title) {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                "--page: a wiki page title, without , . / ? ; | :",
            ));
        }
        let project = r.named_project().await?;
        let scope = r.scope_of_project(project.id).await?;
        let version = match arg_int(r.call, "version") {
            Some(n) if n > 0 => format!("/{n}"),
            Some(_) => return Err(fail(StatusCode::BAD_REQUEST, "--version: 1 or more")),
            None => String::new(),
        };
        let v = r
            .get(
                &format!(
                    "/projects/{}/wiki/{}{version}.json",
                    project.id,
                    segment(&title)
                ),
                &format!("wiki page {title}"),
            )
            .await?;
        Ok(Outcome {
            items: vec![item(scope, v["wiki_page"].clone())],
            ..Outcome::default()
        })
    }

    async fn issue_show(&self, r: &mut Redmine_<'_>) -> Result<Outcome, WireError> {
        let id = id_arg(r.call)?;
        // journals only: children and relations can name other projects' issues
        let issue = r.issue(id, "journals").await?;
        let scope = r.scope_of_issue(&issue).await?;
        Ok(Outcome {
            items: vec![item(scope, scrub(issue))],
            ..Outcome::default()
        })
    }

    async fn issue_comment(&self, r: &mut Redmine_<'_>) -> Result<Outcome, WireError> {
        let id = id_arg(r.call)?;
        let text = r.call.arg_str("text").unwrap_or_default();
        if text.trim().is_empty() {
            return Err(fail(StatusCode::BAD_REQUEST, "--text is empty"));
        }
        let private = r.call.args.get("private").and_then(Value::as_bool) == Some(true);
        let (_, scope) = r.admitted_issue(id, "").await?;
        let body = json!({"issue": {"notes": text, "private_notes": private}});
        r.send(
            Method::PUT,
            &format!("/issues/{id}.json"),
            Some(&body),
            &format!("issue #{id}"),
        )
        .await?;
        Ok(Outcome {
            message: Some(format!("added a note to issue #{id}")),
            items: vec![item(scope, json!({"id": id}))],
            ..Outcome::default()
        })
    }

    async fn issue_status(&self, r: &mut Redmine_<'_>) -> Result<Outcome, WireError> {
        let id = id_arg(r.call)?;
        let wanted = r
            .call
            .arg_str("status")
            .unwrap_or_default()
            .trim()
            .to_string();
        if wanted.is_empty() {
            return Err(fail(StatusCode::BAD_REQUEST, "--status is empty"));
        }
        let allowed_by_target = transitions(&r.call.target()?.settings)
            .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        // allowed_statuses: what Redmine's workflow lets this account set now (a newer Redmine; else the status list)
        let (issue, scope) = r.admitted_issue(id, "allowed_statuses").await?;
        let from = issue["status"]["name"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let choices: Vec<Value> = match issue.get("allowed_statuses").and_then(Value::as_array) {
            Some(xs) => xs.clone(),
            None => r.get("/issue_statuses.json", "the issue statuses").await?["issue_statuses"]
                .as_array()
                .cloned()
                .unwrap_or_default(),
        };
        let names = |xs: &[Value]| {
            xs.iter()
                .filter_map(|x| x["name"].as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let to = choices
            .iter()
            .find(|x| {
                x["name"].as_str().map(|n| n.eq_ignore_ascii_case(&wanted)) == Some(true)
                    || int(&x["id"]).is_some_and(|i| i.to_string() == wanted)
            })
            .cloned()
            .ok_or_else(|| {
                fail(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!(
                        "Redmine does not let issue #{id} go from {from} to {wanted}; it may go to: {}",
                        names(&choices)
                    ),
                )
            })?;
        let to_name = to["name"].as_str().unwrap_or_default().to_string();
        let to_id = int(&to["id"]).ok_or_else(|| {
            fail(
                StatusCode::BAD_GATEWAY,
                "Redmine named a status without its id",
            )
        })?;
        let from_id = int(&issue["status"]["id"]);
        // nothing to change; and the journal would only show an older change into it
        if from_id == Some(to_id) {
            return Ok(Outcome {
                message: Some(format!(
                    "issue #{id} is already {to_name}; nothing was done"
                )),
                items: vec![item(scope, json!({"id": id, "status": to_name}))],
                ..Outcome::default()
            });
        }
        if let Some(ts) = allowed_by_target {
            let (f, t) = (from.trim().to_lowercase(), to_name.trim().to_lowercase());
            // #716: a status written by its id is taken too
            let (fi, ti) = (
                from_id.map(|i| i.to_string()).unwrap_or_default(),
                to_id.to_string(),
            );
            let ok = ts.iter().any(|(k, vs)| {
                (k == &f || k == "*" || (!fi.is_empty() && k == &fi))
                    && (vs.contains(&t) || vs.contains(&ti))
            });
            if !ok {
                let may: Vec<&str> = ts
                    .iter()
                    .filter(|(k, _)| k == &f || k == "*" || (!fi.is_empty() && k == &fi))
                    .flat_map(|(_, vs)| vs.iter().map(String::as_str))
                    .collect();
                return Err(fail(
                    StatusCode::FORBIDDEN,
                    format!(
                        "the target {} does not let an issue go from {from} to {to_name}; from {from} it may go to: {}",
                        r.call.target()?.name,
                        if may.is_empty() { "nothing".into() } else { may.join(", ") }
                    ),
                ));
            }
        }
        let body = json!({"issue": {"status_id": to_id}});
        r.send(
            Method::PUT,
            &format!("/issues/{id}.json"),
            Some(&body),
            &format!("issue #{id}"),
        )
        .await?;
        // Redmine drops a status its workflow does not allow, and still answers 204
        let after = match r.issue(id, "journals").await {
            Ok(a) => a,
            Err(e) => return Ok(written_unread(scope, id, "the status change", &e)),
        };
        if int(&after["status"]["id"]) != Some(to_id) {
            return Err(fail(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!(
                    "Redmine answered, and issue #{id} is still {}; its workflow did not take {to_name}",
                    after["status"]["name"].as_str().unwrap_or("unchanged")
                ),
            ));
        }
        // the status checked against the target was read before the PUT; someone may have
        // changed it in between. The journal of this change says what it was changed from.
        if let (Some(was), Some(from_id)) = (changed_from(&after, to_id), from_id) {
            if was != from_id {
                return Err(fail(
                    StatusCode::CONFLICT,
                    format!(
                        "issue #{id} is now {to_name}, but its status changed while this ran: it was status {was} just before, not {from}, and the target's transitions were checked for {from}; tell a human"
                    ),
                ));
            }
        }
        Ok(Outcome {
            message: Some(format!("issue #{id}: {from} -> {to_name}")),
            items: vec![item(scope, json!({"id": id, "status": to_name}))],
            ..Outcome::default()
        })
    }

    async fn issue_update(&self, r: &mut Redmine_<'_>) -> Result<Outcome, WireError> {
        let id = id_arg(r.call)?;
        let t = r.call.target()?;
        let may = fields(&t.settings).map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        let mut sets: Vec<(String, String)> = Vec::new();
        for s in r.call.arg_list("set") {
            let Some((k, v)) = s.split_once('=') else {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    format!("--set {s:?}: field=value"),
                ));
            };
            let k = k.trim().to_string();
            if !known_field(&k) {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "--set {k}: not a field issue update sets; the fields are {}, and cf_<id>",
                        FIELDS.join(", ")
                    ),
                ));
            }
            if !may.contains(&k) {
                return Err(fail(
                    StatusCode::FORBIDDEN,
                    format!(
                        "the target {} does not let issue update set {k}; it lets it set: {}",
                        t.name,
                        if may.is_empty() {
                            "nothing".into()
                        } else {
                            may.join(", ")
                        }
                    ),
                ));
            }
            if sets.iter().any(|(x, _)| *x == k) {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    format!("--set {k} is given twice"),
                ));
            }
            sets.push((k, v.to_string()));
        }
        if sets.is_empty() {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                "--set: at least one field=value",
            ));
        }
        // a new tracker can bring another status with it, past the target's transitions
        if sets.iter().any(|(k, _)| k == "tracker_id")
            && transitions(&t.settings)
                .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e))?
                .is_some()
        {
            return Err(fail(
                StatusCode::FORBIDDEN,
                format!(
                    "the target {} lists transitions, and a new tracker can change an issue's status past them, so tracker_id is not set here; nothing was done. Ask a human to change the tracker in Redmine, or to name a target without transitions for it",
                    t.name
                ),
            ));
        }
        let (before, scope) = r.admitted_issue(id, "").await?;
        let mut fields_out = Map::new();
        let mut custom = Vec::new();
        for (k, v) in &sets {
            match custom_field_id(k) {
                // a field that holds several values takes a list: `a,b`
                Some(cf) if current(&before, k).is_array() => custom.push(json!({
                    "id": cf,
                    "value": v.split(',').map(str::trim).filter(|s| !s.is_empty()).collect::<Vec<_>>(),
                })),
                Some(cf) => custom.push(json!({"id": cf, "value": v})),
                None => {
                    fields_out.insert(k.clone(), Value::from(v.clone()));
                }
            }
        }
        if !custom.is_empty() {
            fields_out.insert("custom_fields".into(), Value::Array(custom));
        }
        let body = json!({ "issue": fields_out });
        r.send(
            Method::PUT,
            &format!("/issues/{id}.json"),
            Some(&body),
            &format!("issue #{id}"),
        )
        .await?;
        // Redmine drops a field the account may not set, and still answers 204
        let after = match r.issue(id, "").await {
            Ok(a) => a,
            Err(e) => return Ok(written_unread(scope, id, "the update", &e)),
        };
        let not_taken: Vec<&str> = sets
            .iter()
            .filter(|(k, v)| !same(v, &current(&after, k)))
            .map(|(k, _)| k.as_str())
            .collect();
        let taken: Vec<&str> = sets
            .iter()
            .map(|(k, _)| k.as_str())
            .filter(|k| !not_taken.contains(k))
            .collect();
        let why = "the account may not set it, or the value is not one Redmine has";
        if taken.is_empty() {
            // nothing done is a failure the agent must see, not a message after exit 0
            return Err(fail(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!(
                    "issue #{id}: Redmine answered, and took none of {} ({why}); nothing changed",
                    not_taken.join(", ")
                ),
            ));
        }
        let mut message = format!("issue #{id}: set {}", taken.join(", "));
        if !not_taken.is_empty() {
            message.push_str(&format!(
                "; Redmine did not take {} ({why})",
                not_taken.join(", ")
            ));
        }
        Ok(Outcome {
            message: Some(message),
            items: vec![item(scope, json!({"id": id}))],
            ..Outcome::default()
        })
    }

    async fn issue_create(&self, r: &mut Redmine_<'_>) -> Result<Outcome, WireError> {
        let subject = r
            .call
            .arg_str("subject")
            .unwrap_or_default()
            .trim()
            .to_string();
        if subject.is_empty() {
            return Err(fail(StatusCode::BAD_REQUEST, "--subject is empty"));
        }
        let project = r.named_project().await?;
        let scope = r.scope_of_project(project.id).await?;
        r.admit(&scope, &format!("project {}", project.identifier))?;
        let mut issue = Map::new();
        issue.insert("project_id".into(), Value::from(project.id));
        issue.insert("subject".into(), Value::from(subject));
        if let Some(d) = r.call.arg_str("description") {
            issue.insert("description".into(), Value::from(d));
        }
        for (arg, field) in [("tracker", "tracker_id"), ("priority", "priority_id")] {
            if let Some(n) = arg_int(r.call, arg) {
                if n <= 0 {
                    return Err(fail(
                        StatusCode::BAD_REQUEST,
                        format!("--{arg}: an id, 1 or more"),
                    ));
                }
                issue.insert(field.into(), Value::from(n));
            }
        }
        let body = json!({ "issue": issue });
        let (_, v) = r
            .send(
                Method::POST,
                "/issues.json",
                Some(&body),
                &format!("project {}", project.identifier),
            )
            .await?;
        // from here the issue exists: a failure is said as such, so that it is not created twice
        let Some(created) = int(&v["issue"]["id"]) else {
            return Ok(Outcome {
                message: Some(format!(
                    "Redmine took the new issue in {}, but answered without its id; find it with issue list before creating it again",
                    project.identifier
                )),
                items: vec![item(scope, json!({}))],
                ..Outcome::default()
            });
        };
        // where Redmine put it, not where it was asked to
        let scope = match r.scope_of_issue(&v["issue"]).await {
            Ok(s) => s,
            Err(e) => {
                return Ok(Outcome {
                    message: Some(format!(
                        "created issue #{created} in {}, but where Redmine put it could not be read ({}); check it with issue show before creating it again",
                        project.identifier, e.message
                    )),
                    items: vec![item(scope, json!({"id": created}))],
                    ..Outcome::default()
                })
            }
        };
        Ok(Outcome {
            message: Some(format!(
                "created issue #{created} in {}",
                project.identifier
            )),
            items: vec![item(scope, json!({"id": created}))],
            ..Outcome::default()
        })
    }
}

#[async_trait::async_trait]
impl Builtin for Redmine {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn resources(&self) -> &'static [&'static str] {
        &["redmine"]
    }

    fn about(&self) -> &'static str {
        "Redmine issues and wiki pages, in the Redmine projects this project names"
    }

    fn guide(&self, name: &str) -> String {
        format!(
            "## {name}\n\n\
             Redmine issues, wiki pages and spent time. Each command acts on one target, a Redmine project the configuration names (with its subprojects only where the target says so). In brackets after each command: the name a target allows it by.\n\n\
             - `sgw-agent {name} meta --target <t> [--kind tracker|status|priority|version|category|activity] [--project <id>]` lists the values the filters take, one a line: kind, id, name; the trackers the project enables (`--type` takes any of the site's), the project's versions (with those shared with it that the target lets you see) and categories, the time entry activities (read)\n\
             - `sgw-agent {name} issue list --target <t> [--project <id>] [<filters>] [--mine] [--since <when>] [--sort updated] [--assignee <who>] [--author <who>] [--limit n] [--offset n]` lists issues, newest first, one short item each; with `--json` the next-page cursor and any note are in the `message` field (read)\n\
             - `sgw-agent {name} issue search --target <t> --query <text> [same options]` finds issues by subject, description and notes; a Redmine without the any_searchable filter answers the plain listing instead, so check what comes back (read)\n\
             - `sgw-agent {name} issue show --target <t> --id <n>` shows an issue with its notes (read)\n\
             - `sgw-agent {name} wiki list --target <t> [--project <id>]` lists the wiki pages (read)\n\
             - `sgw-agent {name} wiki show --target <t> --page <title> [--project <id>] [--version n]` shows a wiki page (read)\n\
             - `sgw-agent {name} issue comment --target <t> --id <n> --text <text> [--private]` adds a note (comment)\n\
             - `sgw-agent {name} issue status --target <t> --id <n> --status <name>` changes the status (status)\n\
             - `sgw-agent {name} issue update --target <t> --id <n> --set <field>=<value>...` sets the fields the target names (update)\n\
             - `sgw-agent {name} issue create --target <t> --subject <text> [--description <text>] [--tracker <id>] [--priority <id>] [--project <id>]` creates an issue (create)\n\
             - `sgw-agent {name} time list --target <t> [<time filters>] [--limit n] [--offset n]` lists time entries, one a line: id, date, hours, user (id), activity, issue, comment; the page's total hours and where to go on are in the message (time_read)\n\
             - `sgw-agent {name} time show --target <t> --id <n>` shows a time entry (time_read)\n\
             - `sgw-agent {name} time activities --target <t> [--project <id>]` lists the site's activities `--activity` takes (not a project's own), one a line: id, name (time_read)\n\
             - `sgw-agent {name} time summary --target <t> [<time filters>] [--by user,activity] [--columns day|week|month|year] [--csv]` hours by criteria (nested, outermost first: user, activity, project; and issue, version, tracker, category, status on a target that also grants read) and by period (default month), with a total column and a total row, as Redmine's spent-time report; a text table, `--csv`, or `--json` (time_read)\n\
             - `sgw-agent {name} time log --target <t> [--issue <n>] [--project <id>] --hours <h> [--date <d>] [--activity <name>] [--comment <text>]` logs time on an issue (else on the project), as the Redmine account of the API key only (time_log)\n\
             - `sgw-agent {name} time update --target <t> --id <n> [--hours <h>] [--date <d>] [--activity <name>] [--comment <text>]` changes a time entry of that account only (time_log)\n\n\
             `<time filters>`: `--project <id>`, `--issue <n>` (in the target), `--user me|<id>`, `--from <d>`, `--to <d>` (spent on or after, on or before), `--activity <name or id>`, `--tz <zone>`. A date `<d>` is `2026-12-01`, `today` or `yesterday` (in `--tz`, else the sidecar's zone, else UTC); `time log` without `--date` logs today. Hours are `1.5` or `1:30`. An entry outside the target, its own project's or its issue's, is left out of a listing and of every total, and refused by id. `time summary` reads every page of Redmine's time entries, within a budget per call; past it the call fails with no partial table: narrow it with `--from`/`--to` and the other filters. `time log --user` takes `me` alone: time for another person is refused, and `time update` refuses another person's entry.\n\n\
             `--since <when>`: changed at or after it: a date, its midnight in the zone in use (`2026-12-01`), a date-time with its zone (`2026-12-01T09:00+09:00`), or a span back from now (`12h`, `3d`, `2w`). `--sort updated`: newest change first, then the highest id; a change made while paging can move an issue to another page. `<who>` is `me`, `none` (`--assignee` only), or a Redmine user id, as an item's `assignee_id` / `author_id` shows it; `--updated-by` is refused (Redmine's API has no filter for it).\n\n\
             `<filters>`, any of: `--status open|closed|all|<name>` (default open), `--type <tracker>`, `--priority <name>`, `--version <target version>`, `--label <issue category>`, `--parent <issue number>` (its children), `--due overdue` (due before today) or `--due before:<date>` (before that day), `--created-since <when>`, `--tz <zone>` (`Asia/Tokyo`, `+09:00`: the zone dates are read in; default the sidecar's, else UTC; a reply read in another zone says so). Names are Redmine's, as it writes them (another case is taken when it names only one), or the id `meta` prints; a tracker, version or category is the listed project's own. Each item is short: `id`, `subject`, `type`, `status`, `priority`, `assignee` and `assignee_id`, `author` and `author_id`, `due`, `updated`, and `line`, all of it on one line; `issue show` has the rest. Redmine's listing does not say who made the last change.\n\n\
             `--project` is a Redmine project identifier inside the target; without it, the target's own project. A listing gives no total. A page that ends with `more: --offset <n>` has more: ask again with that `--offset` (or `--next`, the same) and the same options. Without it, the listing is complete; a page can be empty and still have more (its issues were outside the target, or before `--since` on an older Redmine that filters by date only: a line says so). A Redmine that ignores a filter (an issue it answers does not match) is refused rather than believed: leave that option out. An issue outside the target is refused (403) or left out; that is the configuration, not a fault to work around.\n"
        )
    }

    fn commands(&self) -> Vec<CommandSpec> {
        let project = || {
            arg(
                "project",
                "A Redmine project identifier inside the target",
                ArgKind::String,
                false,
            )
        };
        let id = || arg("id", "The issue number", ArgKind::Int, true);
        let listing = |search: bool| {
            let mut a = Vec::new();
            if search {
                a.push(arg("query", "The text to find", ArgKind::String, true));
            }
            a.push(project());
            // #676: --status and the other ticket filters, spelt as Jira's
            a.extend(since::filter_args());
            a.extend([
                arg(
                    "mine",
                    "Only the issues assigned to the Redmine account",
                    ArgKind::Bool,
                    false,
                ),
                arg(
                    "limit",
                    "At most this many, 1 to 100 (default 25)",
                    ArgKind::Int,
                    false,
                ),
                arg("offset", "Skip this many", ArgKind::Int, false).with_aliases(&["next"]),
            ]);
            a.extend(since::args());
            a.extend([
                since::who_arg(
                    "assignee",
                    "me, none, or a Redmine user id (an item's assignee_id)",
                ),
                since::who_arg("author", "me, or a Redmine user id (an item's author_id)"),
                since::who_arg("updated-by", "Not supported for Redmine; refused"),
            ]);
            a
        };
        vec![
            command(
                "meta",
                "List the values the filters take, with their ids: trackers, statuses, priorities, versions, categories, activities",
                "read",
                vec![
                    arg(
                        "kind",
                        "Only one kind: tracker, status, priority, version, category or activity",
                        ArgKind::String,
                        false,
                    ),
                    project(),
                ],
            ),
            command("issue list", "List issues", "read", listing(false)),
            command("issue search", "Find issues by text", "read", listing(true)),
            command(
                "issue show",
                "Show an issue and its notes",
                "read",
                vec![id()],
            ),
            command("wiki list", "List wiki pages", "read", vec![project()]),
            command(
                "wiki show",
                "Show a wiki page",
                "read",
                vec![
                    arg("page", "The page title", ArgKind::String, true),
                    project(),
                    arg(
                        "version",
                        "An older version of the page",
                        ArgKind::Int,
                        false,
                    ),
                ],
            ),
            command(
                "issue comment",
                "Add a note to an issue",
                "comment",
                vec![
                    id(),
                    arg("text", "The note", ArgKind::String, true),
                    arg("private", "A private note", ArgKind::Bool, false),
                ],
            ),
            command(
                "issue status",
                "Change an issue's status",
                "status",
                vec![
                    id(),
                    arg("status", "The new status, by name", ArgKind::String, true),
                ],
            ),
            command(
                "issue update",
                "Set fields of an issue",
                "update",
                vec![
                    id(),
                    arg("set", "field=value; repeat for more", ArgKind::List, true),
                ],
            ),
            command(
                "issue create",
                "Create an issue",
                "create",
                vec![
                    arg("subject", "The subject", ArgKind::String, true),
                    arg("description", "The description", ArgKind::String, false),
                    arg("tracker", "The tracker id", ArgKind::Int, false),
                    arg("priority", "The priority id", ArgKind::Int, false),
                    project(),
                ],
            ),
        ]
        .into_iter()
        .chain(time::commands(project))
        .collect()
    }

    fn credentials(&self, _deployment: Option<&str>) -> Vec<&'static str> {
        vec![API_KEY]
    }

    /// #902: Redmine's own 401 for a missing or wrong API key asks for Basic too, in its realm
    /// (`WWW-Authenticate: Basic realm="Redmine API"`), which tells it from a proxy's
    fn own_unauthorized(
        &self,
        _deployment: Option<&str>,
        headers: &reqwest::header::HeaderMap,
    ) -> bool {
        const OWN_REALM: &str = "realm=\"Redmine API\"";
        headers
            .get_all(reqwest::header::WWW_AUTHENTICATE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.contains(OWN_REALM))
    }

    fn target_schema(&self) -> Option<Value> {
        Some(super::closed_schema(
            &[
                ("project", json!({"type": ["string", "number"]})),
                ("subprojects", super::flag_schema()),
                ("exclude", super::names_schema()),
                (
                    "transitions",
                    json!({"type": "object", "additionalProperties": super::names_schema()}),
                ),
                ("fields", super::names_schema()),
            ],
            &["project"],
        ))
    }

    fn scope_rule(
        &self,
        settings: &Map<String, Value>,
        _permission: &str,
    ) -> Result<ScopeRule, String> {
        known_keys(settings, SETTINGS)?;
        let root = required_string(settings, "project")?;
        if !valid_identifier(&root) {
            return Err(format!(
                "project {root:?}: the Redmine project's identifier (lower-case letters, digits, - and _), not its id or name"
            ));
        }
        let subtree = flag(settings, "subprojects")?;
        let exclude = string_list(settings, "exclude")?;
        if let Some(x) = exclude.iter().find(|x| !valid_identifier(x)) {
            return Err(format!(
                "exclude: {x:?} is not a Redmine project identifier"
            ));
        }
        if !exclude.is_empty() && !subtree {
            return Err("exclude takes a subproject out of subprojects: true; without it the target is the project alone".into());
        }
        transitions(settings)?;
        fields(settings)?;
        Ok(ScopeRule {
            root,
            subtree,
            exclude,
            ..ScopeRule::default()
        })
    }

    async fn locate(&self, call: &Call<'_>) -> Result<Vec<ItemScope>, WireError> {
        let mut r = Redmine_::new(call)?;
        if matches!(call.command, "issue list" | "issue search") {
            // a listing's options are checked before Redmine is asked where it is
            page(call)?;
            status_filter(call)?;
            filters(call)?;
            if call.command == "issue search" {
                query_arg(call)?;
            }
            recent(
                call,
                call.args.get("mine").and_then(Value::as_bool) == Some(true),
            )?;
        }
        if call.command == "meta" {
            meta_kinds(call)?;
        }
        if call.command.starts_with("time ") {
            return time::locate(&mut r).await;
        }
        let scope = match call.command {
            "issue show" | "issue comment" | "issue status" | "issue update" => {
                let id = id_arg(call)?;
                let issue = r.issue(id, "").await?;
                r.scope_of_issue(&issue).await?
            }
            _ => {
                let p = r.named_project().await?;
                r.scope_of_project(p.id).await?
            }
        };
        Ok(vec![scope])
    }

    async fn run(&self, call: &Call<'_>) -> Result<Outcome, WireError> {
        let mut r = Redmine_::new(call)?;
        match call.command {
            "meta" => self.meta(&mut r).await,
            "issue list" => self.issue_list(&mut r, false).await,
            "issue search" => self.issue_list(&mut r, true).await,
            "issue show" => self.issue_show(&mut r).await,
            "wiki list" => self.wiki_list(&mut r).await,
            "wiki show" => self.wiki_show(&mut r).await,
            "issue comment" => self.issue_comment(&mut r).await,
            "issue status" => self.issue_status(&mut r).await,
            "issue update" => self.issue_update(&mut r).await,
            "issue create" => self.issue_create(&mut r).await,
            "time list" => time::list(&mut r).await,
            "time show" => time::show(&mut r).await,
            "time summary" => time::summary(&mut r).await,
            "time activities" => time::activities_cmd(&mut r).await,
            "time log" => time::log(&mut r).await,
            "time update" => time::update(&mut r).await,
            other => Err(fail(StatusCode::NOT_FOUND, format!("no command {other}"))),
        }
    }

    /// The account the API key signs in as: an anonymous call cannot answer it, so a wrong key
    /// or a wrong host shows.
    async fn verify(&self, call: &Call<'_>) -> Result<String, WireError> {
        let r = Redmine_::new(call)?;
        let v = r
            .get("/users/current.json", "the API key's account")
            .await?;
        let login = v["user"]["login"].as_str().ok_or_else(|| {
            fail(
                StatusCode::BAD_GATEWAY,
                format!(
                    "{} answered /users/current.json without a login: is it Redmine?",
                    r.host()
                ),
            )
        })?;
        Ok(format!("{}: the API key signs in as {login}", r.host()))
    }

    /// #675: each target's project, and each `exclude` under it, is a project the API key can
    /// see: a misspelt `exclude` would exclude nothing, without a word. #716: each status its
    /// `transitions` names (by name or id) is one Redmine has: a misspelt one would allow
    /// nothing.
    async fn check_targets(
        &self,
        call: &Call<'_>,
        targets: &[WireTarget],
    ) -> Result<(), WireError> {
        let mut r = Redmine_::new(call)?;
        let mut statuses: Option<Vec<(u64, String)>> = None;
        let bad = |t: &str, why: String| {
            fail(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("target {t}: {why}; fix it in config.yml"),
            )
        };
        for t in targets {
            let root = required_string(&t.settings, "project").map_err(|e| bad(&t.name, e))?;
            let not_seen = |what: &str, e: WireError| -> WireError {
                if e.status == StatusCode::NOT_FOUND.as_u16() {
                    bad(
                        &t.name,
                        format!("{what} is not a Redmine project the API key can see"),
                    )
                } else {
                    e
                }
            };
            let top = r
                .project_by_ref(&root)
                .await
                .map_err(|e| not_seen(&format!("project {root}"), e))?;
            for x in string_list(&t.settings, "exclude").map_err(|e| bad(&t.name, e))? {
                let p = r
                    .project_by_ref(&x)
                    .await
                    .map_err(|e| not_seen(&format!("exclude {x}"), e))?;
                let path = r.path(p.id).await?;
                // under the root, not the root itself: the identifiers on the way down from it
                let under = path.iter().position(|i| *i == top.identifier);
                if under.is_none_or(|at| at + 1 >= path.len()) {
                    return Err(bad(
                        &t.name,
                        format!(
                            "exclude {x} is not a project under {root}, so it excludes nothing"
                        ),
                    ));
                }
            }
            let Some(ts) = transitions(&t.settings).map_err(|e| bad(&t.name, e))? else {
                continue;
            };
            if statuses.is_none() {
                let v = r.get("/issue_statuses.json", "the statuses").await?;
                statuses = Some(
                    v["issue_statuses"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|x| Some((int(&x["id"])?, x["name"].as_str()?.to_lowercase())))
                        .collect(),
                );
            }
            let known = statuses.as_deref().unwrap_or_default();
            let unknown: Vec<&str> = ts
                .iter()
                .flat_map(|(from, to)| std::iter::once(from).chain(to))
                .map(String::as_str)
                .filter(|n| {
                    *n != "*"
                        && !known
                            .iter()
                            .any(|(id, name)| name == n || id.to_string() == *n)
                })
                .collect();
            if !unknown.is_empty() {
                let n: Vec<String> = unknown.iter().map(|n| format!("{n:?}")).collect();
                return Err(bad(
                    &t.name,
                    format!(
                        "transitions: {} is not a status Redmine has (by name or id); it has {}",
                        n.join(", "),
                        known
                            .iter()
                            .map(|(id, name)| format!("{name} ({id})"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    /// #675: the change into a status is the latest by journal id, whatever the list's order.
    #[test]
    fn the_change_into_a_status_is_the_latest_by_id() {
        let d = |old: &str, new: &str| json!({"property": "attr", "name": "status_id", "old_value": old, "new_value": new});
        let issue = json!({"journals": [
            {"id": 9, "details": [d("3", "2")]},
            {"id": 4, "details": [d("1", "2")]},
            {"id": 7, "details": [{"property": "attr", "name": "subject"}]},
        ]});
        assert_eq!(changed_from(&issue, 2), Some(3));
        assert_eq!(changed_from(&issue, 5), None);
        assert_eq!(changed_from(&json!({}), 2), None);
    }

    /// #905: each filter sent is held against the issue's own fields; `me`, and `open` where the
    /// status does not say `is_closed`, are not; a time that cannot be read is an error.
    #[test]
    fn an_issue_is_held_to_the_filters_sent() {
        let recent = |since: Option<i64>, filters: Vec<(&'static str, &str)>| Recent {
            since,
            filters: filters
                .into_iter()
                .map(|(k, v)| (k, v.to_string()))
                .collect(),
            sort: false,
        };
        let issue = json!({"id": 5, "status": {"id": 2, "name": "In Progress"},
            "assigned_to": {"id": 7}, "author": {"id": 1}, "tracker": {"id": 2},
            "parent": {"id": 14}, "due_date": "2026-11-30", "updated_on": "2026-12-01T10:00:00Z",
            "created_on": "2026-11-20T00:00:00.000+09:00"});
        let at = since::parse("2026-12-01", 2_000_000_000).unwrap();
        let fits = |c: Checks| c.of(&issue, false).unwrap();
        let none = recent(None, vec![]);
        // me: also the account's groups in Redmine, so not checked
        assert_eq!(
            fits(checks_of(
                "open",
                &recent(None, vec![("assigned_to_id", "me"), ("author_id", "me")]),
                &[],
                None,
                None
            )),
            Fit::Fits
        );
        assert_eq!(
            fits(checks_of(
                "open",
                &recent(None, vec![("assigned_to_id", "!*")]),
                &[],
                None,
                None
            )),
            Fit::Fails("--assignee")
        );
        assert_eq!(
            fits(checks_of(
                "open",
                &recent(None, vec![("author_id", "7")]),
                &[],
                None,
                None
            )),
            Fit::Fails("--author")
        );
        assert_eq!(
            fits(checks_of(
                "2",
                &none,
                &[("parent_id", "14".into()), ("tracker_id", "2".into())],
                None,
                None
            )),
            Fit::Fits
        );
        assert_eq!(
            fits(checks_of("3", &none, &[], None, None)),
            Fit::Fails("--status")
        );
        assert_eq!(
            fits(checks_of(
                "*",
                &none,
                &[("parent_id", "15".into())],
                None,
                None
            )),
            Fit::Fails("--parent")
        );
        // without is_closed, open and closed are not checked; with it, they are
        assert_eq!(fits(checks_of("closed", &none, &[], None, None)), Fit::Fits);
        let mut closed = issue.clone();
        closed["status"]["is_closed"] = json!(true);
        assert_eq!(
            checks_of("open", &none, &[], None, None)
                .of(&closed, false)
                .unwrap(),
            Fit::Fails("--status")
        );
        assert_eq!(
            checks_of("closed", &none, &[], None, None)
                .of(&closed, false)
                .unwrap(),
            Fit::Fits
        );
        // due: on or before the day; none is not
        assert_eq!(
            fits(checks_of("*", &none, &[], Some("2026-11-30".into()), None)),
            Fit::Fits
        );
        let mut undue = issue.clone();
        undue["due_date"] = Value::Null;
        assert_eq!(
            checks_of("*", &none, &[], Some("2026-11-30".into()), None)
                .of(&undue, false)
                .unwrap(),
            Fit::Fails("--due")
        );
        // times as instants, in any zone and with a fraction (created: 2026-11-19T15:00:00Z);
        // as a date-time, within a second as Redmine compares
        let c0 = at - 86_400 * 11 - 9 * 3_600;
        let created = |from: i64, by_day: bool| {
            checks_of("*", &recent(Some(at), vec![]), &[], None, Some(from))
                .of(&issue, by_day)
                .unwrap()
        };
        assert_eq!(created(c0, false), Fit::Fits);
        assert_eq!(created(c0 + 1, false), Fit::Fits);
        assert_eq!(created(c0 + 2, false), Fit::Fails("--created-since"));
        // by the day: early on a day Redmine may have read as the one asked; before any such
        // day, Redmine ignored the date
        assert_eq!(created(c0 + 2, true), Fit::Early("--created-since"));
        assert_eq!(
            created(c0 + 30 * 3_600, true),
            Fit::Early("--created-since")
        );
        assert_eq!(
            created(c0 + 51 * 3_600, true),
            Fit::Fails("--created-since")
        );
        // asked from 2026-11-30, which starts at 2026-11-29T10:00Z in UTC+14
        assert_eq!(
            earliest_by_day(since::parse("2026-12-01", 2_000_000_000).unwrap()),
            since::parse("2026-11-29T10:00Z", 2_000_000_000).unwrap()
        );
        // a filter that fails wins over an early time
        assert_eq!(
            fits(checks_of(
                "3",
                &recent(Some(at + 86_400), vec![]),
                &[],
                None,
                None
            )),
            Fit::Fails("--status")
        );
        // an older Redmine's form, the same instant
        assert_eq!(
            redmine_time("2026/12/01 19:00:00 +0900"),
            since::instant("2026-12-01T10:00:00Z")
        );
        assert_eq!(redmine_time("2026/12/01 19:00:00 0900"), None);
        let mut older = issue.clone();
        older["updated_on"] = json!("2026/12/01 19:00:00 +0900");
        assert_eq!(
            checks_of("*", &recent(Some(at), vec![]), &[], None, None)
                .of(&older, false)
                .unwrap(),
            Fit::Fits
        );
        // due: the day after is taken (Redmine reads <= in the account's zone), not later
        assert_eq!(
            fits(checks_of("*", &none, &[], Some("2026-11-29".into()), None)),
            Fit::Fits
        );
        assert_eq!(
            fits(checks_of("*", &none, &[], Some("2026-11-28".into()), None)),
            Fit::Fails("--due")
        );
        let mut odd = issue.clone();
        odd["updated_on"] = json!("2026-12-01 10:00:00");
        assert!(checks_of("*", &recent(Some(at), vec![]), &[], None, None)
            .of(&odd, false)
            .is_err());
    }

    /// #675: more is judged from Redmine's count and what it answered, at the edges of the count.
    #[test]
    fn the_next_offset_is_past_what_redmine_answered() {
        // with a count: the last item answered is the last there is, or not
        assert_eq!(next_offset(0, 25, 25, Some(26)), Some(25));
        assert_eq!(next_offset(0, 25, 25, Some(25)), None);
        assert_eq!(next_offset(0, 25, 24, Some(24)), None);
        assert_eq!(next_offset(50, 25, 25, Some(76)), Some(75));
        assert_eq!(next_offset(50, 25, 25, Some(75)), None);
        // a page capped lower than asked
        assert_eq!(next_offset(0, 25, 10, Some(30)), Some(10));
        // nothing answered: the end, whatever the count says
        assert_eq!(next_offset(100, 25, 0, Some(300)), None);
        // without a count: a full page may have more, a short one does not
        assert_eq!(next_offset(0, 25, 25, None), Some(25));
        assert_eq!(next_offset(0, 25, 24, None), None);
        assert_eq!(next_offset(0, 25, 0, None), None);
    }

    #[test]
    fn a_target_is_read_strictly() {
        let ok = Redmine
            .scope_rule(
                &s(json!({"project": "platform", "subprojects": true, "exclude": ["platform-secret"],
                    "transitions": {"New": ["In Progress"], "*": ["Closed"]}, "fields": ["subject", "cf_3"]})),
                "read",
            )
            .unwrap();
        assert_eq!(ok.root, "platform");
        assert!(ok.subtree);
        assert_eq!(ok.exclude, ["platform-secret"]);
        for (bad, says) in [
            (json!({"project": "12"}), "identifier"),
            (json!({"project": "Ops"}), "identifier"),
            (
                json!({"project": "ops", "exclude": ["x"]}),
                "subprojects: true",
            ),
            (
                json!({"project": "ops", "fields": ["project_id"]}),
                "not a field",
            ),
            (
                json!({"project": "ops", "fields": ["status_id"]}),
                "not a field",
            ),
            (
                json!({"project": "ops", "transitions": ["New"]}),
                "transitions",
            ),
            (
                json!({"project": "ops", "transitions": {"New": [{"x": 1}]}}),
                "transitions.New",
            ),
            (
                json!({"project": "ops", "subproject": true}),
                "not a setting",
            ),
            (json!({}), "project is required"),
        ] {
            let e = Redmine.scope_rule(&s(bad.clone()), "read").unwrap_err();
            assert!(e.contains(says), "{bad}: {e}");
        }
    }

    #[test]
    fn values_that_reach_a_path_are_held() {
        assert!(valid_project_ref("ops-api") && valid_project_ref("12"));
        for bad in ["../x", "a/b", "x?y", "", "A"] {
            assert!(!valid_project_ref(bad), "{bad}");
        }
        assert_eq!(segment("Start Page"), "Start%20Page");
        assert_eq!(segment("%2e"), "%252e");
        assert!(valid_title("Start Page"));
        for bad in ["..", "a/b", "a?b", "x.json", "a\nb", " "] {
            assert!(!valid_title(bad), "{bad}");
        }
    }

    #[test]
    fn a_field_is_read_back_as_it_was_set() {
        let issue = json!({"subject": "s", "priority": {"id": 4}, "estimated_hours": 2.0,
            "custom_fields": [{"id": 3, "value": "x"}], "assigned_to": null});
        assert!(same("s", &current(&issue, "subject")));
        assert!(same("4", &current(&issue, "priority_id")));
        assert!(same("2", &current(&issue, "estimated_hours")));
        assert!(same("x", &current(&issue, "cf_3")));
        assert!(same("", &current(&issue, "assigned_to_id")));
        assert!(!same("5", &current(&issue, "priority_id")));
    }
}
