//! `builtin: jira` (#651) — Jira Cloud and Jira Data Center, one kind; `deployment` says which.
//!
//! | | Cloud | Data Center |
//! |---|---|---|
//! | API | `/rest/api/3`, bodies in ADF | `/rest/api/2`, bodies as text |
//! | Credential | `email` + `api_token`, basic auth | `token`, a personal access token, bearer |
//! | Search | `POST /rest/api/3/search/jql`, `nextPageToken` | `POST /rest/api/2/search`, `startAt` |
//!
//! A target is one Jira project (`project: OPS`), narrowed by issue type and label for reading
//! and writing separately; a write is held to the reading narrowing as well (#678: an issue the
//! agent may not read is not written either). An item's scope is `[project key]`, its labels and
//! its issue type, always read from the issue as Jira has it at the time of the call: an issue
//! moved to another project is where it is now. Before a write the issue is read again here and
//! held to the target's rule, and written by its id.
//!
//! #678: issue types are compared by Jira's id. The names a target writes are looked up in the
//! project's issue types on each call that needs them; a name the project does not have (a typo,
//! a renamed type, a name in another language than the account's) refuses the call rather than
//! excluding nothing. An issue's scope then carries the target's own name for its type.

pub mod adf;
pub mod attach;
pub mod fields;
pub mod jql;
pub mod markdown;

use base64::Engine;
use hyper::{Method, StatusCode};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use super::attachment as att;
use super::since::{self, Who};
use super::{paced_in_order, Boxed, Builtin, Call, Outcome};
use crate::forge::command::{ArgKind, ArgSpec, CommandSpec};
use crate::forge::sidecar::WireError;
use crate::forge::target::{
    known_keys, required_string, string_list, ItemScope, ScopeRule, ScopedItem, WireTarget,
};
use crate::store::crypto::{self, Secret};
use jql::Narrowing;

pub struct Jira;

pub const KIND: &str = "jira";
const CLOUD: &str = "cloud";
const DATACENTER: &str = "datacenter";
/// #718: the POSTs that only read (`issue list` / `issue search`)
const SEARCHES: &[&str] = &["/search", "/search/jql"];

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
    "read_fields",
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
    "priority",
    "duedate",
];

const DEFAULT_LIMIT: i64 = 20;
const MAX_LIMIT: i64 = 100;
/// #827: the furthest `startAt` a `--next` or `--comments-offset` may name: Jira's own bound
/// (its `startAt` is an int), so every token a page gives is taken back
const MAX_START: i64 = i32::MAX as i64;
/// The longest next-page token of Jira Cloud's the sidecar passes on, sealed ([`seal_token`])
const JIRA_TOKEN_MAX: usize = 4096;
/// The longest `--next` taken: a sealed token of [`JIRA_TOKEN_MAX`], the query, and the envelope
const TOKEN_MAX: usize = 32 * 1024;
/// What a sealed token starts with: its format
const TOKEN_TAG: &str = "j1.";

/// A target's settings, read.
#[derive(Debug, Clone, Default)]
struct Target {
    project: String,
    read: Narrowing,
    write: Narrowing,
    transitions: Vec<String>,
    fields: Vec<String>,
    create_types: Vec<String>,
    /// #720: the custom fields the agent may read, by id or by the name Jira shows
    read_fields: Vec<String>,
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
        // #678: Jira's keys are upper case, and the scope compares them as they are: `ops` would
        // load and match nothing
        if project.chars().any(|c| c.is_ascii_lowercase()) {
            return Err(format!(
                "project {project:?}: a Jira project key is upper case ({})",
                project.to_ascii_uppercase()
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
        let t = Target {
            project,
            read: narrowing(s, "read")?,
            write: narrowing(s, "write")?,
            transitions: string_list(s, "transitions")?,
            fields,
            create_types: string_list(s, "create_types")?,
            read_fields: string_list(s, "read_fields")?,
        };
        // #720: looked up by name in Jira's field list, never sent as written
        if let Some(f) = t.read_fields.iter().find(|f| {
            f.trim().is_empty() || f.chars().count() > 255 || f.chars().any(char::is_control)
        }) {
            return Err(format!(
                "read_fields: {f:?} is not a field's id or name (customfield_10010, Story Points)"
            ));
        }
        for (key, xs) in [
            ("read_types", &t.read.types),
            ("read_exclude_types", &t.read.exclude_types),
            ("write_types", &t.write.types),
            ("write_exclude_types", &t.write.exclude_types),
            ("create_types", &t.create_types),
            ("read_labels", &t.read.labels),
            ("read_exclude_labels", &t.read.exclude_labels),
            ("write_labels", &t.write.labels),
            ("write_exclude_labels", &t.write.exclude_labels),
        ] {
            if xs.iter().any(|x| x.trim().is_empty()) {
                return Err(format!("{key}: an empty name"));
            }
        }
        // a write is held to both narrowings: one that nothing could pass is a mistake
        for (what, r, w) in [
            ("labels", &t.read.labels, &t.write.labels),
            ("types", &t.read.types, &t.write.types),
        ] {
            if !r.is_empty() && !w.is_empty() && both(folded(r), folded(w)).is_empty() {
                return Err(format!(
                    "read_{what} and write_{what} have none in common: a write needs an issue the target lets the agent read, so nothing could be written (a type written by name in one and by id in the other is compared as written: write it the same way in both)"
                ));
            }
        }
        Ok(t)
    }

    /// The rule, its type and label names folded to lower case as an item's scope is
    /// ([`scope_of`]): a name written in another case than Jira's still excludes. #678: a write's
    /// rule is the reading narrowing's and the writing one's together — every exclusion of both;
    /// where both take only some types or labels, those both take.
    fn rule(&self, permission: &str) -> ScopeRule {
        let r = &self.read;
        let mut rule = ScopeRule {
            root: self.project.clone(),
            subtree: false,
            labels_only: folded(&r.labels),
            labels_exclude: folded(&r.exclude_labels),
            kinds_only: folded(&r.types),
            kinds_exclude: folded(&r.exclude_types),
            ..ScopeRule::default()
        };
        if reads(permission) {
            return rule;
        }
        let w = &self.write;
        rule.labels_exclude = union(rule.labels_exclude, folded(&w.exclude_labels));
        rule.kinds_exclude = union(rule.kinds_exclude, folded(&w.exclude_types));
        rule.labels_only = both(rule.labels_only, folded(&w.labels));
        rule.kinds_only = both(rule.kinds_only, folded(&w.types));
        rule
    }

    /// The issue type names (folded) a command needing `permission` is held to: those its rule
    /// names, and for `create` the types it creates. Empty: no type needs looking up.
    fn type_names(&self, permission: &str) -> Vec<String> {
        let mut out = folded(&self.read.types);
        out = union(out, folded(&self.read.exclude_types));
        if !reads(permission) {
            out = union(out, folded(&self.write.types));
            out = union(out, folded(&self.write.exclude_types));
        }
        if permission == CREATE {
            out = union(out, folded(&self.create_types));
        }
        out
    }
}

fn folded(xs: &[String]) -> Vec<String> {
    union(Vec::new(), xs.iter().map(|x| fold(x)).collect())
}

/// Both lists' names, once each.
fn union(mut a: Vec<String>, b: Vec<String>) -> Vec<String> {
    for x in b {
        if !a.contains(&x) {
            a.push(x);
        }
    }
    a
}

/// What two "only these" lists take together: either one when the other takes anything, else
/// the names in both.
fn both(a: Vec<String>, b: Vec<String>) -> Vec<String> {
    match (a.is_empty(), b.is_empty()) {
        (true, _) => b,
        (_, true) => a,
        _ => a.into_iter().filter(|x| b.contains(x)).collect(),
    }
}

/// The issue types a target names, as the project has them (#678): each name, folded, with the
/// ids it stands for in the project.
#[derive(Debug, Default)]
struct Types(Vec<(String, Vec<String>)>);

/// A Jira id (an issue type's, an issue's): what may go into a query unquoted.
fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 18 && id.chars().all(|c| c.is_ascii_digit())
}

impl Types {
    /// `names` (folded) looked up in a project's `issueTypes`, by name or by the untranslated
    /// name Cloud gives, without case, or (#716) by id. A name the project does not have, or two names for one
    /// type, is the operator's to fix: said for them (`sgw check`), never guessed at.
    fn resolve(names: &[String], issue_types: &[Value]) -> Result<Types, String> {
        let mut out: Vec<(String, Vec<String>)> = Vec::new();
        let mut missing: Vec<&str> = Vec::new();
        for n in names {
            let mut ids: Vec<String> = issue_types
                .iter()
                .filter(|t| {
                    [s(t, &["name"]), s(t, &["untranslatedName"])]
                        .iter()
                        .any(|x| !x.is_empty() && fold(x) == *n)
                })
                .map(|t| s(t, &["id"]).to_string())
                .filter(|id| valid_id(id))
                .collect();
            // #716: a type written by its id, where no type has it for a name
            if ids.is_empty() && valid_id(n) && issue_types.iter().any(|t| s(t, &["id"]) == n) {
                ids.push(n.clone());
            }
            ids.sort();
            ids.dedup();
            if ids.is_empty() {
                missing.push(n);
            } else {
                out.push((n.clone(), ids));
            }
        }
        if !missing.is_empty() {
            let has: Vec<String> = issue_types
                .iter()
                .map(|t| format!("{} ({})", s(t, &["name"]), s(t, &["id"])))
                .collect();
            return Err(format!(
                "the project has no issue type {} (misspelt, renamed, or in another language than the sidecar's account?); it has {}",
                missing.join(", "),
                has.join(", ")
            ));
        }
        for (i, (a, ai)) in out.iter().enumerate() {
            if let Some((b, _)) = out[i + 1..]
                .iter()
                .find(|(_, bi)| ai.iter().any(|x| bi.contains(x)))
            {
                return Err(format!(
                    "{a} and {b} are one issue type in the project; write one name (or id) for it"
                ));
            }
        }
        Ok(Types(out))
    }

    /// The ids of `names` (as a target writes them), for a query.
    fn ids(&self, names: &[String]) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for n in names {
            let n = fold(n);
            for (_, ids) in self.0.iter().filter(|(m, _)| *m == n) {
                out = union(out, ids.clone());
            }
        }
        out
    }

    /// The kind of an issue for its scope: the target's name for its type, found by id. A type
    /// the target does not name keeps its own name, made unlike any the target writes; an issue
    /// whose type has no id cannot be placed.
    fn kind(&self, issue: &Value) -> Option<String> {
        let id = s(issue, &["fields", "issuetype", "id"]);
        if !valid_id(id) {
            return None;
        }
        if let Some((n, _)) = self.0.iter().find(|(_, ids)| ids.iter().any(|x| x == id)) {
            return Some(n.clone());
        }
        let own = fold(s(issue, &["fields", "issuetype", "name"]));
        Some(if self.0.iter().any(|(n, _)| *n == own) {
            format!("{own} (id {id})")
        } else {
            own
        })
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

/// #716: what `meta --kind` takes, in the order `meta` lists them
const META_KINDS: &[&str] = &["type", "status", "priority", "version", "component"];

const READ: &str = "read";
const COMMENT: &str = "comment";
const TRANSITION: &str = "transition";
const UPDATE: &str = "update";
const CREATE: &str = "create";
/// #685: fetching an attachment's content; listing them is `read`. Either is reading: held to
/// the reading narrowing only
const ATTACHMENT: &str = super::attachment::PERMISSION;

/// Whether `permission` only reads, and is held to the reading narrowing alone.
fn reads(permission: &str) -> bool {
    permission == READ || permission == ATTACHMENT
}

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
        aliases: Vec::new(),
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
        file: false,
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
        let headers = [
            ("Authorization", self.auth.as_str()),
            ("Accept", "application/json"),
            // DC refuses a write without it when XSRF checks are on
            ("X-Atlassian-Token", "no-check"),
        ];
        // #718: a search is a POST that reads; it is not the command's write
        let up = &self.call.upstream;
        if method == Method::POST && SEARCHES.iter().any(|s| path.ends_with(s)) {
            up.send_read(method, &path, &headers, body).await
        } else {
            up.send(method, &path, &headers, body).await
        }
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

    /// The issue as Jira has it now, or `None` where Jira does not show it to the sidecar's
    /// account (404, or 403): either is answered like an issue outside the target, which a
    /// refusal of its own would tell apart.
    async fn issue_if_shown(
        &self,
        key: &str,
        fields: &[String],
    ) -> Result<Option<Value>, WireError> {
        match self.issue(key, fields).await {
            Ok(i) => Ok(Some(i)),
            Err(e) if [403, 404].contains(&e.status) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Jira's field list (#678, #720).
    async fn field_list(&self) -> Result<Value, WireError> {
        self.ok(Method::GET, "/field", None, "the field list").await
    }

    /// #720: the target's `read_fields` as Jira has them, in its order; none asked of Jira when
    /// it names none. A field Jira does not have, or has two of by that name, refuses the call:
    /// the agent is told to ask for `sgw check`, the audit has which.
    async fn read_fields(&self, t: &Target) -> Result<Vec<fields::Field>, WireError> {
        Ok(self.fields_known(t, false).await?.0)
    }

    /// [`Self::read_fields`], and with `all` (#792) every custom field Jira lists, read from one
    /// field list; with neither, Jira is not asked.
    async fn fields_known(
        &self,
        t: &Target,
        all: bool,
    ) -> Result<(Vec<fields::Field>, Vec<fields::Field>), WireError> {
        if t.read_fields.is_empty() && !all {
            return Ok((Vec::new(), Vec::new()));
        }
        let refused = |why: &str| {
            self.call.upstream.note(why);
            err(
                StatusCode::SERVICE_UNAVAILABLE,
                if t.read_fields.is_empty() {
                    "Jira's field list could not be read, so nothing was done; ask a human to run `sgw check`, which says why"
                } else {
                    "the target's read_fields could not be looked up in Jira, so nothing was done; ask a human to run `sgw check`, which says why"
                },
            )
        };
        let (status, v) = self.send(Method::GET, "/field", None).await?;
        if !(200..300).contains(&status) {
            if status == 401 || status == 429 {
                return Err(upstream_error(status, &v, "the field list"));
            }
            return Err(refused(&format!("the field list: {status}")));
        }
        let catalog = fields::catalog(&v);
        let read = fields::resolve(&t.read_fields, &catalog).map_err(|e| refused(&e))?;
        Ok((read, catalog))
    }

    /// #678: the issue types a command needing `permission` is held to, looked up in the
    /// target's project; `None` when the target names none. A name the project does not have
    /// refuses the call: the agent is told to ask for `sgw check`, the audit has which.
    async fn types(&self, t: &Target, permission: &str) -> Result<Option<Types>, WireError> {
        let names = t.type_names(permission);
        if names.is_empty() {
            return Ok(None);
        }
        let refused = |why: &str| {
            self.call.upstream.note(why);
            err(
                StatusCode::SERVICE_UNAVAILABLE,
                "the target's issue types could not be looked up in its Jira project, so nothing was done; ask a human to run `sgw check`, which says why",
            )
        };
        let (status, v) = self
            .send(Method::GET, &format!("/project/{}", t.project), None)
            .await?;
        if !(200..300).contains(&status) {
            if status == 401 || status == 429 {
                return Err(upstream_error(status, &v, "the project"));
            }
            return Err(refused(&format!("project {}: {status}", t.project)));
        }
        let Some(list) = v["issueTypes"].as_array() else {
            return Err(refused("the project's answer has no issueTypes"));
        };
        Types::resolve(&names, list)
            .map(Some)
            .map_err(|e| refused(&e))
    }

    /// #676 / #694: `--type`, `--status`, `--priority` or `--version` as the ids Jira has for the
    /// name: the name as Jira shows it (in the account's language), else the untranslated one,
    /// without case, else (#716) an id among them. Only what the target can show is looked in
    /// ([`Api::values`]). A name not found is refused with the names there are — unless Jira
    /// gives no untranslated name for some of them (Data Center's statuses, priorities, versions,
    /// and its Jira Software issue types), where the name may be an untranslated one: it is then
    /// sent quoted, and a 400 for it is that refusal ([`Named::Quoted`]). An id not found (any
    /// value that reads as a number, [`id_like`]) is refused here: never sent, as Jira may read a
    /// quoted number as an id.
    async fn named(
        &self,
        t: &Target,
        types: Option<&Types>,
        flag: &str,
        name: &str,
    ) -> Result<Named, WireError> {
        // #710: with the project's issue types the target does not read
        let (list, hidden) = self.values_and_hidden(t, types, flag).await?;
        let ids = ids_named(&list, name);
        if !ids.is_empty() {
            return Ok(Named::Ids(ids));
        }
        let refusal = format!(
            "--{flag} {:?} is not one Jira has here; it has: {}",
            name.trim(),
            names_of(&list)
        );
        // #710: a type the target does not read is refused as one Jira does not have, not sent
        // quoted (an empty list would tell it apart from a missing one)
        if !ids_named(&hidden, name).is_empty() {
            return Err(err(StatusCode::BAD_REQUEST, refusal));
        }
        // #710: Data Center gives Jira Software's issue types (Story, Epic) no untranslated
        // name beside the others: refused here only where every entry has one
        if id_like(name)
            || (!list.is_empty() && list.iter().all(|x| !s(x, &["untranslatedName"]).is_empty()))
        {
            return Err(err(StatusCode::BAD_REQUEST, refusal));
        }
        Ok(Named::Quoted(refusal))
    }

    /// #716: the values of one kind (`type`, `status`, `priority`, `version`, `component`) the
    /// target can show, each `{id, name, untranslatedName?}` as Jira gives it: not an issue type
    /// its reading narrowing leaves out, nor a status only such a type has. A status shared by
    /// two types comes once per type.
    async fn values(
        &self,
        t: &Target,
        types: Option<&Types>,
        kind: &str,
    ) -> Result<Vec<Value>, WireError> {
        Ok(self.values_and_hidden(t, types, kind).await?.0)
    }

    /// [`Api::values`], and for `type` the project's issue types the target does not read.
    async fn values_and_hidden(
        &self,
        t: &Target,
        types: Option<&Types>,
        kind: &str,
    ) -> Result<(Vec<Value>, Vec<Value>), WireError> {
        // an issue type the target reads, by its id
        let only = types.map(|ty| ty.ids(&t.read.types)).unwrap_or_default();
        let excluded = types
            .map(|ty| ty.ids(&t.read.exclude_types))
            .unwrap_or_default();
        let readable = |id: &str| {
            (t.read.types.is_empty() || only.iter().any(|x| x == id))
                && !excluded.iter().any(|x| x == id)
        };
        let project = |what: &str, desc: &str| {
            let path = format!("/project/{}{what}", t.project);
            let desc = format!("the project's {desc}");
            async move { self.ok(Method::GET, &path, None, &desc).await }
        };
        if kind == "type" {
            return Ok(project("", "issue types").await?["issueTypes"]
                .as_array()
                .into_iter()
                .flatten()
                .cloned()
                .partition(|x| readable(s(x, &["id"]))));
        }
        let list = match kind {
            // per issue type, each with its statuses
            "status" => project("/statuses", "statuses")
                .await?
                .as_array()
                .into_iter()
                .flatten()
                .filter(|x| readable(s(x, &["id"])))
                .flat_map(|x| x["statuses"].as_array().cloned().unwrap_or_default())
                .collect(),
            "version" => project("/versions", "versions")
                .await?
                .as_array()
                .cloned()
                .unwrap_or_default(),
            "component" => project("/components", "components")
                .await?
                .as_array()
                .cloned()
                .unwrap_or_default(),
            // #843: for `--jql` only; Jira's resolutions, `[{id, name}]` (as remembered)
            "resolution" => self
                .ok(Method::GET, "/resolution", None, "the resolutions")
                .await?
                .as_array()
                .cloned()
                .unwrap_or_default(),
            _ => self.priorities().await?,
        };
        Ok((list, Vec::new()))
    }

    /// #716: `create`'s `--type` as the target's `create_types` writes it: as given when it is
    /// one of them (without case); else the entry that is the same issue type in the project, so
    /// `--type 10001` is `create_types: [Task]`'s Task and `--type タスク` is `[10001]`'s. As
    /// given when none is: [`Jira::to_create`] refuses it.
    async fn create_kind(&self, t: &Target, given: &str) -> Result<String, WireError> {
        let given = given.trim().to_string();
        if t.create_types.is_empty()
            || t.create_types
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&given))
        {
            return Ok(given);
        }
        let v = self
            .ok(
                Method::GET,
                &format!("/project/{}", t.project),
                None,
                "the project's issue types",
            )
            .await?;
        let list = v["issueTypes"].as_array().cloned().unwrap_or_default();
        let want = ids_named(&list, &given);
        // a target whose types are not all there is refused by `types`, with `sgw check`
        let Ok(ty) = Types::resolve(&folded(&t.create_types), &list) else {
            return Ok(given);
        };
        Ok(t.create_types
            .iter()
            .find(|c| {
                ty.ids(std::slice::from_ref(c))
                    .iter()
                    .any(|i| want.contains(i))
            })
            .cloned()
            .unwrap_or(given))
    }

    /// #678 Q8: the priorities. Cloud pages them (`/priority/search`); a site without it, and Data
    /// Center, list them at once (`/priority`).
    async fn priorities(&self) -> Result<Vec<Value>, WireError> {
        if self.cloud {
            let mut out: Vec<Value> = Vec::new();
            let mut ids: std::collections::HashSet<String> = std::collections::HashSet::new();
            let mut start = 0;
            // #827: every page, to the last; a page that brings nothing ends it too; a safety on
            // the pages, said as such
            for _ in 0..PRIORITY_PAGES {
                let (status, v) = self
                    .send(
                        Method::GET,
                        &format!("/priority/search?startAt={start}&maxResults=100"),
                        None,
                    )
                    .await?;
                if status == 404 && start == 0 {
                    break;
                }
                if !(200..300).contains(&status) {
                    return Err(upstream_error(status, &v, "the priorities"));
                }
                let page = v["values"].as_array().cloned().unwrap_or_default();
                let got = page.len();
                // a Jira that answers the same page again does not move on
                let new: Vec<Value> = page
                    .into_iter()
                    .filter(|x| x["id"].is_null() || ids.insert(x["id"].to_string()))
                    .collect();
                let stuck = new.is_empty();
                out.extend(new);
                if stuck || v["isLast"].as_bool().unwrap_or(true) {
                    return Ok(out);
                }
                start += got;
            }
            if !out.is_empty() {
                return Err(err(
                    StatusCode::BAD_GATEWAY,
                    format!("Jira's priorities did not end within {PRIORITY_PAGES} pages; report it to a human"),
                ));
            }
        }
        let v = self
            .ok(Method::GET, "/priority", None, "the priorities")
            .await?;
        Ok(v.as_array().cloned().unwrap_or_default())
    }
}

/// #678: the ids of the custom fields of Jira's field list that hold rich text (a paragraph
/// field, `textarea`): Cloud takes them in ADF only.
fn rich_text_fields(list: &Value) -> Vec<String> {
    list.as_array()
        .map(|xs| {
            xs.iter()
                .filter(|f| s(f, &["schema", "custom"]).ends_with(":textarea"))
                .map(|f| s(f, &["id"]).to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// What a filter's name became ([`Api::named`]).
enum Named {
    /// The ids Jira has for it
    Ids(Vec<String>),
    /// None found where Jira gives some entries no untranslated name: the name goes quoted, and
    /// if Jira refuses it, this is the answer
    Quoted(String),
}

/// The ids of the entries (issue types, statuses, priorities, versions) whose name is `name`,
/// without case; only if none, those whose untranslated name is; only if none, `name` itself
/// when it is the id of one of them (#716).
fn ids_named(list: &[Value], name: &str) -> Vec<String> {
    let want = fold(name.trim());
    let by = |field: &str| {
        let mut ids: Vec<String> = list
            .iter()
            .filter(|x| {
                let n = s(x, &[field]);
                !n.is_empty() && fold(n) == want
            })
            .map(|x| s(x, &["id"]).to_string())
            .filter(|id| valid_id(id))
            .collect();
        ids.sort();
        ids.dedup();
        ids
    };
    let shown = by("name");
    if !shown.is_empty() {
        return shown;
    }
    let untranslated = by("untranslatedName");
    if !untranslated.is_empty() {
        return untranslated;
    }
    // #716: an id, only one the list has
    match id_of_value(name) {
        Some(id) if list.iter().any(|x| s(x, &["id"]) == id) => vec![id],
        _ => Vec::new(),
    }
}

/// #843: the ids of the entries (statuses, priorities, issue types, resolutions) whose name as
/// Jira shows it is `value`, without case, for `--jql`: Data Center's JQL matches such a value by
/// its untranslated name or its id only. None when `value` is an untranslated name, or reads as
/// a number (an id, sent as written), or no entry has it as its name. An entry Jira gives no
/// untranslated name beside (Data Center's statuses and priorities) is taken as translated
/// unless the account's language is `english`.
fn translated_ids(list: &[Value], value: &str, english: bool) -> Option<Vec<String>> {
    let want = fold(value.trim());
    if want.is_empty()
        || id_like(value)
        || list
            .iter()
            .any(|x| fold(s(x, &["untranslatedName"])) == want)
    {
        return None;
    }
    let mut ids: Vec<String> = list
        .iter()
        .filter(|x| fold(s(x, &["name"])) == want)
        // in English, a name with no untranslated one beside is the untranslated one
        .filter(|x| !(english && s(x, &["untranslatedName"]).is_empty()))
        .map(|x| s(x, &["id"]).to_string())
        .filter(|id| valid_id(id))
        .collect();
    ids.sort();
    ids.dedup();
    (!ids.is_empty()).then_some(ids)
}

/// #843: whether the sidecar's account reads Jira in English, by `/myself`'s answer (`locale`,
/// as remembered: `en_US`), where the names Jira shows are the untranslated ones. Not known (no
/// locale, or Jira did not answer): not English, and a name goes as its id, which is the same
/// entry either way.
fn reads_english(myself: Option<&Result<(u16, Value), WireError>>) -> bool {
    let Some(Ok((status, v))) = myself else {
        return false;
    };
    let locale = s(v, &["locale"]).to_ascii_lowercase();
    (200..300).contains(status)
        && (locale == "en" || locale.starts_with("en_") || locale.starts_with("en-"))
}

/// #843: the line that says which of `--jql`'s values went as ids, each once; none when none
/// did.
fn by_id_note(by_id: &[jql::ById]) -> Option<String> {
    let mut each: Vec<String> = Vec::new();
    for b in by_id {
        // as data: quoted, a control character escaped
        let one = format!("{} {:?} as {}", b.field, b.given, b.ids.join(", "));
        if !each.contains(&one) {
            each.push(one);
        }
    }
    (!each.is_empty()).then(|| {
        format!(
            "--jql: sent by id (Jira matches these names only by id): {}",
            each.join("; ")
        )
    })
}

/// #716: whether a filter's value reads as a number (`10002`, `+10002`, `-5`, `10002.0`): Jira
/// may take such a value, quoted or not, as an id, so it is looked up as one and never sent.
fn id_like(v: &str) -> bool {
    let v = v.trim();
    let v = v.strip_prefix(['+', '-']).unwrap_or(v);
    let (int, frac) = v.split_once('.').unwrap_or((v, "0"));
    !int.is_empty()
        && int.bytes().all(|b| b.is_ascii_digit())
        && !frac.is_empty()
        && frac.bytes().all(|b| b == b'0')
}

/// #716: the id a number-like value names (`+10002`, `10002.0` → `10002`); none for a negative
/// one, or one too long to be an id.
fn id_of_value(v: &str) -> Option<String> {
    if !id_like(v) || v.trim().starts_with('-') {
        return None;
    }
    let v = v.trim().trim_start_matches('+');
    let int = v.split_once('.').map_or(v, |(i, _)| i);
    valid_id(int).then(|| int.to_string())
}

/// The names of the entries as Jira shows them, once each, for a refusal: at most 50, one line.
fn names_of(list: &[Value]) -> String {
    let mut names: Vec<String> = Vec::new();
    for x in list {
        let n: String = s(x, &["name"])
            .chars()
            .filter(|c| !c.is_control())
            .collect();
        if !n.is_empty() && !names.contains(&n) {
            names.push(n);
        }
    }
    let more = names.len() > 50;
    names.truncate(50);
    let mut out = names.join(", ");
    if more {
        out.push_str(", …");
    }
    out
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
        // a paced sidecar answers a 429 in Upstream::send (#718); this is for an unpaced client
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

/// Where an issue is, from what Jira says of it, its labels and type folded ([`fold`]); with
/// `types`, its type as the target names it ([`Types::kind`]). Without a project, or without a
/// type id where types are compared, it cannot be placed: no scope.
fn scope_of(issue: &Value, types: Option<&Types>) -> Option<ItemScope> {
    let project = s(issue, &["fields", "project", "key"]);
    if project.is_empty() {
        return None;
    }
    let kind = match types {
        Some(t) => t.kind(issue)?,
        None => fold(s(issue, &["fields", "issuetype", "name"])),
    };
    Some(ItemScope {
        path: vec![project.to_string()],
        labels: labels_of(issue).iter().map(|l| fold(l)).collect(),
        kind,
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

/// `a, b,,c` as the labels `a`, `b`, `c`.
fn split_labels(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect()
}

/// #676: one issue of a listing, as the agent gets it: short, the keys Redmine's has where they
/// mean the same, and a line to read — what `sgw-agent` prints. The whole issue is `issue show`'s.
/// #720: the target's custom fields, short, before the type and summary (free text stays last).
fn listed(issue: &Value, custom: &[(fields::Field, fields::Shown)]) -> Value {
    let mut v = summary_of(issue);
    let f = &issue["fields"];
    let (priority, due) = (s(f, &["priority", "name"]), s(f, &["duedate"]));
    v["priority"] = Value::from(priority);
    v["due"] = Value::from(due);
    let mut line = format!(
        "{} {} | {priority}",
        s(issue, &["key"]),
        s(f, &["status", "name"])
    );
    let assignee_id = user_id(&f["assignee"]);
    line.push_str(&if assignee_id.is_empty() {
        " | unassigned".to_string()
    } else {
        format!(" | {} ({assignee_id})", s(f, &["assignee", "displayName"]))
    });
    if !due.is_empty() {
        line.push_str(&format!(" | due {due}"));
    }
    line.push_str(&format!(" | updated {}", s(f, &["updated"])));
    for (field, shown) in custom {
        line.push_str(&format!(
            " | {}: {}",
            name_line(&field.name),
            short(&shown.text)
        ));
    }
    if !custom.is_empty() {
        v["custom_fields"] = custom_json(custom, &|_, sh| {
            let lines = sh.text.lines().count();
            (lines > 1).then(|| (Value::Null, elsewhere(lines, "lines")))
        });
    }
    line.push_str(&format!(
        " | [{}] {}",
        s(f, &["issuetype", "name"]),
        s(f, &["summary"])
    ));
    // one line, whatever a summary or a name holds
    v["line"] = Value::from(line.replace(|c: char| c.is_control(), " "));
    v
}

/// #720: text without the characters a line drops ([`markdown::hidden`]); line breaks kept.
fn unhidden_text(v: &str) -> String {
    v.chars().filter(|c| !markdown::hidden(*c)).collect()
}

/// #720: a value's strings without the characters a line drops ([`markdown::hidden`]); line
/// breaks and tabs kept.
fn unhidden(v: &Value) -> Value {
    match v {
        Value::String(x) => Value::String(x.chars().filter(|c| !markdown::hidden(*c)).collect()),
        Value::Array(xs) => Value::Array(xs.iter().map(unhidden).collect()),
        Value::Object(o) => {
            Value::Object(o.iter().map(|(k, x)| (k.clone(), unhidden(x))).collect())
        }
        other => other.clone(),
    }
}

/// #720: a custom field's value in `issue show`: one line, hidden characters dropped
/// ([`one_line`]), at most [`markdown::BODY_MAX`] characters, as a body is bounded.
fn custom_value(v: &str) -> String {
    let one = one_line(v);
    if one.chars().count() <= markdown::BODY_MAX {
        return one;
    }
    let mut out: String = one.chars().take(markdown::BODY_MAX).collect();
    out.push_str(" … (cut)");
    out
}

/// #720: a custom field's value in a listing's line, as it is when it is one short line. Masking
/// runs after the sidecar, on lines (#727): a value cut, joined onto one line or with its `|`
/// changed could carry a secret the masker no longer finds, so such a value is only counted.
fn short(v: &str) -> String {
    let lines = v.lines().count();
    if lines > 1 {
        return elsewhere(lines, "lines");
    }
    let n = v.chars().count();
    if n > 80 || v.contains('|') || v.chars().any(char::is_control) {
        return elsewhere(n, "characters");
    }
    v.chars().filter(|c| !markdown::hidden(*c)).collect()
}

/// #720: what a listing says in place of a value `issue show` has.
fn elsewhere(n: usize, what: &str) -> String {
    format!("({n} {what}; issue show has it)")
}

/// #720: a custom field's name in a listing's line: one line, no `|` (the line's separator). A
/// name is the operator's Jira's, not a value to mask.
fn name_line(v: &str) -> String {
    one_line(v).replace('|', "/")
}

/// #720: whether a custom field's value is shown as a block of its own in `issue show`, as the
/// description is: rich text (Cloud's ADF), or a value of any type shown as more than one line.
/// Masking reads tables and code blocks line by line, so such a value is never joined onto one
/// line.
fn is_block(f: &fields::Field, raw: &Value, sh: &fields::Shown) -> bool {
    sh.text.lines().count() > 1 || (is_rich(f, raw))
}

/// #720: a text field's value the description's renderer takes: Cloud's ADF, or text of more than
/// one line (Data Center's wiki markup). Any other block is its shown text, line breaks kept.
fn is_rich(f: &fields::Field, raw: &Value) -> bool {
    f.kind == fields::Kind::Text
        && (raw.is_object() || raw.as_str().is_some_and(|s| s.lines().count() > 1))
}

/// #720: another value and text for a custom field in `--json` ([`custom_json`]).
type Instead<'a> = dyn Fn(&fields::Field, &fields::Shown) -> Option<(Value, String)> + 'a;

/// #720: the custom fields of an issue as `--json` has them: id, the name Jira shows, the value
/// by its type, and its text, line breaks kept. `instead` gives another value and text for a
/// field (a block as `show` renders it, a count in a listing).
fn custom_json(custom: &[(fields::Field, fields::Shown)], instead: &Instead<'_>) -> Value {
    Value::Array(
        custom
            .iter()
            .map(|(f, sh)| {
                let (value, text) = instead(f, sh)
                    .unwrap_or_else(|| (unhidden(&sh.value), unhidden_text(&sh.text)));
                let mut v =
                    json!({"id": f.id, "name": one_line(&f.name), "value": value, "text": text});
                if sh.outside > 0 {
                    v["outside_target"] = json!(sh.outside);
                }
                if sh.unread > 0 {
                    v["not_looked_up"] = json!(sh.unread);
                }
                v
            })
            .collect(),
    )
}

/// #720: the target's custom fields of `issue`, shown; an issue key a value names is shown only
/// when it is among `inside`.
/// #827: the issue keys the custom fields name, looked up: those in the target, and those not
/// looked up within one call's requests
#[derive(Debug, Default)]
struct Looked {
    inside: Vec<String>,
    unread: Vec<String>,
}

/// #827: the keys a 400 of Jira's says it does not have (as remembered: "An issue with key
/// 'OPS-9' does not exist for field 'issuekey'.")
fn missing_keys(v: &Value) -> Vec<String> {
    v["errorMessages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|m| m.contains("does not exist"))
        .filter_map(|m| m.split('\'').nth(1))
        .filter(|k| valid_issue_key(k))
        .map(String::from)
        .collect()
}

fn custom_of(
    issue: &Value,
    read: &[fields::Field],
    looked: &Looked,
) -> Vec<(fields::Field, fields::Shown)> {
    let is_in = |k: &str| {
        if looked.inside.iter().any(|x| x == k) {
            Some(true)
        } else if looked.unread.iter().any(|x| x == k) {
            None
        } else {
            Some(false)
        }
    };
    read.iter()
        .map(|f| {
            let v = &issue["fields"][f.id.as_str()];
            (f.clone(), fields::show(&f.kind, v, &is_in))
        })
        .collect()
}

/// #720: the issue keys the custom fields of `issues` name, once each.
fn custom_keys(issues: &[&Value], read: &[fields::Field]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for i in issues {
        for f in read {
            for k in fields::issue_keys(&f.kind, &i["fields"][f.id.as_str()]) {
                if !out.contains(&k) {
                    out.push(k);
                }
            }
        }
    }
    out
}

/// #827: every issue a lookup's search finds, page after page: the same `body` each time, with
/// Cloud's `nextPageToken` or Data Center's `startAt`. Ends on the last page, on a page that
/// brings no issue not seen before (a Jira that does not move on), or once it has found every
/// issue the query names (`maxResults` of them, a batch, each `asked`). A refused page ends it:
/// what the pages before it found, and the refusal (its status and Jira's answer).
///
/// Each request takes one of `left`; with none left it ends, and says it is not complete
/// (`false`).
async fn search_every_page(
    api: &Api<'_>,
    body: Value,
    asked: impl Fn(&Value) -> bool,
    left: &mut usize,
) -> Result<(Vec<Value>, Option<(u16, Value)>, bool), WireError> {
    let path = if api.cloud { "/search/jql" } else { "/search" };
    let mut out: Vec<Value> = Vec::new();
    let mut ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut token: Option<String> = None;
    let mut start: i64 = 0;
    let most = body["maxResults"].as_u64().unwrap_or(0) as usize;
    loop {
        let mut b = body.clone();
        if api.cloud {
            if let Some(t) = &token {
                b["nextPageToken"] = json!(t);
            }
        } else {
            b["startAt"] = json!(start);
        }
        if *left == 0 {
            return Ok((out, None, false));
        }
        *left -= 1;
        let (status, v) = api.send(Method::POST, path, Some(&b)).await?;
        if !(200..300).contains(&status) {
            return Ok((out, Some((status, v)), true));
        }
        let page = v["issues"].as_array().cloned().unwrap_or_default();
        let got = page.len() as i64;
        let before = out.len();
        out.extend(
            page.into_iter()
                .filter(|i| ids.insert(s(i, &["id"]).to_string())),
        );
        if out.iter().filter(|i| asked(i)).count() >= most {
            return Ok((out, None, true));
        }
        // a page that brings nothing new: the end when it says so, else a Jira that does not
        // move on, and what it did not give is not looked up
        if out.len() == before {
            let last = if api.cloud {
                v["isLast"].as_bool() == Some(true)
                    || v["nextPageToken"].as_str().is_none_or(str::is_empty)
            } else {
                start.saturating_add(got) >= v["total"].as_i64().unwrap_or(0)
            };
            return Ok((out, None, last));
        }
        if api.cloud {
            match v["nextPageToken"].as_str().filter(|t| !t.is_empty()) {
                Some(t) if v["isLast"].as_bool() != Some(true) && token.as_deref() != Some(t) => {
                    token = Some(t.to_string());
                }
                _ => return Ok((out, None, true)),
            }
        } else {
            start = start.saturating_add(got);
            if start >= v["total"].as_i64().unwrap_or(0) {
                return Ok((out, None, true));
            }
        }
    }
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
            let at = since::parse_in(w, now, &zone(call)?).map_err(bad)?;
            Some(since::minutes_back(at, now))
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
    a.extend(since::filter_args());
    a
}

/// The zone a listing's dates are read in (#676): `--tz`, else the sidecar's `timezone`, else UTC.
fn zone(call: &Call<'_>) -> Result<since::Zone, WireError> {
    since::Zone::of(call.arg_str("tz"), call.service.timezone.as_deref())
        .map_err(|e| err(StatusCode::BAD_REQUEST, e))
}

/// A listing's message: the zone its dates were read in, when not UTC; `note` (#843); then
/// where to go on, last, as `more: --next <token>` (#676, the same words as Redmine's).
fn listing_message(
    call: &Call<'_>,
    note: Option<String>,
    next: Option<String>,
) -> Result<Option<String>, WireError> {
    let mut lines: Vec<String> = Vec::new();
    let z = zone(call)?;
    let reads_a_date = ["since", "created-since", "due"]
        .iter()
        .any(|f| call.arg_str(f).is_some());
    if !z.is_utc() && reads_a_date {
        lines.push(format!("dates read in {}", z.name()));
    }
    lines.extend(note);
    if let Some(n) = next {
        lines.push(format!("more: --next {n}"));
    }
    Ok((!lines.is_empty()).then(|| lines.join("\n")))
}

/// `--status`: Jira's status categories for the words, a status by its name otherwise.
#[derive(Debug, Clone, PartialEq)]
enum Status {
    Open,
    Closed,
    All,
    Named(String),
}

/// The ticket filters of a listing (#676), read and checked before anything is asked of Jira.
#[derive(Debug, Default)]
struct Filters {
    status: Option<Status>,
    kind: Option<String>,
    priority: Option<String>,
    version: Option<String>,
    parent: Option<String>,
    due: Option<since::Due>,
    label: Option<String>,
    /// minutes back from now
    created: Option<i64>,
}

/// #700: a label as Jira can hold one: one word — no space or other whitespace — of at most 255
/// characters. Refused before anything is asked of Jira, with why.
fn label_arg(flag: &str, l: &str) -> Result<String, WireError> {
    let t = name_arg(flag, l)?;
    if t.chars().any(char::is_whitespace) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            format!("--{flag} {l:?}: a Jira label has no spaces"),
        ));
    }
    Ok(t)
}

/// A name the agent filters by, as JQL will quote it: not empty, one line, not too long.
fn name_arg(flag: &str, s: &str) -> Result<String, WireError> {
    let t = s.trim();
    if t.is_empty() || t.chars().count() > 255 || t.chars().any(char::is_control) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            format!("--{flag} {s:?}: a name as Jira shows it (one line, up to 255 characters)"),
        ));
    }
    Ok(t.to_string())
}

fn filters(call: &Call<'_>) -> Result<Filters, WireError> {
    let bad = |e: String| err(StatusCode::BAD_REQUEST, e);
    let name = |flag: &str| call.arg_str(flag).map(|s| name_arg(flag, s)).transpose();
    let status = match call.arg_str("status").map(str::trim) {
        None => None,
        // the words as written; a status that is called `Open` is `--status Open`
        Some("open") => Some(Status::Open),
        Some("closed") => Some(Status::Closed),
        Some("all") => Some(Status::All),
        Some(s) => Some(Status::Named(name_arg("status", s)?)),
    };
    let parent = match call.arg_str("parent").map(str::trim) {
        None => None,
        Some(k) if valid_issue_key(k) => Some(k.to_string()),
        Some(k) => return Err(bad(format!("--parent {k:?}: an issue key (OPS-12) or id"))),
    };
    let now = since::now();
    let created = call
        .arg_str("created-since")
        .map(|w| {
            since::parse_in(w, now, &zone(call)?)
                .map(|at| since::minutes_back(at, now))
                .map_err(|e| bad(e.replacen("--since", "--created-since", 1)))
        })
        .transpose()?;
    Ok(Filters {
        status,
        kind: name("type")?,
        priority: name("priority")?,
        version: name("version")?,
        parent,
        due: call
            .arg_str("due")
            .map(since::due)
            .transpose()
            .map_err(bad)?,
        label: call
            .arg_str("label")
            .map(|l| label_arg("label", l))
            .transpose()?,
        created,
    })
}

/// `-90m`, as JQL takes a time relative to now: the account's time zone plays no part.
fn relative(minutes: i64) -> String {
    jql::quote(&format!("-{minutes}m"))
}

/// #792: a field the agent's `--jql` names, held to the target: a system field as it is; a
/// custom field only one the target reads, sent as `cf[N]`. Any other is refused in one message,
/// whether or not Jira has it, so that a hidden field's values cannot be searched out. `known`:
/// the target's fields and every custom field, as Jira has them; `None` before they are looked
/// up (a name is then let through, to be held to them after).
fn agent_field(
    t: &Target,
    known: Option<(&[fields::Field], &[fields::Field])>,
    r: &jql::FieldRef,
    given: &str,
) -> Result<Option<String>, String> {
    let not_read = |names: &[String]| {
        let names = if names.is_empty() {
            "it reads none".to_string()
        } else {
            names.join(", ")
        };
        format!(
            "{given} is not a field the target lets a query name: system fields, and the custom fields the target reads ({names}), by name or cf[N]"
        )
    };
    let read_names =
        |read: &[fields::Field]| read.iter().map(|f| f.name.clone()).collect::<Vec<_>>();
    if let jql::FieldRef::Name(n) = r {
        if jql::is_system(n) {
            // a custom field by a system field's name: which one Jira takes is not known here,
            // so the name is refused unless that field is read too
            if let Some((read, all)) = known {
                let want = fold(n);
                let hidden = all.iter().any(|f| {
                    !read.iter().any(|r| r.id == f.id) && names_of_field(f).any(|x| fold(x) == want)
                });
                if hidden {
                    return Err(not_read(&read_names(read)));
                }
            }
            // as a bare word, without the quotes or spaces it was given with
            return Ok((given != n).then(|| n.clone()));
        }
        if n.eq_ignore_ascii_case("text") {
            return Err(
                "text searches every text field, those the target does not read too; name the fields instead (summary ~ …, description ~ …, comment ~ …)".into(),
            );
        }
    }
    if t.read_fields.is_empty() {
        return Err(not_read(&[]));
    }
    let Some((read, _)) = known else {
        return Ok(None);
    };
    let found: Vec<&fields::Field> = match r {
        jql::FieldRef::Custom(num) => read.iter().filter(|f| &f.num == num).collect(),
        jql::FieldRef::Name(n) => {
            let want = fold(n.trim());
            let by_entry: Vec<&fields::Field> = t
                .read_fields
                .iter()
                .filter(|e| fold(e.trim()) == want)
                .flat_map(|e| fields::named(read, e))
                .collect();
            let mut found: Vec<&fields::Field> = read
                .iter()
                .filter(|f| names_of_field(f).any(|x| fold(x) == want))
                .chain(by_entry)
                .collect();
            found.sort_by(|a, b| a.id.cmp(&b.id));
            found.dedup_by(|a, b| a.id == b.id);
            found
        }
    };
    match found.as_slice() {
        [f] => Ok(Some(format!("cf[{}]", f.num))),
        [] => Err(not_read(&read_names(read))),
        many => Err(format!(
            "{given} names {} fields the target reads; write one as cf[N] ({})",
            many.len(),
            many.iter()
                .map(|f| format!("cf[{}]", f.num))
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// The names JQL may know a custom field by: its name, untranslated name, id and clause names.
fn names_of_field(f: &fields::Field) -> impl Iterator<Item = &str> {
    [f.name.as_str(), f.untranslated.as_str(), f.id.as_str()]
        .into_iter()
        .chain(f.clauses.iter().map(String::as_str))
        .filter(|x| !x.is_empty())
}

/// What [`field_text`] shows for a value it does not know the shape of.
const NOT_SHOWN: &str = "(not shown)";

/// A field's value as a line of text. #678: an object is shown by its name only; one without
/// (issue links, a parent) is not shown, since it can name issues outside the target.
fn field_text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Array(xs) => xs.iter().map(field_text).collect::<Vec<_>>().join(", "),
        Value::Object(o) => {
            if o.get("type").and_then(Value::as_str) == Some("doc") {
                return adf::to_text(v);
            }
            for k in ["displayName", "name", "value"] {
                if let Some(s) = o.get(k).and_then(Value::as_str) {
                    return s.to_string();
                }
            }
            NOT_SHOWN.to_string()
        }
        other => other.to_string(),
    }
}

/// #714: the fields `issue show` reads besides the base ones: Jira's standard fields.
const STANDARD_FIELDS: &[&str] = &[
    "resolution",
    "resolutiondate",
    "components",
    "fixVersions",
    "versions",
    "duedate",
    "parent",
    "subtasks",
    "issuelinks",
    "attachment",
];

/// #827: the most issues one lookup's query names (`id in (…)`, `issuekey in (…)`): more are
/// looked up in batches of this many, each read to its last page
const LOOKUP_BATCH: usize = 50;
/// #827: the most requests one call's lookups make (searches, and issues read alone), a safety
/// on its time: what is past them is said to be not looked up, never outside the target
const LOOKUP_REQUESTS: usize = 20;
/// #827: the most pages of Cloud's priorities read, a safety; past it the call fails, saying so
const PRIORITY_PAGES: usize = 500;

/// #714: what `issue show` prints its bodies as.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Format {
    Markdown,
    Text,
    Raw,
}

impl Format {
    fn word(self) -> &'static str {
        match self {
            Format::Markdown => "markdown",
            Format::Text => "text",
            Format::Raw => "raw",
        }
    }
}

/// `--format`: markdown (the default), text, or raw.
fn show_format(call: &Call<'_>) -> Result<Format, WireError> {
    match call.arg_str("format").map(str::trim) {
        None | Some("markdown") => Ok(Format::Markdown),
        Some("text") => Ok(Format::Text),
        Some("raw") => Ok(Format::Raw),
        Some(o) => Err(err(
            StatusCode::BAD_REQUEST,
            format!("--format {o:?}: markdown, text or raw"),
        )),
    }
}

/// #714: an issue's parent, sub-tasks and links: those in the target, and how many are not.
#[derive(Debug, Default)]
struct Related {
    parent: Option<Value>,
    parent_outside: bool,
    subtasks: Vec<Value>,
    subtasks_outside: usize,
    links: Vec<Value>,
    links_outside: usize,
    /// #827: not looked up within one call's [`LOOKUP_REQUESTS`]
    parent_unread: bool,
    subtasks_unread: usize,
    links_unread: usize,
}

/// `OPS-5 [Open] summary`, of a related issue in the target.
fn related_line(v: &Value) -> String {
    format!(
        "{} [{}] {}",
        s(v, &["key"]),
        s(v, &["status"]),
        s(v, &["summary"])
    )
}

/// A value on one line: control characters (a newline too) as spaces; the characters a body
/// drops ([`markdown::hidden`]) dropped.
fn one_line(v: &str) -> String {
    v.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .filter(|c| !markdown::hidden(*c))
        .collect()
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

/// #678: Jira Cloud's next-page token can carry the query, the target's narrowing in it, which the
/// agent is not told. The agent gets it sealed (AES-256-GCM) under a key made from the sidecar's
/// credential, bound to the target: opaque to it, and only a token the sidecar gave for this
/// target ever reaches Jira. The sidecar keeps nothing between calls.
///
/// The token holds the query of the first page too, and is bound to the options it was given
/// with: the next page asks with that query, not one with a `--since` a minute older, and a token
/// given with other options is refused.
fn token_key(api: &Api<'_>) -> Secret {
    let mut h = Sha256::new();
    h.update(b"sekimore jira next-page token v1\0");
    h.update(api.auth.as_bytes());
    Secret::new(h.finalize().to_vec())
}

fn token_aad(api: &Api<'_>, t: &Target) -> Result<Vec<u8>, WireError> {
    let target = api.call.target()?.name.as_str();
    let mut options = api.call.args.clone();
    options.remove("next");
    let options = serde_json::to_string(&options).unwrap_or_default();
    Ok(format!("jira next page\0{target}\0{}\0{options}", t.project).into_bytes())
}

/// `parts`: the parts of `jql` the agent chose fields in (#792), to be checked again on the
/// next page.
fn seal_token(
    api: &Api<'_>,
    t: &Target,
    raw: &str,
    jql: &str,
    parts: &[String],
) -> Result<String, WireError> {
    let sealed = json!({"t": raw, "q": jql, "a": parts}).to_string();
    let (nonce, ct) = crypto::seal(&token_key(api), &token_aad(api, t)?, sealed.as_bytes())
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("seal the next-page token: {e}"),
            )
        })?;
    let mut bytes = nonce;
    bytes.extend(ct);
    Ok(format!(
        "{TOKEN_TAG}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    ))
}

/// The token Jira gave, the query it goes with and the agent's parts of it, from what the agent
/// passed back; refused unless the sidecar sealed it for this target and these options.
fn open_token(
    api: &Api<'_>,
    t: &Target,
    given: &str,
) -> Result<(String, String, Vec<String>), WireError> {
    let bad = || {
        err(
            StatusCode::BAD_REQUEST,
            "--next is not a token a previous page of this target gave; give it as printed, with the same options",
        )
    };
    let body = given
        .strip_prefix(TOKEN_TAG)
        .filter(|b| given.len() <= TOKEN_MAX && !b.is_empty())
        .ok_or_else(bad)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| bad())?;
    if bytes.len() <= crypto::NONCE_LEN {
        return Err(bad());
    }
    let (nonce, ct) = bytes.split_at(crypto::NONCE_LEN);
    let raw = crypto::open(&token_key(api), &token_aad(api, t)?, nonce, ct).map_err(|_| bad())?;
    let v: Value = serde_json::from_slice(raw.as_bytes()).map_err(|_| bad())?;
    // a token sealed before #792 has no parts: its query was never checked
    let parts: Option<Vec<String>> = v["a"]
        .as_array()
        .and_then(|xs| xs.iter().map(|x| x.as_str().map(String::from)).collect());
    match (v["t"].as_str(), v["q"].as_str(), parts) {
        (Some(tok), Some(q), Some(parts)) => Ok((tok.to_string(), q.to_string(), parts)),
        (Some(_), Some(_), None) => Err(err(
            StatusCode::BAD_REQUEST,
            "--next: the token is older than the sidecar's check of queries; search again without --next",
        )),
        _ => Err(bad()),
    }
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
        let f = filters(call)?;
        // a zone given is checked, whether or not a date reads it
        zone(call)?;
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
        let refused = |e: String| err(StatusCode::BAD_REQUEST, format!("--jql: {e}"));
        let wrap = |constraint: &str, agent: &str, extra: &[String]| {
            jql::wrap_with(constraint, agent, extra, sort).map_err(refused)
        };
        // the agent's query, the limit and the token are checked before anything is asked of
        // Jira, `/myself` and the project's issue types included; #792: its fields too, but
        // for a custom field's name, which needs the target's fields as Jira has them
        if agent_jql.len() > jql::MAX_LEN {
            return Err(refused(format!(
                "the query is longer than {} bytes",
                jql::MAX_LEN
            )));
        }
        wrap(&jql::constraint(&t.project, &t.read), agent_jql, &extra)?;
        jql::check_fields(agent_jql, &|r, given| agent_field(&t, None, r, given))
            .map_err(refused)?;
        let max = limit(call)?;
        let next = call.arg_str("next").unwrap_or_default();
        let cloud_next = if api.cloud && !next.is_empty() {
            Some(open_token(&api, &t, next)?)
        } else {
            None
        };
        let start: i64 = if api.cloud || next.is_empty() {
            0
        } else {
            next.parse()
                .ok()
                .filter(|n| (0..=MAX_START).contains(n))
                .ok_or_else(|| {
                    err(
                        StatusCode::BAD_REQUEST,
                        "--next is the token a previous page gave",
                    )
                })?
        };
        let types = api.types(&t, READ).await?;
        // #720: the custom fields the target reads, as Jira has them
        // #792: and every custom field, when a query is to be checked, for one by a system
        // field's name
        let (read, all) = api
            .fields_known(
                &t,
                !agent_jql.trim().is_empty()
                    || cloud_next.as_ref().is_some_and(|(_, _, p)| !p.is_empty()),
            )
            .await?;
        let known = Some((read.as_slice(), all.as_slice()));
        // #843: a quoted status, priority, issue type or resolution named as Jira shows it
        // translated goes as its id, as `--status` does: Data Center's JQL matches only the
        // untranslated name. The values of a kind are read only when the query names one by a
        // name, and only those the target reads (as `meta` lists them)
        let mut lists: Vec<(&str, Vec<Value>)> = Vec::new();
        let named = if cloud_next.is_none() {
            jql::named_values(agent_jql).map_err(refused)?
        } else {
            Vec::new()
        };
        for (kind, v) in &named {
            if !id_like(v) && !lists.iter().any(|(k, _)| k == kind) {
                // #843 review: as best it can: a kind Jira does not list (a 403 or a 404 for
                // `/resolution`) has its values sent as written, as before
                let list = api
                    .values(&t, types.as_ref(), kind)
                    .await
                    .unwrap_or_default();
                lists.push((kind, list));
            }
        }
        let list_of = |kind: &str| {
            lists
                .iter()
                .find(|(k, _)| *k == kind)
                .map_or(&[][..], |(_, l)| l.as_slice())
        };
        // a name Jira gives no untranslated name beside (Data Center's statuses, priorities and
        // resolutions) is a translated one only where the account's language is not English.
        // `/myself` is asked once a search, for this and for `--updated-by me`
        let asks_language = named.iter().any(|(k, v)| {
            translated_ids(list_of(k), v, false) != translated_ids(list_of(k), v, true)
        });
        let asks_me = cloud_next.is_none()
            && people
                .updated_by
                .as_ref()
                .is_some_and(|w| !matches!(w, Who::Id(_)));
        let myself = if asks_language || asks_me {
            Some(api.send(Method::GET, "/myself", None).await)
        } else {
            None
        };
        let english = asks_language && reads_english(myself.as_ref());
        let by_name = |kind: &'static str, v: &str| translated_ids(list_of(kind), v, english);
        // #792: a custom field the target reads is sent as `cf[N]`, whatever name the agent
        // gave it: a name can be another field's too
        let (agent_jql, by_id) = jql::check_query(
            agent_jql,
            &|r, given| agent_field(&t, known, r, given),
            &by_name,
        )
        .map_err(refused)?;
        // a token's query was checked when it was made, against the target as it was then: the
        // agent's parts of it, sealed with it, are checked again against the target as it is
        // (the sidecar's own conditions are not the agent's to choose)
        if let Some((_, _, parts)) = &cloud_next {
            for p in parts {
                jql::check_fields(p, &|r, given| agent_field(&t, known, r, given)).map_err(
                    |e| {
                        err(
                            StatusCode::BAD_REQUEST,
                            format!("--next: the search it continues is not one the target allows now ({e}); search again without --next"),
                        )
                    },
                )?;
            }
        }
        let constraint = match &types {
            Some(ty) => jql::constraint_by(&t.project, &t.read, &|xs| ty.ids(xs).join(", ")),
            None => jql::constraint(&t.project, &t.read),
        };
        if let Some(w) = people.updated_by.as_ref().filter(|_| cloud_next.is_none()) {
            // `updatedBy()` takes a user, not `currentUser()`: `me` is the sidecar's account
            let id = match w {
                Who::Id(id) => id.clone(),
                _ => {
                    let v = match myself {
                        Some(Ok((status, v))) if (200..300).contains(&status) => v,
                        Some(Ok((status, v))) => {
                            return Err(upstream_error(status, &v, "the sidecar's account"))
                        }
                        Some(Err(e)) => return Err(e),
                        None => {
                            api.ok(Method::GET, "/myself", None, "the sidecar's account")
                                .await?
                        }
                    };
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
        }
        let mut refusals: Vec<String> = Vec::new();
        // #792: what of the query names fields the agent chose: its condition and `--field`
        let mut parts: Vec<String> = Vec::new();
        if !agent_jql.is_empty() {
            parts.push(agent_jql.clone());
        }
        if cloud_next.is_none() {
            let (conditions, r) = self.filter_conditions(&api, &t, types.as_ref(), &f).await?;
            extra.extend(conditions);
            refusals = r;
            let by_field = self
                .field_conditions(&api, &t, types.as_ref(), &read)
                .await?;
            parts.extend(by_field.iter().cloned());
            extra.extend(by_field);
        }
        // a next page of Cloud's asks with the first page's query, which its token holds
        let jql = match &cloud_next {
            Some((_, q, sealed)) => {
                parts = sealed.clone();
                q.clone()
            }
            None => wrap(&constraint, &agent_jql, &extra)?,
        };
        let mut fields: Vec<&str> = BASE_FIELDS.to_vec();
        fields.extend(read.iter().map(|f| f.id.as_str()));
        let (path, body) = if api.cloud {
            let mut body = json!({"jql": jql, "maxResults": max, "fields": fields});
            if let Some((n, _, _)) = &cloud_next {
                body["nextPageToken"] = Value::from(n.as_str());
            }
            ("/search/jql", body)
        } else {
            (
                "/search",
                json!({"jql": jql, "startAt": start, "maxResults": max, "fields": fields}),
            )
        };
        let (status, v) = api.send(Method::POST, path, Some(&body)).await?;
        if status == 400 {
            // #678: Jira's text can confirm an issue outside the target exists (`issuekey =
            // OTHER-5`) or speak of the target's own condition: the operator reads it in the audit
            let said = jira_messages(&v);
            call.upstream.note(said.strip_prefix(": ").unwrap_or(&said));
            // a name sent quoted, not found where Jira gives some entries no untranslated name
            // (#694, #710): the names there are, as when it is found missing before the query —
            // alone only when nothing else free-form is in the query that Jira could refuse
            let id_given = |w: &Option<Who>| matches!(w, Some(Who::Id(_)));
            let free = !agent_jql.trim().is_empty()
                || call.arg_str("label").is_some()
                || !call.arg_list("field").is_empty()
                || people.updated_by.is_some()
                || id_given(&people.assignee)
                || id_given(&people.author);
            if !refusals.is_empty() && !free {
                return Err(err(StatusCode::BAD_REQUEST, refusals.join("; or ")));
            }
            let mut hint = String::new();
            if people.updated_by.is_some() {
                hint.push_str(" --updated-by uses JQL's updatedBy(), which not every Jira has.");
            }
            let named: Vec<String> = ["label", "field"]
                .iter()
                .filter(|n| call.arg_str(n).is_some() || !call.arg_list(n).is_empty())
                .map(|n| format!("--{n}"))
                .collect();
            if !named.is_empty() {
                hint.push_str(&format!(
                    " {} must be a value Jira takes.",
                    named.join(", ")
                ));
            }
            if !refusals.is_empty() {
                hint.push_str(&format!(" Or {}.", refusals.join("; or ")));
            }
            return Err(err(
                StatusCode::BAD_REQUEST,
                format!("Jira refused the query (400): a field, function or value in it is not one Jira takes, or the syntax is wrong.{hint} Jira's own words are not passed on; they are in the gateway's audit"),
            ));
        }
        if !(200..300).contains(&status) {
            return Err(upstream_error(status, &v, "the search"));
        }
        let more = if api.cloud {
            let token = v["nextPageToken"].as_str().unwrap_or_default();
            let last = v["isLast"].as_bool().unwrap_or(token.is_empty());
            if last {
                None
            } else if token.is_empty() || token.len() > JIRA_TOKEN_MAX {
                // a token not passed on is said, not dropped: a missing page would read as the
                // end of the results
                return Err(err(
                    StatusCode::BAD_GATEWAY,
                    "Jira gave a next-page token the sidecar does not pass on, so the results are not complete; narrow the search, and report it to a human",
                ));
            } else {
                Some(seal_token(&api, &t, token, &jql, &parts)?)
            }
        } else {
            let got = v["issues"].as_array().map_or(0, Vec::len) as i64;
            let total = v["total"].as_i64().unwrap_or(0);
            let end = start.saturating_add(got);
            (got > 0 && end < total).then(|| end.to_string())
        };
        let issues: Vec<&Value> = v["issues"].as_array().into_iter().flatten().collect();
        // #720: the issues the custom fields name, looked up once for the page
        let inside = self
            .inside_keys(&api, &t, types.as_ref(), &custom_keys(&issues, &read))
            .await?;
        let items = issues
            .iter()
            .map(|i| ScopedItem {
                scope: scope_of(i, types.as_ref()),
                data: listed(i, &custom_of(i, &read, &inside)),
            })
            .collect();
        Ok(Outcome {
            // the zone, the values sent by id (#843) and a token only: the message is not held
            // to the target
            message: listing_message(call, by_id_note(&by_id), more)?,
            items,
            data: None,
        })
    }

    /// #676: the ticket filters as JQL, each value quoted as data, ANDed after the target's
    /// condition and the agent's. `--type` is looked up by id in the project; `--parent` is read
    /// and held to the target first, and refused alike when it is outside, excluded or missing:
    /// a filter on another project's issue would tell whether it has children.
    async fn filter_conditions(
        &self,
        api: &Api<'_>,
        t: &Target,
        types: Option<&Types>,
        f: &Filters,
    ) -> Result<(Vec<String>, Vec<String>), WireError> {
        let q = |v: &str| jql::quote(v);
        let mut out: Vec<String> = Vec::new();
        // the answers to a 400, for names sent quoted
        let mut refusals: Vec<String> = Vec::new();
        let mut by_name = |field: &str, name: &str, n: Named| match n {
            Named::Ids(ids) => format!("{field} in ({})", ids.join(", ")),
            Named::Quoted(refusal) => {
                refusals.push(refusal);
                format!("{field} = {}", q(name.trim()))
            }
        };
        match &f.status {
            // Jira's status categories, whatever the workflow calls its statuses
            Some(Status::Open) => out.push("statusCategory != Done".into()),
            Some(Status::Closed) => out.push("statusCategory = Done".into()),
            // by id: a name in the account's language and the untranslated one are both found
            Some(Status::Named(n)) => {
                let named = api.named(t, types, "status", n).await?;
                out.push(by_name("status", n, named));
            }
            Some(Status::All) | None => {}
        }
        if let Some(k) = &f.kind {
            let named = api.named(t, types, "type", k).await?;
            out.push(by_name("issuetype", k, named));
        }
        if let Some(p) = &f.priority {
            let named = api.named(t, types, "priority", p).await?;
            out.push(by_name("priority", p, named));
        }
        if let Some(v) = &f.version {
            let named = api.named(t, types, "version", v).await?;
            out.push(by_name("fixVersion", v, named));
        }
        if let Some(key) = &f.parent {
            let outside = || {
                err(
                    StatusCode::FORBIDDEN,
                    format!(
                        "--parent {key}: not an issue in the target {}",
                        api.call
                            .target()
                            .map(|t| t.name.as_str())
                            .unwrap_or_default()
                    ),
                )
            };
            let issue = api.issue_if_shown(key, &[]).await?.ok_or_else(outside)?;
            let admitted =
                scope_of(&issue, types).is_some_and(|sc| t.rule(READ).admits(&sc).is_ok());
            let id = s(&issue, &["id"]);
            if !admitted || !valid_id(id) {
                return Err(outside());
            }
            out.push(format!("parent = {id}"));
        }
        if let Some(d) = f.due {
            // a date field: before that day, the day as written, whatever the account's zone
            let day = since::ymd(d.until(since::now(), &zone(api.call)?));
            out.push(format!("duedate < {}", q(&day)));
        }
        if let Some(l) = &f.label {
            out.push(format!("labels = {}", q(l)));
        }
        if let Some(m) = f.created {
            out.push(format!("created >= {}", relative(m)));
        }
        Ok((out, refusals))
    }

    /// #720: `--field "Name<op>value"`, each on a custom field the target reads, as JQL on its id
    /// (`cf[10100]`), the value quoted as data. An issue named as a value (Epic Link) is read
    /// and held to the target first, and refused alike when it is outside, excluded or missing,
    /// as `--parent` is.
    async fn field_conditions(
        &self,
        api: &Api<'_>,
        t: &Target,
        types: Option<&Types>,
        read: &[fields::Field],
    ) -> Result<Vec<String>, WireError> {
        let given = api.call.arg_list("field");
        if given.is_empty() {
            return Ok(Vec::new());
        }
        // the target's own entry for each field, in the order `read` has them
        let entries: Vec<String> = read
            .iter()
            .map(|f| {
                t.read_fields
                    .iter()
                    .find(|e| fields::named(std::slice::from_ref(f), e).len() == 1)
                    .cloned()
                    .unwrap_or_default()
            })
            .collect();
        let mut filters = Vec::new();
        for g in &given {
            filters.push(
                fields::parse(g, read, &entries).map_err(|e| err(StatusCode::BAD_REQUEST, e))?,
            );
        }
        let mut out = Vec::new();
        for (g, f) in given.iter().zip(&filters) {
            if !f.issue() {
                out.push(f.jql(None));
                continue;
            }
            let key = f.value.trim();
            if !valid_issue_key(key) {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "--field {g:?}: {} takes an issue key (OPS-12)",
                        f.field.name
                    ),
                ));
            }
            let now = Self::issue_in_target(api, t, types, key, &format!("--field {g:?}")).await?;
            out.push(f.jql(Some(&now)));
        }
        Ok(out)
    }

    /// #720: of `keys`, those of issues in the target, by key: a search under the target's
    /// condition, each answer held to its rule here too. A key of another project is not looked
    /// up. #827: every key of the target's project is, [`LOOKUP_BATCH`] to a query, each query
    /// read to its last page, within [`LOOKUP_REQUESTS`]: what is past them is not looked up
    /// (said so, never outside). A search Jira refuses for keys it does not have is asked again
    /// without them; one refused otherwise finds none of its batch, counted as outside, the audit
    /// has why.
    async fn inside_keys(
        &self,
        api: &Api<'_>,
        t: &Target,
        types: Option<&Types>,
        keys: &[String],
    ) -> Result<Looked, WireError> {
        let mut ours: Vec<&String> = Vec::new();
        for k in keys {
            if valid_issue_key(k)
                && k.rsplit_once('-').is_some_and(|(p, _)| p == t.project)
                && !ours.contains(&k)
            {
                ours.push(k);
            }
        }
        let mut out = Looked::default();
        let mut left = LOOKUP_REQUESTS;
        for batch in ours.chunks(LOOKUP_BATCH) {
            self.inside_keys_batch(api, t, types, batch, &mut left, &mut out)
                .await?;
        }
        Ok(out)
    }

    /// [`Self::inside_keys`] of one batch, into `out`.
    async fn inside_keys_batch(
        &self,
        api: &Api<'_>,
        t: &Target,
        types: Option<&Types>,
        batch: &[&String],
        left: &mut usize,
        out: &mut Looked,
    ) -> Result<(), WireError> {
        let constraint = match types {
            Some(ty) => jql::constraint_by(&t.project, &t.read, &|xs| ty.ids(xs).join(", ")),
            None => jql::constraint(&t.project, &t.read),
        };
        let rule = t.rule(READ);
        let admitted = |i: &Value| scope_of(i, types).is_some_and(|sc| rule.admits(&sc).is_ok());
        let mut ours: Vec<&String> = batch.to_vec();
        loop {
            if ours.is_empty() {
                return Ok(());
            }
            let list: Vec<&str> = ours.iter().map(|k| k.as_str()).collect();
            let Ok(jql) = jql::wrap_with(
                &constraint,
                "",
                &[format!("issuekey in ({})", list.join(", "))],
                false,
            ) else {
                return Ok(());
            };
            let fields: Vec<&str> = BASE_FIELDS.to_vec();
            let body = json!({"jql": jql, "maxResults": ours.len(), "fields": fields});
            let (issues, refused, whole) = search_every_page(
                api,
                body,
                |i| ours.iter().any(|k| *k == s(i, &["key"])),
                left,
            )
            .await?;
            let given = |k: &str| issues.iter().any(|i| s(i, &["key"]) == k);
            out.inside.extend(
                issues
                    .iter()
                    .filter(|i| ours.iter().any(|k| *k == s(i, &["key"])))
                    .filter(|i| admitted(i))
                    .map(|i| s(i, &["key"]).to_string()),
            );
            let Some((status, v)) = refused else {
                if !whole {
                    out.unread
                        .extend(ours.iter().filter(|k| !given(k)).map(|k| (*k).clone()));
                }
                return Ok(());
            };
            if status == 401 || status == 429 {
                return Err(upstream_error(
                    status,
                    &v,
                    "the issues the custom fields name",
                ));
            }
            api.call.upstream.note(&format!(
                "the issues the custom fields name: {status}{}",
                jira_messages(&v)
            ));
            if status != 400 {
                return Ok(());
            }
            // a key Jira does not have (a deleted epic) refuses the whole query (as remembered:
            // "An issue with key 'OPS-9' does not exist for field 'issuekey'."): asked again
            // without the keys it names, which are not there; when it names none of them, each
            // is read alone, within the requests
            let missing = missing_keys(&v);
            let before = ours.len();
            ours.retain(|k| !given(k) && !missing.iter().any(|m| m == *k));
            if ours.len() < before {
                continue;
            }
            for k in ours {
                if *left == 0 {
                    out.unread.push(k.clone());
                    continue;
                }
                *left -= 1;
                if let Some(i) = api.issue_if_shown(k, &[]).await? {
                    if s(&i, &["key"]) == k.as_str() && admitted(&i) {
                        out.inside.push(k.clone());
                    }
                }
            }
            return Ok(());
        }
    }

    async fn show(&self, call: &Call<'_>) -> Result<Outcome, WireError> {
        let api = Api::new(call)?;
        let t = Self::target(call)?;
        let key = Self::key(call)?;
        // #714: the format first, before Jira is asked anything
        let format = show_format(call)?;
        let mut fields = vec![
            "description".to_string(),
            "priority".into(),
            "reporter".into(),
            "created".into(),
        ];
        fields.extend(STANDARD_FIELDS.iter().map(|f| f.to_string()));
        fields.extend(t.fields.iter().cloned());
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
        // #701: where the comments start, from the oldest; none given: the last `want`
        let offset = match call.args.get("comments-offset") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_i64()
                    .filter(|n| (0..=MAX_START).contains(n))
                    .ok_or_else(|| {
                        err(
                            StatusCode::BAD_REQUEST,
                            format!("--comments-offset is 0 to {MAX_START}"),
                        )
                    })?,
            ),
        };
        if want == 0 && offset.is_some() {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "--comments-offset reads comments; it takes --comments 1 or more",
            ));
        }
        let types = api.types(&t, READ).await?;
        // #720: the custom fields the target reads
        let read = api.read_fields(&t).await?;
        fields.extend(read.iter().map(|f| f.id.clone()));
        // #697: outside the target, not shown to the sidecar's account, or missing: one refusal,
        // as a write's, so that neither an empty answer nor a 404 tells them apart. No comments
        // are read
        let refused = || {
            err(
                StatusCode::FORBIDDEN,
                format!(
                    "{key} is not in the target {}",
                    call.target().map(|t| t.name.as_str()).unwrap_or_default()
                ),
            )
        };
        let issue = api
            .issue_if_shown(&key, &fields)
            .await?
            .ok_or_else(refused)?;
        let scope = scope_of(&issue, types.as_ref())
            .filter(|sc| t.rule(READ).admits(sc).is_ok())
            .ok_or_else(refused)?;
        let scope = Some(scope);
        let id = s(&issue, &["id"]).to_string();
        let id = if valid_issue_key(&id) {
            id
        } else {
            key.clone()
        };
        let mut comments: Vec<Value> = Vec::new();
        let mut total = 0;
        let mut start = 0;
        if want > 0 {
            let path =
                |start: i64| format!("/issue/{id}/comment?startAt={start}&maxResults={want}");
            let what = format!("the comments of {key}");
            start = offset.unwrap_or(0);
            let mut page = api.ok(Method::GET, &path(start), None, &what).await?;
            total = page["total"].as_i64().unwrap_or(0);
            // the last `want`: Jira lists the oldest first
            if offset.is_none() && total > want {
                start = total - want;
                page = api.ok(Method::GET, &path(start), None, &what).await?;
                // a comment added or deleted between the two reads: the count of the page read
                total = page["total"].as_i64().unwrap_or(total);
            }
            comments = page["comments"].as_array().cloned().unwrap_or_default();
            comments.truncate(want as usize);
            // #710: an offset past the last comment is refused, not an empty page: the count
            // and where the last one is (the issue is the target's, so its count is shown)
            if let Some(o) = offset.filter(|o| *o > 0 && *o >= total && comments.is_empty()) {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    if total == 0 {
                        format!("--comments-offset {o}: {key} has no comments")
                    } else {
                        format!(
                            "--comments-offset {o}: {key} has {total} comment{}; the last is at --comments-offset {}",
                            if total == 1 { "" } else { "s" },
                            total - 1
                        )
                    },
                ));
            }
        }
        let shown = comments.len() as i64;
        let f = &issue["fields"];
        // #714: the parent, sub-tasks and linked issues: those in the target by key, the others
        // counted
        let related = self.related(&api, &t, types.as_ref(), f).await?;
        // #720: the custom fields, an issue they name shown only when it is in the target
        let inside = self
            .inside_keys(&api, &t, types.as_ref(), &custom_keys(&[&issue], &read))
            .await?;
        let custom = custom_of(&issue, &read, &inside);
        let raw_of = |fd: &fields::Field| &f[fd.id.as_str()];
        let custom_rows: Vec<(String, String)> = custom
            .iter()
            .filter(|(fd, sh)| !is_block(fd, raw_of(fd), sh))
            .map(|(fd, sh)| (one_line(&fd.name), custom_value(&sh.text)))
            .collect();
        let body = |v: &Value| match format {
            Format::Markdown if api.cloud => markdown::from_adf(v),
            Format::Markdown => markdown::from_wiki(v.as_str().unwrap_or_default()),
            Format::Text => adf::to_text(v),
            Format::Raw if v.is_string() || v.is_null() => {
                v.as_str().unwrap_or_default().to_string()
            }
            Format::Raw => serde_json::to_string_pretty(v).unwrap_or_default(),
        };
        // #720: the rich or multi-line fields, each a block, as the description
        let block_of = |fd: &fields::Field, sh: &fields::Shown| {
            if is_rich(fd, raw_of(fd)) {
                body(raw_of(fd))
            } else {
                unhidden_text(&sh.text)
            }
        };
        let custom_blocks: Vec<(String, String)> = custom
            .iter()
            .filter(|(fd, sh)| is_block(fd, raw_of(fd), sh))
            .map(|(fd, sh)| (one_line(&fd.name), block_of(fd, sh)))
            .collect();
        let line = |v: &str| one_line(v);
        let names = |k: &str| {
            f[k].as_array()
                .into_iter()
                .flatten()
                .map(|x| line(s(x, &["name"])))
                .filter(|n| !n.is_empty())
                .collect::<Vec<_>>()
        };
        // #685: the attachments, as Confluence's page shows them: the first 20 a line each,
        // `referenced` where the description uses one, and the command that lists them all.
        // Jira gives them all with the issue: there is never a page more to read
        let attachments: Vec<att::Listed> = attach::of_issue(f)
            .into_iter()
            .map(|mut a| {
                a.name = line(&a.name);
                a
            })
            .collect();
        let description_md = if api.cloud {
            markdown::from_adf(&f["description"])
        } else {
            markdown::from_wiki(f["description"].as_str().unwrap_or_default())
        };
        let (attachments_text, attachments_value) = att::show_section(
            Ok((&attachments, false)),
            &attach::referenced(&description_md),
            &format!(
                "issue attachments --target {} --key {}",
                call.target()?.name,
                line(s(&issue, &["key"]))
            ),
        );
        let (resolution, resolved) = (
            line(s(f, &["resolution", "name"])),
            line(s(f, &["resolutiondate"])),
        );
        let (components, fix, affects) =
            (names("components"), names("fixVersions"), names("versions"));
        let due = line(s(f, &["duedate"]));
        // the head: one `name: value` a line, the same in each format
        let mut head: Vec<(String, String)> = vec![
            ("type".into(), line(s(f, &["issuetype", "name"]))),
            ("status".into(), line(s(f, &["status", "name"]))),
            ("priority".into(), line(s(f, &["priority", "name"]))),
        ];
        if !resolution.is_empty() || !resolved.is_empty() {
            head.push((
                "resolution".into(),
                if resolved.is_empty() {
                    resolution.clone()
                } else {
                    format!("{resolution} ({resolved})")
                },
            ));
        }
        head.extend([
            (
                "assignee".to_string(),
                line(s(f, &["assignee", "displayName"])),
            ),
            ("reporter".into(), line(s(f, &["reporter", "displayName"]))),
            ("labels".into(), line(&labels_of(&issue).join(", "))),
        ]);
        for (k, v) in [
            ("components", &components),
            ("fix versions", &fix),
            ("affects versions", &affects),
        ] {
            if !v.is_empty() {
                head.push((k.into(), v.join(", ")));
            }
        }
        if !due.is_empty() {
            head.push(("due".into(), due.clone()));
        }
        head.push(("created".into(), line(s(f, &["created"]))));
        head.push(("updated".into(), line(s(f, &["updated"]))));
        match (&related.parent, related.parent_outside) {
            (Some(p), _) => head.push(("parent".into(), related_line(p))),
            (None, true) => head.push(("parent".into(), "an issue outside the target".into())),
            _ if related.parent_unread => head.push((
                "parent".into(),
                "an issue not looked up (more than one call looks up)".into(),
            )),
            _ => {}
        }
        for name in &t.fields {
            // #720: a custom field is shown by its type, when `read_fields` names it
            if BASE_FIELDS.contains(&name.as_str())
                || STANDARD_FIELDS.contains(&name.as_str())
                || name == "description"
                || name.starts_with("customfield_")
            {
                continue;
            }
            head.push((name.clone(), line(&field_text(&f[name.as_str()]))));
        }
        let outside = |n: usize, one: &str, many: &str| match n {
            0 => None,
            1 => Some(format!("1 {one} outside the target")),
            n => Some(format!("{n} {many} outside the target")),
        };
        // #827: past one call's lookups; a search lists them
        let key_now = s(&issue, &["key"]).to_string();
        let unread = |n: usize, one: &str, many: &str, jql: &str| match n {
            0 => None,
            1 => Some(format!(
                "1 {one} not looked up (more than one call looks up): issue search --jql '{jql}'"
            )),
            n => Some(format!(
                "{n} {many} not looked up (more than one call looks up): issue search --jql '{jql}'"
            )),
        };
        let mut lists: Vec<(&str, Vec<String>)> = vec![
            (
                "Sub-tasks",
                related
                    .subtasks
                    .iter()
                    .map(related_line)
                    .chain(outside(related.subtasks_outside, "sub-task", "sub-tasks"))
                    .chain(unread(
                        related.subtasks_unread,
                        "sub-task",
                        "sub-tasks",
                        &format!("parent = {key_now}"),
                    ))
                    .collect(),
            ),
            (
                "Links",
                related
                    .links
                    .iter()
                    .map(|l| format!("{} {}", s(l, &["type"]), related_line(l)))
                    .chain(outside(
                        related.links_outside,
                        "link to an issue",
                        "links to issues",
                    ))
                    .chain(unread(
                        related.links_unread,
                        "link to an issue",
                        "links to issues",
                        &format!("issue in linkedIssues({key_now})"),
                    ))
                    .collect(),
            ),
        ];
        lists.retain(|(_, xs)| !xs.is_empty());
        let key_shown = line(s(&issue, &["key"]));
        let summary = line(s(f, &["summary"]));
        let comments_head = if shown == 0 {
            format!("none shown of {total}")
        } else {
            format!("{}-{} of {total}, oldest first", start + 1, start + shown)
        };
        let mut text = String::new();
        if format == Format::Markdown {
            text.push_str(&format!("# {key_shown}: {summary}\n\n"));
            for (k, v) in &head {
                text.push_str(&format!("- {k}: {v}\n"));
            }
            // #720: a value as Markdown prints it, not as HTML, as the bodies are (#714)
            for (k, v) in &custom_rows {
                text.push_str(&format!(
                    "- {}: {}\n",
                    k.replace('<', "&lt;"),
                    v.replace('<', "&lt;")
                ));
            }
            text.push_str(&format!(
                "\n## Description\n\n{}\n",
                body(&f["description"])
            ));
            for (k, b) in &custom_blocks {
                text.push_str(&format!(
                    "\n## Field: {}\n\n{b}\n",
                    markdown::escape_text(k)
                ));
            }
            for (title, xs) in &lists {
                text.push_str(&format!("\n## {title}\n\n"));
                for x in xs {
                    text.push_str(&format!("- {x}\n"));
                }
            }
            text.push_str(&format!(
                "\n## Attachments\n\n{}\n",
                markdown::escape_text(&attachments_text)
            ));
            if want > 0 {
                text.push_str(&format!("\n## Comments ({comments_head})\n"));
                for c in &comments {
                    text.push_str(&format!(
                        "\n### {} — {}\n\n{}\n",
                        line(s(c, &["author", "displayName"])),
                        line(s(c, &["created"])),
                        body(&c["body"])
                    ));
                }
            }
        } else {
            text.push_str(&format!(
                "{key_shown}  [{}] {summary}\n",
                line(s(f, &["issuetype", "name"]))
            ));
            // the lines as before #714, then the fields it adds, one a line
            let v = |k: &str| {
                head.iter()
                    .find(|(n, _)| n == k)
                    .map(|(_, v)| v.as_str())
                    .unwrap_or_default()
            };
            text.push_str(&format!(
                "status: {}  priority: {}\nassignee: {}  reporter: {}\nlabels: {}\ncreated: {}  updated: {}\n",
                v("status"),
                v("priority"),
                v("assignee"),
                v("reporter"),
                v("labels"),
                v("created"),
                v("updated"),
            ));
            let paired = [
                "type", "status", "priority", "assignee", "reporter", "labels", "created",
                "updated",
            ];
            for (k, val) in head
                .iter()
                .filter(|(k, _)| !paired.contains(&k.as_str()))
                .chain(&custom_rows)
            {
                text.push_str(&format!("{k}: {val}\n"));
            }
            text.push_str(&format!("\ndescription:\n{}\n", body(&f["description"])));
            for (k, b) in &custom_blocks {
                text.push_str(&format!("\nfield {k}:\n{b}\n"));
            }
            for (title, xs) in &lists {
                text.push_str(&format!("\n{}:\n", title.to_lowercase()));
                for x in xs {
                    text.push_str(&format!("- {x}\n"));
                }
            }
            text.push_str(&format!("\n{attachments_text}\n"));
            if want > 0 {
                text.push_str(&if shown == 0 {
                    format!("\ncomments: {comments_head}\n")
                } else {
                    format!("\ncomments {comments_head}:\n")
                });
                for c in &comments {
                    text.push_str(&format!(
                        "\n--- {} at {}\n{}\n",
                        line(s(c, &["author", "displayName"])),
                        line(s(c, &["created"])),
                        body(&c["body"])
                    ));
                }
            }
        }
        let mut data = summary_of(&issue);
        data["format"] = Value::from(format.word());
        data["priority"] = Value::from(s(f, &["priority", "name"]));
        data["resolution"] = Value::from(resolution);
        data["resolved"] = Value::from(resolved);
        data["components"] = json!(components);
        data["fix_versions"] = json!(fix);
        data["affects_versions"] = json!(affects);
        data["due"] = Value::from(due);
        data["parent"] = related.parent.clone().unwrap_or(Value::Null);
        data["subtasks"] = json!(related.subtasks);
        data["links"] = json!(related.links);
        data["outside_target"] = json!({
            "parent": u8::from(related.parent_outside),
            "subtasks": related.subtasks_outside,
            "links": related.links_outside,
        });
        data["not_looked_up"] = json!({
            "parent": u8::from(related.parent_unread),
            "subtasks": related.subtasks_unread,
            "links": related.links_unread,
        });
        data["attachments"] = attachments_value;
        if !custom.is_empty() {
            data["custom_fields"] = custom_json(&custom, &|fd, sh| {
                is_block(fd, raw_of(fd), sh).then(|| {
                    let b = block_of(fd, sh);
                    (Value::String(b.clone()), b)
                })
            });
        }
        data["text"] = Value::String(text);
        // #701: how to read the comments before and after these: numbers only; the format when
        // it is not the default
        let fmt = match format {
            Format::Markdown => String::new(),
            other => format!(" --format {}", other.word()),
        };
        let mut more: Vec<String> = Vec::new();
        if want > 0 && start > 0 && total > 0 {
            // the comments just before these, no more: the oldest page can be a short one
            let end = start.min(total);
            let from = (end - want).max(0);
            let mut line = format!("older: --comments-offset {from}");
            if end - from < want {
                line.push_str(&format!(" --comments {}", end - from));
            }
            line.push_str(&fmt);
            more.push(line);
        }
        if want > 0 && start + shown < total {
            more.push(format!("newer: --comments-offset {}{fmt}", start + shown));
        }
        Ok(Outcome {
            message: (!more.is_empty()).then(|| more.join("\n")),
            items: vec![ScopedItem { scope, data }],
            ..Outcome::default()
        })
    }

    /// #714: the issue's parent, sub-tasks and linked issues, each looked up under the target's
    /// condition in one search (the stubs Jira embeds have no labels, so they cannot be placed)
    /// and held to the target's rule here: one in the target by its key, summary and status
    /// (as the search has them now), any other only counted. #827: every one is looked up,
    /// [`LOOKUP_BATCH`] to a search, each read to its last page. A search Jira refuses counts its
    /// batch: never a failed `show`.
    async fn related(
        &self,
        api: &Api<'_>,
        t: &Target,
        types: Option<&Types>,
        f: &Value,
    ) -> Result<Related, WireError> {
        let stub_id = |x: &Value| s(x, &["id"]).to_string();
        let parent = (!f["parent"].is_null()).then(|| stub_id(&f["parent"]));
        let subtasks: Vec<String> = f["subtasks"]
            .as_array()
            .into_iter()
            .flatten()
            .map(stub_id)
            .collect();
        // (the link's type in its direction, the other issue's id)
        let links: Vec<(String, String)> = f["issuelinks"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|l| {
                if !l["outwardIssue"].is_null() {
                    Some((
                        s(l, &["type", "outward"]).to_string(),
                        stub_id(&l["outwardIssue"]),
                    ))
                } else if !l["inwardIssue"].is_null() {
                    Some((
                        s(l, &["type", "inward"]).to_string(),
                        stub_id(&l["inwardIssue"]),
                    ))
                } else {
                    None
                }
            })
            .collect();
        let mut ids: Vec<String> = Vec::new();
        for id in parent
            .iter()
            .chain(&subtasks)
            .chain(links.iter().map(|(_, i)| i))
        {
            if valid_id(id) && !ids.contains(id) {
                ids.push(id.clone());
            }
        }
        let (found, unread) = self.inside(api, t, types, &ids).await?;
        let entry = |id: &str| found.iter().find(|(i, _)| i == id).map(|(_, v)| v.clone());
        let not_read = |id: &str| unread.iter().any(|u| u == id);
        let mut out = Related::default();
        if let Some(p) = &parent {
            match entry(p) {
                Some(v) => out.parent = Some(v),
                None if not_read(p) => out.parent_unread = true,
                None => out.parent_outside = true,
            }
        }
        for id in &subtasks {
            match entry(id) {
                Some(v) => out.subtasks.push(v),
                None if not_read(id) => out.subtasks_unread += 1,
                None => out.subtasks_outside += 1,
            }
        }
        for (kind, id) in &links {
            match entry(id) {
                Some(mut v) => {
                    v["type"] = Value::from(one_line(kind));
                    out.links.push(v);
                }
                None if not_read(id) => out.links_unread += 1,
                None => out.links_outside += 1,
            }
        }
        Ok(out)
    }

    /// #714: of `ids`, those of issues in the target: a search under the target's condition,
    /// each answer held to its rule here too. `(id, {key, summary, status})`. #827: in batches of
    /// [`LOOKUP_BATCH`], each read to its last page, within [`LOOKUP_REQUESTS`]; with them, the
    /// ids not looked up for want of requests.
    async fn inside(
        &self,
        api: &Api<'_>,
        t: &Target,
        types: Option<&Types>,
        ids: &[String],
    ) -> Result<(Vec<(String, Value)>, Vec<String>), WireError> {
        let mut out = Vec::new();
        let mut unread = Vec::new();
        let mut left = LOOKUP_REQUESTS;
        for batch in ids.chunks(LOOKUP_BATCH) {
            let (found, not_read) = self.inside_batch(api, t, types, batch, &mut left).await?;
            unread.extend(not_read);
            out.extend(found);
        }
        Ok((out, unread))
    }

    /// [`Self::inside`] of one batch. A search Jira refuses finds none of what it has not
    /// already given: those are counted, the audit has why.
    async fn inside_batch(
        &self,
        api: &Api<'_>,
        t: &Target,
        types: Option<&Types>,
        ids: &[String],
        left: &mut usize,
    ) -> Result<(Vec<(String, Value)>, Vec<String>), WireError> {
        if ids.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        let constraint = match types {
            Some(ty) => jql::constraint_by(&t.project, &t.read, &|xs| ty.ids(xs).join(", ")),
            None => jql::constraint(&t.project, &t.read),
        };
        let jql = match jql::wrap_with(
            &constraint,
            "",
            &[format!("id in ({})", ids.join(", "))],
            false,
        ) {
            Ok(q) => q,
            Err(e) => {
                // counted, not named: the audit has why
                api.call
                    .upstream
                    .note(&format!("the related issues' query: {e}"));
                return Ok((Vec::new(), Vec::new()));
            }
        };
        let fields: Vec<&str> = BASE_FIELDS.to_vec();
        let max = ids.len();
        let body = if api.cloud {
            // Cloud's search can lag a change; these ids are read as they are now
            let reconcile: Vec<u64> = ids.iter().filter_map(|i| i.parse().ok()).collect();
            json!({"jql": jql, "maxResults": max, "fields": fields, "reconcileIssues": reconcile})
        } else {
            json!({"jql": jql, "maxResults": max, "fields": fields})
        };
        let (issues, refused, whole) =
            search_every_page(api, body, |i| ids.iter().any(|x| x == s(i, &["id"])), left).await?;
        if let Some((status, v)) = &refused {
            if *status == 401 || *status == 429 {
                return Err(upstream_error(*status, v, "the related issues"));
            }
            // not named: the audit has why
            api.call
                .upstream
                .note(&format!("the related issues: {status}{}", jira_messages(v)));
        }
        // what the requests ran out before, or a refused search did not give: not looked up
        // (what Jira gave is, in or out)
        let unread: Vec<String> = if whole && refused.is_none() {
            Vec::new()
        } else {
            ids.iter()
                .filter(|x| !issues.iter().any(|i| s(i, &["id"]) == x.as_str()))
                .cloned()
                .collect()
        };
        let rule = t.rule(READ);
        let found = issues
            .iter()
            .filter(|i| ids.iter().any(|x| x == s(i, &["id"])))
            .filter(|i| scope_of(i, types).is_some_and(|sc| rule.admits(&sc).is_ok()))
            .map(|i| {
                (
                    s(i, &["id"]).to_string(),
                    json!({
                        "key": one_line(s(i, &["key"])),
                        "summary": one_line(s(i, &["fields", "summary"])),
                        "status": one_line(s(i, &["fields", "status", "name"])),
                    }),
                )
            })
            .collect();
        Ok((found, unread))
    }

    /// The issue a write acts on, read now and held to the target's rule for `permission` by the
    /// sidecar itself as well: it may have moved since `/locate`. Gone, moved out, or no longer
    /// placeable: one refusal, so that a write does not tell them apart.
    async fn writable(
        &self,
        api: &Api<'_>,
        t: &Target,
        types: Option<&Types>,
        permission: &str,
        key: &str,
    ) -> Result<(Value, ItemScope), WireError> {
        let issue = api.issue_if_shown(key, &[]).await?;
        let placed = issue.as_ref().and_then(|i| {
            scope_of(i, types)
                .filter(|sc| t.rule(permission).admits(sc).is_ok())
                .map(|sc| (i.clone(), sc))
        });
        placed.ok_or_else(|| {
            err(
                StatusCode::FORBIDDEN,
                format!(
                    "{key} is not in the target {}; nothing was done",
                    api.call
                        .target()
                        .map(|t| t.name.as_str())
                        .unwrap_or_default()
                ),
            )
        })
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
                    // by its name, or (#716) by the id of the status it leads to: a transition's
                    // own id is its workflow's, and means another move in another workflow
                    .filter(|x| {
                        let (name, to) = (s(x, &["name"]), s(x, &["to", "id"]));
                        t.transitions.is_empty()
                            || t.transitions.iter().any(|a| {
                                a.eq_ignore_ascii_case(name) || (!to.is_empty() && a.trim() == to)
                            })
                    })
                    .map(|x| {
                        (
                            s(x, &["id"]).to_string(),
                            s(x, &["name"]).to_string(),
                            s(x, &["to", "name"]).to_string(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    /// `--set name=value`, each a field the target names: what Jira's `fields` gets. Run only
    /// once the issue is admitted (#678): its refusals name fields, and an issue outside the
    /// target is not to be told apart from a missing one by them.
    async fn updates(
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
        // (the field's id, the --set given, its value)
        let mut pairs: Vec<(String, &str, &str)> = Vec::new();
        // Jira's field list, read once and only when needed
        let mut list: Option<Value> = None;
        for set in sets {
            let Some((name, value)) = set.split_once('=') else {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    format!("--set {set:?}: <field>=<value>"),
                ));
            };
            let name = name.trim();
            let not_allowed = || -> Result<WireError, WireError> {
                Ok(err(
                    StatusCode::FORBIDDEN,
                    format!(
                        "the target {} does not allow updating {name}; it allows {}",
                        api.call.target()?.name,
                        t.fields.join(", ")
                    ),
                ))
            };
            if t.fields.iter().any(|f| f == name) {
                pairs.push((name.to_string(), set.as_str(), value));
                continue;
            }
            // #720: a custom field by the name Jira shows, one the target's `fields` names by
            // its id. Refused alike whether Jira has such a field or not
            if !t.fields.iter().any(|f| f.starts_with("customfield_")) {
                return Err(not_allowed()?);
            }
            if list.is_none() {
                list = Some(api.field_list().await?);
            }
            let cat = fields::catalog(list.as_ref().unwrap_or(&Value::Null));
            let found = fields::named(&cat, name);
            let allowed: Vec<&str> = found
                .iter()
                .filter(|f| t.fields.contains(&f.id))
                .map(|f| f.id.as_str())
                .collect();
            match allowed.as_slice() {
                [] => return Err(not_allowed()?),
                [id] if found.len() == 1 => pairs.push((id.to_string(), set.as_str(), value)),
                ids => {
                    return Err(err(
                        StatusCode::BAD_REQUEST,
                        format!(
                        "--set {name:?}: Jira has {} custom fields by that name; write the id ({})",
                        found.len(),
                        ids.join(", ")
                    ),
                    ))
                }
            }
        }
        // #678: Cloud takes a paragraph (multi-line text) custom field in ADF only. #720: every
        // other custom field by its type, on Cloud and Data Center alike
        let custom = pairs.iter().any(|(n, ..)| n.starts_with("customfield_"));
        if custom && list.is_none() {
            list = Some(api.field_list().await?);
        }
        let list = list.unwrap_or(Value::Null);
        let rich = if api.cloud {
            rich_text_fields(&list)
        } else {
            Vec::new()
        };
        let cat = fields::catalog(&list);
        // the issue types reading is held to, for an issue a field would name
        let mut types: Option<Option<Types>> = None;
        let mut out = Map::new();
        for (name, set, value) in pairs {
            let v = match name.as_str() {
                "description" | "environment" => api.body_text(value),
                "summary" => Value::String(value.to_string()),
                "labels" => {
                    let ls = split_labels(value)
                        .iter()
                        .map(|l| label_arg("set labels", l))
                        .collect::<Result<Vec<_>, _>>()?;
                    Value::Array(ls.into_iter().map(Value::from).collect())
                }
                "priority" => json!({"name": value}),
                "assignee" if api.cloud => json!({"accountId": value}),
                "assignee" => json!({"name": value}),
                n if rich.iter().any(|r| r == n) => api.body_text(value),
                // an issue's parent: one in the target, as an Epic Link's; a key, or `{"key": …}`
                n if n.eq_ignore_ascii_case("parent") => {
                    let given: Value = serde_json::from_str(value)
                        .unwrap_or_else(|_| Value::String(value.trim().to_string()));
                    let key = given
                        .as_str()
                        .or_else(|| given["key"].as_str())
                        .map(str::trim)
                        .filter(|k| valid_issue_key(k))
                        .ok_or_else(|| {
                            err(
                                StatusCode::BAD_REQUEST,
                                format!("--set {set:?}: parent takes an issue key (OPS-12)"),
                            )
                        })?
                        .to_string();
                    if types.is_none() {
                        types = Some(api.types(t, READ).await?);
                    }
                    let ty = types.as_ref().and_then(Option::as_ref);
                    let now =
                        Self::issue_in_target(api, t, ty, &key, &format!("--set {set:?}")).await?;
                    out.insert("parent".into(), json!({"key": now}));
                    continue;
                }
                n if n.starts_with("customfield_") => {
                    // a field Jira does not list has no type to hold a value to
                    let kind = cat
                        .iter()
                        .find(|f| f.id == n)
                        .map(|f| f.kind.clone())
                        .ok_or_else(|| {
                            err(
                                StatusCode::BAD_REQUEST,
                                format!("--set {set:?}: Jira lists no field {n}; ask a human to check the target's fields with `sgw check`"),
                            )
                        })?;
                    let field = cat
                        .iter()
                        .find(|f| f.id == n)
                        .map_or(n, |f| f.name.as_str());
                    let v = fields::write(&kind, value, api.cloud).map_err(|e| {
                        err(
                            StatusCode::BAD_REQUEST,
                            format!("--set {set:?}: {field} {e}"),
                        )
                    })?;
                    match v.as_str() {
                        // an issue (Epic Link, Parent Link): one in the target, as `--field`'s
                        Some(key) if kind.issue() => {
                            if types.is_none() {
                                types = Some(api.types(t, READ).await?);
                            }
                            let ty = types.as_ref().and_then(Option::as_ref);
                            Value::String(
                                Self::issue_in_target(api, t, ty, key, &format!("--set {set:?}"))
                                    .await?,
                            )
                        }
                        _ => v,
                    }
                }
                // a system field the target names: JSON when it reads as JSON, else text
                _ => {
                    serde_json::from_str(value).unwrap_or_else(|_| Value::String(value.to_string()))
                }
            };
            out.insert(name, v);
        }
        Ok(out)
    }

    /// #720: `key`'s issue, its key as Jira has it now, when it is in the target (read and held to
    /// its reading rule); one outside it, excluded or missing is refused alike, in `what`'s words.
    async fn issue_in_target(
        api: &Api<'_>,
        t: &Target,
        types: Option<&Types>,
        key: &str,
        what: &str,
    ) -> Result<String, WireError> {
        let outside = || {
            err(
                StatusCode::FORBIDDEN,
                format!(
                    "{what}: not an issue in the target {}",
                    api.call
                        .target()
                        .map(|t| t.name.as_str())
                        .unwrap_or_default()
                ),
            )
        };
        let issue = api.issue_if_shown(key, &[]).await?.ok_or_else(outside)?;
        let admitted = scope_of(&issue, types).is_some_and(|sc| t.rule(READ).admits(&sc).is_ok());
        let now = s(&issue, &["key"]);
        if !admitted || !valid_issue_key(now) {
            return Err(outside());
        }
        Ok(now.to_string())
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

    /// #678: for `/locate`, where an issue would be after `--set labels=…`, read leniently: never
    /// an error. What is wrong with the `--set`s is said by `run`, once the gateway has admitted
    /// the issue; said here, it would tell an issue outside the target from a missing one.
    fn located_after(scope: &ItemScope, sets: &[String]) -> Option<ItemScope> {
        let labels = sets
            .iter()
            .filter_map(|s| s.split_once('='))
            .filter(|(n, _)| n.trim() == "labels")
            .map(|(_, v)| v)
            .next_back()?;
        Some(ItemScope {
            labels: split_labels(labels).iter().map(|l| fold(l)).collect(),
            ..scope.clone()
        })
    }

    /// What `create` would make, and where (folded, as [`scope_of`]), with the type's name as the
    /// target writes it and the labels as they are sent: refused before anything when its type is
    /// not one the target creates. The labels are those checked (#700, trimmed): the scope the
    /// gateway judges is what is written.
    fn to_create(
        call: &Call<'_>,
        t: &Target,
        kind: String,
    ) -> Result<(ItemScope, String, Vec<String>), WireError> {
        let labels = call
            .arg_list("label")
            .iter()
            .map(|l| label_arg("label", l))
            .collect::<Result<Vec<_>, _>>()?;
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
                labels: labels.iter().map(|l| fold(l)).collect(),
                kind: fold(&kind),
                ..ItemScope::default()
            },
            kind,
            labels,
        ))
    }

    /// #716: `meta`: the values the target's filters take — its issue types (not those its
    /// reading narrowing leaves out), the statuses of those, the priorities, the project's
    /// versions and components — one line each: kind, id, the name as Jira shows it, and the
    /// untranslated name where Jira gives one that differs.
    async fn meta(&self, call: &Call<'_>) -> Result<Outcome, WireError> {
        let kinds: Vec<&str> = match call.arg_str("kind").map(str::trim) {
            None => META_KINDS.to_vec(),
            Some(k) if META_KINDS.contains(&k) => vec![k],
            Some(k) => {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    format!("--kind {k:?}: one of {}", META_KINDS.join(", ")),
                ))
            }
        };
        let api = Api::new(call)?;
        let t = Self::target(call)?;
        let types = api.types(&t, READ).await?;
        let rule = t.rule(READ);
        // the gateway holds every item to the target's rule for issues: a value is no issue, so
        // it is placed where such an issue would be admitted — an issue type at its own kind,
        // which the gateway checks again; any other at a kind and a label the target reads
        let first =
            |only: &[String], out: &[String]| only.iter().find(|x| !out.contains(x)).cloned();
        let admitted_label = first(&rule.labels_only, &rule.labels_exclude);
        let admitted_kind = first(&rule.kinds_only, &rule.kinds_exclude).unwrap_or_default();
        let mut items: Vec<ScopedItem> = Vec::new();
        for kind in &kinds {
            let mut seen: Vec<String> = Vec::new();
            for v in api.values(&t, types.as_ref(), kind).await? {
                let id = s(&v, &["id"]);
                if !valid_id(id) || seen.iter().any(|x| x == id) {
                    continue;
                }
                seen.push(id.to_string());
                let clean = |x: &str| -> String {
                    x.chars().filter(|c| !c.is_control()).take(255).collect()
                };
                let name = clean(s(&v, &["name"]));
                let untranslated = clean(s(&v, &["untranslatedName"]));
                let item_kind = if *kind == "type" {
                    let issue = json!({"fields": {"issuetype": {"id": id, "name": name}}});
                    match types.as_ref() {
                        Some(ty) => match ty.kind(&issue) {
                            Some(k) => k,
                            None => continue,
                        },
                        None => fold(&name),
                    }
                } else {
                    admitted_kind.clone()
                };
                let mut line = format!("{kind} {id} {name}");
                if !untranslated.is_empty() && untranslated != name {
                    line.push_str(&format!(" ({untranslated})"));
                }
                let mut data = json!({"kind": kind, "id": id, "name": name, "line": line});
                if !untranslated.is_empty() {
                    data["untranslated"] = Value::from(untranslated);
                }
                items.push(ScopedItem {
                    scope: Some(ItemScope {
                        path: vec![t.project.clone()],
                        labels: admitted_label.iter().cloned().collect(),
                        kind: item_kind,
                        ..ItemScope::default()
                    }),
                    data,
                });
            }
        }
        Ok(Outcome {
            message: items
                .is_empty()
                .then(|| format!("no {} values in the target", kinds.join(", "))),
            items,
            data: None,
        })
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
             - `sgw-agent {name} meta --target <t> [--kind type|status|priority|version|component]` lists the values the filters take, one a line: kind, id, the name as Jira shows it, and its untranslated name in brackets where Jira gives one; only what the target reads (target, read)\n\
             - `sgw-agent {name} issue show --target <t> --key <KEY-1> [--comments <n>] [--comments-offset <n>] [--format markdown|text|raw]` shows an issue: its fields (resolution, components, versions, due, parent), description, sub-tasks, links, attachments and the last comments; Markdown by default, `text` plain, `raw` the body as Jira stores it (Data Center's wiki markup, Cloud's ADF as JSON); a parent, sub-task or linked issue outside the target is only counted; `--comments-offset` (from the oldest, 0) reads others, as the reply's `older:` / `newer:` lines say; an offset past the last comment is refused with the count; Markdown and text list the attachments (`Attachments: <count>`, the first 20 a line each: name | media type | size, `referenced` where the description uses it) (target, read)\n\
             - `sgw-agent {name} issue attachments --target <t> --key <KEY-1> [--limit <n>] [--next <n>]` lists an issue's attachments, a line each: id | media type | size | updated <when> by <who> | file name; `more: --next <n>` when there are more (target, read)\n\
             - `sgw-agent {name} attachment get --target <t> --key <KEY-1> (--name <file> | --id <id>) [--out <path>] [--force]` gets one: text is printed after one line naming it (id, name, size, media type), as it is; anything else is saved under ~/sekimore-files (by its name made safe: `[`, `]` and other characters unsafe in a file name become `_`; or `--out <path>` inside it); a draw.io diagram comes as its XML, expanded; where two attachments share a name, give `--id` (target, attachment)\n\
             - `sgw-agent {name} issue list --target <t> [<recent>] [<filters>] [--limit <n>] [--next <token>]` lists the target's issues, most recently updated first (target, read)\n\
             - `sgw-agent {name} issue search --target <t> --jql <jql> [<recent>] [<filters>] [--limit <n>] [--next <token>]` searches the target with JQL; the query is run inside the target's project, and may name system fields and the custom fields the target reads (by name or `cf[N]`), not `text`; a status, priority, issue type or resolution quoted by the name Jira shows translated is sent as its id, as a line before `more:` says (target, read)\n\
             - `sgw-agent {name} issue comment --target <t> --key <KEY-1> --body <text>` adds a comment (target, comment)\n\
             - `sgw-agent {name} issue transitions --target <t> --key <KEY-1>` lists the transitions the issue can take now that the target allows (target, transition)\n\
             - `sgw-agent {name} issue transition --target <t> --key <KEY-1> --to <name>` moves the issue through its workflow (target, transition)\n\
             - `sgw-agent {name} issue update --target <t> --key <KEY-1> --set <field>=<value>...` changes fields the target allows; `labels=a,b` replaces the labels; a custom field by its id or the name Jira shows (`--set \"Story Points=5\"`), the value as text: an option by its value, a person by account id (Cloud) or user name (Data Center), several as a JSON list (`--set 'Platforms=[\"A\", \"B\"]'`), an Epic Link a key in the target, no value to clear it (target, update)\n\
             - `sgw-agent {name} issue create --target <t> --type <type or id> --summary <text> [--description <text>] [--label <l>]... [--set <field>=<value>]...` creates an issue of a type the target allows (target, create)\n\n\
             Custom fields the target reads are shown by the name Jira gives them, in `issue show` and in each listed issue (`--json`: `custom_fields`): an option by its value, a person as `name (id)`, a sprint as `name (state)`, an issue by its key when it is in the target, else only counted.\n\n\
             `<recent>`, any of: `--since <when>` (changed at or after it, to the minute: a date, midnight in `--tz`, `2026-12-01`; a date-time with its zone, `2026-12-01T09:00+09:00`; or a span back from now, `12h`, `3d`, `2w`), `--sort updated` (newest change first, then by key; not with an `ORDER BY` in `--jql`), `--assignee <who>`, `--author <who>` (the reporter), `--updated-by <who>` (has a change by them, within `--since` when given; Jira's `updatedBy()`, not only the last change). `<who>` is `me`, `none` (`--assignee` only), or the `assignee_id` / `reporter_id` an item shows. Jira's listing does not say who made the last change.\n\n\
             `<filters>`, any of: `--status open|closed|all|<name>` (open and closed are Jira's status categories; any other value is a status by name, as a listing shows it or untranslated), `--type <name>` (as a listing shows it or untranslated), `--priority <name>`, `--version <name>` (fix version); each of these four also takes an id, as `meta` prints it, `--parent <KEY-1>` (its children; on Cloud also an epic's issues; refused unless the parent is in the target), `--due overdue|before:<date>` (due before today in `--tz`, or before that day), `--label <name>`, `--created-since <when>`, `--field \"<custom field><op><value>\"` (a custom field the target reads, by the name `issue show` prints; `=` `!=` and, on numbers and dates, `>` `>=` `<` `<=`, `~` on text; no value: empty; an issue key outside the target is refused; repeat for more), `--tz <zone>` (the zone dates are read in: `Asia/Tokyo`, `+09:00`; default: the sidecar's, else UTC; the message says it when not UTC). Each issue prints as one line: key, status, priority, assignee (assignee_id), due, updated, [type] summary; `--json` for every field (the next-page cursor and the zone note are then in the `message` field of the document).\n\n\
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
            a.extend([
                // #720
                arg(
                    "field",
                    "A custom field the target reads, \"Name<op>value\" (= != > >= < <=, ~ for text); repeat for more",
                    ArgKind::List,
                    false,
                ),
                lim(),
                next(),
            ]);
            a
        };
        vec![
            command(
                "meta",
                "List the values the target's filters take: types, statuses, priorities, versions, components, with their ids",
                READ,
                false,
                vec![arg(
                    "kind",
                    "Only one kind: type, status, priority, version or component",
                    ArgKind::String,
                    false,
                )],
            ),
            command(
                "issue show",
                "Show an issue: fields, description and comments",
                READ,
                false,
                vec![
                    key(),
                    arg(
                        "comments",
                        "How many comments, 0 to 100 (20): the last ones, or from --comments-offset",
                        ArgKind::Int,
                        false,
                    ),
                    arg(
                        "comments-offset",
                        "The first comment shown, counted from the oldest (0); as the reply's older: / newer: says",
                        ArgKind::Int,
                        false,
                    ),
                    arg(
                        "format",
                        "markdown (default), text, or raw (Data Center's wiki markup, Cloud's ADF as JSON)",
                        ArgKind::String,
                        false,
                    ),
                ],
            ),
            // #685
            command(
                "issue attachments",
                "List an issue's attachments",
                READ,
                true,
                vec![
                    key(),
                    arg(
                        "limit",
                        &format!("How many, 1 to {} ({})", attach::LIMIT_MAX, attach::LIMIT),
                        ArgKind::Int,
                        false,
                    ),
                    arg(
                        "next",
                        "Where the previous list stopped, as it printed it",
                        ArgKind::String,
                        false,
                    ),
                ],
            ),
            CommandSpec {
                file: true,
                ..command(
                    "attachment get",
                    "Get an issue's attachment: text is printed; any other file is written under ~/sekimore-files, --out or not",
                    ATTACHMENT,
                    true,
                    [vec![key()], att::get_args()].concat(),
                )
            },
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
                    // #720
                    arg(
                        "set",
                        "Another field the target allows, field=value (its id or the name Jira shows); repeat for more",
                        ArgKind::List,
                        false,
                    ),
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

    /// #902: its credential takes `Authorization`
    fn basic_refused(&self, deployment: Option<&str>) -> Option<&'static str> {
        Some(super::atlassian_basic_refused(deployment))
    }

    fn own_unauthorized(
        &self,
        deployment: Option<&str>,
        headers: &reqwest::header::HeaderMap,
    ) -> bool {
        super::atlassian_own_unauthorized(deployment, headers)
    }

    fn target_schema(&self) -> Option<Value> {
        let props: Vec<(&str, Value)> = SETTINGS
            .iter()
            .map(|k| {
                (
                    *k,
                    if *k == "project" {
                        json!({"type": ["string", "number"]})
                    } else {
                        super::names_schema()
                    },
                )
            })
            .collect();
        Some(super::closed_schema(&props, &["project"]))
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
            let kind = api
                .create_kind(&t, call.arg_str("type").unwrap_or_default())
                .await?;
            return Ok(vec![Self::to_create(call, &t, kind)?.0]);
        }
        let key = Self::key(call)?;
        let types = api.types(&t, call.permission).await?;
        // #678: where the issue is, and nothing else. Missing, not shown, or unplaceable: refused
        // by the gateway like an issue outside the target, with the same words. Nothing that can
        // fail on the command's own arguments runs here: its refusal would tell the two apart
        let Some(scope) = api
            .issue_if_shown(&key, &[])
            .await?
            .and_then(|i| scope_of(&i, types.as_ref()))
        else {
            return Ok(vec![ItemScope::default()]);
        };
        let mut out = vec![scope.clone()];
        if call.command == "issue update" {
            out.extend(Self::located_after(&scope, &call.arg_list("set")));
        }
        Ok(out)
    }

    async fn run(&self, call: &Call<'_>) -> Result<Outcome, WireError> {
        match call.command {
            "issue show" => return self.show(call).await,
            // #685: held to the reading narrowing by the sidecar itself, not through `writable`
            "issue attachments" => return self.attachments(call).await,
            "attachment get" => return self.attachment_get(call).await,
            "meta" => return self.meta(call).await,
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
        let types = api.types(&t, permission).await?;
        if call.command == "issue create" {
            let kind = api
                .create_kind(&t, call.arg_str("type").unwrap_or_default())
                .await?;
            let (scope, kind, labels) = Self::to_create(call, &t, kind)?;
            if t.rule(CREATE).admits(&scope).is_err() {
                return Err(err(
                    StatusCode::FORBIDDEN,
                    "the issue would not be in the target; nothing was done",
                ));
            }
            // by id where the type was looked up: the name the target writes may be another
            // language's than the account's
            let issuetype = match types.as_ref().map(|ty| ty.ids(std::slice::from_ref(&kind))) {
                Some(ids) if ids.len() == 1 => json!({"id": ids[0]}),
                _ => json!({"name": kind}),
            };
            let mut fields = json!({
                "project": {"key": t.project},
                "issuetype": issuetype,
                "summary": call.arg_str("summary").unwrap_or_default(),
            });
            if let Some(d) = call.arg_str("description") {
                fields["description"] = api.body_text(d);
            }
            if !labels.is_empty() {
                fields["labels"] = json!(labels);
            }
            // #720: other fields the target's `fields` allows, by id or by the name Jira shows;
            // what `create` has an option for is set by that option
            let sets = call.arg_list("set");
            if !sets.is_empty() {
                for (k, v) in Self::updates(&api, &t, &sets).await? {
                    if ["summary", "description", "labels"].contains(&k.as_str()) {
                        return Err(err(
                            StatusCode::BAD_REQUEST,
                            format!("--set {k}: give it as --{}", k.trim_end_matches('s')),
                        ));
                    }
                    fields[k] = v;
                }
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
        let (issue, scope) = self
            .writable(&api, &t, types.as_ref(), permission, &key)
            .await?;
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
                let fields = Self::updates(&api, &t, &call.arg_list("set")).await?;
                let after = Self::after_update(&scope, &fields);
                // the issue is admitted (#678: reading's exclusions included), and stays so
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

    /// #678: each target's project, and every issue type it names, as Jira has them: a name the
    /// project does not have would refuse every call that needs it. Every target is said, not
    /// only the first.
    async fn check_targets(
        &self,
        call: &Call<'_>,
        targets: &[WireTarget],
    ) -> Result<(), WireError> {
        let api = Api::new(call)?;
        // #739: the targets' projects are read side by side; what is said, in their order
        let api = &api;
        // #720: Jira's field list, read once; #792: every target's `issue search --jql` reads
        // it, read_fields or not
        let field_list: Option<Result<Value, String>> = if !targets.is_empty() {
            let (status, v) = api.send(Method::GET, "/field", None).await?;
            if status == 401 || status == 429 {
                return Err(upstream_error(status, &v, "the field list"));
            }
            Some(if (200..300).contains(&status) {
                Ok(v)
            } else {
                Err(format!("Jira's field list could not be read ({status})"))
            })
        } else {
            None
        };
        let field_list = &field_list;
        let make = || {
            let mut each: Vec<Boxed<'_, Vec<String>>> = Vec::new();
            for wt in targets {
                each.push(Box::pin(async move {
                let t = match Target::read(&wt.settings) {
                    Ok(t) => t,
                    Err(e) => return Ok(vec![format!("target {}: {e}", wt.name)]),
                };
                let (status, v) = api
                    .send(Method::GET, &format!("/project/{}", t.project), None)
                    .await?;
                if !(200..300).contains(&status) {
                    if status == 401 || status == 429 {
                        return Err(upstream_error(status, &v, "the project"));
                    }
                    return Ok(vec![format!(
                        "target {}: project {} does not exist, or the sidecar's account cannot see it ({status})",
                        wt.name, t.project
                    )]);
                }
                let mut said = Vec::new();
                if !t.read_fields.is_empty() {
                    let resolved = match field_list {
                        Some(Ok(v)) => {
                            fields::resolve(&t.read_fields, &fields::catalog(v)).map(|_| ())
                        }
                        Some(Err(e)) => Err(e.clone()),
                        None => Ok(()),
                    };
                    if let Err(e) = resolved {
                        said.push(format!("target {}: {e}", wt.name));
                    }
                } else if let Some(Err(e)) = field_list {
                    said.push(format!("target {}: {e}; issue search --jql needs it", wt.name));
                }
                let names = t.type_names(CREATE);
                if names.is_empty() {
                    return Ok(said);
                }
                let list = v["issueTypes"].as_array().cloned().unwrap_or_default();
                if let Err(e) = Types::resolve(&names, &list) {
                    said.push(format!("target {}: {e}", wt.name));
                }
                Ok(said)
            }));
            }
            each
        };
        let mut wrong: Vec<String> = Vec::new();
        for said in paced_in_order(call.upstream, make).await {
            wrong.extend(said?);
        }
        if wrong.is_empty() {
            return Ok(());
        }
        let said: String = wrong
            .join("; ")
            .chars()
            .filter(|c| !c.is_control())
            .take(2000)
            .collect();
        Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("{said}; fix it in config.yml"),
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
        // #678: a write is held to reading's exclusions too
        assert_eq!(
            Jira.scope_rule(&ok, COMMENT).unwrap().labels_exclude,
            ["secret"]
        );
        for (bad, says) in [
            (
                json!({"read_exclude_label": ["x"], "project": "OPS"}),
                "not a setting",
            ),
            (json!({}), "project is required"),
            (json!({"project": "OPS AND x"}), "not a Jira project key"),
            // #678: a lower-case key loads and matches nothing
            (json!({"project": "ops"}), "upper case (OPS)"),
            (json!({"project": "Ops"}), "upper case (OPS)"),
            (
                json!({"project": "OPS", "fields": ["IssueType"]}),
                "cannot be updated",
            ),
            (
                json!({"project": "OPS", "read_exclude_types": [" "]}),
                "an empty name",
            ),
            (
                json!({"project": "OPS", "read_labels": ["a"], "write_labels": ["b"]}),
                "none in common",
            ),
            (
                json!({"project": "OPS", "read_types": ["Task"], "write_types": ["Bug"]}),
                "none in common",
            ),
        ] {
            let e = Jira.scope_rule(&settings(bad.clone()), READ).unwrap_err();
            assert!(e.contains(says), "{bad} {says}: {e}");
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
            "read_types": ["task", "bug"],
            "write_exclude_types": ["BUG"],
        })))
        .unwrap();
        let issue = |labels: &[&str], kind: &str| {
            scope_of(&json!({"fields": {"project": {"key": "OPS"}, "labels": labels, "issuetype": {"name": kind}}}), None).unwrap()
        };
        assert!(t.rule(READ).admits(&issue(&["Secret"], "Task")).is_err());
        assert!(t.rule(READ).admits(&issue(&["secret"], "Task")).is_err());
        assert!(t.rule(READ).admits(&issue(&["public"], "TASK")).is_ok());
        assert!(t.rule(READ).admits(&issue(&[], "Story")).is_err());
        assert!(t.rule(COMMENT).admits(&issue(&[], "Bug")).is_err());
        assert!(t.rule(COMMENT).admits(&issue(&[], "bug")).is_err());
        assert!(t.rule(COMMENT).admits(&issue(&[], "Task")).is_ok());
    }

    /// #678: a write's rule is reading's and writing's together: every exclusion of both, and
    /// only what both narrow to.
    #[test]
    fn a_write_is_held_to_the_reading_narrowing_too() {
        let t = Target::read(&settings(json!({
            "project": "OPS",
            "read_exclude_labels": ["Secret"],
            "read_exclude_types": ["Epic"],
            "read_labels": ["public", "team"],
            "write_labels": ["team", "ops"],
            "read_types": ["Task", "Bug"],
            "write_types": ["bug"],
            "write_exclude_labels": ["frozen"],
        })))
        .unwrap();
        let sc = |labels: &[&str], kind: &str| ItemScope {
            path: vec!["OPS".into()],
            labels: labels.iter().map(|l| l.to_string()).collect(),
            kind: kind.into(),
            ..ItemScope::default()
        };
        for p in [COMMENT, TRANSITION, UPDATE, CREATE] {
            let r = t.rule(p);
            assert!(r.admits(&sc(&["team"], "bug")).is_ok(), "{p}");
            // read excludes it
            assert!(r.admits(&sc(&["team", "secret"], "bug")).is_err(), "{p}");
            // write excludes it
            assert!(r.admits(&sc(&["team", "frozen"], "bug")).is_err(), "{p}");
            // readable, not writable: only reading takes `public`; only writing takes `ops`
            assert!(r.admits(&sc(&["public"], "bug")).is_err(), "{p}");
            assert!(r.admits(&sc(&["ops"], "bug")).is_err(), "{p}");
            // `task` is read, not written
            assert!(r.admits(&sc(&["team"], "task")).is_err(), "{p}");
        }
        assert!(t.rule(READ).admits(&sc(&["public"], "task")).is_ok());
        assert!(t
            .rule(READ)
            .admits(&sc(&["frozen", "team"], "task"))
            .is_ok());
    }

    /// #678: types are found by id; a name the project does not have, or two names for one
    /// type, is refused; an issue's kind is the target's name for its type.
    #[test]
    fn issue_types_are_compared_by_id() {
        let project = json!([
            {"id": "10001", "name": "タスク", "untranslatedName": "Task"},
            {"id": "10002", "name": "Bug"},
            {"id": "10003", "name": "Epic"},
            {"id": "x", "name": "Odd"},
        ]);
        let list = project.as_array().unwrap();
        let names = |xs: &[&str]| xs.iter().map(|x| fold(x)).collect::<Vec<_>>();
        let ty = Types::resolve(&names(&["task", "EPIC"]), list).unwrap();
        assert_eq!(ty.ids(&["Task".into(), "epic".into()]), ["10001", "10003"]);
        let issue = |id: &str, name: &str| json!({"fields": {"project": {"key": "OPS"}, "issuetype": {"id": id, "name": name}}});
        // the account's language names it otherwise; the id is the same
        assert_eq!(ty.kind(&issue("10001", "タスク")).as_deref(), Some("task"));
        // a renamed type keeps its id
        assert_eq!(
            ty.kind(&issue("10003", "Initiative")).as_deref(),
            Some("epic")
        );
        assert_eq!(ty.kind(&issue("10002", "Bug")).as_deref(), Some("bug"));
        // a type of the same name the target means is not taken for it
        assert_eq!(
            ty.kind(&issue("10009", "Epic")).as_deref(),
            Some("epic (id 10009)")
        );
        // no id: not placeable
        assert_eq!(ty.kind(&issue("", "Epic")), None);
        assert!(scope_of(&issue("", "Epic"), Some(&ty)).is_none());

        for (bad, says) in [
            (&["Tsak"][..], "no issue type tsak"),
            (&["Odd"][..], "no issue type odd"),
            (&["タスク", "Task"][..], "one issue type"),
        ] {
            let e = Types::resolve(&names(bad), list).unwrap_err();
            assert!(e.contains(says), "{bad:?}: {e}");
        }
    }

    #[test]
    fn located_after_reads_the_labels_leniently() {
        let sc = ItemScope {
            path: vec!["OPS".into()],
            labels: vec!["a".into()],
            kind: "task".into(),
            ..ItemScope::default()
        };
        assert!(Jira::located_after(&sc, &["summary=x".into()]).is_none());
        assert!(Jira::located_after(&sc, &["bogus".into()]).is_none());
        let after = Jira::located_after(&sc, &["labels=X, y".into(), "summary=s".into()]).unwrap();
        assert_eq!(after.labels, ["x", "y"]);
        assert_eq!(after.path, sc.path);
    }

    /// #678: an object field is shown by its name, never as raw JSON that may name issues
    /// outside the target.
    #[test]
    fn an_unknown_object_field_is_not_shown() {
        let links =
            json!([{"id": "1", "type": {"name": "Blocks"}, "outwardIssue": {"key": "OTHER-5"}}]);
        assert_eq!(field_text(&links), NOT_SHOWN);
        assert_eq!(
            field_text(&json!({"key": "OTHER-5", "fields": {}})),
            NOT_SHOWN
        );
        assert_eq!(field_text(&json!({"value": "Red"})), "Red");
        assert_eq!(
            field_text(&json!([{"name": "1.0"}, {"name": "1.1"}])),
            "1.0, 1.1"
        );
    }
}
