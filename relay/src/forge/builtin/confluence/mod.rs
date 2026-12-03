//! #596: `builtin: confluence` — Confluence Cloud and Data Center, one set of commands for both
//! (`relay.sidecars.<name>.deployment: cloud | datacenter`).
//!
//! A target is a space, narrowed by page tree (a page and everything under it) and by label,
//! for reading and, separately, for writing:
//!
//! ```yaml
//! relay:
//!   project:
//!     permissions:
//!       confluence:
//!         handbook:
//!           space: HB                     # the space key
//!           read:
//!             trees: [1001, Guides/Onboarding]   # only these trees: an id, a title, a title path
//!             labels: [public]            # only pages with one of these labels
//!             exclude: { trees: [1002], labels: [secret] }   # never these; an exclusion wins
//!           write:
//!             trees: [1003]               # write only here (default: read.trees)
//!             labels: [ai-ok]             # (default: read.labels)
//!             exclude: { trees: [1004] }  # never written; read.exclude counts too
//!             own_pages_only: true        # update only pages the credential's account created
//!           body:                         # what a created or updated page may contain (body.rs)
//!             allow: [info, code, mermaid]
//!             mermaid: { macro: mermaid-cloud }
//!           allow: [read, comment, create, update]
//! ```
//!
//! Reading is held to the read rule. Writing is held to the write rule — the read exclusions and
//! its own, and its narrowing in place of the read's — and, by this sidecar just before the
//! write, to the read rule as well: a page is written only where it may also be read. A created
//! page is held there by its parent (or the space's top, for one without).
//!
//! #717: a tree is a page id (a YAML number) or a title (a string, `"2026"` too), or a title path
//! `Parent/Child` checked against the page's ancestors. The gateway has titles resolved to ids
//! ([`titles`]) on a target's first use after it starts and on `sgw check`; the rules hold ids
//! only. A title left unresolved narrows an allow list, and stops the target where it is an
//! exclusion.

pub mod api;
pub mod body;
mod cursor;
mod entities;
pub mod storage;
/// #717: trees by title
pub mod titles;
/// #670: `page children`, `page tree`
pub mod tree;

use serde_json::{json, Map, Value};

use super::since::{self, Who};
use super::{Builtin, Call, Outcome};
use crate::forge::command::{ArgKind, ArgSpec, CommandSpec};
use crate::forge::sidecar::WireError;
use crate::forge::target::{
    known_keys, required_string, string_list, ItemScope, ScopeRule, ScopedItem,
};
use api::{fail, Api, Page};
use hyper::StatusCode;

/// `relay.sidecars.<name>.builtin`
pub const KIND: &str = "confluence";

/// The permission names a target grants
pub const READ: &str = "read";
pub const COMMENT: &str = "comment";
pub const CREATE: &str = "create";
pub const UPDATE: &str = "update";

/// A listing's or a search's page size, by default and at most
const LIMIT: i64 = 25;
const LIMIT_MAX: i64 = 100;
/// The longest search text and comment the agent may send
const SEARCH_MAX: usize = 500;
const COMMENT_MAX: usize = 32 * 1024;
/// The longest title
const TITLE_MAX: usize = 255;

pub struct Confluence;

/// #717: a page tree as a target names it.
#[derive(Debug, Clone, PartialEq)]
pub enum Tree {
    /// A YAML number: the page id
    Id(String),
    /// A string: a title, or a title path `Parent/Child`, until it is resolved to an id
    Title(String),
}

impl Tree {
    pub fn id(&self) -> Option<&str> {
        match self {
            Tree::Id(id) => Some(id),
            Tree::Title(_) => None,
        }
    }
}

/// The ids of `trees`; a title not resolved is none.
pub fn tree_ids(trees: &[Tree]) -> Vec<String> {
    trees
        .iter()
        .filter_map(Tree::id)
        .map(String::from)
        .collect()
}

/// Where in a space: page trees and labels, and what is excluded from them.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Narrowing {
    /// Only these page trees; empty: the whole space
    pub trees: Vec<Tree>,
    /// Only pages with one of these labels; empty: any
    pub labels: Vec<String>,
    pub exclude_trees: Vec<Tree>,
    pub exclude_labels: Vec<String>,
}

/// A target's settings, read strictly.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Settings {
    pub space: String,
    pub read: Narrowing,
    pub write: Narrowing,
    /// `write.own_pages_only`: update only pages the credential's account created
    pub own_pages_only: bool,
    pub body: body::Policy,
}

/// A page id: digits only, without a leading zero. `0123` would name page 123 upstream and
/// match no exclusion written `123`.
pub fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 20
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'))
}

/// A space key: letters, digits, and `~` `_` `-` `.` (a personal space is `~name`).
pub fn valid_space(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '~' | '_' | '-' | '.'))
}

/// A label: no space, quote, backslash, comma, parenthesis or control character.
pub fn valid_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && !s
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "\"'\\,()".contains(c))
}

/// #717: page trees: a number is an id, a string a title or a title path. A one-element list
/// may be written bare.
fn trees(m: &Map<String, Value>, key: &str, at: &str) -> Result<Vec<Tree>, String> {
    let one = |v: &Value| match v {
        Value::Number(n) => match n.as_u64().map(|n| n.to_string()) {
            Some(id) if valid_id(&id) => Ok(Tree::Id(id)),
            _ => Err(format!(
                "{at}{key}: {n} is not a page id (the number in its URL)"
            )),
        },
        Value::String(t) => titles::check(t)
            .map(|()| Tree::Title(t.clone()))
            .map_err(|e| format!("{at}{key}: {t:?} {e}")),
        _ => Err(format!(
            "{at}{key}: a list of page ids (numbers) and titles (strings)"
        )),
    };
    match m.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(xs)) => xs.iter().map(one).collect(),
        Some(v) => Ok(vec![one(v)?]),
    }
}

fn labels(m: &Map<String, Value>, key: &str, at: &str) -> Result<Vec<String>, String> {
    let xs = string_list(m, key).map_err(|e| format!("{at}{e}"))?;
    match xs.iter().find(|x| !valid_label(x)) {
        Some(x) => Err(format!("{at}{key}: {x:?} is not a label")),
        // Confluence keeps labels in lower case: `Secret` written here has to match `secret`
        None => Ok(xs.iter().map(|x| x.to_lowercase()).collect()),
    }
}

/// `m[key]`, a map of `known` keys; absent is empty.
fn section(
    m: &Map<String, Value>,
    key: &str,
    at: &str,
    known: &[&str],
) -> Result<Map<String, Value>, String> {
    let s = match m.get(key) {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(s)) => s.clone(),
        Some(_) => return Err(format!("{at}{key}: a map of {}", known.join(", "))),
    };
    known_keys(&s, known).map_err(|e| format!("{at}{key}: {e}"))?;
    Ok(s)
}

impl Narrowing {
    fn parse(m: &Map<String, Value>, at: &str) -> Result<Self, String> {
        let ex = section(m, "exclude", at, &["trees", "labels"])?;
        let exat = format!("{at}exclude.");
        Ok(Narrowing {
            trees: trees(m, "trees", at)?,
            labels: labels(m, "labels", at)?,
            exclude_trees: trees(&ex, "trees", &exat)?,
            exclude_labels: labels(&ex, "labels", &exat)?,
        })
    }
}

impl Settings {
    pub fn parse(m: &Map<String, Value>) -> Result<Self, String> {
        known_keys(m, &["space", "read", "write", "body"])?;
        let space = required_string(m, "space")?;
        if !valid_space(&space) {
            return Err(format!("space: {space:?} is not a space key"));
        }
        let read = section(m, "read", "", &["trees", "labels", "exclude"])?;
        let write = section(
            m,
            "write",
            "",
            &["trees", "labels", "exclude", "own_pages_only"],
        )?;
        Ok(Settings {
            space,
            read: Narrowing::parse(&read, "read.")?,
            write: Narrowing::parse(&write, "write.")?,
            own_pages_only: crate::forge::target::flag(&write, "own_pages_only")
                .map_err(|e| format!("write.{e}"))?,
            body: body::Policy::parse(m)?,
        })
    }

    /// #717: whether a tree is written as a title (resolved or not, the gateway asks).
    pub fn has_titles(&self) -> bool {
        [&self.read, &self.write].iter().any(|n| {
            n.trees
                .iter()
                .chain(&n.exclude_trees)
                .any(|t| matches!(t, Tree::Title(_)))
        })
    }

    /// What reading is held to.
    pub fn read_rule(&self) -> ScopeRule {
        Self::rule(
            &self.space,
            &[("read.exclude.trees", &self.read.exclude_trees)],
            ("read.trees", &self.read.trees),
            &self.read.exclude_labels,
            &self.read.labels,
        )
    }

    /// What writing is held to: the read exclusions and its own, its narrowing in place of the
    /// read's.
    pub fn write_rule(&self) -> ScopeRule {
        let only = if self.write.trees.is_empty() {
            ("read.trees", &self.read.trees)
        } else {
            ("write.trees", &self.write.trees)
        };
        let labels_only = if self.write.labels.is_empty() {
            &self.read.labels
        } else {
            &self.write.labels
        };
        Self::rule(
            &self.space,
            &[
                ("read.exclude.trees", &self.read.exclude_trees),
                ("write.exclude.trees", &self.write.exclude_trees),
            ],
            only,
            &[
                self.read.exclude_labels.clone(),
                self.write.exclude_labels.clone(),
            ]
            .concat(),
            labels_only,
        )
    }

    /// #717: a rule holds ids only. A title not resolved to one closes it where it excludes (an
    /// exclusion never lapses); where it narrows it names nothing, and a narrowing that names
    /// nothing closes it too — empty would be the whole space.
    fn rule(
        space: &str,
        exclude: &[(&str, &Vec<Tree>)],
        only: (&str, &Vec<Tree>),
        labels_exclude: &[String],
        labels_only: &[String],
    ) -> ScopeRule {
        let mut closed = None;
        for (key, trees) in exclude {
            if let Some(Tree::Title(t)) = trees.iter().find(|t| t.id().is_none()) {
                closed = Some(format!(
                    "{key} names {t:?}, which is not resolved to a page: the target is closed until it is"
                ));
                break;
            }
        }
        let only_under = tree_ids(only.1);
        if closed.is_none() && !only.1.is_empty() && only_under.is_empty() {
            closed = Some(format!(
                "{} names no page resolved: the target is closed until one is",
                only.0
            ));
        }
        ScopeRule {
            root: space.to_string(),
            subtree: true,
            root_first: true,
            exclude: exclude.iter().flat_map(|(_, t)| tree_ids(t)).collect(),
            only_under,
            labels_exclude: labels_exclude.to_vec(),
            labels_only: labels_only.to_vec(),
            closed,
            ..ScopeRule::default()
        }
    }

    /// What an update is held to: the write rule and, with `own_pages_only`, the credential's
    /// own pages (the sidecar reports whose a page is as its kind).
    pub fn update_rule(&self) -> ScopeRule {
        let mut r = self.write_rule();
        if self.own_pages_only {
            r.kinds_only = vec![api::OWN.to_string()];
        }
        r
    }

    /// The CQL that asks for the pages that may be read, as far as CQL can say it. The gateway
    /// holds every result to the rule all the same.
    pub fn cql(&self) -> String {
        let r = &self.read;
        let mut q = format!("space = {} and type = page", quote(&self.space));
        let (only, exclude) = (tree_ids(&r.trees), tree_ids(&r.exclude_trees));
        if !only.is_empty() {
            let xs = only.join(", ");
            q.push_str(&format!(" and (id in ({xs}) or ancestor in ({xs}))"));
        }
        if !exclude.is_empty() {
            let xs = exclude.join(", ");
            q.push_str(&format!(" and id not in ({xs}) and ancestor not in ({xs})"));
        }
        let quoted = |xs: &[String]| xs.iter().map(|x| quote(x)).collect::<Vec<_>>().join(", ");
        if !r.labels.is_empty() {
            q.push_str(&format!(" and label in ({})", quoted(&r.labels)));
        }
        if !r.exclude_labels.is_empty() {
            q.push_str(&format!(
                " and label not in ({})",
                quoted(&r.exclude_labels)
            ));
        }
        q
    }
}

/// #696: `--text` as the full-text query Confluence takes inside the CQL string. That value is
/// a Lucene query, and Data Center answered a lone `"` with a 500, so it is rebuilt to be one
/// Lucene reads: words; `"…"` phrases (a quote without its pair is refused); `*` and `?` inside or
/// at the end of a word (a leading one is dropped). The rest of Lucene's syntax (`\ + - ! ( ) { }
/// [ ] ^ ~ : / & |`, and `*` `?` inside a phrase) counts as a space, and `AND` `OR` `NOT` `TO` as
/// words in lower case. [`quote`] then makes it a CQL string. Nothing left to look for is refused.
fn search_text(t: &str) -> Result<String, WireError> {
    fn words(s: &str, wild: bool) -> Vec<String> {
        s.chars()
            .map(|c| {
                if "\\+-!(){}[]^~:/&|".contains(c) || (!wild && "*?".contains(c)) {
                    ' '
                } else {
                    c
                }
            })
            .collect::<String>()
            .split_whitespace()
            .filter_map(|w| {
                let w = w.trim_start_matches(['*', '?']);
                match w {
                    "" => None,
                    "AND" | "OR" | "NOT" | "TO" => Some(w.to_lowercase()),
                    _ => Some(w.to_string()),
                }
            })
            .collect()
    }
    if t.matches('"').count() % 2 == 1 {
        return Err(bad(
            "--text: a quote without its pair; a phrase is \"two words\"",
        ));
    }
    let mut out: Vec<String> = Vec::new();
    // outside, inside, outside, … a phrase
    for (i, part) in t.split('"').enumerate() {
        if i % 2 == 0 {
            out.extend(words(part, true));
        } else {
            let ws = words(part, false);
            if !ws.is_empty() {
                out.push(format!("\"{}\"", ws.join(" ")));
            }
        }
    }
    if out.is_empty() {
        return Err(bad(
            "--text: no words to look for (query operators and a leading wildcard are not taken)",
        ));
    }
    Ok(out.join(" "))
}

/// #699: what `page show` returns at a time, in characters, by default and at most
const SHOW_MAX: usize = 30_000;
const SHOW_MAX_MAX: i64 = 200_000;

/// #699: the most headings an outline lists, and the characters of each it shows
const OUTLINE_MAX: usize = 500;
const HEADING_MAX: usize = 200;

/// #699: the lines of `text` that start at the character offsets `at` (ascending, the page's
/// own headings), each with its offset; the first [`OUTLINE_MAX`].
fn outline(text: &str, at: &[usize]) -> Vec<Value> {
    let mut out = Vec::new();
    let mut want = at.iter().take(OUTLINE_MAX).peekable();
    for (n, (b, _)) in text.char_indices().enumerate() {
        let Some(&&o) = want.peek() else { break };
        if o == n {
            want.next();
            let line: String = text[b..]
                .split('\n')
                .next()
                .unwrap_or_default()
                .chars()
                .take(HEADING_MAX)
                .collect();
            out.push(json!({"offset": n, "heading": line}));
        }
    }
    out
}

/// A CQL string literal.
pub fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn arg(name: &str, help: &str, kind: ArgKind, required: bool) -> ArgSpec {
    ArgSpec {
        name: name.into(),
        help: help.into(),
        kind,
        required,
    }
}

fn bad(m: impl Into<String>) -> WireError {
    fail(StatusCode::BAD_REQUEST, m)
}

fn title_arg(call: &Call<'_>) -> Result<Option<String>, WireError> {
    match call.arg_str("title") {
        None => Ok(None),
        Some(t) => {
            let t = t.trim();
            if t.is_empty() || t.chars().count() > TITLE_MAX || t.chars().any(char::is_control) {
                return Err(bad(format!(
                    "--title: one line of 1 to {TITLE_MAX} characters"
                )));
            }
            Ok(Some(t.to_string()))
        }
    }
}

fn page_arg(call: &Call<'_>) -> Result<String, WireError> {
    let id = call.arg_str("page").unwrap_or_default().trim().to_string();
    if !valid_id(&id) {
        return Err(bad(format!(
            "--page {id:?} is not a page id: the number in the page's URL"
        )));
    }
    Ok(id)
}

fn item(page: &Page, data: Value) -> ScopedItem {
    ScopedItem {
        scope: page.scope(),
        data,
    }
}

/// Its parent and labels, where they were read: what was not is left out, not shown as none.
fn place(p: &Page, mut v: Value) -> Value {
    if p.ancestors.is_some() {
        v["parent"] = json!(p.parent());
    }
    if let Some(l) = &p.labels {
        v["labels"] = json!(l);
    }
    v
}

/// A page in a listing: no text of its own. #673: when it last changed and by whom, and who
/// created it, each person with the id `--author` takes back.
fn summary(p: &Page) -> Value {
    let mut v = place(p, json!({"id": p.id, "title": p.title}));
    let who = |x: &api::Person| json!({"id": x.id, "name": x.name});
    if let Some(u) = &p.updated {
        v["updated"] = json!(u);
    }
    if let Some(x) = &p.updated_by {
        v["updated_by"] = who(x);
    }
    if let Some(x) = &p.author {
        v["author"] = who(x);
    }
    if let Some(s) = &p.space {
        v["space"] = json!(s);
    }
    v["line"] = json!(line_of(p));
    v
}

/// #692: one page of a list or a search as `sgw-agent` prints it, as Jira's and Redmine's are:
/// id, space, when and by whom it last changed (the id `--updated-by` takes back), title last.
/// One line, whatever a title or a name holds; a `|` in a name is a `/`, so the name does not
/// read as a field of its own (the title is last, and keeps its own).
fn line_of(p: &Page) -> String {
    let mut line = format!("{} | {}", p.id, p.space.as_deref().unwrap_or("?"));
    match (&p.updated, &p.updated_by) {
        (Some(when), Some(by)) => line.push_str(&format!(
            " | updated {when} by {} ({})",
            by.name.replace('|', "/"),
            by.id
        )),
        (Some(when), None) => line.push_str(&format!(" | updated {when}")),
        _ => {}
    }
    line.push_str(&format!(" | {}", p.title));
    line.replace(|c: char| c.is_control(), " ")
}

/// #673: `--since`, `--sort`, `--author`, `--updated-by` of a listing, read and checked.
struct Recent {
    /// `--since`, as whole minutes back from now
    minutes: Option<i64>,
    sort: bool,
    /// #698: `dates read in <zone>`, when `--since` was read in a zone other than UTC
    zone_note: Option<String>,
    author: Option<Who>,
    /// `--updated-by`: has a change by them, as Jira's `updatedBy()`: CQL's `contributor`, who
    /// created or edited it at any time (CQL cannot bound it by `--since`, nor ask for the last
    /// change only)
    updated_by: Option<Who>,
}

impl Recent {
    fn read(call: &Call<'_>) -> Result<Self, WireError> {
        // #698: `--tz`, else the sidecar's `timezone`, else UTC; checked even without --since
        let zone =
            since::Zone::of(call.arg_str("tz"), call.service.timezone.as_deref()).map_err(bad)?;
        let minutes = match call.arg_str("since") {
            Some(w) => {
                let now = since::now();
                Some(since::minutes_back(
                    since::parse_in(w, now, &zone).map_err(bad)?,
                    now,
                ))
            }
            None => None,
        };
        // what the message says when a date was read in another zone than UTC
        let zone_note =
            (minutes.is_some() && !zone.is_utc()).then(|| format!("dates read in {}", zone.name()));
        let sort = match call.arg_str("sort") {
            None => false,
            Some("updated") => true,
            Some(o) => return Err(bad(format!("--sort {o:?}: the order taken is updated"))),
        };
        let person = |flag: &str| {
            call.arg_str(flag)
                .map(|w| since::who(flag, w, false).map_err(bad))
                .transpose()
        };
        let author = person("author")?;
        let updated_by = person("updated-by")?;
        Ok(Recent {
            minutes,
            zone_note,
            updated_by,
            sort,
            author,
        })
    }
}

/// A person in CQL: the account the sidecar signs in as, or an id as data.
fn who_cql(w: &Who) -> String {
    match w {
        Who::Me => "currentUser()".into(),
        Who::Id(id) => quote(id),
        // `none` is refused for --author when it is read
        Who::Nobody => quote(""),
    }
}

/// #669: how many results of a page of them are left out, for the agent, when none is kept: a
/// count and the cursor, nothing of the pages themselves. `more`: there is a next page, whether
/// or not its cursor could be passed on.
fn all_left_out(n: usize, next: Option<&str>, more: bool) -> String {
    let what = if n == 1 {
        "1 result on this page was".to_string()
    } else {
        format!("{n} results on this page were")
    };
    let left = format!("{what} outside the target or could not be placed");
    match next {
        Some(c) => format!("{left}; continue with --cursor {c}"),
        None if more => left,
        None => format!("{left}, and there are no more"),
    }
}

impl Confluence {
    fn settings(call: &Call<'_>) -> Result<Settings, WireError> {
        Settings::parse(&call.target()?.settings).map_err(|e| {
            fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("the target's settings: {e}"),
            )
        })
    }

    /// #717: the settings, for a call that reads: refused when the read rule is closed (the
    /// gateway refuses such a call first; this is the sidecar's own check)
    fn readable(call: &Call<'_>) -> Result<Settings, WireError> {
        let s = Self::settings(call)?;
        match s.read_rule().closed {
            Some(_) => Err(fail(
                StatusCode::FORBIDDEN,
                "the target is closed: a page tree it names is not resolved; nothing was done",
            )),
            None => Ok(s),
        }
    }

    /// A listing or a search: the target's CQL, the agent's narrowing, one page of results.
    async fn find(&self, call: &Call<'_>, text: Option<&str>) -> Result<Outcome, WireError> {
        let s = Self::readable(call)?;
        let mut cql = s.cql();
        if let Some(u) = call.arg_str("under") {
            if !valid_id(u) {
                return Err(bad(format!("--under {u:?} is not a page id")));
            }
            cql.push_str(&format!(" and (id = {u} or ancestor = {u})"));
        }
        if let Some(l) = call.arg_str("label") {
            if !valid_label(l) {
                return Err(bad(format!("--label {l:?} is not a label")));
            }
            cql.push_str(&format!(" and label = {}", quote(l)));
        }
        if let Some(t) = text {
            let t = t.trim();
            if t.is_empty() || t.chars().count() > SEARCH_MAX || t.chars().any(char::is_control) {
                return Err(bad(format!(
                    "--text: one line of 1 to {SEARCH_MAX} characters"
                )));
            }
            cql.push_str(&format!(" and text ~ {}", quote(&search_text(t)?)));
        }
        let recent = Recent::read(call)?;
        if let Some(a) = &recent.author {
            cql.push_str(&format!(" and creator = {}", who_cql(a)));
        }
        if let Some(u) = &recent.updated_by {
            cql.push_str(&format!(" and contributor = {}", who_cql(u)));
        }
        // #679: a cursor is the agent's for this target and this query only — the query as the
        // agent asked it: `--since 3d` is the same listing a minute later
        let key = format!(
            "{}\n{cql}\n{}\n{}",
            call.target()?.name,
            call.arg_str("since").unwrap_or_default(),
            recent.sort
        );
        if let Some(m) = recent.minutes {
            // relative to Confluence's clock: a date in CQL is the account's time zone's
            cql.push_str(&format!(" and lastmodified >= now(\"-{m}m\")"));
        }
        if recent.sort {
            cql.push_str(" order by lastmodified desc");
        } else if text.is_none() {
            cql.push_str(" order by title");
        }
        let limit = match call.args.get("limit").and_then(Value::as_i64) {
            None => LIMIT,
            Some(n) if (1..=LIMIT_MAX).contains(&n) => n,
            Some(_) => return Err(bad(format!("--limit: 1 to {LIMIT_MAX}"))),
        };
        let cursor = match call.arg_str("cursor").filter(|c| !c.is_empty()) {
            None => None,
            Some(c) => {
                let (c, asked) = cursor::take(&key, c).map_err(bad)?;
                // the query the cursor was given for, its `--since` from the first page (#673)
                if let Some(q) = asked {
                    cql = q;
                }
                Some(c)
            }
        };
        let api = Api::new(call)?;
        let found = api.search(&cql, limit as u64, cursor.as_deref()).await?;
        let rule = s.read_rule();
        let mut items = Vec::new();
        let mut kept = 0;
        for p in found.pages {
            // #669: a result without what the rule looks at (a search need not expand it as
            // reading the page does) is read by id; one still not whole stays as it is, and the
            // gateway leaves it out. A failed read is not the whole listing's error: that page
            // only is left out, and the call is in the audit
            let p = if p.read_for(&rule) {
                p
            } else {
                match api.page(&p.id, false).await {
                    // #673: Cloud's page by id (v2) has no `version.when` / `by` or `history`:
                    // the search's are kept
                    Ok(Some(q)) if q.id == p.id => Page {
                        updated: q.updated.or(p.updated),
                        updated_by: q.updated_by.or(p.updated_by),
                        author: q.author.or(p.author),
                        ..q
                    },
                    _ => p,
                }
            };
            // what the gateway decides, counted here only for the message
            if p.scope().is_some_and(|sc| rule.admits(&sc).is_ok()) {
                kept += 1;
            }
            items.push(item(&p, summary(&p)));
        }
        // the message goes where the gateway does not check: the service's cursor only as a
        // number, any other behind an id of the sidecar's (#679)
        let more = found.next.is_some();
        let next = found.next.and_then(|c| cursor::give(&key, c, &cql));
        let returned = items.len() + found.skipped;
        let message = if kept == 0 && returned > 0 {
            Some(all_left_out(returned, next.as_deref(), more))
        } else {
            match next {
                Some(c) => Some(format!("There is more: add --cursor {c}")),
                None if more => Some("There is more, and its cursor could not be kept: narrow the list (--under, --label)".into()),
                None => None,
            }
        };
        // #698: the zone first, where to go on last, as Jira's and Redmine's
        let message = match (recent.zone_note, message) {
            (Some(z), Some(m)) => Some(format!("{z}\n{m}")),
            (z, m) => z.or(m),
        };
        Ok(Outcome {
            message,
            items,
            data: None,
        })
    }

    /// #670: `page children` (`children`) and `page tree`.
    async fn tree(&self, call: &Call<'_>, children: bool) -> Result<Outcome, WireError> {
        let s = Self::readable(call)?;
        let under = match call.arg_str("under").map(str::trim) {
            None if children => return Err(bad("--under is required")),
            None => None,
            Some(u) if valid_id(u) => Some(u.to_string()),
            Some(u) => return Err(bad(format!("--under {u:?} is not a page id"))),
        };
        let depth = if children {
            1
        } else {
            match call.args.get("depth").and_then(Value::as_i64) {
                None => tree::DEPTH,
                Some(n) if (1..=tree::DEPTH_MAX).contains(&n) => n,
                Some(_) => return Err(bad(format!("--depth: 1 to {}", tree::DEPTH_MAX))),
            }
        };
        let start = match under {
            Some(u) if children => tree::Start::Below(u),
            Some(u) => tree::Start::Pages(vec![u]),
            None if !s.read.trees.is_empty() => tree::Start::Pages(tree_ids(&s.read.trees)),
            None => tree::Start::Top,
        };
        let api = Api::new(call)?;
        let t = tree::read(
            &api,
            &s.read_rule(),
            &s.space,
            s.cql(),
            start,
            depth as usize,
        )
        .await?;
        // #717: each page's title path from the top of what is shown, to copy into `trees`
        let mut above: Vec<&str> = Vec::new();
        let items = t
            .nodes
            .iter()
            .map(|n| {
                above.truncate(n.depth);
                above.push(&n.page.title);
                let data = if children {
                    json!({
                        "id": n.page.id,
                        "title": n.page.title,
                        "children": n.children,
                        "has_children": n.children.map(|c| c > 0),
                    })
                } else {
                    let mut d = tree::data(n);
                    d["path"] = json!(above.join("/"));
                    d
                };
                item(&n.page, data)
            })
            .collect();
        Ok(Outcome {
            message: tree::cut_message(&t),
            items,
            data: None,
        })
    }

    async fn show(&self, call: &Call<'_>) -> Result<Outcome, WireError> {
        let id = page_arg(call)?;
        let api = Api::new(call)?;
        // held to the target here too, before anything of it is said: a page moved out of it
        // since `/locate` answers as one that is not there
        let rule = Self::settings(call)?.read_rule();
        let Some(p) = api
            .page(&id, true)
            .await?
            .filter(|p| p.scope().is_some_and(|sc| rule.admits(&sc).is_ok()))
        else {
            return Err(fail(StatusCode::NOT_FOUND, format!("page {id}: not found")));
        };
        let raw = p.body.as_deref().unwrap_or_default();
        let mut data = place(
            &p,
            json!({
                "id": p.id,
                "title": p.title,
                "space": p.space,
                "version": p.version,
            }),
        );
        let flag = |k: &str| call.args.get(k).and_then(Value::as_bool) == Some(true);
        // the storage form, for an update; an include in it is a title, not the other page
        if flag("outline") {
            if flag("storage") {
                return Err(bad("--outline is of the text: without --storage"));
            }
            if call.args.contains_key("offset") || call.args.contains_key("max") {
                return Err(bad(
                    "--outline lists every heading: without --offset or --max",
                ));
            }
        }
        let (key, content, heads) = if flag("storage") {
            ("storage", raw.to_string(), Vec::new())
        } else {
            let (text, heads) = storage::text_and_headings(raw);
            ("text", text, heads)
        };
        let size = content.chars().count();
        data["size"] = json!(size);
        // #699: the headings only, each where it starts, to show a part from
        if flag("outline") {
            let listed = outline(&content, &heads);
            let mut message = format!(
                "page {id} is {size} characters, {} headings; show a part from one with --offset <offset>",
                heads.len()
            );
            if listed.len() < heads.len() {
                message.push_str(&format!(
                    "; the first {} are listed: show the rest a part at a time",
                    listed.len()
                ));
            }
            let heads = listed;
            data["outline"] = json!(heads);
            return Ok(Outcome {
                message: Some(message),
                items: vec![item(&p, data)],
                data: None,
            });
        }
        // #699: a part at a time, `--max` characters from `--offset`
        let offset = match call.args.get("offset").and_then(Value::as_i64) {
            None => 0,
            Some(n) if n >= 0 && (n as usize) <= size => n as usize,
            Some(_) => {
                return Err(bad(format!(
                    "--offset: 0 to {size}, the page's size in characters"
                )))
            }
        };
        let max = match call.args.get("max").and_then(Value::as_i64) {
            None => SHOW_MAX,
            Some(n) if (1..=SHOW_MAX_MAX).contains(&n) => n as usize,
            Some(_) => return Err(bad(format!("--max: 1 to {SHOW_MAX_MAX} characters"))),
        };
        let shown: String = content.chars().skip(offset).take(max).collect();
        let end = offset + shown.chars().count();
        data[key] = json!(shown);
        data["offset"] = json!(offset);
        let part = end < size || offset > 0;
        if part {
            // not the whole page: not a body to send back as it is
            data["complete"] = json!(false);
        }
        let message = part.then(|| {
            let mut m = format!("page {id} is {size} characters; this is {offset} to {end}");
            if end < size {
                m.push_str(&format!(
                    "; the next part: --offset {end}{}",
                    if key == "storage" {
                        " --storage"
                    } else {
                        " (--outline for its headings)"
                    }
                ));
            }
            if key == "storage" {
                m.push_str(
                    "; a part of the storage form is not a body to send back: join every part, each of the same version, first",
                );
            }
            m
        });
        Ok(Outcome {
            message,
            items: vec![item(&p, data)],
            data: None,
        })
    }

    /// Where page `id` is now, held to the read rule and to `write`: the built-in's own check,
    /// just before it writes, of a page that may have moved since `/locate`.
    async fn writable(
        &self,
        call: &Call<'_>,
        api: &Api<'_>,
        id: &str,
        write: &ScopeRule,
        owner: bool,
    ) -> Result<Page, WireError> {
        let s = Self::settings(call)?;
        let refused = || {
            fail(
                StatusCode::FORBIDDEN,
                format!(
                    "page {id} is not in the target {}; nothing was done",
                    call.target().map(|t| t.name.as_str()).unwrap_or_default()
                ),
            )
        };
        let p = if owner {
            api.page_with_owner(id).await?
        } else {
            api.page(id, false).await?
        }
        .ok_or_else(refused)?;
        let scope = p.scope().ok_or_else(refused)?;
        if s.read_rule().admits(&scope).is_err() || write.admits(&scope).is_err() {
            return Err(refused());
        }
        Ok(p)
    }

    async fn comment(&self, call: &Call<'_>) -> Result<Outcome, WireError> {
        let id = page_arg(call)?;
        let text = call.arg_str("text").unwrap_or_default();
        if text.trim().is_empty() || text.len() > COMMENT_MAX {
            return Err(bad(format!("--text: 1 to {COMMENT_MAX} bytes")));
        }
        let body = storage::paragraphs(text);
        let api = Api::new(call)?;
        let rule = Self::settings(call)?.write_rule();
        let p = self.writable(call, &api, &id, &rule, false).await?;
        let comment = api.comment(&id, &body).await?;
        Ok(Outcome {
            message: Some(format!("commented on page {id}")),
            items: vec![item(&p, json!({"page": id, "comment": comment}))],
            data: None,
        })
    }

    /// The agent's `--body`, checked against the target's `body` settings, its includes against
    /// the read rule: what goes to Confluence, or why nothing does.
    async fn checked_body(
        &self,
        call: &Call<'_>,
        api: &Api<'_>,
        s: &Settings,
    ) -> Result<String, WireError> {
        let src = call.arg_str("body").unwrap_or_default();
        let checked = body::check(src, &s.body, &s.space)
            .map_err(|e| bad(format!("the body is refused: {e}; nothing was done")))?;
        let read = s.read_rule();
        for inc in &checked.includes {
            // a page that is not there, or is outside what may be read: the same refusal
            let id = api.page_by_title(&s.space, &inc.title).await?;
            let inside = match id {
                Some(id) => api
                    .page(&id, false)
                    .await?
                    .and_then(|p| p.scope())
                    .is_some_and(|sc| read.admits(&sc).is_ok()),
                None => false,
            };
            if !inside {
                return Err(fail(
                    StatusCode::FORBIDDEN,
                    format!(
                        "the body is refused: it includes {:?}, which is not in the target; nothing was done",
                        inc.title
                    ),
                ));
            }
        }
        Ok(checked.body)
    }

    async fn create(&self, call: &Call<'_>) -> Result<Outcome, WireError> {
        let s = Self::settings(call)?;
        let title = title_arg(call)?.ok_or_else(|| bad("--title is required"))?;
        let parent = match call.arg_str("parent") {
            None => None,
            Some(p) if valid_id(p) => Some(p.to_string()),
            Some(p) => return Err(bad(format!("--parent {p:?} is not a page id"))),
        };
        let api = Api::new(call)?;
        let rule = s.write_rule();
        // #679: a new page has no labels, and a target narrowed by label would not hold it: it
        // could not be read or written again
        if !rule.labels_only.is_empty() || !s.read_rule().labels_only.is_empty() {
            return Err(fail(
                StatusCode::FORBIDDEN,
                format!(
                    "the target {} is narrowed by label, and a new page has none, so it would fall outside the target; nothing was done",
                    call.target()?.name
                ),
            ));
        }
        // #679: the body first, its includes several calls away; where the page goes last, just
        // before it is written
        let body = self.checked_body(call, &api, &s).await?;
        // where the page goes: under its parent, held as the parent is, or the space's top
        let at = match &parent {
            Some(p) => self.writable(call, &api, p, &rule, false).await?,
            None => {
                let top = Page {
                    space: Some(s.space.clone()),
                    ancestors: Some(Vec::new()),
                    labels: Some(Vec::new()),
                    ..Page::default()
                };
                let scope = ItemScope {
                    path: vec![s.space.clone()],
                    ..ItemScope::default()
                };
                if s.read_rule().admits(&scope).is_err() || rule.admits(&scope).is_err() {
                    return Err(fail(
                        StatusCode::FORBIDDEN,
                        format!(
                            "a page at the top of the space is not in the target {}; give --parent; nothing was done",
                            call.target()?.name
                        ),
                    ));
                }
                top
            }
        };
        let id = api
            .create(&s.space, parent.as_deref(), &title, &body)
            .await?;
        // #679: where Confluence put it, read back (Cloud may put a page without a parent
        // under the space's home page); where it was meant to go when it cannot be read
        let made = match api.page(&id, false).await {
            Ok(Some(p)) if p.id == id => p,
            _ => Page {
                id: id.clone(),
                title,
                space: Some(s.space.clone()),
                // under its parent, as far as the parent's place was read (#669)
                ancestors: match &parent {
                    Some(_) => at.ancestors.clone().map(|mut a| {
                        a.push(at.id.clone());
                        a
                    }),
                    None => Some(Vec::new()),
                },
                labels: Some(Vec::new()),
                ..Page::default()
            },
        };
        Ok(Outcome {
            message: Some(format!("created page {id}")),
            items: vec![item(&made, json!({"id": id, "parent": parent}))],
            data: None,
        })
    }

    async fn update(&self, call: &Call<'_>) -> Result<Outcome, WireError> {
        let s = Self::settings(call)?;
        let id = page_arg(call)?;
        let title = title_arg(call)?;
        let api = Api::new(call)?;
        // #679: the body first; the page's place and version last, just before the write
        let body = self.checked_body(call, &api, &s).await?;
        let p = self
            .writable(call, &api, &id, &s.update_rule(), s.own_pages_only)
            .await?;
        let Some(now) = p.version else {
            return Err(fail(
                StatusCode::BAD_GATEWAY,
                format!("page {id}: Confluence did not say its version"),
            ));
        };
        if let Some(seen) = call.args.get("version").and_then(Value::as_i64) {
            if u64::try_from(seen).ok() != Some(now) {
                return Err(fail(
                    StatusCode::CONFLICT,
                    format!(
                        "page {id} is at version {now}, not {seen}: read it again (page show --storage); nothing was done"
                    ),
                ));
            }
        }
        let title = title.unwrap_or_else(|| p.title.clone());
        api.update(&id, &title, now + 1, &body).await?;
        Ok(Outcome {
            message: Some(format!("updated page {id} to version {}", now + 1)),
            items: vec![item(&p, json!({"id": id, "version": now + 1}))],
            data: None,
        })
    }
}

#[async_trait::async_trait]
impl Builtin for Confluence {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn resources(&self) -> &'static [&'static str] {
        &["confluence"]
    }

    fn about(&self) -> &'static str {
        "Confluence pages in the spaces this project names"
    }

    fn guide(&self, name: &str) -> String {
        format!(
            "## {name}\n\n\
             Confluence pages, in the spaces this project's targets name. The commands are the same on Confluence Cloud and Data Center.\n\n\
             - `sgw-agent {name} page show --target <t> --page <id> [--storage] [--offset <n>] [--max <n>] [--outline]` shows a page as text, 30000 characters at a time: its `size` and the message say where the next part starts (`--offset`), and a part carries `complete: false`; compare `version` across parts, and start over if it changed. `--outline` gives the page's headings with their offsets, and takes no `--offset` or `--max` (target, read)\n\
             - `sgw-agent {name} page list --target <t> [--under <id>] [--label <label>] [<recent>] [--limit <n>] [--cursor <c>]` lists the target's pages (target, read)\n\
             - `sgw-agent {name} page children --target <t> --under <id>` lists a page's direct children, each with how many children it has (target, read)\n\
             - `sgw-agent {name} page tree --target <t> [--under <id>] [--depth <n>]` prints the target's pages as an indented tree, `id title` a line (`--json`: the items, each with its `line`, `depth`, `children` and `path`, the titles from the top of the tree joined by `/`; with `--json` the next-page cursor and any note are in the `message` field); a deeper branch is folded as `… (N children)`; a tree larger than one call reads (50 reads on Cloud, 150 on Data Center, which reads a page's children a page at a time) is cut short, and the message says which branch to show with `--under` (target, read)\n\
             - `sgw-agent {name} page search --target <t> --text <words> [--label <label>] [<recent>] [--limit <n>] [--cursor <c>]` searches the target's pages: words, `\"a phrase\"`, `word*`; other query syntax counts as spaces, and a quote without its pair is refused (target, read)\n\
             - `sgw-agent {name} page comment --target <t> --page <id> --text <text>` adds a comment to a page, as plain text (target, comment)\n\
             - `sgw-agent {name} page create --target <t> --title <title> --body <storage> [--parent <id>]` creates a page (target, create)\n\
             - `sgw-agent {name} page update --target <t> --page <id> --body <storage> [--title <title>] [--version <n>]` replaces a page's body (target, update)\n\n\
             A page id is the number in the page's URL. Each target is a space, possibly narrowed to some page trees or labels: a page outside it is refused, or left out of a list, without saying why. A target that names a page tree that could not be found is closed: every call on it is refused until a human fixes it (`sgw check` on the host says which). When a list or a search has more, its message gives the `--cursor` for the next page; a page of results that were all left out says how many, and the cursor to go on with.\n\n\
             `<recent>`, any of: `--since <when>` (changed at or after it, to the minute: a date, midnight in `--tz`, `2026-12-01`; a date-time with its zone, `2026-12-01T09:00+09:00`; or a span back from now, `12h`, `3d`, `2w`), `--tz <zone>` (the zone a date is read in: `Asia/Tokyo`, `+09:00`; default: the sidecar's `timezone`, else UTC; the message says `dates read in <zone>` when not UTC), `--sort updated` (newest change first; a list is by title, a search by relevance, without it), `--author <who>` (who created the page). `<who>` is `me` or the `author.id` / `updated_by.id` an item shows (Cloud's account id, Data Center's user name). `--updated-by <who>`: has a change by them (CQL `contributor`: created or edited it, at any time, not only the last change, and not bounded by `--since`). A list or a search prints a line a page: id | space | updated <when> by <name> (<id>) | title; `--json` for every field (`updated`, `updated_by`, `author`, `parent`, `labels`, …).\n\n\
             `--body` is Confluence storage format (XHTML). Get a page's with `page show --storage`, and pass the version it shows as `--version` so a change made meanwhile is not overwritten. A large page's storage comes in parts: a reply with `complete: false` is a part, never a body to send back on its own; join every part, each of the same `version`, and send the whole. The target decides which macros, links, images and includes a body may hold; a body with anything else is refused whole, with the reason. A Mermaid diagram, where allowed, is written as `<ac:structured-macro ac:name=\"mermaid\"><ac:plain-text-body><![CDATA[graph TD; A-->B]]></ac:plain-text-body></ac:structured-macro>`.\n"
        )
    }

    fn commands(&self) -> Vec<CommandSpec> {
        let page = || {
            arg(
                "page",
                "The page id: the number in its URL",
                ArgKind::String,
                true,
            )
        };
        let paging = || {
            vec![
                arg(
                    "label",
                    "Only pages with this label",
                    ArgKind::String,
                    false,
                ),
                arg("limit", "How many, 1 to 100 (25)", ArgKind::Int, false),
                arg(
                    "cursor",
                    "Where the previous list stopped",
                    ArgKind::String,
                    false,
                ),
            ]
            .into_iter()
            // #673
            .chain(since::args())
            // #698: the zone a date in --since is read in, as Jira's and Redmine's --tz
            .chain(since::filter_args().into_iter().filter(|a| a.name == "tz"))
            .chain([
                since::who_arg("author", "Created by: me, or the author.id a listing shows"),
                since::who_arg(
                    "updated-by",
                    "Has a change by them, at any time (CQL contributor): me, or an id a listing shows",
                ),
            ])
            .collect::<Vec<_>>()
        };
        let target =
            |name: &str, about: &str, permission: &str, args: Vec<ArgSpec>, locate| CommandSpec {
                name: name.into(),
                about: about.into(),
                permission: permission.into(),
                args,
                target: true,
                locate,
            };
        vec![
            target(
                "page show",
                "Show a page as text",
                READ,
                vec![
                    page(),
                    arg(
                        "storage",
                        "Its storage format instead of text, to edit",
                        ArgKind::Bool,
                        false,
                    ),
                    // #699
                    arg(
                        "offset",
                        "From this character (0); the message gives the next part's",
                        ArgKind::Int,
                        false,
                    ),
                    arg(
                        "max",
                        &format!("At most this many characters, 1 to {SHOW_MAX_MAX} ({SHOW_MAX})"),
                        ArgKind::Int,
                        false,
                    ),
                    arg(
                        "outline",
                        "Its headings only, each with the --offset it starts at",
                        ArgKind::Bool,
                        false,
                    ),
                ],
                true,
            ),
            target(
                "page children",
                "List a page's direct children",
                READ,
                vec![arg(
                    "under",
                    "The page whose children to list",
                    ArgKind::String,
                    true,
                )],
                false,
            ),
            target(
                "page tree",
                "Show the target's pages as a tree",
                READ,
                vec![
                    arg(
                        "under",
                        "From this page; without, the space's top (or the target's trees)",
                        ArgKind::String,
                        false,
                    ),
                    arg(
                        "depth",
                        &format!("Levels shown, 1 to {} ({})", tree::DEPTH_MAX, tree::DEPTH),
                        ArgKind::Int,
                        false,
                    ),
                ],
                false,
            ),
            target(
                "page list",
                "List the target's pages",
                READ,
                [
                    vec![arg(
                        "under",
                        "Only this page and the pages under it",
                        ArgKind::String,
                        false,
                    )],
                    paging(),
                ]
                .concat(),
                false,
            ),
            target(
                "page search",
                "Search the target's pages",
                READ,
                [
                    vec![arg("text", "The words to look for", ArgKind::String, true)],
                    paging(),
                ]
                .concat(),
                false,
            ),
            target(
                "page comment",
                "Add a comment to a page, as plain text",
                COMMENT,
                vec![
                    page(),
                    arg(
                        "text",
                        "The comment; each line a paragraph",
                        ArgKind::String,
                        true,
                    ),
                ],
                true,
            ),
            target(
                "page create",
                "Create a page",
                CREATE,
                vec![
                    arg("title", "Its title", ArgKind::String, true),
                    arg("body", "Its body, storage format", ArgKind::String, true),
                    arg(
                        "parent",
                        "The page to put it under; without, the space's top",
                        ArgKind::String,
                        false,
                    ),
                ],
                true,
            ),
            target(
                "page update",
                "Replace a page's body",
                UPDATE,
                vec![
                    page(),
                    arg(
                        "body",
                        "Its new body, storage format",
                        ArgKind::String,
                        true,
                    ),
                    arg("title", "A new title", ArgKind::String, false),
                    arg(
                        "version",
                        "The version it was read at; refused if it changed",
                        ArgKind::Int,
                        false,
                    ),
                ],
                true,
            ),
        ]
    }

    fn deployments(&self) -> &'static [&'static str] {
        &["cloud", "datacenter"]
    }

    fn credentials(&self, deployment: Option<&str>) -> Vec<&'static str> {
        match deployment {
            Some("datacenter") => vec!["token"],
            _ => vec!["api_token", "email"],
        }
    }

    fn scope_rule(
        &self,
        settings: &Map<String, Value>,
        permission: &str,
    ) -> Result<ScopeRule, String> {
        let s = Settings::parse(settings)?;
        match permission {
            READ => Ok(s.read_rule()),
            COMMENT | CREATE => Ok(s.write_rule()),
            UPDATE => Ok(s.update_rule()),
            other => Err(format!("{other:?} is not a permission of {KIND}")),
        }
    }

    async fn locate(&self, call: &Call<'_>) -> Result<Vec<ItemScope>, WireError> {
        let api = Api::new(call)?;
        // create: the parent, or the space's top
        let id = if call.command == "page create" {
            match call.arg_str("parent") {
                None => {
                    let s = Self::settings(call)?;
                    return Ok(vec![ItemScope {
                        path: vec![s.space],
                        ..ItemScope::default()
                    }]);
                }
                Some(p) if valid_id(p) => p.to_string(),
                Some(p) => return Err(bad(format!("--parent {p:?} is not a page id"))),
            }
        } else {
            page_arg(call)?
        };
        // whose page it is, only where a rule can ask
        let owner = call.command == "page update" && Self::settings(call)?.own_pages_only;
        let found = if owner {
            api.page_with_owner(&id).await?
        } else {
            api.page(&id, false).await?
        };
        // a page that is not there, or cannot be placed, is placed nowhere: refused as outside
        // the target, the same as an excluded one, so a refusal does not tell the two apart
        Ok(vec![found.and_then(|p| p.scope()).unwrap_or_default()])
    }

    async fn run(&self, call: &Call<'_>) -> Result<Outcome, WireError> {
        match call.command {
            "page show" => self.show(call).await,
            "page list" => self.find(call, None).await,
            "page search" => {
                let text = call.arg_str("text").unwrap_or_default().to_string();
                self.find(call, Some(&text)).await
            }
            "page children" => self.tree(call, true).await,
            "page tree" => self.tree(call, false).await,
            "page comment" => self.comment(call).await,
            "page create" => self.create(call).await,
            "page update" => self.update(call).await,
            other => Err(fail(StatusCode::NOT_FOUND, format!("no command {other}"))),
        }
    }

    fn resolves(&self, settings: &Map<String, Value>) -> bool {
        Settings::parse(settings).is_ok_and(|s| s.has_titles())
    }

    fn resolved_keys(&self) -> &'static [&'static str] {
        &["trees"]
    }

    async fn resolve(&self, call: &Call<'_>) -> Result<crate::forge::builtin::Resolved, WireError> {
        let api = Api::new(call)?;
        titles::resolve(&api, &call.target()?.settings).await
    }

    async fn verify(&self, call: &Call<'_>) -> Result<String, WireError> {
        let api = Api::new(call)?;
        let (name, _) = api.whoami().await?;
        Ok(format!(
            "{} ({}) takes the credential: signed in as {}",
            call.service.site(),
            call.service.deployment.as_deref().unwrap_or_default(),
            name.escape_debug()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    fn at(path: &[&str], labels: &[&str]) -> ItemScope {
        ItemScope {
            path: path.iter().map(|s| s.to_string()).collect(),
            labels: labels.iter().map(|s| s.to_string()).collect(),
            ..ItemScope::default()
        }
    }

    #[test]
    fn a_target_s_settings_are_read_strictly() {
        let ok = settings(json!({
            "space": "HB",
            "read": {"trees": [1001], "labels": ["public"], "exclude": {"trees": 7}},
            "write": {"trees": ["Guide/Team", "2026"]}
        }));
        let s = Settings::parse(&ok).unwrap();
        let id = |x: &str| Tree::Id(x.into());
        let title = |x: &str| Tree::Title(x.into());
        assert_eq!(s.read.trees, [id("1001")]);
        assert_eq!(s.read.exclude_trees, [id("7")]);
        // #717: a string is a title, all digits too
        assert_eq!(s.write.trees, [title("Guide/Team"), title("2026")]);
        for (bad, says) in [
            (json!({"space": "HB", "exclude": ["1"]}), "not a setting"),
            (
                json!({"space": "HB", "read": {"exclud": {}}}),
                "read: \"exclud\" is not a setting",
            ),
            (
                json!({"space": "HB", "read": {"exclude": {"tree": ["1"]}}}),
                "exclude: \"tree\"",
            ),
            (json!({"space": "HB", "write": ["1"]}), "write: a map"),
            (json!({"space": "H\"B"}), "not a space key"),
            (
                json!({"space": "HB", "read": {"exclude": {"trees": [-1]}}}),
                "read.exclude.trees: -1 is not a page id",
            ),
            (
                json!({"space": "HB", "read": {"trees": [1.5]}}),
                "read.trees: 1.5 is not a page id",
            ),
            (
                json!({"space": "HB", "write": {"trees": [true]}}),
                "write.trees: a list of page ids (numbers) and titles (strings)",
            ),
            (
                json!({"space": "HB", "write": {"trees": ["Guide//Team"]}}),
                "write.trees: \"Guide//Team\" is not a title path",
            ),
            (
                json!({"space": "HB", "read": {"trees": [" "]}}),
                "is not a title",
            ),
            (
                json!({"space": "HB", "read": {"labels": ["a\" or x"]}}),
                "not a label",
            ),
            (json!({"read": {}}), "space is required"),
        ] {
            let e = Settings::parse(&settings(bad)).unwrap_err();
            assert!(e.contains(says), "{says}: {e}");
        }
        assert!(Confluence.scope_rule(&ok, "delete").is_err());
        // an id with a leading zero is another spelling of one: not an id (`--under`, a page)
        assert!(!valid_id("0123") && valid_id("123") && !valid_id("") && !valid_id("1a"));
        // a label is matched in lower case, as Confluence keeps it
        let s = Settings::parse(&settings(
            json!({"space": "HB", "read": {"exclude": {"labels": ["Secret"]}}}),
        ))
        .unwrap();
        let page = api::Page {
            id: "9".into(),
            space: Some("HB".into()),
            ancestors: Some(vec![]),
            labels: Some(vec!["SECRET".into()]),
            ..api::Page::default()
        };
        assert!(s.read_rule().admits(&page.scope().unwrap()).is_err());
    }

    #[test]
    fn writing_keeps_the_exclusions_and_takes_its_own_narrowing() {
        let s = Settings::parse(&settings(json!({
            "space": "HB",
            "read": {"trees": [1], "exclude": {"trees": [2], "labels": ["secret"]}},
            "write": {"trees": [3], "exclude": {"trees": [4]}}
        })))
        .unwrap();
        let (r, w) = (s.read_rule(), s.write_rule());
        assert!(r.admits(&at(&["HB", "1", "9"], &[])).is_ok());
        assert!(w.admits(&at(&["HB", "1", "9"], &[])).is_err());
        assert!(w.admits(&at(&["HB", "1", "3", "9"], &[])).is_ok());
        assert!(w.admits(&at(&["HB", "1", "3", "2", "9"], &[])).is_err());
        assert!(w.admits(&at(&["HB", "1", "3"], &["secret"])).is_err());
        // write's own exclusion takes nothing from reading
        assert!(w.admits(&at(&["HB", "1", "3", "4"], &[])).is_err());
        assert!(r.admits(&at(&["HB", "1", "3", "4"], &[])).is_ok());
        // without write settings, writing is narrowed as reading
        let plain = Settings {
            write: Narrowing::default(),
            ..s
        };
        assert_eq!(plain.write_rule(), plain.read_rule());
    }

    #[test]
    fn the_cql_asks_within_the_target() {
        let s = Settings::parse(&settings(json!({
            "space": "HB",
            "read": {"trees": [1, 4, "Guide"], "labels": ["a"], "exclude": {"trees": [2], "labels": ["b"]}}
        })))
        .unwrap();
        // a title not resolved is not in the CQL
        assert_eq!(
            s.cql(),
            "space = \"HB\" and type = page and (id in (1, 4) or ancestor in (1, 4)) and id not in (2) and ancestor not in (2) and label in (\"a\") and label not in (\"b\")"
        );
        assert_eq!(quote(r#"a "b" \c"#), r#""a \"b\" \\c""#);
    }

    /// #717: a rule holds ids only. A title left unresolved closes it where it excludes, and
    /// where it narrows names nothing — a narrowing that names nothing closes it too.
    #[test]
    fn a_title_not_resolved_closes_an_exclusion_and_narrows_an_allow_list() {
        let rules = |v: Value| {
            let s = Settings::parse(&settings(v)).unwrap();
            (s.read_rule(), s.write_rule(), s.has_titles())
        };
        let page = |path: &[&str]| at(path, &[]);
        // an all-digit title never matches the page with that id
        let (r, w, titled) =
            rules(json!({"space": "HB", "read": {"exclude": {"trees": ["2026"]}}}));
        assert!(titled);
        assert!(r
            .closed
            .as_deref()
            .unwrap()
            .contains("read.exclude.trees names \"2026\""));
        assert!(r.exclude.is_empty() && w.exclude.is_empty());
        assert!(r.admits(&page(&["HB", "1"])).is_err());
        assert!(w.closed.is_some(), "a read exclusion holds writing too");
        // write's own exclusion closes writing only
        let (r, w, _) = rules(json!({"space": "HB", "write": {"exclude": {"trees": ["Old"]}}}));
        assert!(r.closed.is_none() && r.admits(&page(&["HB", "1"])).is_ok());
        assert!(w.closed.is_some());
        // an allow title: narrowed without it
        let (r, _, _) = rules(json!({"space": "HB", "read": {"trees": [10, "Gone"]}}));
        assert!(r.closed.is_none());
        assert_eq!(r.only_under, ["10"]);
        assert!(r.admits(&page(&["HB", "10", "11"])).is_ok());
        assert!(r.admits(&page(&["HB", "20"])).is_err());
        // none resolved: closed, never the whole space
        let (r, w, _) = rules(json!({"space": "HB", "read": {"trees": ["Gone"]}}));
        assert!(r
            .closed
            .as_deref()
            .unwrap()
            .contains("read.trees names no page"));
        assert!(w.closed.is_some());
        // write trees none resolved: closed for writing, not read.trees in their place
        let (r, w, _) = rules(json!({
            "space": "HB", "read": {"trees": [10]}, "write": {"trees": ["Gone"]}
        }));
        assert!(r.closed.is_none());
        assert!(w
            .closed
            .as_deref()
            .unwrap()
            .contains("write.trees names no page"));
        // ids alone have nothing to resolve
        let (r, _, titled) =
            rules(json!({"space": "HB", "read": {"trees": [10], "exclude": {"trees": 20}}}));
        assert!(!titled && r.closed.is_none());
        assert!(!Confluence.resolves(&settings(json!({"space": "HB", "read": {"trees": 10}}))));
        assert!(Confluence.resolves(&settings(
            json!({"space": "HB", "write": {"exclude": {"trees": "X"}}})
        )));
    }

    #[test]
    fn a_page_of_results_all_left_out_says_how_many_and_where_to_go_on() {
        assert_eq!(
            all_left_out(3, Some("25"), true),
            "3 results on this page were outside the target or could not be placed; continue with --cursor 25"
        );
        assert_eq!(
            all_left_out(1, None, false),
            "1 result on this page was outside the target or could not be placed, and there are no more"
        );
        // a next page whose cursor cannot be passed on is not said to be the last
        assert!(!all_left_out(2, None, true).contains("no more"));
    }

    #[test]
    fn the_describe_passes_the_gateway_s_check() {
        let d = super::super::describe(&Confluence, "wiki");
        crate::forge::command::check_describe_for(&d, "wiki", &["confluence".into()], Some(KIND))
            .unwrap();
        assert!(d.guide.contains("untrusted"));
        assert_eq!(
            super::super::target_permissions(&Confluence),
            [COMMENT, CREATE, READ, UPDATE]
        );
    }
}
