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
//!             trees: [1001]               # only these trees
//!             labels: [public]            # only pages with one of these labels
//!             exclude: { trees: [1002], labels: [secret] }   # never these; an exclusion wins
//!           write:
//!             trees: [1003]               # write only here (default: read.trees)
//!             labels: [ai-ok]             # (default: read.labels)
//!             exclude: { trees: [1004] }  # never written; read.exclude counts too
//!           allow: [read, comment]
//! ```
//!
//! Reading is held to the read rule. Writing is held to the write rule — the read exclusions and
//! its own, and its narrowing in place of the read's — and, by this sidecar just before the
//! write, to the read rule as well: a page is written only where it may also be read.

pub mod api;
pub mod storage;

use serde_json::{json, Map, Value};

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

/// A listing's or a search's page size, by default and at most
const LIMIT: i64 = 25;
const LIMIT_MAX: i64 = 100;
/// The longest search text and comment the agent may send
const SEARCH_MAX: usize = 500;
const COMMENT_MAX: usize = 32 * 1024;

pub struct Confluence;

/// Where in a space: page trees and labels, and what is excluded from them.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Narrowing {
    /// Only these page trees; empty: the whole space
    pub trees: Vec<String>,
    /// Only pages with one of these labels; empty: any
    pub labels: Vec<String>,
    pub exclude_trees: Vec<String>,
    pub exclude_labels: Vec<String>,
}

/// A target's settings, read strictly.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Settings {
    pub space: String,
    pub read: Narrowing,
    pub write: Narrowing,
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

fn ids(m: &Map<String, Value>, key: &str, at: &str) -> Result<Vec<String>, String> {
    let xs = string_list(m, key).map_err(|e| format!("{at}{e}"))?;
    match xs.iter().find(|x| !valid_id(x)) {
        Some(x) => Err(format!(
            "{at}{key}: {x:?} is not a page id (the number in its URL)"
        )),
        None => Ok(xs),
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
            trees: ids(m, "trees", at)?,
            labels: labels(m, "labels", at)?,
            exclude_trees: ids(&ex, "trees", &exat)?,
            exclude_labels: labels(&ex, "labels", &exat)?,
        })
    }
}

impl Settings {
    pub fn parse(m: &Map<String, Value>) -> Result<Self, String> {
        known_keys(m, &["space", "read", "write"])?;
        let space = required_string(m, "space")?;
        if !valid_space(&space) {
            return Err(format!("space: {space:?} is not a space key"));
        }
        let read = section(m, "read", "", &["trees", "labels", "exclude"])?;
        let write = section(m, "write", "", &["trees", "labels", "exclude"])?;
        Ok(Settings {
            space,
            read: Narrowing::parse(&read, "read.")?,
            write: Narrowing::parse(&write, "write.")?,
        })
    }

    /// What reading is held to.
    pub fn read_rule(&self) -> ScopeRule {
        ScopeRule {
            root: self.space.clone(),
            subtree: true,
            exclude: self.read.exclude_trees.clone(),
            only_under: self.read.trees.clone(),
            labels_exclude: self.read.exclude_labels.clone(),
            labels_only: self.read.labels.clone(),
            ..ScopeRule::default()
        }
    }

    /// What writing is held to: the read exclusions and its own, its narrowing in place of the
    /// read's.
    pub fn write_rule(&self) -> ScopeRule {
        let or = |w: &Vec<String>, r: &Vec<String>| {
            if w.is_empty() {
                r.clone()
            } else {
                w.clone()
            }
        };
        let both = |r: &Vec<String>, w: &Vec<String>| [r.clone(), w.clone()].concat();
        ScopeRule {
            root: self.space.clone(),
            subtree: true,
            exclude: both(&self.read.exclude_trees, &self.write.exclude_trees),
            only_under: or(&self.write.trees, &self.read.trees),
            labels_exclude: both(&self.read.exclude_labels, &self.write.exclude_labels),
            labels_only: or(&self.write.labels, &self.read.labels),
            ..ScopeRule::default()
        }
    }

    /// The CQL that asks for the pages that may be read, as far as CQL can say it. The gateway
    /// holds every result to the rule all the same.
    pub fn cql(&self) -> String {
        let r = &self.read;
        let mut q = format!("space = {} and type = page", quote(&self.space));
        if !r.trees.is_empty() {
            let xs = r.trees.join(", ");
            q.push_str(&format!(" and (id in ({xs}) or ancestor in ({xs}))"));
        }
        if !r.exclude_trees.is_empty() {
            let xs = r.exclude_trees.join(", ");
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

/// A page in a listing: no text of its own.
fn summary(p: &Page) -> Value {
    json!({
        "id": p.id,
        "title": p.title,
        "parent": p.parent(),
        "labels": p.labels.clone().unwrap_or_default(),
    })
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

    /// A listing or a search: the target's CQL, the agent's narrowing, one page of results.
    async fn find(&self, call: &Call<'_>, text: Option<&str>) -> Result<Outcome, WireError> {
        let s = Self::settings(call)?;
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
            cql.push_str(&format!(" and text ~ {}", quote(t)));
        } else {
            cql.push_str(" order by title");
        }
        let limit = match call.args.get("limit").and_then(Value::as_i64) {
            None => LIMIT,
            Some(n) if (1..=LIMIT_MAX).contains(&n) => n,
            Some(_) => return Err(bad(format!("--limit: 1 to {LIMIT_MAX}"))),
        };
        let cursor = call.arg_str("cursor").filter(|c| !c.is_empty());
        if cursor.is_some_and(|c| c.len() > 2048 || c.chars().any(char::is_control)) {
            return Err(bad("--cursor: the value a previous list printed"));
        }
        let api = Api::new(call)?;
        let found = api.search(&cql, limit as u64, cursor).await?;
        Ok(Outcome {
            // the cursor is the service's, and goes into a message the gateway does not check:
            // only a short one of URL-safe characters
            message: found
                .next
                .filter(|c| {
                    c.len() <= 512
                        && c.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_.=+/".contains(&b))
                })
                .map(|c| format!("There is more: add --cursor {c}")),
            items: found.pages.iter().map(|p| item(p, summary(p))).collect(),
            data: None,
        })
    }

    async fn show(&self, call: &Call<'_>) -> Result<Outcome, WireError> {
        let id = page_arg(call)?;
        let api = Api::new(call)?;
        let Some(p) = api.page(&id, true).await? else {
            return Err(fail(StatusCode::NOT_FOUND, format!("page {id}: not found")));
        };
        let text = storage::to_text(p.body.as_deref().unwrap_or_default());
        Ok(Outcome {
            items: vec![item(
                &p,
                json!({
                    "id": p.id,
                    "title": p.title,
                    "space": p.space,
                    "parent": p.parent(),
                    "labels": p.labels.clone().unwrap_or_default(),
                    "version": p.version,
                    "text": text,
                }),
            )],
            ..Outcome::default()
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
        let p = api.page(id, false).await?.ok_or_else(refused)?;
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
        let p = self.writable(call, &api, &id, &rule).await?;
        let comment = api.comment(&id, &body).await?;
        Ok(Outcome {
            message: Some(format!("commented on page {id}")),
            items: vec![item(&p, json!({"page": id, "comment": comment}))],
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
             - `sgw-agent {name} page show --target <t> --page <id>` shows a page as text (target, read)\n\
             - `sgw-agent {name} page list --target <t> [--under <id>] [--label <label>] [--limit <n>] [--cursor <c>]` lists the target's pages (target, read)\n\
             - `sgw-agent {name} page search --target <t> --text <words> [--label <label>] [--limit <n>] [--cursor <c>]` searches the target's pages (target, read)\n\
             - `sgw-agent {name} page comment --target <t> --page <id> --text <text>` adds a comment to a page, as plain text (target, comment)\n\n\
             A page id is the number in the page's URL. Each target is a space, possibly narrowed to some page trees or labels: a page outside it is refused, or left out of a list, without saying why. When a list or a search has more, its message gives the `--cursor` for the next page.\n"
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
            target("page show", "Show a page as text", READ, vec![page()], true),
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
            COMMENT => Ok(s.write_rule()),
            other => Err(format!("{other:?} is not a permission of {KIND}")),
        }
    }

    async fn locate(&self, call: &Call<'_>) -> Result<Vec<ItemScope>, WireError> {
        let id = page_arg(call)?;
        let api = Api::new(call)?;
        // a page that is not there, or cannot be placed, is placed nowhere: refused as outside
        // the target, the same as an excluded one, so a refusal does not tell the two apart
        let scope = api
            .page(&id, false)
            .await?
            .and_then(|p| p.scope())
            .unwrap_or_default();
        Ok(vec![scope])
    }

    async fn run(&self, call: &Call<'_>) -> Result<Outcome, WireError> {
        match call.command {
            "page show" => self.show(call).await,
            "page list" => self.find(call, None).await,
            "page search" => {
                let text = call.arg_str("text").unwrap_or_default().to_string();
                self.find(call, Some(&text)).await
            }
            "page comment" => self.comment(call).await,
            other => Err(fail(StatusCode::NOT_FOUND, format!("no command {other}"))),
        }
    }

    async fn verify(&self, call: &Call<'_>) -> Result<String, WireError> {
        let api = Api::new(call)?;
        let (name, _) = api.whoami().await?;
        Ok(format!(
            "{} ({}) takes the credential: signed in as {}",
            call.service.host.as_deref().unwrap_or_default(),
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
            kind: String::new(),
        }
    }

    #[test]
    fn a_target_s_settings_are_read_strictly() {
        let ok = settings(json!({
            "space": "HB",
            "read": {"trees": [1001], "labels": ["public"], "exclude": {"trees": ["7"]}},
            "write": {"trees": ["1003"]}
        }));
        let s = Settings::parse(&ok).unwrap();
        assert_eq!(s.read.trees, ["1001"]);
        assert_eq!(s.read.exclude_trees, ["7"]);
        assert_eq!(s.write.trees, ["1003"]);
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
                json!({"space": "HB", "read": {"exclude": {"trees": ["abc"]}}}),
                "read.exclude.trees: \"abc\" is not a page id",
            ),
            (
                json!({"space": "HB", "write": {"trees": ["1 or 1=1"]}}),
                "not a page id",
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
        assert!(Confluence.scope_rule(&ok, "update").is_err());
        // an id with a leading zero is another spelling of one: refused, not left unmatched
        assert!(!valid_id("0123") && valid_id("123") && !valid_id("") && !valid_id("1a"));
        let e = Settings::parse(&settings(
            json!({"space": "HB", "read": {"exclude": {"trees": ["0123"]}}}),
        ))
        .unwrap_err();
        assert!(e.contains("not a page id"), "{e}");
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
            "read": {"trees": ["1"], "exclude": {"trees": ["2"], "labels": ["secret"]}},
            "write": {"trees": ["3"], "exclude": {"trees": ["4"]}}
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
            "read": {"trees": ["1", "4"], "labels": ["a"], "exclude": {"trees": ["2"], "labels": ["b"]}}
        })))
        .unwrap();
        assert_eq!(
            s.cql(),
            "space = \"HB\" and type = page and (id in (1, 4) or ancestor in (1, 4)) and id not in (2) and ancestor not in (2) and label in (\"a\") and label not in (\"b\")"
        );
        assert_eq!(quote(r#"a "b" \c"#), r#""a \"b\" \\c""#);
    }

    #[test]
    fn the_describe_passes_the_gateway_s_check() {
        let d = super::super::describe(&Confluence, "wiki");
        crate::forge::command::check_describe_for(&d, "wiki", &["confluence".into()], Some(KIND))
            .unwrap();
        assert!(d.guide.contains("untrusted"));
        assert_eq!(
            super::super::target_permissions(&Confluence),
            [COMMENT, READ]
        );
    }
}
