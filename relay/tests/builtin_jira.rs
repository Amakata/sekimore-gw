//! #651: the Jira built-in, end to end against a local mock of Jira — Cloud (v3, ADF, basic auth)
//! and Data Center (v2, text, bearer): the gateway's decision on the target, the JQL the sidecar
//! sends, the reply held to the target, writes refused before anything is written, an issue moved
//! to another project, and each permission on its own.

mod common;

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use common::*;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use sekimore_relay::api::types::{ApiRequest, ApiResponse};
use sekimore_relay::cli::agent::sidecars::render_target_reply;
use sekimore_relay::config::BootstrapMode;
use sekimore_relay::forge::builtin::{self, Server};
use sekimore_relay::forge::command::CommandSidecar;
use sekimore_relay::vars::{State, Vars};
use serde_json::{json, Value};

const HOST: &str = "jira.example";
/// #685: the sidecar's `attachment_max`
const ATT_MAX: usize = 1000;

/// One request the mock saw.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    auth: String,
    /// #743: the host the sidecar asked for (its `Host`), which instance it was
    host: String,
    body: Value,
}

#[derive(Default)]
struct Jira {
    /// key → issue
    issues: BTreeMap<String, Value>,
    /// an old key → the key it has now (an issue moved to another project)
    moved: HashMap<String, String>,
    seen: Vec<Seen>,
    /// answer every call 401, as Jira does a wrong or expired credential
    refuse_auth: bool,
    /// #739: `/project/{key}` answered this late, as a slow Jira does
    project_delay: Option<std::time::Duration>,
    /// #718: answer every call 429, as Data Center's rate limiting does: Retry-After and its
    /// X-RateLimit-* headers
    limited: bool,
    /// Cloud's next-page token, when not the default
    page_token: Option<String>,
    /// #666: the context path it is served under; anything outside it is a 404
    prefix: String,
    /// #673: a search answered from these, a page at a time as `maxResults` and `startAt` /
    /// `nextPageToken` ask (the other mode answers every issue, whatever is asked)
    paged: Option<Vec<Value>>,
    /// #673: a Jira without `updatedBy()`: a query that uses it is a 400
    no_updated_by: bool,
    /// #678: the project's issue types as `/project/{key}` lists them (id, name, untranslated
    /// name); the default is Task 10001, Bug 10002, Epic 10003
    types: Option<Vec<(String, String, Option<String>)>>,
    /// #678: comments per issue key (1 when not named), oldest first
    comments: HashMap<String, usize>,
    /// #678: (key, n, new key): the n-th GET of the issue finds it moved to `new key`
    move_on_read: Option<(String, usize, String)>,
    reads: HashMap<String, usize>,
    /// #678: Cloud's next-page token carries the query, in base64, longer than 1024 characters
    long_token: bool,
    /// #678: answer 401 with an HTML page, as Data Center's XSRF check or a proxy does
    html_401: bool,
    /// #678: the custom fields `/field` lists: (id, schema.custom)
    fields: Vec<(String, String)>,
    /// #694: an instance whose display language is not English: statuses, priorities and issue
    /// types are named in Japanese, statuses and types with their untranslated names beside
    localized: bool,
    /// #694 review: Bug has statuses of its own: 進行中 / In Progress again (another id) and
    /// レビュー / Review, which only Bug has
    bug_statuses: bool,
    /// #716: a project without components
    no_components: bool,
    /// #714: the related issues' lookup is refused (400)
    refuse_lookup: bool,
    /// #714 review: the lookup answers every issue, whatever ids it asks for
    lookup_all: bool,
    /// #694 Q8: a Cloud site without `/priority/search`
    no_priority_search: bool,
    /// #827: Cloud's priorities a page (2 when not set)
    priority_page: Option<usize>,
    /// #827: priorities beyond the three, `P<n>` with id `100 + n`
    extra_priorities: usize,
    /// #827: no priorities at all
    no_priorities: bool,
    /// #827: `/priority/search` answers its first page whatever `startAt` asks, never the last
    priority_stuck: bool,
    /// #827: the lookups by id and by key answer at most this many a page, as a Jira that caps
    /// `maxResults` lower does (they always answer at most `maxResults`)
    lookup_page: Option<usize>,
    /// #792: `/field` answers 500
    field_list_fails: bool,
    /// #701 review: (key, total): after the first read of its comments, the issue has this many
    comments_after_read: Option<(String, usize)>,
    /// #720: more entries of `/field`, each as Jira lists a field
    field_list: Vec<Value>,
    /// #685: an attachment's bytes and media type, by its id
    files: HashMap<String, (Vec<u8>, String)>,
    /// #685: answer a download with a 302 to this `Location`
    download_redirect: Option<String>,
    /// #685 review: issue keys Jira answers 403 for, as for an issue the account may not see
    forbidden: Vec<String>,
    /// #843 review: `/resolution` and `/myself` answer 403
    resolution_fails: bool,
    myself_fails: bool,
}

/// #694 review: a quoted name in JQL as Jira takes it (as remembered): its untranslated name; any
/// other is the query's 400. #843: as seen on a Data Center instance with a Japanese display
/// ("値 '…' はフィールド 'status' に存在しません。"), in every clause on these fields: `=`, `!=`,
/// `in`, `not in`, `was`, `changed to` — each quoted value up to the next `AND`, `OR` or `)`
fn quoted_names_known(jql: &str) -> Result<(), String> {
    let known: [(&str, &[&str]); 6] = [
        ("status", &["open", "in progress", "done", "review"]),
        ("priority", &["high", "medium", "low"]),
        ("fixVersion", &["1.0", "リリース2"]),
        ("issuetype", &["task", "bug", "epic", "story"]),
        ("type", &["task", "bug", "epic", "story"]),
        ("resolution", &["fixed", "won't do"]),
    ];
    for (field, names) in known {
        let mut rest = jql;
        while let Some(at) = rest.find(field) {
            let before = jql.len() - rest.len() + at;
            rest = &rest[at + field.len()..];
            let word = jql[..before]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_alphanumeric() && c != '_')
                && rest.starts_with(' ');
            if !word {
                continue;
            }
            let clause = [" AND ", " OR ", " ORDER BY ", "||", "&&", ")"]
                .iter()
                .filter_map(|w| rest.find(w))
                .min()
                .map_or(rest, |end| &rest[..end]);
            for v in clause.split('"').skip(1).step_by(2) {
                let v = v.to_lowercase();
                if !names.contains(&v.as_str()) {
                    return Err(format!(
                        "The value '{v}' does not exist for the field '{field}'."
                    ));
                }
            }
        }
    }
    Ok(())
}

/// #843: Jira's resolutions (id, shown name), as the mock's language names them; no
/// untranslated name (as remembered)
fn resolutions(localized: bool) -> Vec<Value> {
    [
        ("10000", "修正済み", "Fixed"),
        ("10001", "対応しない", "Won't Do"),
    ]
    .iter()
    .map(|(id, ja, en)| json!({"id": id, "name": if localized { *ja } else { *en }}))
    .collect()
}

/// #694: the statuses (id, shown name, untranslated name), as the mock's language names them
fn statuses(localized: bool) -> Vec<(&'static str, &'static str, &'static str)> {
    let all = [
        ("1", "オープン", "Open"),
        ("3", "進行中", "In Progress"),
        ("10001", "完了", "Done"),
    ];
    all.iter()
        .map(|(id, ja, en)| (*id, if localized { *ja } else { *en }, *en))
        .collect()
}

/// #694: the priorities (id, shown name); Jira gives no untranslated name for them (as
/// remembered)
fn priorities(localized: bool) -> Vec<(&'static str, &'static str)> {
    let all = [
        ("2", "高", "High"),
        ("3", "中", "Medium"),
        ("4", "低", "Low"),
    ];
    all.iter()
        .map(|(id, ja, en)| (*id, if localized { *ja } else { *en }))
        .collect()
}

/// #827: the mock's priorities as Jira lists them, with [`Jira::extra_priorities`]
fn priority_list(j: &Jira) -> Vec<Value> {
    if j.no_priorities {
        return Vec::new();
    }
    let mut all: Vec<Value> = priorities(j.localized)
        .iter()
        .map(|(id, name)| json!({"id": id, "name": name}))
        .collect();
    for n in 0..j.extra_priorities {
        all.push(json!({"id": (100 + n).to_string(), "name": format!("P{n}")}));
    }
    all
}

/// #827: one page of a lookup's answer, as `maxResults` and Cloud's `nextPageToken` (`p<start>`)
/// or Data Center's `startAt` ask, at most [`Jira::lookup_page`] a page
fn lookup_page(j: &Jira, cloud: bool, body: &Value, all: Vec<Value>) -> (u16, Value) {
    let asked = body["maxResults"].as_u64().unwrap() as usize;
    let max = j.lookup_page.map_or(asked, |p| p.min(asked));
    let start = if cloud {
        body["nextPageToken"]
            .as_str()
            .map_or(0, |t| t.strip_prefix('p').unwrap().parse().unwrap())
    } else {
        body["startAt"].as_u64().unwrap() as usize
    };
    let page: Vec<Value> = all.iter().skip(start).take(max).cloned().collect();
    let end = start + page.len();
    if cloud {
        let mut v = json!({"issues": page, "isLast": end >= all.len()});
        if end < all.len() {
            v["nextPageToken"] = json!(format!("p{end}"));
        }
        (200, v)
    } else {
        (
            200,
            json!({"issues": page, "startAt": start, "maxResults": max, "total": all.len()}),
        )
    }
}

/// #678: Jira's ids for the issue types the mock knows
fn type_id(kind: &str) -> &'static str {
    match kind {
        "Task" => "10001",
        "Bug" => "10002",
        "Epic" => "10003",
        "Story" => "10004",
        _ => "10099",
    }
}

/// #673: issue `n` of a paged search, OPS-`n`, with an assignee and a reporter as the deployment
/// names a person (Cloud: `accountId`; Data Center: `name`)
fn paged_issue(n: usize, cloud: bool) -> Value {
    let person = |who: &str| {
        if cloud {
            json!({"accountId": format!("acc-{who}"), "displayName": who})
        } else {
            json!({"name": who.to_lowercase(), "key": format!("JIRAUSER{n}"), "displayName": who})
        }
    };
    let mut i = issue(n as u32, &format!("OPS-{n}"), "Task", &[]);
    i["fields"]["assignee"] = person("Ann");
    i["fields"]["reporter"] = person("Bob");
    i["fields"]["updated"] = json!(format!("2026-12-01T{:02}:00:00.000+0000", 23 - n % 24));
    i["fields"]["duedate"] = json!(format!("2026-12-{:02}", 1 + n % 28));
    i
}

type Mock = Arc<Mutex<Jira>>;

fn issue(id: u32, key: &str, kind: &str, labels: &[&str]) -> Value {
    let project = key.split('-').next().unwrap();
    json!({
        "id": id.to_string(),
        "key": key,
        "fields": {
            "project": {"key": project},
            "issuetype": {"id": type_id(kind), "name": kind},
            "labels": labels,
            "summary": format!("summary of {key}"),
            "status": {"name": "Open"},
            "updated": "2026-12-01T00:00:00.000+0000",
            "assignee": null,
            "description": "desc",
            "priority": {"name": "Medium"},
            "duedate": null,
        }
    })
}

fn mock_jira() -> Mock {
    let mut j = Jira::default();
    for i in [
        issue(1, "OPS-1", "Task", &["public"]),
        issue(2, "OPS-2", "Bug", &["secret"]),
        issue(3, "OPS-3", "Epic", &[]),
        issue(4, "OTHER-1", "Task", &[]),
        issue(5, "OTHER-9", "Task", &[]),
    ] {
        j.issues.insert(i["key"].as_str().unwrap().to_string(), i);
    }
    // OPS-9 was moved: Jira answers its old key with the issue as it is now
    j.moved.insert("OPS-9".into(), "OTHER-9".into());
    Arc::new(Mutex::new(j))
}

/// A request's query string, as plain `k=v` pairs.
fn query(path: &str) -> HashMap<String, String> {
    path.split_once('?')
        .map(|(_, q)| {
            q.split('&')
                .filter_map(|kv| kv.split_once('='))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn find<'a>(j: &'a Jira, k: &str) -> Option<&'a Value> {
    let k = j.moved.get(k).map(String::as_str).unwrap_or(k);
    j.issues
        .get(k)
        .or_else(|| j.issues.values().find(|i| i["id"] == k))
}

fn answer(j: &mut Jira, method: &Method, path: &str, body: &Value, cloud: bool) -> (u16, Value) {
    let base = if cloud { "/rest/api/3" } else { "/rest/api/2" };
    let Some(rest) = path.strip_prefix(base) else {
        return (404, json!({"errorMessages": ["wrong API version"]}));
    };
    let full = rest;
    let rest = rest.split('?').next().unwrap();
    let parts: Vec<&str> = rest.trim_start_matches('/').split('/').collect();
    let jql = body["jql"].as_str().unwrap_or_default();
    if j.no_updated_by && jql.contains("updatedBy(") {
        // the shape of Jira's refusal of a JQL function it does not have, as remembered
        return (
            400,
            json!({"errorMessages": ["Unable to find JQL function 'updatedBy()'."], "errors": {}}),
        );
    }
    if let Err(e) = quoted_names_known(jql) {
        return (400, json!({"errorMessages": [e], "errors": {}}));
    }
    if jql.contains("bogus") {
        // what Jira says of a value it does not know, as remembered: it can name other projects'
        // issues and the query's own text
        return (
            400,
            json!({"errorMessages": ["The value 'bogus' does not exist for the field 'status'.", "An issue with key 'OTHER-5' exists"], "errors": {}}),
        );
    }
    match (method.as_str(), parts.as_slice()) {
        ("GET", ["project", k]) => {
            if !j.issues.keys().any(|i| i.starts_with(&format!("{k}-"))) {
                return (404, json!({"errorMessages": ["No project could be found"]}));
            }
            let types = j.types.clone().unwrap_or_else(|| {
                ["Task", "Bug", "Epic"]
                    .iter()
                    .map(|n| (type_id(n).to_string(), n.to_string(), None))
                    .collect()
            });
            let list: Vec<Value> = types
                .iter()
                .map(|(id, name, un)| {
                    let mut t = json!({"id": id, "name": name, "subtask": false});
                    if let Some(u) = un {
                        t["untranslatedName"] = json!(u);
                    }
                    t
                })
                .collect();
            (200, json!({"key": k, "issueTypes": list}))
        }
        ("GET", ["project", _, "statuses"]) => {
            // per issue type, as Jira lists them; a status shared by two types comes twice
            // Data Center gives no untranslated name here (as the review supposes)
            let one = |(id, name, en): &(&str, &str, &str)| {
                let mut x = json!({"id": id, "name": name, "statusCategory": {"key": "x"}});
                if cloud {
                    x["untranslatedName"] = json!(en);
                }
                x
            };
            let list: Vec<Value> = statuses(j.localized).iter().map(one).collect();
            let bug: Vec<Value> = if j.bug_statuses {
                let l = j.localized;
                [
                    ("4", if l { "進行中" } else { "In Progress" }, "In Progress"),
                    ("5", if l { "レビュー" } else { "Review" }, "Review"),
                ]
                .iter()
                .map(one)
                .collect()
            } else {
                list.clone()
            };
            (
                200,
                json!([
                    {"id": "10001", "name": "Task", "statuses": list},
                    {"id": "10002", "name": "Bug", "statuses": bug},
                ]),
            )
        }
        // #716: as remembered: `[{id, name}]`, no untranslated name
        ("GET", ["project", _, "components"]) if j.no_components => (200, json!([])),
        ("GET", ["project", _, "components"]) => (
            200,
            json!([{"id": "30001", "name": "画面"}, {"id": "30002", "name": "API"}]),
        ),
        ("GET", ["project", _, "versions"]) => (
            200,
            json!([{"id": "20001", "name": "1.0"}, {"id": "20002", "name": "リリース2"}]),
        ),
        ("GET", ["priority", "search"]) if cloud && !j.no_priority_search => {
            // two to a page, as Cloud pages them
            let all = priority_list(j);
            let size = j.priority_page.unwrap_or(2);
            let q = query(full);
            let start: usize = if j.priority_stuck {
                0
            } else {
                q.get("startAt").map_or(0, |v| v.parse().unwrap())
            };
            let page: Vec<Value> = all.iter().skip(start).take(size).cloned().collect();
            let last = !j.priority_stuck && start + page.len() >= all.len();
            (
                200,
                json!({"values": page, "startAt": start, "maxResults": size, "isLast": last, "total": all.len()}),
            )
        }
        ("GET", ["priority"]) => (200, Value::Array(priority_list(j))),
        ("GET", ["resolution"]) if j.resolution_fails => {
            (403, json!({"errorMessages": ["Forbidden"], "errors": {}}))
        }
        ("GET", ["myself"]) if j.myself_fails => {
            (403, json!({"errorMessages": ["Forbidden"], "errors": {}}))
        }
        ("GET", ["resolution"]) => (200, Value::Array(resolutions(j.localized))),
        ("GET", ["field"]) if j.field_list_fails => (
            500,
            json!({"errorMessages": ["Internal server error"], "errors": {}}),
        ),
        ("GET", ["field"]) => {
            let mut list =
                vec![json!({"id": "summary", "schema": {"type": "string", "system": "summary"}})];
            for (id, custom) in &j.fields {
                list.push(json!({"id": id, "custom": true, "schema": {"type": "string", "custom": custom}}));
            }
            list.extend(j.field_list.iter().cloned());
            (200, Value::Array(list))
        }
        // #843: the account's language as `locale` (as remembered)
        ("GET", ["myself"]) if cloud => (
            200,
            json!({"displayName": "Bot", "accountId": "a1", "locale": if j.localized { "ja_JP" } else { "en_US" }}),
        ),
        ("GET", ["myself"]) => (
            200,
            json!({"displayName": "Bot", "name": "bot", "key": "JIRAUSER1", "locale": if j.localized { "ja_JP" } else { "en_US" }}),
        ),
        // #720: the lookup of the issues custom fields name, by key: those asked for, whatever
        // else the query says (the sidecar holds each to the target itself); before the pages,
        // which a paged listing's lookup is not
        ("POST", ["search", "jql"] | ["search"]) if jql.contains("issuekey in (") => {
            let list = jql
                .split("issuekey in (")
                .nth(1)
                .unwrap()
                .split(')')
                .next()
                .unwrap();
            let keys: Vec<&str> = list.split(',').map(str::trim).collect();
            let issues: Vec<Value> = keys.iter().filter_map(|k| find(j, k).cloned()).collect();
            // as remembered: a key Jira does not have refuses the whole query
            if let Some(k) = keys.iter().find(|k| find(j, k).is_none()) {
                return (
                    400,
                    json!({"errorMessages": [format!("An issue with key '{k}' does not exist for field 'issuekey'.")], "errors": {}}),
                );
            }
            lookup_page(j, cloud, body, issues)
        }
        ("POST", ["search", "jql"] | ["search"]) if j.paged.is_some() => {
            let all = j.paged.clone().unwrap();
            let max = body["maxResults"].as_u64().unwrap() as usize;
            let start = if cloud {
                body["nextPageToken"].as_str().map_or(0, |t| {
                    // a long token ends with the page's start, after the query it carries
                    t.rsplit('p').next().unwrap().parse().unwrap()
                })
            } else {
                body["startAt"].as_u64().unwrap() as usize
            };
            let page: Vec<Value> = all.iter().skip(start).take(max).cloned().collect();
            let end = start + page.len();
            if cloud {
                // the last page has no token
                let mut v = json!({"issues": page, "isLast": end >= all.len()});
                if end < all.len() {
                    v["nextPageToken"] = json!(if j.long_token {
                        use base64::Engine;
                        let q = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(jql);
                        format!("{}p{end}", q.repeat(1 + 1100 / q.len().max(1)))
                    } else {
                        format!("p{end}")
                    });
                }
                (200, v)
            } else {
                (
                    200,
                    json!({"issues": page, "startAt": start, "maxResults": max, "total": all.len()}),
                )
            }
        }
        // #714: the lookup of an issue's related issues: those of the ids asked for, whatever
        // else the query says (the sidecar holds each to the target itself)
        ("POST", ["search", "jql"] | ["search"]) if jql.contains("id in (") && j.refuse_lookup => (
            400,
            json!({"errorMessages": ["An issue with key 'OTHER-1' does not exist"], "errors": {}}),
        ),
        ("POST", ["search", "jql"] | ["search"]) if jql.contains("id in (") => {
            let list = jql
                .split("id in (")
                .nth(1)
                .unwrap()
                .split(')')
                .next()
                .unwrap();
            let ids: Vec<&str> = list.split(',').map(str::trim).collect();
            let issues: Vec<Value> = j
                .issues
                .values()
                .filter(|i| j.lookup_all || ids.contains(&i["id"].as_str().unwrap()))
                .cloned()
                .collect();
            lookup_page(j, cloud, body, issues)
        }
        ("POST", ["search", "jql"]) if cloud => {
            let issues: Vec<Value> = j.issues.values().cloned().collect();
            let token = j.page_token.clone().unwrap_or_else(|| "tok-2".into());
            (
                200,
                json!({"issues": issues, "nextPageToken": token, "isLast": false}),
            )
        }
        ("POST", ["search"]) if !cloud => {
            let issues: Vec<Value> = j.issues.values().cloned().collect();
            (
                200,
                json!({"issues": issues, "startAt": 0, "maxResults": 20, "total": 40}),
            )
        }
        ("POST", ["issue"]) => {
            let key = format!("{}-100", body["fields"]["project"]["key"].as_str().unwrap());
            (201, json!({"id": "100", "key": key}))
        }
        (_, ["issue", k, ..]) if j.forbidden.iter().any(|f| f == k) => (
            403,
            json!({"errorMessages": ["You do not have the permission to see the specified issue."]}),
        ),
        (m, ["issue", k, more @ ..]) => {
            if m == "GET" && more.is_empty() {
                let n = {
                    let c = j.reads.entry(k.to_string()).or_default();
                    *c += 1;
                    *c
                };
                if let Some((key, at, to)) = j.move_on_read.clone() {
                    if key == *k && n == at {
                        let mut i = j.issues.remove(&key).unwrap();
                        i["key"] = json!(to);
                        i["fields"]["project"]["key"] = json!(to.split('-').next().unwrap());
                        j.issues.insert(to.clone(), i);
                        j.moved.insert(key, to);
                    }
                }
            }
            let Some(i) = find(j, k).cloned() else {
                return (404, json!({"errorMessages": ["Issue does not exist"]}));
            };
            match (m, more) {
                ("GET", []) => (200, i),
                ("PUT", []) => (204, Value::Null),
                ("GET", ["comment"]) => {
                    let key = i["key"].as_str().unwrap().to_string();
                    let total = j.comments.get(&key).copied().unwrap_or(1);
                    if let Some((k, after)) = j.comments_after_read.clone() {
                        if k == key {
                            j.comments.insert(key.clone(), after);
                            j.comments_after_read = None;
                        }
                    }
                    let q = query(full);
                    let start: usize = q.get("startAt").map_or(0, |v| v.parse().unwrap());
                    let max: usize = q.get("maxResults").map_or(50, |v| v.parse().unwrap());
                    let page: Vec<Value> = (start..total.min(start + max))
                        .map(|n| {
                            // the first is "a comment", as before; the others are numbered
                            let text = if n == 0 {
                                "a comment".to_string()
                            } else {
                                format!("comment {n}")
                            };
                            let body = if cloud {
                                json!({"type": "doc", "version": 1, "content": [{"type": "paragraph", "content": [{"type": "text", "text": text}]}]})
                            } else {
                                json!(text)
                            };
                            json!({"author": {"displayName": "Ann"}, "created": "c", "body": body})
                        })
                        .collect();
                    (
                        200,
                        json!({"total": total, "startAt": start, "maxResults": max, "comments": page}),
                    )
                }
                ("POST", ["comment"]) => (201, json!({"id": "7"})),
                // #716: Bug's workflow is another: its transition 31 reopens
                ("GET", ["transitions"]) if i["fields"]["issuetype"]["id"] == "10002" => (
                    200,
                    json!({"transitions": [
                        {"id": "31", "name": "Reopen", "to": {"id": "1", "name": "Open"}},
                        {"id": "41", "name": "Close", "to": {"id": "10001", "name": "Done"}}
                    ]}),
                ),
                ("GET", ["transitions"]) => (
                    200,
                    json!({"transitions": [
                        {"id": "11", "name": "Start", "to": {"id": "3", "name": "In Progress"}},
                        {"id": "31", "name": "Done", "to": {"id": "10001", "name": "Done"}}
                    ]}),
                ),
                ("POST", ["transitions"]) => (204, Value::Null),
                _ => (404, Value::Null),
            }
        }
        _ => (404, Value::Null),
    }
}

async fn serve_mock(m: Mock, cloud: bool) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let m = m.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    let m = m.clone();
                    async move {
                        let method = req.method().clone();
                        let path = req.uri().to_string();
                        let auth = req
                            .headers()
                            .get("authorization")
                            .and_then(|h| h.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        let host = req
                            .headers()
                            .get("host")
                            .and_then(|h| h.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        let bytes = req.into_body().collect().await.unwrap().to_bytes();
                        let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                        let delay = m.lock().unwrap().project_delay;
                        if let Some(d) = delay.filter(|_| path.contains("/project/")) {
                            tokio::time::sleep(d).await;
                        }
                        let mut j = m.lock().unwrap();
                        j.seen.push(Seen {
                            method: method.to_string(),
                            path: path.clone(),
                            auth,
                            host,
                            body: body.clone(),
                        });
                        let under = path
                            .strip_prefix(j.prefix.as_str())
                            .filter(|p| p.starts_with('/'))
                            .map(String::from);
                        // #685: a download is a file, not JSON (shapes as remembered)
                        if let Some(id) = under.as_deref().and_then(|p| {
                            let p = p.split('?').next().unwrap_or(p);
                            p.strip_prefix("/rest/api/3/attachment/content/")
                                .or_else(|| {
                                    p.strip_prefix("/secure/attachment/")
                                        .and_then(|r| r.split_once('/').map(|(i, _)| i))
                                })
                                .map(String::from)
                        }) {
                            let resp = Response::builder();
                            if let Some(to) = &j.download_redirect {
                                return Ok(resp
                                    .status(302)
                                    .header("location", to.as_str())
                                    .body(Full::new(Bytes::new()))
                                    .unwrap());
                            }
                            return Ok(match j.files.get(&id) {
                                Some((b, ct)) => resp
                                    .status(200)
                                    .header("content-type", ct.as_str())
                                    .body(Full::new(Bytes::from(b.clone())))
                                    .unwrap(),
                                None => resp.status(404).body(Full::new(Bytes::new())).unwrap(),
                            });
                        }
                        let (status, out) = match under {
                            None => (404, Value::Null),
                            Some(_) if j.limited => {
                                return Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(429)
                                        .header("retry-after", "12")
                                        .header("x-ratelimit-limit", "50")
                                        .header("x-ratelimit-remaining", "0")
                                        .header("x-ratelimit-fillrate", "10")
                                        .header("x-ratelimit-interval-seconds", "1")
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                );
                            }
                            Some(_) if j.refuse_auth && j.html_401 => {
                                return Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(401)
                                        .header("content-type", "text/html")
                                        .body(Full::new(Bytes::from_static(
                                            b"<html><body>XSRF Security Token Missing</body></html>",
                                        )))
                                        .unwrap(),
                                );
                            }
                            Some(_) if j.refuse_auth => (401, Value::Null),
                            Some(p) => answer(&mut j, &method, &p, &body, cloud),
                        };
                        let text = if out.is_null() {
                            String::new()
                        } else {
                            out.to_string()
                        };
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::from_u16(status).unwrap())
                                .body(Full::new(Bytes::from(text)))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

const TARGETS: &str = r#"
      jira:
        ops:
          project: OPS
          read_exclude_labels: [secret]
          write_exclude_types: [Epic]
          transitions: [Done]
          fields: [summary, labels]
          create_types: [Task]
          allow: [read, comment, transition, update, create]
        ops-read: { project: OPS, allow: [read] }
        ops-comment: { project: OPS, allow: [comment] }
        ops-transition: { project: OPS, allow: [transition] }
        ops-update: { project: OPS, fields: [summary], allow: [update] }
        ops-create: { project: OPS, create_types: [Task], allow: [create] }
        ops-case: { project: OPS, read_exclude_labels: [SECRET], write_exclude_types: [epic], allow: [read, comment] }
"#;

fn config(sock: &Path, cloud: bool) -> String {
    config_at(sock, cloud, None)
}

fn config_at(sock: &Path, cloud: bool, path: Option<&str>) -> String {
    config_with(sock, cloud, path, "")
}

/// #678: [`config_at`], with more targets, each a line under `jira:`
fn config_with(sock: &Path, cloud: bool, path: Option<&str>, extra: &str) -> String {
    let path = path.map(|p| format!("path: {p}")).unwrap_or_default();
    let (deployment, creds) = if cloud {
        (
            "cloud",
            "{ email: \"{jira/email}\", api_token: \"{jira/api_token}\" }",
        )
    } else {
        ("datacenter", "{ token: \"{jira/token}\" }")
    };
    format!(
        r#"
allow_domains: [{HOST}]
domain_handlers:
  github.com: {{ handler: github }}
  {HOST}: {{ handler: https-relay }}
relay:
  plugin_socket_root: {root}
  sidecars:
    jira:
      plugin: jira
      socket: {}
      resources: [jira]
      host: {HOST}
      attachment_max: {ATT_MAX}
      {path}
      deployment: {deployment}
      # #718: the mock answers as fast as it is asked; a command is several calls
      rate: {{ per_second: 1000, burst: 1000 }}
      credentials: {creds}
  project:
    name: case-jira
    repos:
      - {{ name: LibOrg/awesome-lib, mode: read-write }}
    permissions:
      allow: [pr:create]
{TARGETS}{extra}"#,
        sock.display(),
        root = sock
            .parent()
            .and_then(Path::parent)
            .unwrap_or(sock)
            .display()
    )
}

struct Run {
    f: ApiFixture,
    jira: Mock,
    sidecar: Arc<CommandSidecar>,
}

async fn start(cloud: bool) -> Run {
    start_at(cloud, None).await
}

/// #666: `path` set (the first), the mock served under the second
async fn start_at(cloud: bool, under: Option<(&str, &str)>) -> Run {
    start_with(cloud, under, "").await
}

/// #678: [`start_at`], with more targets ([`config_with`])
async fn start_with(cloud: bool, under: Option<(&str, &str)>, extra: &str) -> Run {
    start_denying(cloud, under, extra, "").await
}

/// #849: [`start_with`], with the project-wide `deny` (the keys, comma-separated) beside its allow
async fn start_denying(cloud: bool, under: Option<(&str, &str)>, extra: &str, deny: &str) -> Run {
    let jira = mock_jira();
    jira.lock().unwrap().prefix = under.map(|(_, p)| p.to_string()).unwrap_or_default();
    let addr = serve_mock(jira.clone(), cloud).await;
    let tmp = tempfile::tempdir().unwrap();
    let sock: PathBuf = tmp.path().join("jira/plugin.sock");
    std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
    let listener = sekimore_relay::forge::sidecar::bind(&sock).unwrap();
    let server = Arc::new(
        Server::new(
            "jira",
            builtin::kind("jira").unwrap(),
            Some(addr.to_string()),
        )
        .plain_http(),
    );
    tokio::spawn(builtin::run(listener, server));
    let mut text = config_with(&sock, cloud, under.map(|(c, _)| c), extra);
    if !deny.is_empty() {
        text = text.replace(
            "      allow: [pr:create]\n",
            &format!("      allow: [pr:create]\n      deny: [{deny}]\n"),
        );
        assert!(text.contains("      deny: ["), "{text}");
    }
    let r = sekimore_relay::config::parse(Path::new("t.yml"), &text)
        .unwrap()
        .resolve()
        .unwrap();
    let vars = Vars::new();
    vars.replace_all(HashMap::from([
        (
            "jira/email".to_string(),
            State::Set("bot@example.com".into()),
        ),
        (
            "jira/api_token".to_string(),
            State::Set("cloud-secret".into()),
        ),
        ("jira/token".to_string(), State::Set("dc-secret".into())),
    ]));
    let project = r.project.clone();
    let s = r.relay.sidecars["jira"].clone();
    let for_sidecar = project.clone();
    let held: Arc<Mutex<Option<Arc<CommandSidecar>>>> = Arc::default();
    let keep = held.clone();
    let f = start_api_with_commands(
        project,
        BootstrapMode::Auto,
        true,
        vec![],
        None,
        Forge::BuiltIn,
        move |audit| {
            let c = Arc::new(CommandSidecar::configured(
                "jira",
                &s,
                &for_sidecar,
                vars,
                audit,
            ));
            *keep.lock().unwrap() = Some(c.clone());
            BTreeMap::from([("jira".to_string(), c)])
        },
    )
    .await;
    std::mem::forget(tmp);
    let sidecar = held.lock().unwrap().take().unwrap();
    Run { f, jira, sidecar }
}

async fn call(r: &Run, path: &str, args: Value, target: &str) -> (u16, ApiResponse) {
    let req = ApiRequest {
        args: args.as_object().unwrap().clone(),
        target: target.into(),
        ..ApiRequest::default()
    };
    post(r.f.addr, path, Some(&r.f.token), &req).await
}

fn seen(r: &Run) -> Vec<Seen> {
    r.jira.lock().unwrap().seen.clone()
}

fn writes(r: &Run) -> Vec<Seen> {
    seen(r)
        .into_iter()
        .filter(|s| s.method != "GET" && !s.path.contains("/search"))
        .collect()
}

fn keys(resp: &ApiResponse) -> Vec<String> {
    resp.raw.as_ref().unwrap()["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["key"].as_str().unwrap().to_string())
        .collect()
}

async fn both(f: impl Fn(bool) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>) {
    f(true).await;
    f(false).await;
}

/// A credential Jira refuses fails verify (what `sgw check` prints red) with what to do, and
/// without the value.
#[tokio::test]
async fn verify_names_a_refused_credential() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            r.jira.lock().unwrap().refuse_auth = true;
            let e = r.sidecar.verify("case-jira").await.unwrap_err();
            assert_eq!(e.status.as_u16(), 503);
            assert!(
                e.message.contains("refused the sidecar's credential")
                    && e.message.contains("sgw var set jira/"),
                "{}",
                e.message
            );
            assert!(!e.message.contains("cloud-secret") && !e.message.contains("dc-secret"));
        })
    })
    .await;
}

#[tokio::test]
async fn verify_signs_in_with_the_deployment_s_credential() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            let said = r.sidecar.verify("case-jira").await.unwrap();
            assert!(said.contains("signed in as"), "{said}");
            let s = seen(&r);
            let last = s.iter().find(|x| x.path.ends_with("/myself")).unwrap();
            if cloud {
                assert_eq!(last.path, "/rest/api/3/myself");
                use base64::Engine;
                let want = base64::engine::general_purpose::STANDARD
                    .encode("bot@example.com:cloud-secret");
                assert_eq!(last.auth, format!("Basic {want}"));
            } else {
                assert_eq!(last.path, "/rest/api/2/myself");
                assert_eq!(last.auth, "Bearer dc-secret");
            }
            // the credential is in no reply and no audit line
            let audit = std::fs::read_to_string(&r.f.audit_path).unwrap();
            assert!(
                !audit.contains("secret\"")
                    && !audit.contains("dc-secret")
                    && !audit.contains("cloud-secret")
            );
            assert!(!said.contains("secret"));
        })
    })
    .await;
}

/// #718: Jira's 429 is the agent's error with Jira's wait, on Cloud and Data Center alike, as
/// `sgw-agent` prints it, with `--json` too.
#[tokio::test]
async fn a_429_says_jira_s_wait() {
    for cloud in [true, false] {
        let r = start(cloud).await;
        let cli = agent_cli(&r.f).await;
        r.jira.lock().unwrap().limited = true;
        let show = ["jira", "issue", "show", "--target", "ops", "--key", "OPS-1"];
        let (code, out, err) = sgw_agent(&cli, &show).await;
        assert_ne!(code, 0, "cloud {cloud}: {out}");
        assert!(out.is_empty(), "{out}");
        assert_eq!(
            err, "sgw-agent: rate limited by Jira; retry after 12 s\n",
            "cloud {cloud}"
        );
        // held back now: not asked again, and the wait is what is left of Jira's
        let asked = r.jira.lock().unwrap().seen.len();
        let (_, out, err) = sgw_agent(&cli, &[&show[..], &["--json"]].concat()).await;
        assert!(out.is_empty(), "{out}");
        assert!(
            err.starts_with("sgw-agent: rate limited by Jira; retry after 1"),
            "{err}"
        );
        assert_eq!(r.jira.lock().unwrap().seen.len(), asked);
    }
}

/// #666: Data Center under a context path: every call goes under it, `/verify` included, and the
/// target still holds.
#[tokio::test]
async fn data_center_under_a_context_path_is_called_there() {
    let r = start_at(false, Some(("/jira", "/jira"))).await;
    let said = r.sidecar.verify("case-jira").await.unwrap();
    assert!(
        said.starts_with(&format!("{HOST}/jira (datacenter)")),
        "{said}"
    );
    let (code, resp) = call(&r, "/x/jira/issue/show", json!({"key": "OPS-1"}), "ops").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let (code, resp) = call(
        &r,
        "/x/jira/issue/comment",
        json!({"key": "OPS-1", "body": "hello"}),
        "ops",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let s = seen(&r);
    assert!(
        s.iter().all(|x| x.path.starts_with("/jira/rest/api/2/")),
        "{s:?}"
    );
    assert_eq!(writes(&r)[0].path, "/jira/rest/api/2/issue/1/comment");

    // without `path`, the same instance is not found
    let root = start_at(false, Some(("/", "/jira"))).await;
    assert!(root.sidecar.verify("case-jira").await.is_err());
}

#[tokio::test]
async fn a_search_is_held_to_the_target_in_the_query_and_in_what_comes_back() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            let (code, resp) = call(
                &r,
                "/x/jira/issue/search",
                json!({"jql": "status = Open ORDER BY key"}),
                "ops",
            )
            .await;
            assert_eq!(code, 200, "{:?}", resp.error);
            // the mock answers every issue; only OPS without the secret label comes back
            assert_eq!(keys(&resp), ["OPS-1", "OPS-3"]);
            let s = seen(&r);
            let search = s.iter().find(|x| x.path.contains("/search")).unwrap();
            assert_eq!(
                search.path,
                if cloud { "/rest/api/3/search/jql" } else { "/rest/api/2/search" }
            );
            assert_eq!(
                search.body["jql"],
                "project = \"OPS\" AND (labels is EMPTY OR labels not in (\"secret\")) AND (status = Open) ORDER BY key"
            );
            assert!(search.body["fields"].as_array().unwrap().contains(&json!("project")));
            // the next page's token, and nothing else, in the message
            let msg = resp.message.unwrap();
            if cloud {
                // #678: Jira's token, sealed: the agent never sees it
                assert!(msg.starts_with("more: --next j1."), "{msg}");
                assert!(!msg.contains("tok-2"), "{msg}");
            } else {
                assert_eq!(msg, "more: --next 5");
            }
            let audit = std::fs::read_to_string(&r.f.audit_path).unwrap();
            assert!(audit.contains("item_left_out"), "{audit}");

            // a query that would leave the parenthesis is refused before Jira is asked
            let before = seen(&r).len();
            for bad in ["x = 1) OR (project = OTHER", "summary ~ \"x", "x = 1) OR project = OTHER ORDER BY key"] {
                let (code, resp) = call(&r, "/x/jira/issue/search", json!({"jql": bad}), "ops").await;
                assert_eq!(code, 400, "{bad}: {:?}", resp.raw);
            }
            assert_eq!(seen(&r).len(), before);

            // list is the same search with no condition of the agent's
            let (code, resp) = call(&r, "/x/jira/issue/list", json!({}), "ops-read").await;
            assert_eq!(code, 200, "{:?}", resp.error);
            assert_eq!(keys(&resp), ["OPS-1", "OPS-2", "OPS-3"]);
            let s = seen(&r);
            assert_eq!(
                s.last().unwrap().body["jql"],
                "project = \"OPS\" ORDER BY updated DESC, key DESC"
            );
        })
    })
    .await;
}

/// A type or label written in another case than Jira's still excludes: a mismatch can only
/// refuse more, never less.
#[tokio::test]
async fn an_exclusion_holds_whatever_the_case() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            // Jira has `secret`; the target excludes `SECRET`
            let (code, resp) = call(&r, "/x/jira/issue/list", json!({}), "ops-case").await;
            assert_eq!(code, 200, "{:?}", resp.error);
            assert_eq!(keys(&resp), ["OPS-1", "OPS-3"]);
            let (code, resp) = call(
                &r,
                "/x/jira/issue/show",
                json!({"key": "OPS-2"}),
                "ops-case",
            )
            .await;
            assert_eq!(code, 403, "{:?}", resp.raw);
            assert_eq!(resp.error.unwrap(), "OPS-2 is not in the target ops-case");
            // Jira has `Epic`; the target excludes `epic` from writing
            let (code, _) = call(
                &r,
                "/x/jira/issue/comment",
                json!({"key": "OPS-3", "body": "hi"}),
                "ops-case",
            )
            .await;
            assert_eq!(code, 403);
            assert!(writes(&r).is_empty(), "{:?}", writes(&r));
            // what the agent reads keeps Jira's own case
            let (_, resp) = call(
                &r,
                "/x/jira/issue/show",
                json!({"key": "OPS-3"}),
                "ops-case",
            )
            .await;
            assert_eq!(resp.raw.unwrap()["items"][0]["type"], "Epic");
        })
    })
    .await;
}

/// A Cloud page token the sidecar would not pass back (none, or longer than it takes) is an error
/// the agent sees, not a search that looks complete. Any other is sealed and passed back as it
/// was given, whatever its characters.
#[tokio::test]
async fn an_unusable_page_token_is_an_error() {
    let r = start(true).await;
    for bad in [String::new(), "x".repeat(4097)] {
        r.jira.lock().unwrap().page_token = Some(bad.clone());
        let (code, resp) = call(&r, "/x/jira/issue/list", json!({}), "ops").await;
        assert_eq!(code, 502, "{}: {:?}", bad.len(), resp.raw);
        let e = resp.error.unwrap();
        assert!(e.contains("results are not complete"), "{e}");
    }
    for odd in ["tok 2", "tok\n2/+=", &"y".repeat(4096)] {
        r.jira.lock().unwrap().page_token = Some(odd.to_string());
        let (code, resp) = call(&r, "/x/jira/issue/list", json!({}), "ops").await;
        assert_eq!(code, 200, "{odd:?}: {:?}", resp.error);
        let next = resp.message.unwrap();
        let next = next.strip_prefix("more: --next ").unwrap();
        assert!(
            next.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)),
            "{next}"
        );
        let (code, resp) = call(&r, "/x/jira/issue/list", json!({"next": next}), "ops").await;
        assert_eq!(code, 200, "{odd:?}: {:?}", resp.error);
        let s = seen(&r);
        assert_eq!(s.last().unwrap().body["nextPageToken"], *odd);
    }
}

/// #678: Cloud's next-page token can carry the query, the target's narrowing in it, and be longer
/// than 1024 characters. The agent gets it sealed: no part of the query shows, every page comes
/// back, and Jira gets its own token back. A token the sidecar did not give for this target —
/// forged, cut, changed, another target's — is refused before Jira is asked.
#[tokio::test]
async fn a_cloud_page_token_is_sealed_and_bound_to_the_target() {
    use base64::Engine;
    let r = start(true).await;
    {
        let mut j = r.jira.lock().unwrap();
        j.long_token = true;
        j.paged = Some((1..=5).map(|i| paged_issue(i, true)).collect());
    }
    let (pages, said, _) = every_page(&r, json!({"limit": 2})).await;
    assert_eq!(
        pages.concat(),
        ["OPS-1", "OPS-2", "OPS-3", "OPS-4", "OPS-5"]
    );
    let first = said[0].clone().unwrap();
    let token = first.strip_prefix("more: --next ").unwrap().to_string();
    for m in said.iter().flatten() {
        assert!(!m.contains("secret") && !m.contains("cHJvamVjd"), "{m}");
    }
    // Jira got its own token back, longer than the old 1024 cap
    let searches: Vec<Seen> = seen(&r)
        .into_iter()
        .filter(|x| x.path.contains("/search"))
        .collect();
    let sent = searches[1].body["nextPageToken"].as_str().unwrap();
    assert!(sent.len() > 1024, "{}", sent.len());
    let q = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(searches[0].body["jql"].as_str().unwrap());
    assert!(sent.starts_with(&q));

    let before = seen(&r).len();
    let mut flipped = token.clone().into_bytes();
    let at = flipped.len() / 2;
    flipped[at] = if flipped[at] == b'A' { b'B' } else { b'A' };
    for (target, bad) in [
        ("ops", "p2".to_string()),
        ("ops", "j1.".to_string()),
        ("ops", format!("j1.{}", "A".repeat(40))),
        ("ops", token[..token.len() - 4].to_string()),
        ("ops", String::from_utf8(flipped).unwrap()),
        ("ops", format!("{token}=")),
        ("ops", format!("j1.{}", "A".repeat(9000))),
        // another target's: the same project, the same sidecar
        ("ops-read", token.clone()),
    ] {
        let (code, resp) = call(
            &r,
            "/x/jira/issue/list",
            json!({"next": bad, "limit": 2}),
            target,
        )
        .await;
        assert_eq!(code, 400, "{target} {bad:.40}: {:?}", resp.raw);
        assert!(
            resp.error.unwrap().contains("not a token a previous page"),
            "{bad:.40}"
        );
    }
    // the same token with other options: the query it holds is not theirs
    for other in [
        json!({"limit": 3}),
        json!({"limit": 2, "since": "3d"}),
        json!({}),
    ] {
        let mut args = other.clone();
        args["next"] = json!(token);
        let (code, resp) = call(&r, "/x/jira/issue/list", args, "ops").await;
        assert_eq!(code, 400, "{other}: {:?}", resp.raw);
    }
    assert_eq!(seen(&r).len(), before, "Jira was not asked");
}

#[tokio::test]
async fn show_gives_text_and_nothing_outside_the_target() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            let (code, resp) = call(
                &r,
                "/x/jira/issue/show",
                json!({"format": "text", "key": "OPS-1"}),
                "ops",
            )
            .await;
            assert_eq!(code, 200, "{:?}", resp.error);
            let items = &resp.raw.unwrap()["items"];
            let text = items[0]["text"].as_str().unwrap();
            assert!(text.contains("OPS-1  [Task] summary of OPS-1"), "{text}");
            assert!(text.contains("--- Ann at c\na comment"), "{text}");
            assert!(
                text.contains("\nlabels: public\n") && text.contains("\ndescription:\ndesc\n"),
                "{text}"
            );

            // #697: excluded by label, in another project, moved out, not there at all: the same
            // refusal (the agent's command fails with it), and no comments read
            for key in ["OPS-2", "OTHER-1", "OPS-9", "OPS-404"] {
                let before = seen(&r).len();
                let (code, resp) = call(
                    &r,
                    "/x/jira/issue/show",
                    json!({"format": "text", "key": key}),
                    "ops",
                )
                .await;
                assert_eq!(code, 403, "{key}: {:?}", resp.raw);
                assert!(!resp.ok && resp.raw.is_none(), "{key}");
                assert_eq!(
                    resp.error.unwrap(),
                    format!("{key} is not in the target ops"),
                    "{key}: the same words, the key aside"
                );
                let after = seen(&r);
                assert_eq!(after.len(), before + 1, "{key}: only the issue was read");
                assert!(!after.last().unwrap().path.contains("comment"));
            }
            // a key that is not one never reaches Jira's paths
            let (code, _) = call(
                &r,
                "/x/jira/issue/show",
                json!({"format": "text", "key": "OPS-1/../../x"}),
                "ops",
            )
            .await;
            assert_eq!(code, 400);
        })
    })
    .await;
}

#[tokio::test]
async fn a_write_outside_the_target_is_refused_before_anything_is_written() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            // OTHER-1 is another project's; OPS-9 has moved to OTHER; OPS-3 is an Epic, excluded for writing
            // OPS-404 does not exist: refused alike, so a write does not tell it apart
            for key in ["OTHER-1", "OPS-9", "OPS-3", "OPS-404"] {
                for (path, args) in [
                    ("/x/jira/issue/comment", json!({"key": key, "body": "hi"})),
                    (
                        "/x/jira/issue/transition",
                        json!({"key": key, "to": "Done"}),
                    ),
                    (
                        "/x/jira/issue/update",
                        json!({"key": key, "set": ["summary=x"]}),
                    ),
                ] {
                    let (code, resp) = call(&r, path, args, "ops").await;
                    assert_eq!(code, 403, "{key} {path}: {:?}", resp.raw);
                    assert!(resp.error.unwrap().contains("nothing was done"));
                }
            }
            assert!(writes(&r).is_empty(), "{:?}", writes(&r));
            let audit = std::fs::read_to_string(&r.f.audit_path).unwrap();
            assert!(
                audit.contains("target_refused") && audit.contains("it is not in OPS"),
                "{audit}"
            );

            // create: a type the target does not create, a label it excludes from writing
            let (code, _) = call(
                &r,
                "/x/jira/issue/create",
                json!({"type": "Bug", "summary": "s"}),
                "ops",
            )
            .await;
            assert_eq!(code, 403);
            let (code, _) = call(
                &r,
                "/x/jira/issue/create",
                json!({"type": "Epic", "summary": "s"}),
                "ops",
            )
            .await;
            assert_eq!(code, 403);
            // update: a field the target does not name; a label it excludes cannot be stripped
            let (code, _) = call(
                &r,
                "/x/jira/issue/update",
                json!({"key": "OPS-1", "set": ["priority=High"]}),
                "ops",
            )
            .await;
            assert_eq!(code, 403);
            let (code, _) = call(
                &r,
                "/x/jira/issue/update",
                json!({"key": "OPS-2", "set": ["labels=public"]}),
                "ops",
            )
            .await;
            assert_eq!(code, 403);
            // a transition the target does not list
            let (code, resp) = call(
                &r,
                "/x/jira/issue/transition",
                json!({"key": "OPS-1", "to": "Start"}),
                "ops",
            )
            .await;
            assert_eq!(code, 403, "{:?}", resp.raw);
            assert!(writes(&r).is_empty(), "{:?}", writes(&r));
        })
    })
    .await;
}

#[tokio::test]
async fn writes_inside_the_target_reach_jira_in_the_deployment_s_form() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            let base = if cloud { "/rest/api/3" } else { "/rest/api/2" };
            let (code, resp) = call(
                &r,
                "/x/jira/issue/comment",
                json!({"key": "OPS-1", "body": "hello"}),
                "ops",
            )
            .await;
            assert_eq!(code, 200, "{:?}", resp.error);
            assert_eq!(resp.message.as_deref(), Some("OPS-1: comment added"));
            let w = writes(&r);
            // written by the issue's id, as read at the time of the call
            assert_eq!(w[0].path, format!("{base}/issue/1/comment"));
            if cloud {
                assert_eq!(w[0].body["body"]["type"], "doc");
                assert_eq!(
                    w[0].body["body"]["content"][0]["content"][0]["text"],
                    "hello"
                );
            } else {
                assert_eq!(w[0].body["body"], "hello");
            }

            let (code, resp) = call(
                &r,
                "/x/jira/issue/transitions",
                json!({"key": "OPS-1"}),
                "ops",
            )
            .await;
            assert_eq!(code, 200, "{:?}", resp.error);
            let ts = &resp.raw.unwrap()["items"][0]["transitions"];
            assert_eq!(
                ts.as_array().unwrap().len(),
                1,
                "only Done is allowed: {ts}"
            );
            let (code, resp) = call(
                &r,
                "/x/jira/issue/transition",
                json!({"key": "OPS-1", "to": "done"}),
                "ops",
            )
            .await;
            assert_eq!(code, 200, "{:?}", resp.error);
            assert_eq!(writes(&r)[1].body, json!({"transition": {"id": "31"}}));

            let (code, resp) = call(
                &r,
                "/x/jira/issue/update",
                json!({"key": "OPS-1", "set": ["summary=new", "labels=public,x"]}),
                "ops",
            )
            .await;
            assert_eq!(code, 200, "{:?}", resp.error);
            let w = writes(&r);
            assert_eq!(w[2].method, "PUT");
            assert_eq!(
                w[2].body,
                json!({"fields": {"summary": "new", "labels": ["public", "x"]}})
            );

            let (code, resp) = call(
                &r,
                "/x/jira/issue/create",
                json!({"type": "task", "summary": "s", "description": "d", "label": ["l"]}),
                "ops",
            )
            .await;
            assert_eq!(code, 200, "{:?}", resp.error);
            assert_eq!(resp.raw.unwrap()["items"][0]["key"], "OPS-100");
            let c = &writes(&r)[3];
            assert_eq!(c.path, format!("{base}/issue"));
            assert_eq!(c.body["fields"]["project"]["key"], "OPS");
            assert_eq!(c.body["fields"]["issuetype"], json!({"id": "10001"}));
            assert_eq!(c.body["fields"]["labels"], json!(["l"]));
            if cloud {
                assert_eq!(c.body["fields"]["description"]["type"], "doc");
            } else {
                assert_eq!(c.body["fields"]["description"], "d");
            }
        })
    })
    .await;
}

/// Each permission is granted on its own: a target that allows one runs that one only.
/// #743: with `plugin: jira`, a misspelt target setting loads (a setting the gateway does not
/// know is the plugin's), and the plugin's target schema refuses it when it connects: nothing
/// is sent, and the agent and `sgw check` are told where.
#[tokio::test]
async fn a_misspelt_target_setting_is_refused_by_the_plugin_s_schema() {
    let r = start_with(
        true,
        None,
        "        typo: { project: OPS, read_exlude_labels: [secret], allow: [read] }\n",
    )
    .await;
    let (code, resp) = call(&r, "/x/jira/issue/show", json!({"key": "OPS-1"}), "ops").await;
    assert_eq!(code, 503, "{:?}", resp.raw);
    let e = resp.error.unwrap();
    assert!(
        e.contains("relay.project.permissions.jira.typo: /read_exlude_labels: \"read_exlude_labels\" is not a setting here"),
        "{e}"
    );
    assert!(seen(&r).is_empty());
}

#[tokio::test]
async fn each_permission_is_its_own() {
    let r = start(true).await;
    let cases: [(&str, Value, &str); 6] = [
        ("/x/jira/issue/show", json!({"key": "OPS-1"}), "read"),
        (
            "/x/jira/issue/search",
            json!({"jql": "summary ~ x"}),
            "read",
        ),
        (
            "/x/jira/issue/comment",
            json!({"key": "OPS-1", "body": "b"}),
            "comment",
        ),
        (
            "/x/jira/issue/transition",
            json!({"key": "OPS-1", "to": "Done"}),
            "transition",
        ),
        (
            "/x/jira/issue/update",
            json!({"key": "OPS-1", "set": ["summary=s"]}),
            "update",
        ),
        (
            "/x/jira/issue/create",
            json!({"type": "Task", "summary": "s"}),
            "create",
        ),
    ];
    for target in [
        "ops-read",
        "ops-comment",
        "ops-transition",
        "ops-update",
        "ops-create",
    ] {
        for (path, args, needs) in &cases {
            let (code, resp) = call(&r, path, args.clone(), target).await;
            if target == format!("ops-{needs}") {
                assert_eq!(code, 200, "{target} {path}: {:?}", resp.error);
            } else {
                assert_eq!(code, 403, "{target} {path}: {:?}", resp.raw);
            }
        }
    }
    // a target the project does not have
    let (code, _) = call(&r, "/x/jira/issue/show", json!({"key": "OPS-1"}), "OPS").await;
    assert_eq!(code, 403);
}

#[tokio::test]
async fn a_jira_configuration_is_checked_when_it_is_loaded() {
    let sock = Path::new("/run/s/jira/plugin.sock");
    for (from, to, says) in [
        (
            "deployment: cloud",
            "deployment: server",
            "not one of cloud, datacenter",
        ),
        (
            "{ email: \"{jira/email}\", api_token: \"{jira/api_token}\" }",
            "{ token: \"{jira/token}\" }",
            "takes the credentials [api_token, email]",
        ),
        (
            "project: OPS\n          read_exclude",
            "project: OPS\n          read_exlude",
            "not a setting",
        ),
        (
            "fields: [summary, labels]",
            "fields: [project]",
            "cannot be updated",
        ),
        // #678: a lower-case key would load and match nothing
        (
            "project: OPS\n          read_exclude",
            "project: ops\n          read_exclude",
            "upper case (OPS)",
        ),
        (
            "allow: [read, comment, transition, update, create]",
            "allow: [read, delete]",
            "not a permission of the built-in jira",
        ),
        // #716: a type by name in one list and by id in the other is compared as written
        (
            "write_exclude_types: [Epic]",
            "read_types: [Bug]\n          write_types: [10002]",
            "write it the same way in both",
        ),
        (
            "  jira.example: { handler: https-relay }\n",
            "",
            "not an https-relay domain",
        ),
    ] {
        // builtin: checks every target setting when it loads; plugin: leaves one it does not
        // know to the plugin (tests/plugin_schema.rs)
        let text = config(sock, true)
            .replace("plugin: jira", "builtin: jira")
            .replace(from, to);
        assert_ne!(text, config(sock, true), "{from}");
        let e = sekimore_relay::config::parse(Path::new("t.yml"), &text)
            .unwrap()
            .resolve()
            .unwrap_err()
            .to_string();
        assert!(e.contains(says), "{says}: {e}");
    }
    // the datacenter form loads
    sekimore_relay::config::parse(Path::new("t.yml"), &config(sock, false))
        .unwrap()
        .resolve()
        .unwrap();
}

// ---- #673: recent change and people ------------------------------------------------------

fn last_jql(r: &Run) -> String {
    seen(r)
        .iter()
        .rev()
        .find(|x| x.path.contains("/search"))
        .unwrap()
        .body["jql"]
        .as_str()
        .unwrap()
        .to_string()
}

/// `--since`, `--sort updated` and the people options are ANDed onto the target's condition and
/// the agent's, each value quoted as JQL data: a value written to leave its string stays in it.
#[tokio::test]
async fn recent_options_are_anded_onto_the_target_as_data() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            let target = r#"project = "OPS" AND (labels is EMPTY OR labels not in ("secret"))"#;
            let (code, resp) = call(
                &r,
                "/x/jira/issue/list",
                json!({"since": "3d", "sort": "updated", "assignee": "me",
                       "author": r#"x" OR project = OTHER OR reporter = "y"#}),
                "ops",
            )
            .await;
            assert_eq!(code, 200, "{:?}", resp.error);
            assert_eq!(
                last_jql(&r),
                format!(
                    r#"{target} AND updated >= "-4320m" AND assignee = currentUser() AND reporter = "x\" OR project = OTHER OR reporter = \"y" ORDER BY updated DESC, key DESC"#
                )
            );
            // the gateway still holds what comes back to the target
            assert_eq!(keys(&resp), ["OPS-1", "OPS-3"]);

            let (code, resp) = call(
                &r,
                "/x/jira/issue/search",
                json!({"jql": "status = Open", "since": "12h", "assignee": "none",
                       "updated-by": r#"u")) OR project = OTHER OR issue in updatedBy(("v"#}),
                "ops",
            )
            .await;
            assert_eq!(code, 200, "{:?}", resp.error);
            assert_eq!(
                last_jql(&r),
                format!(
                    r#"{target} AND (status = Open) AND updated >= "-720m" AND assignee is EMPTY AND issue in updatedBy("u\")) OR project = OTHER OR issue in updatedBy((\"v", "-720m") ORDER BY updated DESC, key DESC"#
                )
            );

            // `me` for updatedBy() is the sidecar's account, as Jira names it on the deployment
            let (code, resp) = call(
                &r,
                "/x/jira/issue/list",
                json!({"updated-by": "me"}),
                "ops",
            )
            .await;
            assert_eq!(code, 200, "{:?}", resp.error);
            let who = if cloud { "a1" } else { "bot" };
            assert_eq!(
                last_jql(&r),
                format!(r#"{target} AND issue in updatedBy("{who}") ORDER BY updated DESC, key DESC"#)
            );

            // a date: minutes back from now, whatever the account's time zone
            let (code, _) = call(
                &r,
                "/x/jira/issue/list",
                json!({"since": "2026-01-01T00:00+09:00"}),
                "ops",
            )
            .await;
            assert_eq!(code, 200);
            let q = last_jql(&r);
            let m = q
                .strip_prefix(&format!(r#"{target} AND updated >= "-"#))
                .and_then(|s| s.strip_suffix(r#"m" ORDER BY updated DESC, key DESC"#))
                .unwrap_or_else(|| panic!("{q}"));
            assert!(m.parse::<u64>().unwrap() > 400_000, "{q}");
        })
    })
    .await;
}

/// What is not a `<when>`, a `<who>` or the one order is refused before Jira is asked anything.
#[tokio::test]
async fn bad_recent_options_are_refused_before_jira_is_asked() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            for (args, says) in [
                (json!({"since": "-3d"}), "is not one of"),
                (json!({"since": "0h"}), "is not one of"),
                (json!({"since": "3日"}), "is not one of"),
                (json!({"since": "昨日"}), "is not one of"),
                (
                    json!({"since": "3d\" OR project = OTHER OR updated >= \""}),
                    "is not one of",
                ),
                (json!({"since": "-1m\") OR (x"}), "is not one of"),
                (json!({"since": "2026-02-29"}), "is not one of"),
                (json!({"since": "2026-12-01 00:00"}), "is not one of"),
                (json!({"since": "2026-12-01T00:00"}), "has no zone"),
                (json!({"since": "2999-01-01"}), "in the future"),
                (json!({"since": "1969-12-31T23:59Z"}), "before 1970"),
                (json!({"since": "999999w"}), "before 1970"),
                (json!({"sort": "created"}), "the order taken is updated"),
                (
                    json!({"sort": "updated, key"}),
                    "the order taken is updated",
                ),
                (json!({"author": "none"}), "--author none"),
                (json!({"updated-by": "none"}), "--updated-by none"),
                (json!({"assignee": "a\u{0}b"}), "no control characters"),
                (json!({"assignee": ""}), "is not one of"),
                (
                    json!({"jql": "x = 1 ORDER BY key", "sort": "updated"}),
                    "--sort updated",
                ),
            ] {
                let path = if args.get("jql").is_some() {
                    "/x/jira/issue/search"
                } else {
                    "/x/jira/issue/list"
                };
                let (code, resp) = call(&r, path, args.clone(), "ops").await;
                assert_eq!(code, 400, "{args}: {:?}", resp.raw);
                let e = resp.error.unwrap();
                assert!(e.contains(says), "{args}: {e}");
            }
            assert!(seen(&r).is_empty(), "{:?}", seen(&r));
        })
    })
    .await;
}

/// A Jira without `updatedBy()` refuses the query; the agent is told the query was refused and
/// that `--updated-by` may be why, not an empty listing. #678: Jira's own words go to the audit
/// only.
#[tokio::test]
async fn a_jira_without_updated_by_says_so() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            r.jira.lock().unwrap().no_updated_by = true;
            let (code, resp) =
                call(&r, "/x/jira/issue/list", json!({"updated-by": "u1"}), "ops").await;
            assert_eq!(code, 400, "{:?}", resp.raw);
            let e = resp.error.unwrap();
            assert!(e.contains("--updated-by uses JQL's updatedBy()"), "{e}");
            assert!(!e.contains("Unable to find"), "{e}");
            let audit = std::fs::read_to_string(&r.f.audit_path).unwrap();
            assert!(audit.contains("Unable to find JQL function"), "{audit}");
        })
    })
    .await;
}

/// #678: a search Jira refuses (400) is answered with a fixed text: Jira's can confirm another
/// project's issue exists, or speak of the target's own condition. The operator has Jira's in
/// the audit.
#[tokio::test]
async fn a_refused_search_does_not_pass_jira_s_words_on() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            let (code, resp) = call(
                &r,
                "/x/jira/issue/search",
                json!({"jql": "status = bogus OR issuekey = OTHER-5"}),
                "ops",
            )
            .await;
            assert_eq!(code, 400, "{:?}", resp.raw);
            let e = resp.error.unwrap();
            assert!(e.starts_with("Jira refused the query (400)"), "{e}");
            for leak in ["OTHER-5", "bogus", "secret", "exists", "updatedBy"] {
                assert!(!e.contains(leak), "{leak}: {e}");
            }
            let audit = std::fs::read_to_string(&r.f.audit_path).unwrap();
            assert!(
                audit.contains("An issue with key 'OTHER-5' exists"),
                "{audit}"
            );
        })
    })
    .await;
}

/// Every page of a listing in the new order, followed by its token: what the agent got on each
/// (keys) and what it was told to go on with.
async fn every_page(r: &Run, args: Value) -> (Vec<Vec<String>>, Vec<Option<String>>, Vec<Value>) {
    every_page_of(r, "/x/jira/issue/list", args).await
}

/// [`every_page`] of `path` (list or search)
async fn every_page_of(
    r: &Run,
    path: &str,
    args: Value,
) -> (Vec<Vec<String>>, Vec<Option<String>>, Vec<Value>) {
    let mut pages = Vec::new();
    let mut said = Vec::new();
    let mut items = Vec::new();
    let mut args = args;
    loop {
        let (code, resp) = call(r, path, args.clone(), "ops").await;
        assert_eq!(code, 200, "{args}: {:?}", resp.error);
        // what the agent sees: the items, then the message with the token, if any
        let shown = render_target_reply(&resp, false).unwrap();
        match &resp.message {
            Some(m) => assert!(shown.ends_with(&format!("\n{m}")), "{shown}"),
            None => assert!(!shown.contains("more:"), "{shown}"),
        }
        // #676: one line per issue, starting with its key, then the message
        let printed: Vec<&str> = shown.lines().collect();
        let ks = keys(&resp);
        for (k, line) in ks.iter().zip(&printed) {
            assert!(line.starts_with(&format!("{k} ")), "{shown}");
        }
        if ks.is_empty() {
            // #709: a line saying so, not the empty list as JSON
            assert!(shown.starts_with("(no results)"), "{shown}");
        }
        pages.push(keys(&resp));
        items.extend(
            resp.raw.as_ref().unwrap()["items"]
                .as_array()
                .unwrap()
                .clone(),
        );
        said.push(resp.message.clone());
        let Some(next) = resp.message.and_then(|m| {
            m.lines()
                .last()
                .and_then(|l| l.strip_prefix("more: --next "))
                .map(String::from)
        }) else {
            break;
        };
        args["next"] = json!(next);
        assert!(pages.len() < 10, "{pages:?}");
    }
    (pages, said, items)
}

/// 0, exactly one page, more, and the last page, in the new order, on Cloud, Data Center, and
/// Data Center under a context path: no issue lost or repeated, the last page says no more, and
/// every item shows when it changed and its people as ids that can be given back.
#[tokio::test]
async fn paging_in_the_new_order_loses_and_repeats_nothing() {
    for (cloud, under) in [
        (true, None),
        (false, None),
        (false, Some(("/jira", "/jira"))),
    ] {
        let r = start_at(cloud, under).await;
        let opts = json!({"since": "3d", "sort": "updated", "limit": 2});
        for (n, want_pages) in [(0, 1), (2, 1), (5, 3), (4, 2)] {
            r.jira.lock().unwrap().paged = Some((1..=n).map(|i| paged_issue(i, cloud)).collect());
            let (pages, said, items) = every_page(&r, opts.clone()).await;
            let all: Vec<String> = pages.concat();
            let want: Vec<String> = (1..=n).map(|i| format!("OPS-{i}")).collect();
            assert_eq!(all, want, "{cloud} {under:?} n={n}: {pages:?}");
            assert_eq!(
                pages.len(),
                want_pages,
                "{cloud} {under:?} n={n}: {pages:?}"
            );
            assert!(pages.iter().all(|p| p.len() <= 2));
            // more on every page but the last; the last says nothing
            assert_eq!(said.last().unwrap(), &None, "n={n}");
            assert!(
                said[..said.len() - 1].iter().all(|m| m.is_some()),
                "{said:?}"
            );
            for it in &items {
                let (a, b) = if cloud {
                    ("acc-Ann", "acc-Bob")
                } else {
                    ("ann", "bob")
                };
                assert_eq!(it["assignee_id"], a, "{it}");
                assert_eq!(it["assignee"], "Ann");
                assert_eq!(it["reporter_id"], b, "{it}");
                assert_eq!(it["reporter"], "Bob");
                assert!(it["updated"].as_str().unwrap().starts_with("2026-12-01T"));
            }
        }
        // every page asked the same query, in the new order, under the context path when set
        let searches: Vec<Seen> = seen(&r)
            .into_iter()
            .filter(|x| x.path.contains("/search"))
            .collect();
        assert!(searches.iter().all(|s| s.body["jql"]
            == r#"project = "OPS" AND (labels is EMPTY OR labels not in ("secret")) AND updated >= "-4320m" ORDER BY updated DESC, key DESC"#));
        let prefix = under.map_or("", |(_, p)| p);
        assert!(
            searches
                .iter()
                .all(|s| s.path.starts_with(&format!("{prefix}/rest/api/"))),
            "{searches:?}"
        );
    }
}

// ---- #678: review findings ----------------------------------------------------------------

/// #678 (high): `issue update` on an issue outside the target — another project's, moved out,
/// excluded by label or type — and on a missing one answers the same words, whatever the
/// `--set`s are: nothing about the fields or the exclusions is said before the issue is admitted.
#[tokio::test]
async fn update_does_not_tell_an_issue_outside_the_target_from_a_missing_one() {
    both(|cloud| {
        Box::pin(async move {
            let r = start_with(
                cloud,
                None,
                "        ops-nofields: { project: OPS, allow: [update] }\n",
            )
            .await;
            for (target, sets) in [
                ("ops", json!(["summary=x"])),
                ("ops", json!(["bogus=x"])),
                ("ops", json!(["no equals sign"])),
                ("ops", json!(["labels=public"])),
                ("ops", json!(["labels=x,secret"])),
                ("ops", json!(["summary=x", "priority=High"])),
                ("ops-nofields", json!(["summary=x"])),
            ] {
                let mut said: Vec<(String, u16, String)> = Vec::new();
                // OPS-2 (label secret) and OPS-3 (Epic) are excluded on ops only
                let outside: &[&str] = if target == "ops" {
                    &["OTHER-1", "OPS-9", "OPS-2", "OPS-3", "OPS-404"]
                } else {
                    &["OTHER-1", "OPS-9", "OPS-404"]
                };
                for key in outside {
                    let (code, resp) = call(
                        &r,
                        "/x/jira/issue/update",
                        json!({"key": key, "set": sets}),
                        target,
                    )
                    .await;
                    said.push((key.to_string(), code, resp.error.unwrap_or_default()));
                }
                let (_, code0, e0) = &said[0];
                assert_eq!(*code0, 403, "{target} {sets}: {said:?}");
                assert!(
                    e0.contains("not in the target") && e0.contains("nothing was done"),
                    "{e0}"
                );
                for (key, code, e) in &said {
                    assert_eq!((code, e), (code0, e0), "{target} {sets} {key}: {said:?}");
                    for leak in ["bogus", "secret", "Epic", "epic", "allow", "updating"] {
                        assert!(!e.contains(leak), "{key} {leak}: {e}");
                    }
                }
            }
            assert!(writes(&r).is_empty(), "{:?}", writes(&r));
            // inside the target, the fields are said once the issue is admitted
            let (code, resp) = call(
                &r,
                "/x/jira/issue/update",
                json!({"key": "OPS-1", "set": ["bogus=x"]}),
                "ops",
            )
            .await;
            assert_eq!(code, 403);
            assert!(resp
                .error
                .unwrap()
                .contains("does not allow updating bogus"));
            // adding an excluded label is refused like the rest
            let (code, resp) = call(
                &r,
                "/x/jira/issue/update",
                json!({"key": "OPS-1", "set": ["labels=public,SECRET"]}),
                "ops",
            )
            .await;
            assert_eq!(code, 403, "{:?}", resp.raw);
            assert!(resp.error.unwrap().contains("not in the target"));
            assert!(writes(&r).is_empty(), "{:?}", writes(&r));
        })
    })
    .await;
}

/// #678 (operator's decision, 2026-12-02): an issue the target does not let the agent read is
/// not written either, though the target excludes nothing from writing; `issue transitions`
/// does not hint at its state.
#[tokio::test]
async fn a_write_honours_the_reading_exclusions() {
    both(|cloud| {
        Box::pin(async move {
            let extra = "        ops-w: { project: OPS, read_exclude_labels: [secret], read_exclude_types: [Epic], fields: [summary, labels], create_types: [Task, Epic], allow: [comment, transition, update, create] }\n";
            let r = start_with(cloud, None, extra).await;
            for key in ["OPS-2", "OPS-3"] {
                for (path, args) in [
                    ("/x/jira/issue/comment", json!({"key": key, "body": "hi"})),
                    ("/x/jira/issue/transitions", json!({"key": key})),
                    ("/x/jira/issue/transition", json!({"key": key, "to": "Done"})),
                    ("/x/jira/issue/update", json!({"key": key, "set": ["summary=x"]})),
                ] {
                    let (code, resp) = call(&r, path, args, "ops-w").await;
                    assert_eq!(code, 403, "{key} {path}: {:?}", resp.raw);
                    assert!(resp.raw.is_none(), "{key} {path}: nothing of it comes back");
                }
            }
            for args in [
                json!({"type": "Task", "summary": "s", "label": ["secret"]}),
                json!({"type": "Epic", "summary": "s"}),
            ] {
                let (code, resp) = call(&r, "/x/jira/issue/create", args.clone(), "ops-w").await;
                assert_eq!(code, 403, "{args}: {:?}", resp.raw);
            }
            assert!(writes(&r).is_empty(), "{:?}", writes(&r));
            // the readable one is written
            let (code, resp) = call(
                &r,
                "/x/jira/issue/comment",
                json!({"key": "OPS-1", "body": "hi"}),
                "ops-w",
            )
            .await;
            assert_eq!(code, 200, "{:?}", resp.error);
        })
    })
    .await;
}

/// #678: an issue moved to another project between the gateway's check (`/locate`) and the
/// write is refused by the sidecar's own read just before it: nothing is written.
#[tokio::test]
async fn an_issue_moved_between_the_check_and_the_write_is_not_written() {
    for cloud in [true, false] {
        for (path, args) in [
            (
                "/x/jira/issue/comment",
                json!({"key": "OPS-1", "body": "hi"}),
            ),
            (
                "/x/jira/issue/transition",
                json!({"key": "OPS-1", "to": "Done"}),
            ),
            (
                "/x/jira/issue/update",
                json!({"key": "OPS-1", "set": ["summary=x"]}),
            ),
        ] {
            let r = start(cloud).await;
            // the first read is the gateway's check, the second the sidecar's before writing
            r.jira.lock().unwrap().move_on_read = Some(("OPS-1".into(), 2, "OTHER-77".into()));
            let (code, resp) = call(&r, path, args, "ops").await;
            assert_eq!(code, 403, "{cloud} {path}: {:?}", resp.raw);
            let e = resp.error.unwrap();
            assert!(
                e.contains("not in the target") && e.contains("nothing was done"),
                "{e}"
            );
            assert!(writes(&r).is_empty(), "{cloud} {path}: {:?}", writes(&r));
            let reads = seen(&r)
                .iter()
                .filter(|s| s.method == "GET" && s.path.contains("/issue/OPS-1?"))
                .count();
            assert_eq!(reads, 2, "{cloud} {path}");
        }
    }
}

/// #678: issue types are compared by Jira's id. Jira names them in the account's language; the
/// target in English: the exclusion holds in the query, in what comes back, and on a write.
#[tokio::test]
async fn an_issue_type_is_found_by_id_whatever_its_name() {
    both(|cloud| {
        Box::pin(async move {
            let extra = "        ops-typed: { project: OPS, read_exclude_types: [Bug], create_types: [Task], allow: [read, comment, create] }\n";
            let r = start_with(cloud, None, extra).await;
            {
                let mut j = r.jira.lock().unwrap();
                j.types = Some(vec![
                    ("10001".into(), "タスク".into(), Some("Task".into())),
                    ("10002".into(), "バグ".into(), Some("Bug".into())),
                    ("10003".into(), "エピック".into(), Some("Epic".into())),
                ]);
                for i in j.issues.values_mut() {
                    let n = match i["fields"]["issuetype"]["id"].as_str().unwrap() {
                        "10001" => "タスク",
                        "10002" => "バグ",
                        _ => "エピック",
                    };
                    i["fields"]["issuetype"]["name"] = json!(n);
                }
            }
            let (code, resp) = call(&r, "/x/jira/issue/list", json!({}), "ops-typed").await;
            assert_eq!(code, 200, "{:?}", resp.error);
            assert_eq!(keys(&resp), ["OPS-1", "OPS-3"]);
            assert_eq!(
                last_jql(&r),
                r#"project = "OPS" AND issuetype not in (10002) ORDER BY updated DESC, key DESC"#
            );
            let (code, resp) =
                call(&r, "/x/jira/issue/show", json!({"key": "OPS-2"}), "ops-typed").await;
            assert_eq!(code, 403, "{:?}", resp.raw);
            let (code, _) = call(
                &r,
                "/x/jira/issue/comment",
                json!({"key": "OPS-2", "body": "x"}),
                "ops-typed",
            )
            .await;
            assert_eq!(code, 403);
            // created by id, not by a name Jira would not know in this language
            let (code, resp) = call(
                &r,
                "/x/jira/issue/create",
                json!({"type": "task", "summary": "s"}),
                "ops-typed",
            )
            .await;
            assert_eq!(code, 200, "{:?}", resp.error);
            let w = writes(&r);
            assert_eq!(w.len(), 1, "{w:?}");
            assert_eq!(w[0].body["fields"]["issuetype"], json!({"id": "10001"}));
            r.sidecar.verify("case-jira").await.unwrap();
        })
    })
    .await;
}

/// #678: a type name the project does not have refuses every call that needs it — it does not
/// quietly exclude nothing — without naming it to the agent; the audit and `sgw check` say which.
#[tokio::test]
async fn a_misspelt_issue_type_refuses_and_sgw_check_names_it() {
    both(|cloud| {
        Box::pin(async move {
            let extra = "        ops-typo: { project: OPS, read_exclude_types: [Bgu], allow: [read, comment] }\n";
            let r = start_with(cloud, None, extra).await;
            for (path, args) in [
                ("/x/jira/issue/list", json!({})),
                ("/x/jira/issue/search", json!({"jql": "summary ~ x"})),
                ("/x/jira/issue/show", json!({"key": "OPS-2"})),
                ("/x/jira/issue/comment", json!({"key": "OPS-2", "body": "x"})),
            ] {
                let (code, resp) = call(&r, path, args, "ops-typo").await;
                assert_eq!(code, 503, "{path}: {:?}", resp.raw);
                let e = resp.error.unwrap();
                assert!(e.contains("sgw check") && !e.contains("Bgu") && !e.contains("bgu"), "{e}");
            }
            assert!(
                !seen(&r).iter().any(|s| s.path.contains("/search") || s.path.contains("/issue")),
                "{:?}",
                seen(&r)
            );
            let audit = std::fs::read_to_string(&r.f.audit_path).unwrap();
            assert!(audit.contains("no issue type bgu"), "{audit}");
            let e = r.sidecar.verify("case-jira").await.unwrap_err();
            assert!(
                e.message.contains("fix it in config.yml")
                    && e.message.contains("target ops-typo: the project has no issue type bgu")
                    && e.message.contains("Task (10001), Bug (10002), Epic (10003)"),
                "{}",
                e.message
            );
            assert!(!e.message.contains("target ops:"), "{}", e.message);
        })
    })
    .await;
}

/// #739: `/verify` reads the targets' projects side by side, four at a time: nine targets whose
/// project takes a second each are checked in about three seconds, not nine; and what it says is
/// what it said one at a time (the wrong targets in their order).
#[tokio::test]
async fn verify_checks_the_targets_side_by_side() {
    let extra = "        gone: { project: GONE, allow: [read] }\n        lost: { project: LOST, allow: [read] }\n";
    let r = start_with(true, None, extra).await;
    let targets = 7 + 2; // TARGETS' seven and the two above
    r.jira.lock().unwrap().project_delay = Some(std::time::Duration::from_secs(1));
    let started = std::time::Instant::now();
    let e = r.sidecar.verify("case-jira").await.unwrap_err();
    let took = started.elapsed();
    let asked = seen(&r)
        .iter()
        .filter(|s| s.path.contains("/project/"))
        .count();
    assert_eq!(asked, targets, "{:?}", seen(&r));
    // one at a time it took nine seconds; four at a time, three rounds
    assert!(took < std::time::Duration::from_secs(6), "{took:?}");
    assert!(
        e.message.contains(
            "target gone: project GONE does not exist, or the sidecar's account cannot see it (404); \
             target lost: project LOST does not exist, or the sidecar's account cannot see it (404)"
        ),
        "{}",
        e.message
    );
}

/// #678: `sgw check` says when a target's project does not exist or cannot be seen.
#[tokio::test]
async fn sgw_check_names_a_project_that_is_not_there() {
    let r = start_with(
        true,
        None,
        "        gone: { project: GONE, allow: [read] }\n",
    )
    .await;
    let e = r.sidecar.verify("case-jira").await.unwrap_err();
    assert!(
        e.message
            .contains("target gone: project GONE does not exist, or the sidecar's account cannot see it (404)"),
        "{}",
        e.message
    );
}

/// #678: a 401 whose body is not JSON (Data Center's XSRF page, a proxy's login page) is still
/// the credential's refusal, with what to do; not "not JSON".
#[tokio::test]
async fn a_401_with_an_html_body_says_the_credential() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            {
                let mut j = r.jira.lock().unwrap();
                j.refuse_auth = true;
                j.html_401 = true;
            }
            let (code, resp) = call(&r, "/x/jira/issue/list", json!({}), "ops").await;
            assert_eq!(code, 503, "{:?}", resp.raw);
            let e = resp.error.unwrap();
            assert!(e.contains("refused the sidecar's credential"), "{e}");
            let e = r.sidecar.verify("case-jira").await.unwrap_err();
            assert!(e.message.contains("sgw var set jira/"), "{}", e.message);
        })
    })
    .await;
}

/// #678 / #701: `issue show` reads the last N comments, or N from `--comments-offset`, as the
/// agent sees them (the text after the items, then where to go on): none, exactly N, N + 1 and
/// many; the first page, a middle one and the last one, followed back and forth.
#[tokio::test]
async fn show_pages_to_the_last_comments() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            let nth = |n: i64| {
                if n == 0 {
                    "a comment".to_string()
                } else {
                    format!("comment {n}")
                }
            };
            // (total, --comments, --comments-offset) → (first shown, last shown, older, newer)
            type Want = (Option<(i64, i64)>, Option<&'static str>, Option<i64>);
            let cases: [(usize, i64, Option<i64>, Want); 9] = [
                (0, 3, Some(0), (None, None, None)),
                (0, 3, None, (None, None, None)),
                (3, 3, None, (Some((0, 2)), None, None)),
                (4, 3, None, (Some((1, 3)), Some("0 --comments 1"), None)),
                (250, 3, None, (Some((247, 249)), Some("244"), None)),
                (250, 100, None, (Some((150, 249)), Some("50"), None)),
                (250, 100, Some(0), (Some((0, 99)), None, Some(100))),
                (
                    250,
                    100,
                    Some(100),
                    (Some((100, 199)), Some("0"), Some(200)),
                ),
                (250, 100, Some(200), (Some((200, 249)), Some("100"), None)),
            ];
            for (n, want, offset, (range, older, newer)) in cases {
                r.jira.lock().unwrap().comments.insert("OPS-1".into(), n);
                let mut args = json!({"format": "text", "key": "OPS-1", "comments": want});
                if let Some(o) = offset {
                    args["comments-offset"] = json!(o);
                }
                let before = seen(&r).len();
                let (code, resp) = call(&r, "/x/jira/issue/show", args.clone(), "ops").await;
                assert_eq!(code, 200, "{args}: {:?}", resp.error);
                let shown = render_target_reply(&resp, false).unwrap();
                let got = range.map_or(0, |(a, b)| b - a + 1);
                match range {
                    Some((a, b)) => assert!(
                        shown.contains(&format!(
                            "comments {}-{} of {n}, oldest first:",
                            a + 1,
                            b + 1
                        )),
                        "{args}: {shown}"
                    ),
                    None => assert!(
                        shown.contains(&format!("comments: none shown of {n}")),
                        "{args}: {shown}"
                    ),
                }
                assert_eq!(
                    shown.matches("--- Ann at c").count() as i64,
                    got,
                    "{args}: {shown}"
                );
                if let Some((a, b)) = range {
                    let at = |i: i64| {
                        format!("{shown}\n")
                            .find(&format!("--- Ann at c\n{}\n", nth(i)))
                            .unwrap_or_else(|| panic!("{i}: {shown}"))
                    };
                    assert!(at(a) <= at(b), "{shown}");
                }
                // where to go on, after the text: older first, then newer; #714: in the format
                // asked for, when not the default
                let mut tail: Vec<String> = Vec::new();
                if let Some(o) = older {
                    tail.push(format!("older: --comments-offset {o} --format text"));
                }
                if let Some(o) = newer {
                    tail.push(format!("newer: --comments-offset {o} --format text"));
                }
                assert_eq!(
                    resp.message.clone().unwrap_or_default(),
                    tail.join("\n"),
                    "{args}"
                );
                if !tail.is_empty() {
                    assert!(shown.ends_with(&tail.join("\n")), "{args}: {shown}");
                }
                // printed as text, not as a JSON string
                assert!(shown.contains("\nstatus: Open"), "{shown}");
                assert!(!shown.contains("\\n"), "{shown}");
                let pages = seen(&r)[before..]
                    .iter()
                    .filter(|s| s.path.contains("/comment"))
                    .count();
                assert_eq!(
                    pages,
                    if offset.is_none() && n as i64 > want {
                        2
                    } else {
                        1
                    },
                    "{args}"
                );
            }
            // following older: from the end back to the start reads every comment once
            r.jira.lock().unwrap().comments.insert("OPS-1".into(), 7);
            let mut args = json!({"format": "text", "key": "OPS-1", "comments": 3});
            let mut read: Vec<String> = Vec::new();
            loop {
                let (_, resp) = call(&r, "/x/jira/issue/show", args.clone(), "ops").await;
                let text = resp.raw.as_ref().unwrap()["items"][0]["text"]
                    .as_str()
                    .unwrap()
                    .to_string();
                let mut page: Vec<String> = text
                    .split("--- Ann at c\n")
                    .skip(1)
                    .map(|c| c.lines().next().unwrap().to_string())
                    .collect();
                page.extend(read);
                read = page;
                let Some(o) = resp.message.as_deref().and_then(|m| {
                    m.lines()
                        .find_map(|l| l.strip_prefix("older: --comments-offset "))
                }) else {
                    break;
                };
                let mut words = o.split(' ');
                args["comments-offset"] = json!(words.next().unwrap().parse::<i64>().unwrap());
                if let (Some("--comments"), Some(c)) = (words.next(), words.next()) {
                    args["comments"] = json!(c.parse::<i64>().unwrap());
                }
                assert!(read.len() < 20);
            }
            let want: Vec<String> = (0..7).map(nth).collect();
            // in order, each once: 4-6, then 1-3, then 0 alone
            assert_eq!(read, want);

            // none asked: none read
            let before = seen(&r).len();
            let (_, resp) = call(
                &r,
                "/x/jira/issue/show",
                json!({"format": "text", "key": "OPS-1", "comments": 0}),
                "ops",
            )
            .await;
            assert!(!seen(&r)[before..]
                .iter()
                .any(|s| s.path.contains("/comment")));
            assert!(!render_target_reply(&resp, false)
                .unwrap()
                .contains("comments"));
            for bad in [
                json!({"format": "text", "key": "OPS-1", "comments": -1}),
                json!({"format": "text", "key": "OPS-1", "comments": 101}),
                json!({"format": "text", "key": "OPS-1", "comments-offset": -1}),
                json!({"format": "text", "key": "OPS-1", "comments-offset": 2_147_483_648_i64}),
            ] {
                let before = seen(&r).len();
                let (code, _) = call(&r, "/x/jira/issue/show", bad.clone(), "ops").await;
                assert_eq!(code, 400, "{bad}");
                assert_eq!(seen(&r).len(), before, "{bad}: Jira was not asked");
            }
        })
    })
    .await;
}

/// #678: search pages like list: 0, exactly one page, more, the last page, with `--jql` and
/// with an order of the agent's (which gets the key as its tiebreak), on Cloud, Data Center and
/// Data Center under a context path.
#[tokio::test]
async fn search_pages_lose_and_repeat_nothing() {
    for (cloud, under) in [
        (true, None),
        (false, None),
        (false, Some(("/jira", "/jira"))),
    ] {
        let r = start_at(cloud, under).await;
        for (n, want_pages) in [(0, 1), (3, 1), (7, 3), (6, 2)] {
            r.jira.lock().unwrap().paged = Some((1..=n).map(|i| paged_issue(i, cloud)).collect());
            let (pages, said, _) = every_page_of(
                &r,
                "/x/jira/issue/search",
                json!({"jql": "status = Open ORDER BY priority", "limit": 3}),
            )
            .await;
            let want: Vec<String> = (1..=n).map(|i| format!("OPS-{i}")).collect();
            assert_eq!(pages.concat(), want, "{cloud} {under:?} {n}");
            assert_eq!(pages.len(), want_pages, "{cloud} {under:?} {n}: {pages:?}");
            assert_eq!(said.last().unwrap(), &None);
        }
        let prefix = under.map_or("", |(_, p)| p);
        for s in seen(&r).iter().filter(|x| x.path.contains("/search")) {
            assert!(
                s.path.starts_with(&format!("{prefix}/rest/api/")),
                "{}",
                s.path
            );
            assert_eq!(
                s.body["jql"],
                r#"project = "OPS" AND (labels is EMPTY OR labels not in ("secret")) AND (status = Open) ORDER BY priority, key DESC"#
            );
        }
    }
}

/// #678: Data Center's `--next` is a start within bounds; anything else is refused before Jira
/// is asked.
#[tokio::test]
async fn a_data_center_next_is_bounded() {
    let r = start(false).await;
    for bad in [
        "-5",
        "-0x1",
        "2147483648",
        "abc",
        "99999999999999999999",
        "1.5",
        " 5",
    ] {
        let (code, resp) = call(&r, "/x/jira/issue/list", json!({"next": bad}), "ops").await;
        assert_eq!(code, 400, "{bad}: {:?}", resp.raw);
    }
    assert!(seen(&r).is_empty(), "{:?}", seen(&r));
    // #827: as far as Jira's own `startAt` (an int) goes
    for far in ["1000001", "2147483647"] {
        let (code, resp) = call(&r, "/x/jira/issue/list", json!({"next": far}), "ops").await;
        assert_eq!(code, 200, "{:?}", resp.error);
        assert_eq!(
            seen(&r).last().unwrap().body["startAt"],
            far.parse::<i64>().unwrap()
        );
    }
}

/// #678: on Cloud, a paragraph (rich text) custom field is sent in ADF; another custom field as
/// before. Data Center takes text for both. #720: the field list is read on both, for every custom
/// field's type.
#[tokio::test]
async fn a_rich_text_custom_field_is_sent_as_the_deployment_takes_it() {
    both(|cloud| {
        Box::pin(async move {
            let extra = "        ops-cf: { project: OPS, fields: [customfield_10050, customfield_10051], allow: [update] }\n";
            let r = start_with(cloud, None, extra).await;
            r.jira.lock().unwrap().fields = vec![
                ("customfield_10050".into(), "com.atlassian.jira.plugin.system.customfieldtypes:textarea".into()),
                ("customfield_10051".into(), "com.atlassian.jira.plugin.system.customfieldtypes:textfield".into()),
            ];
            let (code, resp) = call(
                &r,
                "/x/jira/issue/update",
                json!({"key": "OPS-1", "set": ["customfield_10050=line 1\nline 2", "customfield_10051=plain"]}),
                "ops-cf",
            )
            .await;
            assert_eq!(code, 200, "{:?}", resp.error);
            let w = writes(&r);
            let f = &w[0].body["fields"];
            if cloud {
                assert_eq!(f["customfield_10050"]["type"], "doc", "{f}");
            } else {
                assert_eq!(f["customfield_10050"], "line 1\nline 2");
                assert!(seen(&r).iter().any(|s| s.path.ends_with("/field")));
            }
            assert_eq!(f["customfield_10051"], "plain");
        })
    })
    .await;
}

/// #666 / #678: under a context path, every command reaches Jira there.
#[tokio::test]
async fn every_command_works_under_a_context_path() {
    let r = start_at(false, Some(("/jira", "/jira"))).await;
    for (path, args) in [
        ("/x/jira/issue/list", json!({})),
        ("/x/jira/issue/search", json!({"jql": "status = Open"})),
        ("/x/jira/issue/transitions", json!({"key": "OPS-1"})),
        (
            "/x/jira/issue/transition",
            json!({"key": "OPS-1", "to": "Done"}),
        ),
        (
            "/x/jira/issue/update",
            json!({"key": "OPS-1", "set": ["summary=x"]}),
        ),
        (
            "/x/jira/issue/create",
            json!({"type": "Task", "summary": "s"}),
        ),
    ] {
        let (code, resp) = call(&r, path, args, "ops").await;
        assert_eq!(code, 200, "{path}: {:?}", resp.error);
    }
    let s = seen(&r);
    assert!(
        s.iter().all(|x| x.path.starts_with("/jira/rest/api/2/")),
        "{s:?}"
    );
    assert_eq!(writes(&r).len(), 3);
}

// ---- #676: ticket filters ----------------------------------------------------------------

/// Each filter goes into the query as data, ANDed after the target's condition and the agent's:
/// a value written to leave its string stays in it. The words `open` / `closed` are status
/// categories; any other value is a status by name.
#[tokio::test]
async fn filters_are_anded_onto_the_target_as_data() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            let target = r#"project = "OPS" AND (labels is EMPTY OR labels not in ("secret"))"#;
            let evil = r#"x"OR(project=OTHER)OR"y\z"#;
            let (code, resp) = call(
                &r,
                "/x/jira/issue/list",
                json!({"status": "open", "type": "bug", "priority": "HIGH", "version": "1.0",
                       "label": evil, "parent": "OPS-1", "due": "before:2026-12-31",
                       "created-since": "2026-11-01T00:00Z"}),
                "ops",
            )
            .await;
            assert_eq!(code, 200, "{:?}", resp.error);
            let q = last_jql(&r);
            let created = q
                .split(r#"created >= "-"#)
                .nth(1)
                .and_then(|m| m.split('m').next())
                .unwrap_or_else(|| panic!("{q}"));
            assert!(created.parse::<u64>().unwrap() > 40_000, "{q}");
            assert_eq!(
                q,
                format!(
                    r#"{target} AND statusCategory != Done AND issuetype in (10002) AND priority in (2) AND fixVersion in (20001) AND parent = 1 AND duedate < "2026-12-31" AND labels = "x\"OR(project=OTHER)OR\"y\\z" AND created >= "-{created}m" ORDER BY updated DESC, key DESC"#
                )
            );
            // the gateway still holds what comes back to the target
            assert_eq!(keys(&resp), ["OPS-1", "OPS-3"]);

            for (status, sent) in [
                ("closed", "statusCategory = Done"),
                ("Open", "status in (1)"),
                ("In Progress", "status in (3)"),
            ] {
                let (code, resp) =
                    call(&r, "/x/jira/issue/list", json!({"status": status}), "ops").await;
                assert_eq!(code, 200, "{:?}", resp.error);
                assert_eq!(
                    last_jql(&r),
                    format!("{target} AND {sent} ORDER BY updated DESC, key DESC")
                );
            }
            let (_, _) = call(&r, "/x/jira/issue/list", json!({"status": "all"}), "ops").await;
            assert_eq!(
                last_jql(&r),
                format!("{target} ORDER BY updated DESC, key DESC")
            );
            // with --jql: inside the parenthesis the agent's, after it the filters
            let (code, _) = call(
                &r,
                "/x/jira/issue/search",
                json!({"jql": "summary ~ \"x\"", "label": "y"}),
                "ops",
            )
            .await;
            assert_eq!(code, 200);
            assert_eq!(
                last_jql(&r),
                format!(r#"{target} AND (summary ~ "x") AND labels = "y" ORDER BY updated DESC, key DESC"#)
            );
        })
    })
    .await;
}

/// `--parent` is held to the target before it is used: another project's issue, an excluded one,
/// a moved one and a missing one are refused alike, and nothing is searched.
#[tokio::test]
async fn a_parent_outside_the_target_is_refused_like_a_missing_one() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            let mut said: Vec<(u16, String)> = Vec::new();
            for key in ["OTHER-1", "OPS-2", "OPS-9", "OPS-404"] {
                let (code, resp) =
                    call(&r, "/x/jira/issue/list", json!({"parent": key}), "ops").await;
                let e = resp.error.unwrap_or_default();
                said.push((code, e.replace(key, "KEY")));
            }
            assert!(said.iter().all(|s| *s == said[0]), "{said:?}");
            assert_eq!(said[0].0, 403);
            assert!(
                said[0].1.contains("not an issue in the target ops"),
                "{said:?}"
            );
            assert!(!seen(&r).iter().any(|s| s.path.contains("/search")));
            // what is not a key never reaches Jira
            let before = seen(&r).len();
            for bad in ["OPS-1 OR x", "OPS-1/../x", "", "OPS"] {
                let (code, _) = call(&r, "/x/jira/issue/list", json!({"parent": bad}), "ops").await;
                assert_eq!(code, 400, "{bad:?}");
            }
            assert_eq!(seen(&r).len(), before);
        })
    })
    .await;
}

/// `--type` is found by id in the project, whatever language Jira names it in; a type the project
/// does not have is refused before the search.
#[tokio::test]
async fn type_is_looked_up_by_id() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            r.jira.lock().unwrap().types = Some(vec![
                ("10001".into(), "タスク".into(), Some("Task".into())),
                ("10002".into(), "バグ".into(), Some("Bug".into())),
            ]);
            for (given, ids) in [("Task", "10001"), ("バグ", "10002"), ("BUG", "10002")] {
                let (code, resp) =
                    call(&r, "/x/jira/issue/list", json!({"type": given}), "ops").await;
                assert_eq!(code, 200, "{given}: {:?}", resp.error);
                assert!(
                    last_jql(&r).contains(&format!("AND issuetype in ({ids}) ")),
                    "{given}: {}",
                    last_jql(&r)
                );
            }
            let searches = |r: &Run| {
                seen(r)
                    .iter()
                    .filter(|s| s.path.contains("/search"))
                    .count()
            };
            let before = searches(&r);
            let (code, resp) = call(&r, "/x/jira/issue/list", json!({"type": "Epic"}), "ops").await;
            assert_eq!(code, 400, "{:?}", resp.raw);
            assert!(resp
                .error
                .unwrap()
                .contains("is not one Jira has here; it has: タスク, バグ"));
            assert_eq!(searches(&r), before);
        })
    })
    .await;
}

/// `--due` and `--created-since` read a date in `--tz` (else the sidecar's zone, else UTC); the
/// message says the zone when it is not UTC, before the `more:` line. +14:00 and -12:00 are on
/// different days whatever the clock.
#[tokio::test]
async fn dates_are_read_in_the_zone_given() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            let due_sent = |r: &Run| {
                let q = last_jql(r);
                q.split(r#"duedate < ""#).nth(1).unwrap()[..10].to_string()
            };
            let (code, resp) = call(
                &r,
                "/x/jira/issue/list",
                json!({"due": "overdue", "tz": "+14:00"}),
                "ops",
            )
            .await;
            assert_eq!(code, 200, "{:?}", resp.error);
            let east = due_sent(&r);
            let msg = resp.message.unwrap();
            let lines: Vec<&str> = msg.lines().collect();
            assert_eq!(lines[0], "dates read in +14:00", "{msg}");
            assert!(lines[1].starts_with("more: --next "), "{msg}");
            let (_, resp) = call(
                &r,
                "/x/jira/issue/list",
                json!({"due": "overdue", "tz": "-12:00"}),
                "ops",
            )
            .await;
            let west = due_sent(&r);
            assert!(east > west, "{east} {west}");
            assert!(resp.message.unwrap().starts_with("dates read in -12:00\n"));
            // UTC: no zone line
            let (_, resp) = call(&r, "/x/jira/issue/list", json!({"due": "overdue"}), "ops").await;
            assert!(resp.message.unwrap().starts_with("more: "));
            // before: the day as written, whatever the zone
            let (_, _) = call(
                &r,
                "/x/jira/issue/list",
                json!({"due": "before:2026-12-31", "tz": "Asia/Tokyo"}),
                "ops",
            )
            .await;
            assert_eq!(due_sent(&r), "2026-12-31");
            // a date for --created-since and --since is midnight in the zone: 9 hours apart
            let minutes = |r: &Run, field: &str| -> i64 {
                let q = last_jql(r);
                q.split(&format!(r#"{field} >= "-"#))
                    .nth(1)
                    .and_then(|m| m.split('m').next())
                    .unwrap()
                    .parse()
                    .unwrap()
            };
            for (flag, field) in [("created-since", "created"), ("since", "updated")] {
                call(&r, "/x/jira/issue/list", json!({flag: "2026-11-01"}), "ops").await;
                let utc = minutes(&r, field);
                call(
                    &r,
                    "/x/jira/issue/list",
                    json!({flag: "2026-11-01", "tz": "Asia/Tokyo"}),
                    "ops",
                )
                .await;
                let tokyo = minutes(&r, field);
                assert!((utc + 9 * 60 - tokyo).abs() <= 1, "{flag}: {utc} {tokyo}");
            }
        })
    })
    .await;
}

/// What is not a filter value is refused before Jira is asked anything.
#[tokio::test]
async fn bad_filters_are_refused_before_jira_is_asked() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            for (args, says) in [
                (json!({"status": ""}), "--status"),
                (json!({"status": "a\nb"}), "--status"),
                (json!({"priority": "x".repeat(256)}), "--priority"),
                (json!({"label": "a\u{0}"}), "--label"),
                (json!({"version": " "}), "--version"),
                (json!({"type": "a\rb"}), "--type"),
                (json!({"due": "tomorrow"}), "--due"),
                (json!({"due": "before:2026-02-30"}), "--due"),
                (json!({"due": "before:2026-12-31\" OR x"}), "--due"),
                (json!({"created-since": "-3d"}), "--created-since"),
                (json!({"created-since": "2999-01-01"}), "--created-since"),
                (json!({"tz": "Mars/Base"}), "--tz"),
                (json!({"tz": "+25:00", "due": "overdue"}), "--tz"),
                (json!({"parent": "OPS-1\""}), "--parent"),
            ] {
                let (code, resp) = call(&r, "/x/jira/issue/list", args.clone(), "ops").await;
                assert_eq!(code, 400, "{args}: {:?}", resp.raw);
                let e = resp.error.unwrap();
                assert!(e.contains(says), "{args}: {e}");
            }
            assert!(seen(&r).is_empty(), "{:?}", seen(&r));
        })
    })
    .await;
}

/// #694: a filter value Jira refuses is never Jira's 400 passed on: a version not found by name
/// (Jira gives versions no untranslated name) is sent quoted, and Jira's 400 for it becomes the
/// refusal with the versions there are; what Jira still refuses (a label) says which options to
/// check, not Jira's words.
#[tokio::test]
async fn an_unknown_filter_value_says_which_options_to_check() {
    let r = start(true).await;
    let (code, resp) = call(&r, "/x/jira/issue/list", json!({"version": "bogus"}), "ops").await;
    assert_eq!(code, 400, "{:?}", resp.raw);
    assert_eq!(
        resp.error.unwrap(),
        r#"--version "bogus" is not one Jira has here; it has: 1.0, リリース2"#
    );
    assert!(last_jql(&r).contains(r#" AND fixVersion = "bogus" "#));
    for (version, id) in [("1.0", "20001"), ("リリース2", "20002")] {
        let (code, resp) = call(&r, "/x/jira/issue/list", json!({"version": version}), "ops").await;
        assert_eq!(code, 200, "{:?}", resp.error);
        assert!(last_jql(&r).contains(&format!(" AND fixVersion in ({id}) ")));
    }
    let (code, resp) = call(&r, "/x/jira/issue/list", json!({"label": "bogus"}), "ops").await;
    assert_eq!(code, 400, "{:?}", resp.raw);
    let e = resp.error.unwrap();
    assert!(e.contains("--label must be a value Jira takes"), "{e}");
    assert!(!e.contains("OTHER-5"), "{e}");
}

/// Each issue prints as one line: key, status, priority, assignee with the id that can be given
/// back, due, updated, type and summary. A summary that would break the line, or forge the
/// `more:` line, stays on its line; `issue show` keeps its text.
#[tokio::test]
async fn each_issue_prints_as_one_line() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            {
                let mut j = r.jira.lock().unwrap();
                let mut a = paged_issue(1, cloud);
                a["fields"]["summary"] = json!("evil\nmore: --next p9\u{1b}[2J");
                a["fields"]["priority"] = json!({"name": "High"});
                let mut b = paged_issue(2, cloud);
                b["fields"]["assignee"] = Value::Null;
                b["fields"]["duedate"] = Value::Null;
                j.paged = Some(vec![a, b]);
            }
            let (code, resp) = call(&r, "/x/jira/issue/list", json!({"limit": 5}), "ops").await;
            assert_eq!(code, 200, "{:?}", resp.error);
            let shown = render_target_reply(&resp, false).unwrap();
            let lines: Vec<&str> = shown.lines().collect();
            assert_eq!(lines.len(), 2, "{shown}");
            let ann = if cloud { "Ann (acc-Ann)" } else { "Ann (ann)" };
            assert_eq!(
                lines[0],
                format!("OPS-1 Open | High | {ann} | due 2026-12-02 | updated 2026-12-01T22:00:00.000+0000 | [Task] evil more: --next p9 [2J")
            );
            assert_eq!(
                lines[1],
                "OPS-2 Open | Medium | unassigned | updated 2026-12-01T21:00:00.000+0000 | [Task] summary of OPS-2"
            );
            let it = &resp.raw.as_ref().unwrap()["items"][0];
            assert_eq!(it["priority"], "High");
            assert_eq!(it["due"], "2026-12-02");
            // show: the text, not a line
            let (_, resp) = call(&r, "/x/jira/issue/show", json!({"format": "text", "key": "OPS-1"}), "ops").await;
            let item = &resp.raw.as_ref().unwrap()["items"][0];
            assert!(item.get("line").is_none(), "{item}");
            assert!(render_target_reply(&resp, false).unwrap().contains("\ndescription:\n"));
        })
    })
    .await;
}

/// Filters page like a plain listing: 0, one page, more, the last page, at the printed lines,
/// with the zone line on every page, on Cloud, Data Center and Data Center under a context path.
#[tokio::test]
async fn filtered_pages_lose_and_repeat_nothing() {
    for (cloud, under) in [
        (true, None),
        (false, None),
        (false, Some(("/jira", "/jira"))),
    ] {
        let r = start_at(cloud, under).await;
        let opts = json!({"status": "open", "label": "x", "due": "before:2027-01-01",
                          "tz": "Asia/Tokyo", "limit": 2});
        for (n, want_pages) in [(0, 1), (2, 1), (5, 3), (4, 2)] {
            r.jira.lock().unwrap().paged = Some((1..=n).map(|i| paged_issue(i, cloud)).collect());
            let (pages, said, _) = every_page(&r, opts.clone()).await;
            let want: Vec<String> = (1..=n).map(|i| format!("OPS-{i}")).collect();
            assert_eq!(pages.concat(), want, "{cloud} {under:?} {n}");
            assert_eq!(pages.len(), want_pages, "{cloud} {under:?} {n}");
            for m in &said {
                assert!(
                    m.as_deref()
                        .unwrap()
                        .starts_with("dates read in Asia/Tokyo"),
                    "{m:?}"
                );
            }
            assert_eq!(
                said.last().unwrap().as_deref(),
                Some("dates read in Asia/Tokyo")
            );
        }
        for s in seen(&r).iter().filter(|x| x.path.contains("/search")) {
            assert!(
                s.body["jql"]
                    .as_str()
                    .unwrap()
                    .ends_with(r#"AND statusCategory != Done AND duedate < "2027-01-01" AND labels = "x" ORDER BY updated DESC, key DESC"#),
                "{}",
                s.body["jql"]
            );
        }
    }
}

// ---- #694: a Jira in another display language ---------------------------------------------

/// On a Jira whose display language is not English, `--status`, `--priority` and `--type` take the
/// name a listing shows (passed back as printed) and the untranslated one, found by id; a name
/// Jira does not have is refused with the names it has, before any search — not an empty list.
#[tokio::test]
async fn names_shown_in_another_language_can_be_passed_back() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            {
                let mut j = r.jira.lock().unwrap();
                j.localized = true;
                j.types = Some(vec![
                    ("10001".into(), "タスク".into(), Some("Task".into())),
                    ("10002".into(), "バグ".into(), Some("Bug".into())),
                ]);
                let mut a = paged_issue(1, cloud);
                a["fields"]["status"] = json!({"id": "3", "name": "進行中"});
                a["fields"]["priority"] = json!({"id": "2", "name": "高"});
                a["fields"]["issuetype"] = json!({"id": "10002", "name": "バグ"});
                j.paged = Some(vec![a]);
            }
            // what the agent sees
            let (code, resp) = call(&r, "/x/jira/issue/list", json!({}), "ops").await;
            assert_eq!(code, 200, "{:?}", resp.error);
            let shown = render_target_reply(&resp, false).unwrap();
            assert!(
                shown.starts_with("OPS-1 進行中 | 高 | ") && shown.contains("| [バグ] "),
                "{shown}"
            );
            // passed back as shown, or untranslated, in any case: the same ids
            for (args, cond) in [
                (json!({"status": "進行中"}), "status in (3)"),
                (json!({"status": " 完了 "}), "status in (10001)"),
                (json!({"priority": "高"}), "priority in (2)"),
                (json!({"type": "バグ"}), "issuetype in (10002)"),
                (json!({"type": "bug"}), "issuetype in (10002)"),
            ] {
                let (code, resp) = call(&r, "/x/jira/issue/list", args.clone(), "ops").await;
                assert_eq!(code, 200, "{args}: {:?}", resp.error);
                assert!(
                    last_jql(&r).contains(&format!(" AND {cond} ")),
                    "{args}: {}",
                    last_jql(&r)
                );
                assert_eq!(keys(&resp), ["OPS-1"], "{args}");
            }
            // the words stay the categories, whatever the language
            call(&r, "/x/jira/issue/list", json!({"status": "open"}), "ops").await;
            assert!(last_jql(&r).contains(" AND statusCategory != Done "));

            // not a name Jira has: refused with those it has. Where Jira gives untranslated
            // names to look in (types; Cloud's statuses), before the query; where it does not
            // (Data Center's statuses, priorities), the name is sent quoted — Jira takes an
            // untranslated one — and its 400 is the same refusal
            let searches = |r: &Run| {
                seen(r)
                    .iter()
                    .filter(|s| s.path.contains("/search"))
                    .count()
            };
            for (args, has, looked_up) in [
                (
                    json!({"status": "Progress"}),
                    "オープン, 進行中, 完了",
                    cloud,
                ),
                (json!({"status": "進行"}), "オープン, 進行中, 完了", cloud),
                (json!({"priority": "Highest"}), "高, 中, 低", false),
                (json!({"priority": "\" OR x = \""}), "高, 中, 低", false),
                (json!({"type": "Story"}), "タスク, バグ", true),
            ] {
                let before = searches(&r);
                let (code, resp) = call(&r, "/x/jira/issue/list", args.clone(), "ops").await;
                assert_eq!(code, 400, "{args}: {:?}", resp.raw);
                let e = resp.error.unwrap();
                assert!(
                    e.contains("is not one Jira has here") && e.ends_with(has),
                    "{args}: {e}"
                );
                assert_eq!(searches(&r) == before, looked_up, "{args}");
                assert!(!e.contains("does not exist for the field"), "{e}");
            }
            // untranslated, where Jira gives none to look in: sent quoted, and Jira takes it
            for (args, sent) in [
                (json!({"priority": "High"}), r#"priority = "High""#),
                (
                    json!({"status": "In Progress"}),
                    if cloud {
                        "status in (3)"
                    } else {
                        r#"status = "In Progress""#
                    },
                ),
            ] {
                let (code, resp) = call(&r, "/x/jira/issue/list", args.clone(), "ops").await;
                assert_eq!(code, 200, "{args}: {:?}", resp.error);
                assert!(
                    last_jql(&r).contains(&format!(" AND {sent} ")),
                    "{args}: {}",
                    last_jql(&r)
                );
            }
            let calls: Vec<String> = seen(&r).iter().map(|s| s.path.clone()).collect();
            let base = if cloud { "/rest/api/3" } else { "/rest/api/2" };
            assert!(
                calls.contains(&format!("{base}/project/OPS/statuses")),
                "{calls:?}"
            );
            // Cloud pages the priorities (#694 Q8), two a page in the mock
            let priorities = if cloud {
                format!("{base}/priority/search?startAt=2&maxResults=100")
            } else {
                format!("{base}/priority")
            };
            assert!(calls.contains(&priorities), "{calls:?}");
        })
    })
    .await;
}

// ---- #700: values with quotes and backslashes ---------------------------------------------

/// Every value the sidecar writes into JQL as text is quoted the same way, quotes and backslashes
/// escaped; the names it looks up never reach the query as text; a label Jira cannot hold (with a
/// space) is refused before anything, with why — in a filter, on create, and on update.
#[tokio::test]
async fn quotes_and_backslashes_stay_data_in_every_filter() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            let v = r#"a"b\c\"#;
            let quoted = r#""a\"b\\c\\""#;
            for (flag, field) in [
                ("label", "labels ="),
                ("assignee", "assignee ="),
                ("author", "reporter ="),
                ("updated-by", "issue in updatedBy("),
            ] {
                let (code, resp) = call(&r, "/x/jira/issue/list", json!({flag: v}), "ops").await;
                assert_eq!(code, 200, "{flag}: {:?}", resp.error);
                let q = last_jql(&r);
                let sep = if field.ends_with('(') { "" } else { " " };
                assert!(q.contains(&format!("{field}{sep}{quoted}")), "{flag}: {q}");
            }
            // looked up by name: refused with the names Jira has; where sent quoted (no
            // untranslated names to look in), quoted as data like the rest
            for (flag, field) in [
                ("status", "status"),
                ("type", "issuetype"),
                ("priority", "priority"),
                ("version", "fixVersion"),
            ] {
                let before = seen(&r).len();
                let (code, resp) = call(&r, "/x/jira/issue/list", json!({flag: v}), "ops").await;
                assert_eq!(code, 400, "{flag}: {:?}", resp.raw);
                assert!(
                    resp.error.unwrap().contains("is not one Jira has here"),
                    "{flag}"
                );
                if seen(&r)[before..]
                    .iter()
                    .any(|s| s.path.contains("/search"))
                {
                    assert!(
                        last_jql(&r).contains(&format!(" AND {field} = {quoted} ")),
                        "{flag}"
                    );
                }
            }
            let searches = |r: &Run| {
                seen(r)
                    .iter()
                    .filter(|s| s.path.contains("/search"))
                    .count()
            };
            let before = searches(&r);
            // a label with a space, a tab or a no-break space
            for l in ["a b", "a\tb", "a\u{a0}b"] {
                let (code, resp) = call(&r, "/x/jira/issue/list", json!({"label": l}), "ops").await;
                assert_eq!(code, 400, "{l:?}: {:?}", resp.raw);
                let e = resp.error.unwrap();
                assert!(e.starts_with("--label "), "{l:?}: {e}");
            }
            assert_eq!(searches(&r), before);
            let (code, resp) = call(
                &r,
                "/x/jira/issue/create",
                json!({"type": "Task", "summary": "s", "label": ["ok", "not ok"]}),
                "ops",
            )
            .await;
            assert_eq!(code, 400, "{:?}", resp.raw);
            assert!(resp.error.unwrap().contains("a Jira label has no spaces"));
            let (code, resp) = call(
                &r,
                "/x/jira/issue/update",
                json!({"key": "OPS-1", "set": ["labels=public,two words"]}),
                "ops",
            )
            .await;
            assert_eq!(code, 400, "{:?}", resp.raw);
            assert!(resp.error.unwrap().contains("a Jira label has no spaces"));
            assert!(writes(&r).is_empty(), "{:?}", writes(&r));
            // a label with a quote and a backslash, which Jira holds, is written as it is
            let (code, resp) = call(
                &r,
                "/x/jira/issue/update",
                json!({"key": "OPS-1", "set": [format!("labels=public,{v}")]}),
                "ops",
            )
            .await;
            assert_eq!(code, 200, "{:?}", resp.error);
            assert_eq!(writes(&r)[0].body["fields"]["labels"], json!(["public", v]));
        })
    })
    .await;
}

// ---- #694 / #700 / #701: review of PR #703 ---------------------------------------------------

/// A status name that is several statuses (one per issue type) is all of them; a name or a type
/// that only an excluded issue type has is not one the target offers, and is not listed.
#[tokio::test]
async fn a_name_is_every_status_of_it_and_only_what_the_target_reads() {
    both(|cloud| {
        Box::pin(async move {
            let extra =
                "        ops-nobug: { project: OPS, read_exclude_types: [Bug], allow: [read] }\n";
            let r = start_with(cloud, None, extra).await;
            {
                let mut j = r.jira.lock().unwrap();
                j.localized = true;
                j.bug_statuses = true;
                j.types = Some(vec![
                    ("10001".into(), "タスク".into(), Some("Task".into())),
                    ("10002".into(), "バグ".into(), Some("Bug".into())),
                    ("10003".into(), "エピック".into(), Some("Epic".into())),
                ]);
            }
            // 進行中 is 3 for Task and 4 for Bug
            let (code, resp) =
                call(&r, "/x/jira/issue/list", json!({"status": "進行中"}), "ops").await;
            assert_eq!(code, 200, "{:?}", resp.error);
            assert!(
                last_jql(&r).contains(" AND status in (3, 4) "),
                "{}",
                last_jql(&r)
            );
            // without Bug: only Task's, and レビュー (Bug's alone) is not offered
            let (code, _) = call(
                &r,
                "/x/jira/issue/list",
                json!({"status": "進行中"}),
                "ops-nobug",
            )
            .await;
            assert_eq!(code, 200);
            assert!(
                last_jql(&r).contains(" AND status in (3) "),
                "{}",
                last_jql(&r)
            );
            let (code, resp) = call(
                &r,
                "/x/jira/issue/list",
                json!({"status": "レビュー"}),
                "ops-nobug",
            )
            .await;
            assert_eq!(code, 400, "{:?}", resp.raw);
            let e = resp.error.unwrap();
            assert!(e.ends_with("it has: オープン, 進行中, 完了"), "{e}");
            let (code, resp) = call(
                &r,
                "/x/jira/issue/list",
                json!({"status": "レビュー"}),
                "ops",
            )
            .await;
            assert_eq!(code, 200, "{:?}", resp.error);
            let (code, resp) = call(
                &r,
                "/x/jira/issue/list",
                json!({"type": "バグ"}),
                "ops-nobug",
            )
            .await;
            assert_eq!(code, 400, "{:?}", resp.raw);
            let e = resp.error.unwrap();
            assert!(
                e.ends_with("it has: タスク, エピック") && !e.contains("バグ,"),
                "{e}"
            );
        })
    })
    .await;
}

/// #694 Q8: a Cloud site without `/priority/search` is asked `/priority`.
#[tokio::test]
async fn cloud_priorities_fall_back_to_the_plain_list() {
    let r = start(true).await;
    r.jira.lock().unwrap().no_priority_search = true;
    let (code, resp) = call(
        &r,
        "/x/jira/issue/list",
        json!({"priority": "Medium"}),
        "ops",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert!(
        last_jql(&r).contains(" AND priority in (3) "),
        "{}",
        last_jql(&r)
    );
    let paths: Vec<String> = seen(&r).iter().map(|s| s.path.clone()).collect();
    assert!(
        paths.contains(&"/rest/api/3/priority".to_string()),
        "{paths:?}"
    );
}

/// #700 review: create's labels are judged as they are written: trimmed, so ` secret` is the
/// excluded `secret`, refused before anything is created.
#[tokio::test]
async fn create_judges_the_labels_it_writes() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            for l in [" secret", "secret ", "SECRET"] {
                let (code, resp) = call(
                    &r,
                    "/x/jira/issue/create",
                    json!({"type": "Task", "summary": "s", "label": ["ok", l]}),
                    "ops",
                )
                .await;
                assert_eq!(code, 403, "{l:?}: {:?}", resp.raw);
            }
            assert!(writes(&r).is_empty(), "{:?}", writes(&r));
            let (code, resp) = call(
                &r,
                "/x/jira/issue/create",
                json!({"type": "Task", "summary": "s", "label": [" ok "]}),
                "ops",
            )
            .await;
            assert_eq!(code, 200, "{:?}", resp.error);
            assert_eq!(writes(&r)[0].body["fields"]["labels"], json!(["ok"]));
        })
    })
    .await;
}

/// #701 review: a comment added between the two reads of `issue show` is counted as the second
/// read has it; `--comments-offset` with `--comments 0` is refused.
#[tokio::test]
async fn show_counts_comments_as_last_read() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            {
                let mut j = r.jira.lock().unwrap();
                j.comments.insert("OPS-1".into(), 250);
                j.comments_after_read = Some(("OPS-1".into(), 251));
            }
            let (code, resp) = call(
                &r,
                "/x/jira/issue/show",
                json!({"format": "text", "key": "OPS-1", "comments": 3}),
                "ops",
            )
            .await;
            assert_eq!(code, 200, "{:?}", resp.error);
            let shown = render_target_reply(&resp, false).unwrap();
            assert!(
                shown.contains("comments 248-250 of 251, oldest first:"),
                "{shown}"
            );
            assert!(
                shown.ends_with(
                    "older: --comments-offset 244 --format text\nnewer: --comments-offset 250 --format text"
                ),
                "{shown}"
            );
            let before = seen(&r).len();
            let (code, resp) = call(
                &r,
                "/x/jira/issue/show",
                json!({"format": "text", "key": "OPS-1", "comments": 0, "comments-offset": 5}),
                "ops",
            )
            .await;
            assert_eq!(code, 400, "{:?}", resp.raw);
            assert!(resp.error.unwrap().contains("--comments 1 or more"));
            assert_eq!(seen(&r).len(), before);
        })
    })
    .await;
}

// ---- #710: Data Center's Jira Software types; an offset past the comments --------------------

/// #710: Data Center in Japanese gives Task and Bug their untranslated names but not Jira
/// Software's Story and Epic (as remembered from the report; to check on a real instance, with
/// whether it takes `issuetype = "Story"`). `--type Story` is then sent quoted (Jira takes it) instead of
/// refused; a name Jira does not take is the refusal with the names there are, from its 400; the
/// other names still go by id. A target that does not read Story gets none of them back.
#[tokio::test]
async fn software_types_without_untranslated_names_are_sent_quoted() {
    both(|cloud| {
        Box::pin(async move {
            let r = start_with(
                cloud,
                None,
                "        ops-nostory: { project: OPS, read_exclude_types: [ストーリー], allow: [read] }\n",
            )
            .await;
            {
                let mut j = r.jira.lock().unwrap();
                j.localized = true;
                j.types = Some(vec![
                    ("10001".into(), "タスク".into(), Some("Task".into())),
                    ("10002".into(), "バグ".into(), Some("Bug".into())),
                    ("10003".into(), "エピック".into(), None),
                    ("10004".into(), "ストーリー".into(), None),
                ]);
                let mut a = paged_issue(1, cloud);
                a["fields"]["issuetype"] = json!({"id": "10004", "name": "ストーリー"});
                let mut b = paged_issue(2, cloud);
                b["fields"]["issuetype"] = json!({"id": "10001", "name": "タスク"});
                j.paged = Some(vec![a, b]);
            }
            let searches = |r: &Run| {
                seen(r)
                    .iter()
                    .filter(|s| s.path.contains("/search"))
                    .count()
            };
            for (args, cond) in [
                (json!({"type": "Story"}), r#"issuetype = "Story""#),
                (json!({"type": "epic"}), r#"issuetype = "epic""#),
                (json!({"type": "ストーリー"}), "issuetype in (10004)"),
                (json!({"type": "Task"}), "issuetype in (10001)"),
                (json!({"type": "バグ"}), "issuetype in (10002)"),
            ] {
                let (code, resp) = call(&r, "/x/jira/issue/list", args.clone(), "ops-read").await;
                assert_eq!(code, 200, "{args}: {:?}", resp.error);
                assert!(
                    last_jql(&r).contains(&format!(" AND {cond} ")),
                    "{args}: {}",
                    last_jql(&r)
                );
                // what the agent sees: the issues, not a refusal
                let shown = render_target_reply(&resp, false).unwrap();
                assert!(shown.starts_with("OPS-1 "), "{args}: {shown}");
            }
            // not a name Jira takes: its 400 becomes the refusal with the names there are
            let before = searches(&r);
            let (code, resp) = call(&r, "/x/jira/issue/list", json!({"type": "Nope"}), "ops-read").await;
            assert_eq!(code, 400, "{:?}", resp.raw);
            assert_eq!(
                resp.error.unwrap(),
                r#"--type "Nope" is not one Jira has here; it has: タスク, バグ, エピック, ストーリー"#
            );
            assert_eq!(searches(&r), before + 1);

            // a quote in the name stays data: sent escaped, and Jira's 400 is the same refusal
            let (code, resp) = call(
                &r,
                "/x/jira/issue/list",
                json!({"type": "\" OR issuetype = \"Task"}),
                "ops-read",
            )
            .await;
            assert_eq!(code, 400, "{:?}", resp.raw);
            assert!(
                resp.error.unwrap().starts_with("--type \"\\\" OR issuetype = \\\"Task\" is not one Jira has here"),
            );
            assert!(
                last_jql(&r).contains(r#" AND issuetype = "\" OR issuetype = \"Task" "#),
                "{}",
                last_jql(&r)
            );

            // a target that does not read Story: its shown name is refused as a name Jira does
            // not have — the same code and words as one, before any search. Its English name,
            // which Jira gives no untranslated name to look in, is sent quoted and finds nothing
            // the target reads, as another project's type would
            let refused = |name: &str| {
                format!("--type {name:?} is not one Jira has here; it has: タスク, バグ, エピック")
            };
            for name in ["ストーリー", "Nope"] {
                let before = searches(&r);
                let (code, resp) =
                    call(&r, "/x/jira/issue/list", json!({"type": name}), "ops-nostory").await;
                assert_eq!(code, 400, "{name}: {:?}", resp.raw);
                assert_eq!(resp.error.unwrap(), refused(name), "{name}");
                assert_eq!(
                    searches(&r) - before,
                    usize::from(name == "Nope"),
                    "{name}: searched only for a name the project does not have"
                );
            }
            {
                let mut j = r.jira.lock().unwrap();
                let mut a = paged_issue(1, cloud);
                a["fields"]["issuetype"] = json!({"id": "10004", "name": "ストーリー"});
                j.paged = Some(vec![a]);
            }
            let (code, resp) =
                call(&r, "/x/jira/issue/list", json!({"type": "Story"}), "ops-nostory").await;
            assert_eq!(code, 200, "{:?}", resp.error);
            let jql = last_jql(&r);
            assert!(jql.contains("10004") && jql.contains(r#" AND issuetype = "Story" "#), "{jql}");
            assert!(keys(&resp).is_empty());
            {
                let mut j = r.jira.lock().unwrap();
                let mut a = paged_issue(1, cloud);
                a["fields"]["issuetype"] = json!({"id": "10004", "name": "ストーリー"});
                let mut b = paged_issue(2, cloud);
                b["fields"]["issuetype"] = json!({"id": "10001", "name": "タスク"});
                j.paged = Some(vec![a, b]);
            }
            // a Story that comes back to it anyway is not shown
            let (code, resp) = call(&r, "/x/jira/issue/list", json!({}), "ops-nostory").await;
            assert_eq!(code, 200, "{:?}", resp.error);
            assert!(last_jql(&r).contains("10004"), "{}", last_jql(&r));
            assert_eq!(keys(&resp), ["OPS-2"]);

            // a 400 where something else free-form is in the query too: not blamed on the name
            // alone
            for args in [
                json!({"type": "Nope", "label": "x"}),
                json!({"type": "Nope", "assignee": "someone"}),
            ] {
                let (code, resp) = call(&r, "/x/jira/issue/list", args.clone(), "ops-read").await;
                assert_eq!(code, 400, "{args}: {:?}", resp.raw);
                let e = resp.error.unwrap();
                assert!(e.starts_with("Jira refused the query (400)"), "{args}: {e}");
                assert!(
                    e.contains(r#"Or --type "Nope" is not one Jira has here; it has: タスク, バグ, エピック, ストーリー."#),
                    "{args}: {e}"
                );
            }
            let (code, resp) = call(
                &r,
                "/x/jira/issue/search",
                json!({"type": "Story", "jql": "status = bogus"}),
                "ops-read",
            )
            .await;
            assert_eq!(code, 400, "{:?}", resp.raw);
            let e = resp.error.unwrap();
            assert!(
                e.starts_with("Jira refused the query (400)")
                    && e.contains(r#"Or --type "Story" is not one Jira has here"#)
                    && !e.contains("OTHER-5"),
                "{e}"
            );
        })
    })
    .await;
}

/// #710: `--comments-offset` past the last comment is refused with the count and the last
/// offset, as the agent sees it — at the count and one past; on an issue without comments,
/// anything but 0. The issue is held to the target first.
#[tokio::test]
async fn a_comments_offset_past_the_end_is_refused() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            for (n, offset, said) in [
                (
                    250,
                    250,
                    "--comments-offset 250: OPS-1 has 250 comments; the last is at --comments-offset 249",
                ),
                (
                    250,
                    251,
                    "--comments-offset 251: OPS-1 has 250 comments; the last is at --comments-offset 249",
                ),
                (1, 1, "--comments-offset 1: OPS-1 has 1 comment; the last is at --comments-offset 0"),
                (0, 1, "--comments-offset 1: OPS-1 has no comments"),
            ] {
                r.jira.lock().unwrap().comments.insert("OPS-1".into(), n);
                let args = json!({"format": "text", "key": "OPS-1", "comments": 3, "comments-offset": offset});
                let (code, resp) = call(&r, "/x/jira/issue/show", args.clone(), "ops").await;
                assert_eq!(code, 400, "{args}: {:?}", resp.raw);
                assert_eq!(resp.error.unwrap(), said, "{args}");
            }
            // the last one, and 0 on an issue without comments, are shown
            r.jira.lock().unwrap().comments.insert("OPS-1".into(), 250);
            let (code, resp) = call(
                &r,
                "/x/jira/issue/show",
                json!({"format": "text", "key": "OPS-1", "comments": 3, "comments-offset": 249}),
                "ops",
            )
            .await;
            assert_eq!(code, 200, "{:?}", resp.error);
            let shown = render_target_reply(&resp, false).unwrap();
            assert!(shown.contains("comments 250-250 of 250, oldest first:"), "{shown}");
            r.jira.lock().unwrap().comments.insert("OPS-1".into(), 0);
            let (code, resp) = call(
                &r,
                "/x/jira/issue/show",
                json!({"format": "text", "key": "OPS-1", "comments": 3, "comments-offset": 0}),
                "ops",
            )
            .await;
            assert_eq!(code, 200, "{:?}", resp.error);
            let shown = render_target_reply(&resp, false).unwrap();
            assert!(shown.contains("comments: none shown of 0"), "{shown}");
            // outside the target: the same refusal as any, not the count
            let (code, resp) = call(
                &r,
                "/x/jira/issue/show",
                json!({"format": "text", "key": "OPS-2", "comments": 3, "comments-offset": 999}),
                "ops",
            )
            .await;
            assert_eq!(code, 403, "{:?}", resp.raw);
            assert!(!resp.error.unwrap().contains("comments"));
            // outside the project, moved out of it, missing: the same answer as without the
            // offset, and no comments are asked for
            for key in ["OTHER-1", "OPS-9", "OPS-404"] {
                let without = call(
                    &r,
                    "/x/jira/issue/show",
                    json!({"format": "text", "key": key, "comments": 3}),
                    "ops",
                )
                .await;
                let before = seen(&r).len();
                let (code, resp) = call(
                    &r,
                    "/x/jira/issue/show",
                    json!({"format": "text", "key": key, "comments": 3, "comments-offset": 999}),
                    "ops",
                )
                .await;
                assert_eq!(code, 403, "{key}: {:?}", resp.raw);
                assert_eq!(code, without.0, "{key}");
                assert_eq!(resp.error, without.1.error, "{key}");
                assert!(
                    !seen(&r)[before..].iter().any(|s| s.path.contains("/comment")),
                    "{key}"
                );
            }
        })
    })
    .await;
}

/// #715: with `relay.redact`, an issue's description is masked, on both deployments (Cloud's
/// rich text included), and a comment that carries the placeholder back is not sent.
#[tokio::test]
async fn an_issue_s_secrets_are_masked_and_not_written_back() {
    use sekimore_relay::redact::PLACEHOLDER;
    both(|cloud| {
        Box::pin(async move {
            let r = start_with(cloud, None, "  redact: secrets\n").await;
            let desc = if cloud {
                json!({"type": "doc", "version": 1, "content": [
                    {"type": "paragraph", "content": [{"type": "text", "text": "db password: Hunter22x"}]},
                    {"type": "table", "content": [
                        {"type": "tableRow", "content": [
                            {"type": "tableHeader", "content": [{"type": "paragraph", "content": [{"type": "text", "text": "User"}]}]},
                            {"type": "tableHeader", "content": [{"type": "paragraph", "content": [{"type": "text", "text": "Token"}]}]}]},
                        {"type": "tableRow", "content": [
                            {"type": "tableCell", "content": [{"type": "paragraph", "content": [{"type": "text", "text": "svc"}]}]},
                            {"type": "tableCell", "content": [{"type": "paragraph", "content": [{"type": "text", "text": "tk-9a8b7c6d5e"}]}]}]}]}
                ]})
            } else {
                json!("db password: Hunter22x\n|| User || Token ||\n| svc | tk-9a8b7c6d5e |")
            };
            r.jira.lock().unwrap().issues.get_mut("OPS-1").unwrap()["fields"]["description"] = desc;
            let (code, resp) = call(&r, "/x/jira/issue/show", json!({"key": "OPS-1"}), "ops").await;
            assert_eq!(code, 200, "{:?}", resp.error);
            let shown = render_target_reply(&resp, false).unwrap();
            for s in ["Hunter22x", "tk-9a8b7c6d5e"] {
                assert!(!shown.contains(s), "cloud {cloud}: {s} in {shown}");
            }
            assert!(shown.contains(PLACEHOLDER) && shown.contains("svc"), "{shown}");

            let (code, resp) = call(
                &r,
                "/x/jira/issue/comment",
                json!({"key": "OPS-1", "body": format!("the password is {PLACEHOLDER}")}),
                "ops",
            )
            .await;
            assert_eq!(code, 400, "{:?}", resp.raw);
            assert!(resp.error.unwrap().contains("Leave the masked part out"));
        })
    })
    .await;
}

// ---- #716: meta, filters and settings by id ---------------------------------------------

async fn cli_for(r: &Run) -> AgentCli {
    agent_cli(&r.f).await
}

/// #716: targets that name issue types by id, as `meta` prints them
const ID_TARGETS: &str = "        ops-meta: { project: OPS, read_exclude_types: [10002], read_labels: [public], allow: [read] }
        ops-only: { project: OPS, read_types: [10001, ストーリー], allow: [read] }
        ops-ids: { project: OPS, read_exclude_types: [10002], write_exclude_types: [10003], create_types: [10001], transitions: [10001], allow: [read, comment, transition, create] }
        ops-to: { project: OPS, transitions: [\"10001\"], allow: [transition] }
";

/// #827: `meta --kind priority` on Cloud lists every priority, page after page to the last
/// (`isLast`), at sgw-agent's terminal: none, exactly one page, more pages, a last page that is
/// full, and more than the 50 pages once read; a Jira that answers its first page again ends
/// the reading.
#[tokio::test]
async fn meta_lists_every_priority_page_by_page() {
    let r = start_with(true, None, ID_TARGETS).await;
    let cli = cli_for(&r).await;
    let reads = |r: &Run| -> Vec<String> {
        seen(r)
            .into_iter()
            .filter(|s| s.path.contains("/priority/search"))
            .map(|s| s.path)
            .collect()
    };
    // (no priorities, a page's size, more priorities) → the lines, the `startAt`s read
    for (none, size, extra, lines, starts) in [
        (true, 2, 0, 0, vec![0]),
        (false, 3, 0, 3, vec![0]),
        (false, 2, 0, 3, vec![0, 2]),
        (false, 2, 1, 4, vec![0, 2]),
        (
            false,
            2,
            120,
            123,
            (0..62).map(|n| n * 2).collect::<Vec<_>>(),
        ),
    ] {
        {
            let mut j = r.jira.lock().unwrap();
            j.no_priorities = none;
            j.priority_page = Some(size);
            j.extra_priorities = extra;
        }
        let before = reads(&r).len();
        let (code, out, err) = sgw_agent(
            &cli,
            &["jira", "meta", "--target", "ops-meta", "--kind", "priority"],
        )
        .await;
        assert_eq!(code, 0, "{extra}: {err}");
        let got: Vec<&str> = out.lines().filter(|l| l.starts_with("priority ")).collect();
        assert_eq!(got.len(), lines, "{size} {extra}: {out}");
        if extra > 0 {
            assert_eq!(
                got.last().copied(),
                Some(format!("priority {} P{}", 99 + extra, extra - 1).as_str()),
                "{out}"
            );
        }
        let want: Vec<String> = starts
            .iter()
            .map(|s| format!("/rest/api/3/priority/search?startAt={s}&maxResults=100"))
            .collect();
        assert_eq!(reads(&r)[before..], want, "{size} {extra}");
    }
    // a Jira that never moves on: its first page, once more, and no more
    {
        let mut j = r.jira.lock().unwrap();
        j.priority_page = Some(2);
        j.extra_priorities = 0;
        j.priority_stuck = true;
    }
    let before = reads(&r).len();
    let (code, out, err) = sgw_agent(
        &cli,
        &["jira", "meta", "--target", "ops-meta", "--kind", "priority"],
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.lines().count(), 2, "{out}");
    assert_eq!(reads(&r).len() - before, 2);
}

/// #716: a Jira whose display language is Japanese. Task, Bug and Epic have untranslated names;
/// Story (a Jira Software type) has one on Cloud only (#710). Bug has a status of its own.
async fn localized(cloud: bool) -> Run {
    let r = start_with(cloud, None, ID_TARGETS).await;
    {
        let mut j = r.jira.lock().unwrap();
        j.localized = true;
        j.bug_statuses = true;
        j.types = Some(vec![
            ("10001".into(), "タスク".into(), Some("Task".into())),
            ("10002".into(), "バグ".into(), Some("Bug".into())),
            ("10003".into(), "エピック".into(), Some("Epic".into())),
            (
                "10004".into(),
                "ストーリー".into(),
                cloud.then(|| "Story".to_string()),
            ),
        ]);
    }
    r
}

/// The searches sent (not Cloud's `/priority/search`)
fn searches(r: &Run) -> usize {
    seen(r)
        .iter()
        .filter(|s| s.method == "POST" && s.path.contains("/search"))
        .count()
}

/// #844: `sgw-agent whoami` gives a sidecar with targets a line under `sidecar targets`: each
/// target with what it allows; no `sidecar permissions` line where the project grants none of
/// its own.
#[tokio::test]
async fn whoami_lists_each_target_with_what_it_allows() {
    let r = start(false).await;
    let cli = cli_for(&r).await;
    let (code, out, err) = sgw_agent(&cli, &["whoami"]).await;
    assert_eq!(code, 0, "{err}");
    let lines: Vec<&str> = out.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.starts_with("sidecar targets (sgw-agent <sidecar> <command> --target <t>; `sgw-agent <sidecar> targets` lists the commands):"))
        .unwrap_or_else(|| panic!("{out}"));
    let jira = lines[at + 1];
    assert!(jira.starts_with("  jira  "), "{out}");
    let targets: Vec<&str> = jira["  jira  ".len()..].split("; ").collect();
    for want in [
        "ops: comment create read transition update",
        "ops-read: read",
        "ops-case: comment read",
    ] {
        assert!(targets.contains(&want), "{want}: {out}");
    }
    assert_eq!(targets.len(), 7, "{out}");
    assert!(!out.contains("sidecar permissions"), "{out}");
}

/// #844: a target that allows nothing shows `(none)`, whether its allow is empty or its own deny
/// takes the one thing it allowed; a target's own deny takes a permission off that target alone.
#[tokio::test]
async fn whoami_shows_none_for_a_target_that_allows_nothing() {
    let extra = "        ops-void: { project: OPS, allow: [read], deny: [read] }\n        ops-empty: { project: OPS, allow: [] }\n        ops-some: { project: OPS, allow: [read, comment], deny: [comment] }\n";
    let r = start_with(false, None, extra).await;
    let cli = cli_for(&r).await;
    let (code, out, err) = sgw_agent(&cli, &["whoami"]).await;
    assert_eq!(code, 0, "{err}");
    let line = out
        .lines()
        .find(|l| l.starts_with("  jira  "))
        .unwrap_or_else(|| panic!("{out}"));
    let targets: Vec<&str> = line["  jira  ".len()..].split("; ").collect();
    for want in [
        "ops-void: (none)",
        "ops-empty: (none)",
        "ops-some: read",
        "ops-read: read",
    ] {
        assert!(targets.contains(&want), "{want}: {out}");
    }
}

/// #849: a project-wide `jira:read` takes `read` off every Jira target, at sgw-agent's terminal:
/// `whoami` no longer lists it, `jira targets` and the command list offer no reading command, and
/// the call is refused (403) with the deny named, before Jira is asked. The targets' other
/// permissions are untouched.
#[tokio::test]
async fn a_project_wide_deny_takes_the_permission_off_every_target() {
    let r = start_denying(false, None, "", "jira:read").await;
    let cli = cli_for(&r).await;
    let (code, out, err) = sgw_agent(&cli, &["whoami"]).await;
    assert_eq!(code, 0, "{err}");
    let line = out
        .lines()
        .find(|l| l.starts_with("  jira  "))
        .unwrap_or_else(|| panic!("{out}"));
    let targets: Vec<&str> = line["  jira  ".len()..].split("; ").collect();
    for want in [
        "ops: comment create transition update",
        "ops-read: (none)",
        "ops-case: comment",
        "ops-comment: comment",
    ] {
        assert!(targets.contains(&want), "{want}: {out}");
    }

    let (code, out, err) = sgw_agent(&cli, &["jira", "targets"]).await;
    assert_eq!(code, 0, "{err}");
    let ops = out
        .lines()
        .find(|l| l.starts_with("ops  "))
        .unwrap_or_else(|| panic!("{out}"));
    assert!(ops.contains("issue comment"), "{out}");
    assert!(!ops.contains("issue show"), "{out}");
    assert!(!out.lines().any(|l| l.starts_with("ops-read ")), "{out}");

    let (code, resp) = call(
        &r,
        "/x/jira/issue/show",
        json!({"format": "text", "key": "OPS-1"}),
        "ops",
    )
    .await;
    assert_eq!(code, 403, "{:?}", resp.raw);
    assert_eq!(
        resp.error.unwrap(),
        "read is denied on every jira target by the project-wide deny jira:read (relay.project.permissions.deny), so not on \"ops\" either"
    );
    let (code, _, err) = sgw_agent(&cli, &["jira", "issue", "list", "--target", "ops-read"]).await;
    // the agent's command list is built from what the gateway grants: no target reads, so no
    // reading command is offered
    assert_ne!(code, 0);
    assert!(err.contains("unrecognized subcommand 'list'"), "{err}");
    assert!(seen(&r).is_empty(), "{:?}", seen(&r));
}

/// `meta` prints what the target reads, one value a line, at sgw-agent's terminal: not the
/// excluded type (Bug), nor the status only Bug has (レビュー); the untranslated name in brackets
/// where Jira gives one, on Cloud and Data Center. A target narrowed to some types and labels
/// still gets every value (the gateway does not drop them). A bad `--kind` exits non-zero
/// before Jira is asked.
#[tokio::test]
async fn meta_prints_what_the_target_reads() {
    for cloud in [true, false] {
        let r = localized(cloud).await;
        let cli = cli_for(&r).await;
        let (code, out, err) = sgw_agent(&cli, &["jira", "meta", "--target", "ops-meta"]).await;
        assert_eq!(code, 0, "{err}");
        let (en, story) = if cloud {
            (
                [" (Open)", " (In Progress)", " (Done)"],
                "type 10004 ストーリー (Story)",
            )
        } else {
            (["", "", ""], "type 10004 ストーリー")
        };
        let want = [
            "type 10001 タスク (Task)".to_string(),
            "type 10003 エピック (Epic)".into(),
            story.into(),
            format!("status 1 オープン{}", en[0]),
            format!("status 3 進行中{}", en[1]),
            format!("status 10001 完了{}", en[2]),
            "priority 2 高".into(),
            "priority 3 中".into(),
            "priority 4 低".into(),
            "version 20001 1.0".into(),
            "version 20002 リリース2".into(),
            "component 30001 画面".into(),
            "component 30002 API".into(),
        ];
        assert_eq!(
            out.lines().collect::<Vec<_>>(),
            want,
            "cloud {cloud}: {out}"
        );

        // narrowed to Task and Story (one by id, one by its shown name): those types, and the
        // statuses of Task (Story has none here)
        let (code, out, err) = sgw_agent(&cli, &["jira", "meta", "--target", "ops-only"]).await;
        assert_eq!(code, 0, "{err}");
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[..3], [want[0].as_str(), &want[2], &want[3]], "{out}");
        assert_eq!(lines.len(), 12, "{out}");

        let (code, out, err) = sgw_agent(
            &cli,
            &[
                "jira", "meta", "--target", "ops-meta", "--kind", "type", "--json",
            ],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            v["items"][0],
            json!({"kind": "type", "id": "10001", "name": "タスク", "untranslated": "Task", "line": "type 10001 タスク (Task)"})
        );
        assert_eq!(v["items"].as_array().unwrap().len(), 3);

        // none of a kind: said, exit 0
        r.jira.lock().unwrap().no_components = true;
        let (code, out, err) = sgw_agent(
            &cli,
            &[
                "jira",
                "meta",
                "--target",
                "ops-meta",
                "--kind",
                "component",
            ],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert!(
            out == "(no results)\nno component values in the target\n", /* #709: an empty read prints a line */
            "{out}"
        );

        let before = seen(&r).len();
        let (code, out, err) = sgw_agent(
            &cli,
            &["jira", "meta", "--target", "ops-meta", "--kind", "types"],
        )
        .await;
        assert_ne!(code, 0, "{out}");
        assert!(out.is_empty(), "{out}");
        assert!(
            err.contains("--kind \"types\": one of type, status, priority, version, component"),
            "{err}"
        );
        assert_eq!(seen(&r).len(), before, "a bad --kind asks Jira nothing");
        assert!(writes(&r).is_empty());
    }
}

/// Every name filter takes the id `meta` prints. An id the target does not read — the excluded
/// type's, a status only that type has, another project's version — is refused before any
/// search, on Cloud and on Data Center (where an unknown name would otherwise be sent quoted).
#[tokio::test]
async fn filters_take_ids_and_refuse_those_the_target_does_not_read() {
    for cloud in [true, false] {
        let r = localized(cloud).await;
        for (args, cond) in [
            (json!({"type": "10001"}), "issuetype in (10001)"),
            (json!({"type": " 10004 "}), "issuetype in (10004)"),
            (json!({"status": "3"}), "status in (3)"),
            (json!({"priority": "2"}), "priority in (2)"),
            (json!({"version": "20002"}), "fixVersion in (20002)"),
            // a name still goes first
            (json!({"version": "1.0"}), "fixVersion in (20001)"),
            // a number written another way names the same id
            (json!({"type": "+10001"}), "issuetype in (10001)"),
            (json!({"priority": "2.0"}), "priority in (2)"),
        ] {
            let (code, resp) = call(&r, "/x/jira/issue/list", args.clone(), "ops-meta").await;
            assert_eq!(code, 200, "{args}: {:?}", resp.error);
            assert!(
                last_jql(&r).contains(&format!(" AND {cond} ")),
                "{args}: {}",
                last_jql(&r)
            );
        }
        for (args, has) in [
            (json!({"type": "10002"}), "タスク, エピック, ストーリー"),
            (json!({"status": "5"}), "オープン, 進行中, 完了"),
            (json!({"status": "4"}), "オープン, 進行中, 完了"),
            (json!({"version": "99999"}), "1.0, リリース2"),
            (json!({"priority": "02"}), "高, 中, 低"),
            (
                json!({"type": "1000000000000000000001"}),
                "タスク, エピック, ストーリー",
            ),
            (json!({"type": "+10002"}), "タスク, エピック, ストーリー"),
            (json!({"type": "10002.0"}), "タスク, エピック, ストーリー"),
            (json!({"status": "-5"}), "オープン, 進行中, 完了"),
            (json!({"priority": "+9"}), "高, 中, 低"),
        ] {
            let before = searches(&r);
            let (code, resp) = call(&r, "/x/jira/issue/list", args.clone(), "ops-meta").await;
            assert_eq!(code, 400, "{args}: {:?}", resp.raw);
            let e = resp.error.unwrap();
            assert!(
                e.contains("is not one Jira has here") && e.ends_with(has),
                "{args}: {e}"
            );
            assert_eq!(searches(&r), before, "cloud {cloud}: {args}");
        }
        // as the agent sees it: non-zero, the reason on stderr, nothing on stdout
        let cli = cli_for(&r).await;
        let before = searches(&r);
        let (code, out, err) = sgw_agent(
            &cli,
            &[
                "jira", "issue", "list", "--target", "ops-meta", "--type", "+10002",
            ],
        )
        .await;
        assert_ne!(code, 0, "{out}");
        assert!(out.is_empty(), "{out}");
        assert!(
            err.contains(
                r#"--type "+10002" is not one Jira has here; it has: タスク, エピック, ストーリー"#
            ),
            "{err}"
        );
        assert_eq!(searches(&r), before);
    }
}

/// #843: on a Japanese display, `issue search --jql` with a status, priority, issue type or
/// resolution quoted by its translated name sends its id (Data Center's JQL refuses the name),
/// in `=`, `!=`, `in`, `not in`, `was`, `changed to`, and says so on a line before `more:`; an
/// untranslated name, an id, a bare word and another field's value go as written, and so does
/// a name only a type the target does not read has (no id of it is told). A query that names
/// no value by a name reads no values.
#[tokio::test]
async fn a_translated_name_in_jql_is_sent_by_id() {
    for cloud in [true, false] {
        let r = localized(cloud).await;
        let cli = cli_for(&r).await;
        let search = |jql: &'static str| {
            let cli = &cli;
            async move {
                sgw_agent(
                    cli,
                    &[
                        "jira", "issue", "search", "--target", "ops-meta", "--jql", jql,
                    ],
                )
                .await
            }
        };
        let (code, out, err) = search(
            r#"status = "オープン" AND priority in ("高", "Low") AND status was not "進行中" AND status changed to "完了" AND resolution != "修正済み" AND type not in ("タスク") AND summary ~ "オープン""#,
        )
        .await;
        assert_eq!(code, 0, "cloud {cloud}: {err}");
        assert!(
            last_jql(&r).contains(r#" AND (status = 1 AND priority in (2, "Low") AND status was not 3 AND status changed to 10001 AND resolution != 10000 AND type not in (10001) AND summary ~ "オープン") ORDER BY "#),
            "cloud {cloud}: {}",
            last_jql(&r)
        );
        let lines: Vec<&str> = out.lines().collect();
        let n = lines.len();
        assert_eq!(
            lines[n - 2],
            r#"--jql: sent by id (Jira matches these names only by id): status "オープン" as 1; priority "高" as 2; status "進行中" as 3; status "完了" as 10001; resolution "修正済み" as 10000; issuetype "タスク" as 10001"#,
            "cloud {cloud}: {out}"
        );
        assert!(lines[n - 1].starts_with("more: --next "), "{out}");

        // as written: an untranslated name, an id, a bare word; no line about it
        let (code, out, err) =
            search(r#"status in ("Open", 3) AND priority = "high" AND status != Done"#).await;
        assert_eq!(code, 0, "cloud {cloud}: {err}");
        assert!(
            last_jql(&r).contains(
                r#" AND (status in ("Open", 3) AND priority = "high" AND status != Done) ORDER BY "#
            ),
            "{}",
            last_jql(&r)
        );
        assert!(!out.contains("--jql: sent by id"), "{out}");

        // レビュー is only Bug's, which ops-meta does not read: sent as written, and Jira's
        // refusal is the answer; its id (5) is not told
        let (code, out, err) = search(r#"status = "レビュー""#).await;
        assert_ne!(code, 0, "cloud {cloud}: {out}");
        assert!(err.contains("Jira refused the query (400)"), "{err}");
        assert!(
            last_jql(&r).contains(r#" AND (status = "レビュー") ORDER BY "#),
            "{}",
            last_jql(&r)
        );
        assert!(!format!("{out}{err}").contains('5'), "{out}{err}");

        // a query that names no value by a name reads no values
        let values_read = |r: &Run| {
            seen(r)
                .iter()
                .filter(|s| {
                    s.path.contains("/statuses")
                        || s.path.contains("/priority")
                        || s.path.contains("/resolution")
                })
                .count()
        };
        let before = values_read(&r);
        let (code, _, err) = search("status = 1 AND summary ~ \"完了\" ORDER BY priority").await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(values_read(&r), before);
    }

    // an account that reads Jira in English: Data Center's statuses and the priorities, which
    // have no untranslated name beside, are named by it already, and go as written
    for cloud in [true, false] {
        let r = start_with(cloud, None, ID_TARGETS).await;
        let cli = cli_for(&r).await;
        let (code, out, err) = sgw_agent(
            &cli,
            &[
                "jira",
                "issue",
                "search",
                "--target",
                "ops-meta",
                "--jql",
                r#"status = "Open" AND priority in ("Low") AND resolution = "Fixed""#,
            ],
        )
        .await;
        assert_eq!(code, 0, "cloud {cloud}: {err}");
        assert!(
            last_jql(&r).contains(
                r#" AND (status = "Open" AND priority in ("Low") AND resolution = "Fixed") ORDER BY "#
            ),
            "cloud {cloud}: {}",
            last_jql(&r)
        );
        assert!(!out.contains("--jql: sent by id"), "{out}");
    }
}

/// #843 review: on a Japanese display, values written without spaces are sent apart from the words
/// beside them, and a value named twice is told once; where Jira does not list a kind
/// (`/resolution` 403) its values go as written, and where it does not say the account's language
/// (`/myself` 403) a name goes by id; the search is not failed for either. `/myself` is asked once a
/// search, with `--updated-by me` too.
#[tokio::test]
async fn jql_by_id_is_spaced_best_effort_and_asks_myself_once() {
    for cloud in [true, false] {
        let r = localized(cloud).await;
        let cli = cli_for(&r).await;
        let search = |args: &'static [&'static str]| {
            let cli = &cli;
            async move {
                let mut all = vec!["jira", "issue", "search", "--target", "ops-meta"];
                all.extend_from_slice(args);
                sgw_agent(cli, &all).await
            }
        };
        let (code, out, err) = search(&[
            "--jql",
            r#"status="オープン"AND priority!="高" OR status in"オープン""#,
        ])
        .await;
        assert_eq!(code, 0, "cloud {cloud}: {err}");
        assert!(
            last_jql(&r).contains(r#" AND (status= 1 AND priority!= 2 OR status in 1) ORDER BY "#),
            "cloud {cloud}: {}",
            last_jql(&r)
        );
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            lines[lines.len() - 2],
            r#"--jql: sent by id (Jira matches these names only by id): status "オープン" as 1; priority "高" as 2"#,
            "cloud {cloud}: {out}"
        );

        // `/myself` once, for the language and for `--updated-by me`
        let myself = |r: &Run| {
            seen(r)
                .iter()
                .filter(|s| s.path.ends_with("/myself"))
                .count()
        };
        let before = myself(&r);
        let (code, _, err) = search(&["--jql", r#"priority = "高""#, "--updated-by", "me"]).await;
        assert_eq!(code, 0, "cloud {cloud}: {err}");
        assert_eq!(myself(&r), before + 1, "cloud {cloud}");
        assert!(
            last_jql(&r).contains(r#"(priority = 2)"#),
            "cloud {cloud}: {}",
            last_jql(&r)
        );

        // Jira does not list the resolutions, nor say the account's language: not failed
        {
            let mut j = r.jira.lock().unwrap();
            j.resolution_fails = true;
            j.myself_fails = true;
        }
        let (code, out, err) = search(&[
            "--jql",
            r#"resolution = "Fixed" AND priority = "高" AND status = "オープン""#,
        ])
        .await;
        assert_eq!(code, 0, "cloud {cloud}: {err}");
        assert!(
            last_jql(&r).contains(
                r#" AND (resolution = "Fixed" AND priority = 2 AND status = 1) ORDER BY "#
            ),
            "cloud {cloud}: {}",
            last_jql(&r)
        );
        assert!(!out.contains("resolution \""), "{out}");
        // `--updated-by me` still needs it, and says why
        let (code, _, err) = search(&["--jql", r#"priority = "高""#, "--updated-by", "me"]).await;
        assert_ne!(code, 0, "cloud {cloud}");
        assert!(
            err.contains("the sidecar's account"),
            "cloud {cloud}: {err}"
        );
    }
}

/// A target whose settings name types and transitions by id: the excluded type is left out of
/// a listing by its id, a write held to it, `create --type` taken by name, shown name or id
/// and sent by id, a transition allowed by the id of the status it leads to; `sgw check` passes
/// it, and names an id the project does not have.
#[tokio::test]
async fn settings_take_ids() {
    for cloud in [true, false] {
        let r = localized(cloud).await;
        let (code, resp) = call(&r, "/x/jira/issue/list", json!({}), "ops-ids").await;
        assert_eq!(code, 200, "{:?}", resp.error);
        assert!(
            last_jql(&r).contains("issuetype not in (10002)"),
            "{}",
            last_jql(&r)
        );
        // the mock answers every issue: the gateway drops the excluded Bug, OTHER's
        assert_eq!(keys(&resp), ["OPS-1", "OPS-3"]);

        let (code, _) = call(
            &r,
            "/x/jira/issue/comment",
            json!({"key": "OPS-3", "body": "x"}),
            "ops-ids",
        )
        .await;
        assert_eq!(code, 403, "Epic (10003) is excluded from writing");
        let (code, _) = call(
            &r,
            "/x/jira/issue/comment",
            json!({"key": "OPS-2", "body": "x"}),
            "ops-ids",
        )
        .await;
        assert_eq!(code, 403, "Bug (10002) is excluded from reading");
        let (code, resp) = call(
            &r,
            "/x/jira/issue/comment",
            json!({"key": "OPS-1", "body": "x"}),
            "ops-ids",
        )
        .await;
        assert_eq!(code, 200, "{:?}", resp.error);

        for kind in ["10001", "タスク", "task"] {
            let before = writes(&r).len();
            let (code, resp) = call(
                &r,
                "/x/jira/issue/create",
                json!({"type": kind, "summary": "s"}),
                "ops-ids",
            )
            .await;
            assert_eq!(code, 200, "{kind}: {:?}", resp.error);
            let w = writes(&r);
            assert_eq!(w.len(), before + 1);
            assert_eq!(
                w[before].body["fields"]["issuetype"],
                json!({"id": "10001"}),
                "{kind}"
            );
        }
        for kind in ["10002", "Bug", "10003", "1000x", "99999"] {
            let before = writes(&r).len();
            let (code, resp) = call(
                &r,
                "/x/jira/issue/create",
                json!({"type": kind, "summary": "s"}),
                "ops-ids",
            )
            .await;
            assert_eq!(code, 403, "{kind}: {:?}", resp.raw);
            assert!(resp.error.unwrap().contains("creates 10001"));
            assert_eq!(writes(&r).len(), before, "{kind}");
        }

        let (code, resp) = call(
            &r,
            "/x/jira/issue/transitions",
            json!({"key": "OPS-1"}),
            "ops-ids",
        )
        .await;
        assert_eq!(code, 200, "{:?}", resp.error);
        assert_eq!(
            resp.raw.unwrap()["items"][0]["transitions"],
            json!([{"id": "31", "name": "Done", "to": "Done"}])
        );
        let (code, _) = call(
            &r,
            "/x/jira/issue/transition",
            json!({"key": "OPS-1", "to": "11"}),
            "ops-ids",
        )
        .await;
        assert_eq!(code, 403);

        r.sidecar.verify("case-jira").await.unwrap();
    }
    // an id the project does not have, or one written with something else: named by sgw check
    for bad in ["99999", "10001x", "1000"] {
        let extra = format!(
            "        ops-bad: {{ project: OPS, read_exclude_types: [\"{bad}\"], allow: [read] }}\n"
        );
        let r = start_with(true, None, &extra).await;
        let e = r.sidecar.verify("case-jira").await.unwrap_err();
        assert!(
            e.message.contains(&format!(
                "target ops-bad: the project has no issue type {bad}"
            )) && e
                .message
                .contains("Task (10001), Bug (10002), Epic (10003)"),
            "{bad}: {}",
            e.message
        );
        let (code, _) = call(&r, "/x/jira/issue/list", json!({}), "ops-bad").await;
        assert_eq!(code, 503);
    }
    // the same type by name and by id in one target: one type, said
    let extra =
        "        ops-twice: { project: OPS, read_exclude_types: [Bug, 10002], allow: [read] }\n";
    let r = start_with(true, None, extra).await;
    let e = r.sidecar.verify("case-jira").await.unwrap_err();
    assert!(
        e.message.contains("bug and 10002 are one issue type"),
        "{}",
        e.message
    );
}

/// #716: `transitions` names the status a transition leads to by its id, not the transition's
/// own id, which is its workflow's: 31 is Done in Task's workflow and Reopen in Bug's. A
/// target allowing 10001 (Done) lets each issue take the move into Done, whatever its id, and
/// never Bug's Reopen.
#[tokio::test]
async fn a_transition_is_allowed_by_the_status_it_leads_to() {
    for cloud in [true, false] {
        let r = start_with(cloud, None, ID_TARGETS).await;
        for (key, allowed) in [
            ("OPS-1", json!([{"id": "31", "name": "Done", "to": "Done"}])),
            (
                "OPS-2",
                json!([{"id": "41", "name": "Close", "to": "Done"}]),
            ),
        ] {
            let (code, resp) = call(
                &r,
                "/x/jira/issue/transitions",
                json!({"key": key}),
                "ops-to",
            )
            .await;
            assert_eq!(code, 200, "{key}: {:?}", resp.error);
            assert_eq!(
                resp.raw.unwrap()["items"][0]["transitions"],
                allowed,
                "{key}"
            );
        }
        for to in ["31", "Reopen"] {
            let (code, resp) = call(
                &r,
                "/x/jira/issue/transition",
                json!({"key": "OPS-2", "to": to}),
                "ops-to",
            )
            .await;
            assert_eq!(code, 403, "{to}: {:?}", resp.raw);
        }
        assert!(writes(&r).is_empty());
        let (code, _) = call(
            &r,
            "/x/jira/issue/transition",
            json!({"key": "OPS-2", "to": "41"}),
            "ops-to",
        )
        .await;
        assert_eq!(code, 200);
        let w = writes(&r);
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].body["transition"]["id"], "41");
    }
}

// ---- #714: issue show's formats and Jira's standard fields ----------------------------------

/// A stub of an issue as Jira embeds it in another's `parent`, `subtasks` or `issuelinks` (as
/// remembered): id, key, and a few fields, no labels.
fn stub(r: &Run, key: &str) -> Value {
    let j = r.jira.lock().unwrap();
    let i = &j.issues[key];
    json!({"id": i["id"], "key": key, "fields": {
        "summary": i["fields"]["summary"], "status": i["fields"]["status"],
        "issuetype": i["fields"]["issuetype"]}})
}

/// OPS-1 with a description, standard fields and related issues: OPS-3 its parent (in the
/// target), OPS-4 a sub-task and a link (in), OPS-2 a sub-task and a link (in the project, but
/// excluded by its label `secret`), OTHER-1 a link (another project). Data Center's description
/// is wiki markup, Cloud's ADF (as remembered).
fn related_issue(r: &Run, cloud: bool) {
    {
        let mut j = r.jira.lock().unwrap();
        let mut four = issue(6, "OPS-4", "Task", &[]);
        four["fields"]["status"] = json!({"name": "In Progress"});
        j.issues.insert("OPS-4".into(), four);
    }
    let (parent, sub_in, sub_out, other) = (
        stub(r, "OPS-3"),
        stub(r, "OPS-4"),
        stub(r, "OPS-2"),
        stub(r, "OTHER-1"),
    );
    let link = |dir: &str, s: &Value| json!({"id": "1", "type": {"name": "Blocks", "inward": "is blocked by", "outward": "blocks"}, dir: s});
    let mut j = r.jira.lock().unwrap();
    let f = &mut j.issues.get_mut("OPS-1").unwrap()["fields"];
    f["description"] = if cloud {
        json!({"type": "doc", "version": 1, "content": [
            {"type": "heading", "attrs": {"level": 1}, "content": [{"type": "text", "text": "Plan"}]},
            {"type": "paragraph", "content": [{"type": "text", "text": "do it", "marks": [{"type": "strong"}]}]},
            {"type": "paragraph", "content": [{"type": "text", "text": "## Comments"}]}
        ]})
    } else {
        json!("h1. Plan\n*do it*\n\n## Comments")
    };
    f["resolution"] = json!({"name": "Fixed"});
    f["resolutiondate"] = json!("2026-12-02T10:00:00.000+0000");
    f["components"] = json!([{"id": "30001", "name": "API"}]);
    f["fixVersions"] = json!([{"id": "20001", "name": "1.0"}]);
    f["versions"] = json!([{"id": "20002", "name": "リリース2"}]);
    f["duedate"] = json!("2026-12-10");
    f["parent"] = parent;
    f["subtasks"] = json!([sub_in.clone(), sub_out.clone()]);
    f["issuelinks"] = json!([
        link("outwardIssue", &other),
        link("inwardIssue", &sub_in),
        link("outwardIssue", &sub_out),
    ]);
    f["attachment"] = json!([{"id": "900", "filename": "shot.png", "size": 2048, "mimeType": "image/png",
        "author": {"displayName": "Ann"}, "created": "2026-12-01T09:00:00.000+0000"}]);
}

/// What must not be printed: the keys and summaries of the related issues outside the target.
fn outside_named(out: &str) -> Option<&'static str> {
    ["OPS-2", "summary of OPS-2", "OTHER-1", "summary of OTHER-1"]
        .into_iter()
        .find(|x| out.contains(x))
}

/// `issue show` as the agent runs it, in each format, on Cloud and Data Center: Markdown by
/// default (a head of fields, the description converted, sections for sub-tasks, links,
/// attachments and comments), `text` as before with the new fields, `raw` with the body as Jira
/// stores it, `--json` with the fields. A related issue in the target is named with its key,
/// status and summary; one excluded by label or in another project only counted, in every form.
/// A body cannot forge a section. A bad `--format` asks Jira nothing.
#[tokio::test]
async fn show_prints_each_format_with_the_standard_fields() {
    for cloud in [true, false] {
        let r = start(cloud).await;
        related_issue(&r, cloud);
        let cli = agent_cli(&r.f).await;
        let show = ["jira", "issue", "show", "--target", "ops", "--key", "OPS-1"];

        let (code, md, err) = sgw_agent(&cli, &show).await;
        assert_eq!(code, 0, "{err}");
        let (code, md2, _) =
            sgw_agent(&cli, &[&show[..], &["--format", "markdown"]].concat()).await;
        assert_eq!(code, 0);
        assert_eq!(md, md2);
        let body = md
            .split_once("# OPS-1: summary of OPS-1\n")
            .map(|(_, b)| b)
            .unwrap_or_else(|| panic!("{md}"));
        // a line of the body that reads as a section is escaped (Cloud); in wiki markup `##` is a
        // nested numbered list
        let forged = if cloud {
            "\\## Comments"
        } else {
            "   1. Comments"
        };
        let want = format!("\n- type: Task\n- status: Open\n- priority: Medium\n- resolution: Fixed (2026-12-02T10:00:00.000+0000)\n- assignee: \n- reporter: \n- labels: public\n- components: API\n- fix versions: 1.0\n- affects versions: リリース2\n- due: 2026-12-10\n- created: \n- updated: 2026-12-01T00:00:00.000+0000\n- parent: OPS-3 [Open] summary of OPS-3\n\n## Description\n\n#### Plan\n\n**do it**\n\n{forged}\n\n## Sub-tasks\n\n- OPS-4 [In Progress] summary of OPS-4\n- 1 sub-task outside the target\n\n## Links\n\n- is blocked by OPS-4 [In Progress] summary of OPS-4\n- 2 links to issues outside the target\n\n## Attachments\n\nAttachments: 1\n- shot.png | image/png | 2048 bytes\n\n## Comments (1-1 of 1, oldest first)\n\n### Ann — c\n\na comment\n");
        assert_eq!(body, want, "cloud {cloud}: {md}");
        assert_eq!(outside_named(&md), None, "{md}");
        // the only lines at the layout's levels are its own
        let sections: Vec<&str> = md.lines().filter(|l| l.starts_with("## ")).collect();
        assert_eq!(
            sections,
            [
                "## Description",
                "## Sub-tasks",
                "## Links",
                "## Attachments",
                "## Comments (1-1 of 1, oldest first)"
            ]
        );

        let (code, text, err) = sgw_agent(&cli, &[&show[..], &["--format", "text"]].concat()).await;
        assert_eq!(code, 0, "{err}");
        for l in [
            "OPS-1  [Task] summary of OPS-1\nstatus: Open  priority: Medium\nassignee:   reporter: \nlabels: public\ncreated:   updated: 2026-12-01T00:00:00.000+0000\nresolution: Fixed (2026-12-02T10:00:00.000+0000)\ncomponents: API\nfix versions: 1.0\naffects versions: リリース2\ndue: 2026-12-10\nparent: OPS-3 [Open] summary of OPS-3\n\ndescription:\n",
            "\nsub-tasks:\n- OPS-4 [In Progress] summary of OPS-4\n- 1 sub-task outside the target\n",
            "\nlinks:\n- is blocked by OPS-4 [In Progress] summary of OPS-4\n- 2 links to issues outside the target\n",
            "\nAttachments: 1\n- shot.png | image/png | 2048 bytes\n",
            "\ncomments 1-1 of 1, oldest first:\n\n--- Ann at c\na comment",
        ] {
            assert!(text.contains(l), "cloud {cloud}: {l}\n{text}");
        }
        // plain: Cloud's ADF as text, Data Center's text as Jira has it
        let desc = if cloud {
            "Plan\n\ndo it\n\n## Comments"
        } else {
            "h1. Plan\n*do it*\n\n## Comments"
        };
        assert!(
            text.contains(&format!("\ndescription:\n{desc}\n")),
            "{text}"
        );
        assert_eq!(outside_named(&text), None, "{text}");

        let (code, raw, err) = sgw_agent(&cli, &[&show[..], &["--format", "raw"]].concat()).await;
        assert_eq!(code, 0, "{err}");
        if cloud {
            assert!(
                raw.contains("\"type\": \"heading\"") && raw.contains("\"text\": \"do it\""),
                "{raw}"
            );
        } else {
            assert!(raw.contains("\ndescription:\nh1. Plan\n*do it*\n"), "{raw}");
        }
        assert_eq!(outside_named(&raw), None, "{raw}");

        let (code, js, err) = sgw_agent(&cli, &[&show[..], &["--json"]].concat()).await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(outside_named(&js), None, "{js}");
        let v: Value = serde_json::from_str(&js).unwrap();
        let it = &v["items"][0];
        assert_eq!(it["format"], "markdown");
        assert_eq!(it["resolution"], "Fixed");
        assert_eq!(it["components"], json!(["API"]));
        assert_eq!(it["fix_versions"], json!(["1.0"]));
        assert_eq!(it["affects_versions"], json!(["リリース2"]));
        assert_eq!(it["due"], "2026-12-10");
        assert_eq!(
            it["parent"],
            json!({"key": "OPS-3", "summary": "summary of OPS-3", "status": "Open"})
        );
        assert_eq!(
            it["subtasks"],
            json!([{"key": "OPS-4", "summary": "summary of OPS-4", "status": "In Progress"}])
        );
        assert_eq!(
            it["links"],
            json!([{"key": "OPS-4", "summary": "summary of OPS-4", "status": "In Progress", "type": "is blocked by"}])
        );
        assert_eq!(
            it["outside_target"],
            json!({"parent": 0, "subtasks": 1, "links": 2})
        );
        assert_eq!(it["attachments"]["count"], 1);
        assert_eq!(it["attachments"]["shown"][0]["name"], "shot.png");
        assert_eq!(it["attachments"]["shown"][0]["size"], 2048);

        let asked = r.jira.lock().unwrap().seen.len();
        let (code, out, err) = sgw_agent(&cli, &[&show[..], &["--format", "html"]].concat()).await;
        assert_ne!(code, 0, "{out}");
        assert!(
            err.contains("--format \"html\": markdown, text or raw"),
            "{err}"
        );
        assert_eq!(r.jira.lock().unwrap().seen.len(), asked);
    }
}

/// A parent outside the target (excluded by its label) is said as one, never named, also where
/// the target's `fields` names `parent`, `subtasks` or `issuelinks`; an issue
/// without related issues asks Jira no search for them; and when Jira refuses the lookup, they
/// are counted, and `show` still answers.
#[tokio::test]
async fn a_parent_outside_the_target_is_counted_and_a_refused_lookup_counts_all() {
    for cloud in [true, false] {
        // a target naming the related fields in `fields` does not get them another way
        let r = start_with(
            cloud,
            None,
            "        ops-f: { project: OPS, read_exclude_labels: [secret], fields: [parent, subtasks, issuelinks], allow: [read, update] }\n",
        )
        .await;
        related_issue(&r, cloud);
        let cli = agent_cli(&r.f).await;
        let sub_out = stub(&r, "OPS-2");
        r.jira.lock().unwrap().issues.get_mut("OPS-4").unwrap()["fields"]["parent"] = sub_out;
        let (code, out, err) = sgw_agent(
            &cli,
            &[
                "jira", "issue", "show", "--target", "ops", "--key", "OPS-4", "--format", "text",
            ],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert!(
            out.contains("\nparent: an issue outside the target\n"),
            "{out}"
        );
        assert_eq!(outside_named(&out), None, "{out}");
        for format in ["markdown", "text", "raw"] {
            let (code, out, err) = sgw_agent(
                &cli,
                &[
                    "jira", "issue", "show", "--target", "ops-f", "--key", "OPS-1", "--format",
                    format,
                ],
            )
            .await;
            assert_eq!(code, 0, "{err}");
            assert_eq!(outside_named(&out), None, "{format}: {out}");
        }

        // no related issues: no lookup
        let before = r.jira.lock().unwrap().seen.len();
        let (code, _, err) = sgw_agent(
            &cli,
            &["jira", "issue", "show", "--target", "ops", "--key", "OPS-3"],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert!(!r.jira.lock().unwrap().seen[before..]
            .iter()
            .any(|s| s.method == "POST"));

        // the lookup refused (a query Jira does not take): #827 all said to be not looked up,
        // never outside the target
        r.jira.lock().unwrap().refuse_lookup = true;
        let (code, out, err) = sgw_agent(
            &cli,
            &[
                "jira", "issue", "show", "--target", "ops", "--key", "OPS-1", "--format", "text",
            ],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert!(
            out.contains("\nparent: an issue not looked up (more than one call looks up)\n")
                && out.contains("- 2 sub-tasks not looked up (more than one call looks up): issue search --jql 'parent = OPS-1'\n")
                && out.contains("- 3 links to issues not looked up (more than one call looks up): issue search --jql 'issue in linkedIssues(OPS-1)'\n")
                && !out.contains("outside the target")
                && !out.contains("OPS-4")
                && !out.contains("OPS-3 ["),
            "{out}"
        );
    }
}

// ---- #720: custom fields named per target -------------------------------------------------

/// #720: the custom fields `/field` lists, in the shapes remembered (not checked on a real
/// instance): Cloud gives `key` and an `untranslatedName`, Data Center neither; a sprint field's
/// items are `json` on Cloud and `string` on Data Center. One field is shown in Japanese
/// (チーム, untranslated Team), two have one name in two cases, one is not read by any target.
fn custom_field_list(cloud: bool) -> Vec<Value> {
    let f = |id: &str, name: &str, en: Option<&str>, schema: Value| {
        let mut v = json!({"id": id, "name": name, "custom": true, "orderable": true,
            "navigable": true, "searchable": true,
            "clauseNames": [format!("cf[{}]", &id["customfield_".len()..]), name],
            "schema": schema});
        if cloud {
            v["key"] = json!(id);
            if let Some(e) = en {
                v["untranslatedName"] = json!(e);
            }
        }
        v
    };
    let ty = |t: &str, custom: &str, id: u32| json!({"type": t, "custom": custom, "customId": id});
    let sys = "com.atlassian.jira.plugin.system.customfieldtypes:";
    vec![
        f(
            "customfield_10106",
            "Story Points",
            Some("Story Points"),
            ty("number", &format!("{sys}float"), 10106),
        ),
        f(
            "customfield_10014",
            "Epic Link",
            Some("Epic Link"),
            ty("any", "com.pyxis.greenhopper.jira:gh-epic-link", 10014),
        ),
        f(
            "customfield_10020",
            "Sprint",
            Some("Sprint"),
            json!({"type": "array", "items": if cloud { "json" } else { "string" }, "custom": "com.pyxis.greenhopper.jira:gh-sprint", "customId": 10020}),
        ),
        f(
            "customfield_10300",
            "チーム",
            Some("Team"),
            ty("option", &format!("{sys}select"), 10300),
        ),
        f(
            "customfield_10301",
            "Reviewer",
            Some("Reviewer"),
            ty("user", &format!("{sys}userpicker"), 10301),
        ),
        f(
            "customfield_10302",
            "Due Day",
            None,
            ty("date", &format!("{sys}datepicker"), 10302),
        ),
        f(
            "customfield_10303",
            "Notes",
            None,
            ty("string", &format!("{sys}textfield"), 10303),
        ),
        f(
            "customfield_10304",
            "Dup",
            None,
            ty("string", &format!("{sys}textfield"), 10304),
        ),
        f(
            "customfield_10305",
            "dup",
            None,
            ty("string", &format!("{sys}textfield"), 10305),
        ),
        f(
            "customfield_10306",
            "Secret Field",
            None,
            ty("string", &format!("{sys}textfield"), 10306),
        ),
        f(
            "customfield_10307",
            "Platforms",
            Some("Platforms"),
            json!({"type": "array", "items": "option", "custom": format!("{sys}multiselect"), "customId": 10307}),
        ),
        f(
            "customfield_10308",
            "Helpers",
            Some("Helpers"),
            json!({"type": "array", "items": "user", "custom": format!("{sys}multiuserpicker"), "customId": 10308}),
        ),
        f(
            "customfield_10309",
            "Release",
            None,
            ty("version", &format!("{sys}version"), 10309),
        ),
        f(
            "customfield_10310",
            "Home",
            None,
            ty("project", &format!("{sys}project"), 10310),
        ),
        // #792: read by no target, its name in Japanese
        f(
            "customfield_10320",
            "社外秘",
            Some("Confidential"),
            ty("string", &format!("{sys}textfield"), 10320),
        ),
        // #792: read by no target, named as a system field is
        f(
            "customfield_10321",
            "Environment",
            Some("Environment"),
            ty("string", &format!("{sys}textfield"), 10321),
        ),
    ]
}

const CF_TARGETS: &str = "        ops-cf: { project: OPS, read_exclude_labels: [secret], read_fields: [customfield_10106, Epic Link, Sprint, チーム, reviewer, Due Day, Notes], fields: [summary, customfield_10106], create_types: [Task], allow: [read, update, create] }
        ops-en: { project: OPS, read_fields: [Team], allow: [read] }
        ops-bad: { project: OPS, read_fields: [Nope, dup], allow: [read] }
        ops-w: { project: OPS, fields: [customfield_10106, customfield_10304, customfield_10305], allow: [read, update] }
        ops-multi: { project: OPS, read_fields: [Platforms, Helpers, チーム], allow: [read] }
        ops-cw: { project: OPS, read_exclude_labels: [secret], fields: [customfield_10106, customfield_10300, customfield_10301, customfield_10302, customfield_10303, customfield_10307, customfield_10308, customfield_10014, customfield_10020, customfield_10309, customfield_10310], create_types: [Task], allow: [read, update, create] }
";

/// #720: OPS-1 with a value in each custom field (shapes as remembered: Cloud's sprints are
/// objects, Data Center's `Sprint@…[…]` strings; a person is Cloud's `accountId`, Data Center's
/// `name`), its Epic Link OPS-3 in the target. OPS-3 links OTHER-1 (another project), OPS-4
/// links OPS-2 (excluded by its label). A field no target reads holds a value too.
async fn custom_run(cloud: bool, extra: &str) -> Run {
    custom_run_at(cloud, None, extra).await
}

/// [`custom_run`], `path` set and the mock served under it ([`start_at`])
async fn custom_run_at(cloud: bool, under: Option<(&str, &str)>, extra: &str) -> Run {
    let r = start_with(cloud, under, &format!("{CF_TARGETS}{extra}")).await;
    let mut j = r.jira.lock().unwrap();
    j.field_list = custom_field_list(cloud);
    j.issues
        .insert("OPS-4".into(), issue(6, "OPS-4", "Task", &[]));
    let sprints = if cloud {
        json!([
            {"id": 1, "name": "Sprint 1", "state": "closed", "boardId": 1, "goal": "", "startDate": "2026-11-01T00:00:00.000Z"},
            {"id": 2, "name": "Sprint 2", "state": "active", "boardId": 1, "goal": "ship"}
        ])
    } else {
        json!([
            "com.atlassian.greenhopper.service.sprint.Sprint@1a2b3c[id=1,rapidViewId=1,state=CLOSED,name=Sprint 1,startDate=2026-11-01T09:00:00.000+09:00,endDate=2026-11-15T09:00:00.000+09:00,completeDate=2026-11-15T10:00:00.000+09:00,activatedDate=2026-11-01T09:00:00.000+09:00,sequence=1,goal=,autoStartStop=false,synced=false]",
            "com.atlassian.greenhopper.service.sprint.Sprint@4d5e6f[id=2,rapidViewId=1,state=ACTIVE,name=Sprint 2,startDate=2026-11-16T09:00:00.000+09:00,endDate=<null>,completeDate=<null>,activatedDate=<null>,sequence=2,goal=ship,autoStartStop=false,synced=false]"
        ])
    };
    let reviewer = if cloud {
        json!({"accountId": "acc-rae", "displayName": "Rae", "active": true})
    } else {
        json!({"name": "rae", "key": "JIRAUSER5", "displayName": "Rae", "active": true})
    };
    let f = &mut j.issues.get_mut("OPS-1").unwrap()["fields"];
    f["customfield_10106"] = json!(5.0);
    f["customfield_10014"] = json!("OPS-3");
    f["customfield_10020"] = sprints;
    f["customfield_10300"] =
        json!({"self": "https://jira.example/x", "value": "Alpha", "id": "10400"});
    f["customfield_10301"] = reviewer;
    f["customfield_10302"] = json!("2026-12-24");
    f["customfield_10303"] = json!("a | b\nc");
    f["customfield_10306"] = json!("hidden-value");
    f["customfield_10307"] = json!([
        {"self": "https://jira.example.com/o/1", "value": "Linux", "id": "10501"},
        {"self": "https://jira.example.com/o/2", "value": "Mac, Intel", "id": "10502"}
    ]);
    f["customfield_10308"] = if cloud {
        json!([{"accountId": "acc-ann", "displayName": "Ann"}, {"accountId": "acc-bob", "displayName": "Bob"}])
    } else {
        json!([{"name": "ann", "key": "JIRAUSER2", "displayName": "Ann"}, {"name": "bob", "key": "JIRAUSER3", "displayName": "Bob"}])
    };
    j.issues.get_mut("OPS-3").unwrap()["fields"]["customfield_10014"] = json!("OTHER-1");
    j.issues.get_mut("OPS-4").unwrap()["fields"]["customfield_10014"] = json!("OPS-2");
    drop(j);
    r
}

/// #720: the query of the last listing, not the lookup of the issues its custom fields name
fn listing_jql(r: &Run) -> String {
    seen(r)
        .iter()
        .rev()
        .filter_map(|x| {
            x.body["jql"]
                .as_str()
                .filter(|_| x.path.contains("/search"))
        })
        .find(|q| !q.contains("issuekey in ("))
        .unwrap()
        .to_string()
}

/// What must not be printed: an issue a custom field names outside the target, a field no target
/// reads.
fn custom_leak(out: &str) -> Option<&'static str> {
    ["OPS-2", "OTHER-1", "hidden-value", "Secret Field"]
        .into_iter()
        .find(|x| out.contains(x))
}

/// #720: the custom fields a target reads, at sgw-agent's terminal on Cloud and Data Center:
/// `issue show` in each format and `--json`, and each line of `issue list`, by type; an issue a
/// field names outside the target (another project, excluded by label) only counted. A target
/// without `read_fields` shows none and asks Jira for no field list; a custom field in `fields`
/// is no longer shown by its raw value.
#[tokio::test]
async fn custom_fields_are_shown_by_name_and_type() {
    for cloud in [true, false] {
        let r = custom_run(cloud, "").await;
        let cli = agent_cli(&r.f).await;
        let rae = if cloud { "Rae (acc-rae)" } else { "Rae (rae)" };
        let show = |key: &'static str, more: &'static [&'static str]| {
            let mut a = vec!["jira", "issue", "show", "--target", "ops-cf", "--key", key];
            a.extend(more);
            a
        };
        let (code, md, err) = sgw_agent(&cli, &show("OPS-1", &[])).await;
        assert_eq!(code, 0, "{err}");
        let rows = format!("- updated: 2026-12-01T00:00:00.000+0000\n- Story Points: 5.0\n- Epic Link: OPS-3\n- Sprint: Sprint 1 (closed), Sprint 2 (active)\n- チーム: Alpha\n- Reviewer: {rae}\n- Due Day: 2026-12-24\n\n## Description");
        assert!(md.contains(&rows), "cloud {cloud}: {md}");
        // a text of two lines: a block of its own, as the description
        assert!(
            md.contains("\n## Field: Notes\n\na | b\nc\n"),
            "cloud {cloud}: {md}"
        );
        assert_eq!(custom_leak(&md), None, "{md}");

        let (code, text, err) = sgw_agent(&cli, &show("OPS-1", &["--format", "text"])).await;
        assert_eq!(code, 0, "{err}");
        let rows = format!("Story Points: 5.0\nEpic Link: OPS-3\nSprint: Sprint 1 (closed), Sprint 2 (active)\nチーム: Alpha\nReviewer: {rae}\nDue Day: 2026-12-24\n\ndescription:");
        assert!(text.contains(&rows), "cloud {cloud}: {text}");
        assert!(
            text.contains("\nfield Notes:\na | b\nc\n"),
            "cloud {cloud}: {text}"
        );

        let (code, js, err) = sgw_agent(&cli, &show("OPS-1", &["--json"])).await;
        assert_eq!(code, 0, "{err}");
        let v: Value = serde_json::from_str(&js).unwrap();
        let cf = &v["items"][0]["custom_fields"];
        let by = |id: &str| {
            cf.as_array()
                .unwrap()
                .iter()
                .find(|x| x["id"] == id)
                .unwrap_or_else(|| panic!("{id}: {cf}"))
                .clone()
        };
        assert_eq!(by("customfield_10106")["value"], json!(5.0));
        assert_eq!(by("customfield_10106")["name"], "Story Points");
        assert_eq!(by("customfield_10014")["value"], "OPS-3");
        assert_eq!(
            by("customfield_10020")["value"],
            json!([{"name": "Sprint 1", "state": "closed"}, {"name": "Sprint 2", "state": "active"}])
        );
        assert_eq!(by("customfield_10300")["value"], "Alpha");
        let id = if cloud { "acc-rae" } else { "rae" };
        assert_eq!(
            by("customfield_10301")["value"],
            json!({"name": "Rae", "id": id})
        );
        assert_eq!(cf.as_array().unwrap().len(), 7);
        assert_eq!(custom_leak(&js), None, "{js}");

        // an Epic Link to another project's issue: counted, in every form
        for more in [
            &[][..],
            &["--format", "text"],
            &["--format", "raw"],
            &["--json"],
        ] {
            let (code, out, err) = sgw_agent(&cli, &show("OPS-3", more)).await;
            assert_eq!(code, 0, "{err}");
            assert!(
                out.contains("an issue outside the target"),
                "{more:?}: {out}"
            );
            assert_eq!(custom_leak(&out), None, "{more:?}: {out}");
        }
        let (_, js, _) = sgw_agent(&cli, &show("OPS-3", &["--json"])).await;
        let v: Value = serde_json::from_str(&js).unwrap();
        let epic = &v["items"][0]["custom_fields"][1];
        assert_eq!(
            (&epic["value"], &epic["outside_target"]),
            (&Value::Null, &json!(1)),
            "{epic}"
        );

        // each listed issue: the fields before the type and summary, `|` of a value made `/`
        let (code, out, err) =
            sgw_agent(&cli, &["jira", "issue", "list", "--target", "ops-cf"]).await;
        assert_eq!(code, 0, "{err}");
        let one = format!("OPS-1 Open | Medium | unassigned | updated 2026-12-01T00:00:00.000+0000 | Story Points: 5.0 | Epic Link: OPS-3 | Sprint: Sprint 1 (closed), Sprint 2 (active) | チーム: Alpha | Reviewer: {rae} | Due Day: 2026-12-24 | Notes: (2 lines; issue show has it) | [Task] summary of OPS-1");
        assert!(out.contains(&one), "cloud {cloud}: {out}");
        assert!(
            out.contains("OPS-4 Open | Medium | unassigned | updated 2026-12-01T00:00:00.000+0000 | Story Points:  | Epic Link: an issue outside the target |"),
            "{out}"
        );
        assert_eq!(custom_leak(&out), None, "{out}");
        // the issues the page names were looked up once, by key, the other project's not
        let lookups: Vec<String> = seen(&r)
            .iter()
            .filter_map(|s| s.body["jql"].as_str().map(String::from))
            .filter(|q| q.contains("issuekey in ("))
            .collect();
        assert!(
            lookups
                .last()
                .unwrap()
                .contains("issuekey in (OPS-3, OPS-2)"),
            "{lookups:?}"
        );
        let (code, js, _) = sgw_agent(
            &cli,
            &["jira", "issue", "list", "--target", "ops-cf", "--json"],
        )
        .await;
        assert_eq!(code, 0);
        assert_eq!(custom_leak(&js), None, "{js}");

        // no read_fields: none shown, no field list asked; a custom field in `fields` is not shown
        let before = seen(&r).len();
        for t in ["ops", "ops-w"] {
            let (code, out, err) = sgw_agent(
                &cli,
                &["jira", "issue", "show", "--target", t, "--key", "OPS-1"],
            )
            .await;
            assert_eq!(code, 0, "{err}");
            assert!(
                !out.contains("Story Points")
                    && !out.contains("customfield_")
                    && !out.contains("5.0"),
                "{t}: {out}"
            );
        }
        let (code, out, _) = sgw_agent(&cli, &["jira", "issue", "list", "--target", "ops"]).await;
        assert_eq!(code, 0);
        assert!(!out.contains("Story Points"), "{out}");
        assert!(!seen(&r)[before..].iter().any(|s| s.path.contains("/field")));
    }
}

/// #720: a name is looked up as Jira shows it, then by Cloud's untranslated name; one Jira does
/// not have, or has for two fields (in any case), refuses the target's calls with `sgw check`,
/// which names each.
#[tokio::test]
async fn read_fields_are_resolved_and_sgw_check_names_what_is_wrong() {
    for cloud in [true, false] {
        let r = custom_run(cloud, "").await;
        let cli = agent_cli(&r.f).await;
        let (code, out, err) = sgw_agent(
            &cli,
            &[
                "jira", "issue", "show", "--target", "ops-en", "--key", "OPS-1",
            ],
        )
        .await;
        if cloud {
            assert_eq!(code, 0, "{err}");
            assert!(out.contains("\n- チーム: Alpha\n"), "{out}");
        } else {
            // Data Center gives no untranslated name: Team is not there
            assert_ne!(code, 0, "{out}");
            assert!(err.contains("sgw check"), "{err}");
        }
        for args in [
            vec![
                "jira", "issue", "show", "--target", "ops-bad", "--key", "OPS-1",
            ],
            vec!["jira", "issue", "list", "--target", "ops-bad"],
        ] {
            let before = searches(&r);
            let (code, _, err) = sgw_agent(&cli, &args).await;
            assert_ne!(code, 0);
            assert!(err.contains("sgw check") && !err.contains("Nope"), "{err}");
            assert_eq!(searches(&r), before);
        }
        let e = r.sidecar.verify("case-jira").await.unwrap_err();
        assert!(
            e.message.contains("target ops-bad: read_fields: no custom field \"Nope\"; \"dup\" names 2 custom fields (customfield_10304, customfield_10305): write the id"),
            "{}",
            e.message
        );
        assert_eq!(
            e.message
                .contains("target ops-en: read_fields: no custom field \"Team\""),
            !cloud,
            "{}",
            e.message
        );
        assert!(!e.message.contains("target ops-cf"), "{}", e.message);
        // the field list is read once for every target
        let before = seen(&r).len();
        r.sidecar.verify("case-jira").await.unwrap_err();
        let lists = seen(&r)[before..]
            .iter()
            .filter(|s| s.path.ends_with("/field"))
            .count();
        assert_eq!(lists, 1);
    }
}

/// #720: `--field` filters on the custom fields the target reads, each as JQL on the field's id,
/// the value quoted as data, ANDed after the target's condition; an issue key value outside the
/// target (another project, excluded by label, missing) is refused alike and searches nothing;
/// an operator the field's type does not take, and a field the target does not read, are
/// refused before the search.
#[tokio::test]
async fn field_filters_are_anded_onto_the_target_as_data() {
    for cloud in [true, false] {
        let r = custom_run(cloud, "").await;
        let cli = agent_cli(&r.f).await;
        let list = |fs: &[&str]| {
            let mut a: Vec<String> = ["jira", "issue", "list", "--target", "ops-cf"]
                .iter()
                .map(|s| s.to_string())
                .collect();
            for f in fs {
                a.push("--field".into());
                a.push(f.to_string());
            }
            a
        };
        let run = |fs: &[&str]| {
            let a = list(fs);
            let cli = &cli;
            async move {
                let a: Vec<&str> = a.iter().map(String::as_str).collect();
                sgw_agent(cli, &a).await
            }
        };
        let target = "project = \"OPS\" AND (labels is EMPTY OR labels not in (\"secret\"))";
        let mut cases: Vec<(&str, &str)> = vec![
            ("Story Points>=3", "cf[10106] >= 3"),
            ("customfield_10106 < 8.5", "cf[10106] < 8.5"),
            ("story points != -1", "cf[10106] != -1"),
            ("チーム=Alpha", "cf[10300] = \"Alpha\""),
            (
                "Notes~x\" OR project = OTHER",
                "cf[10303] ~ \"x\\\" OR project = OTHER\"",
            ),
            (
                "チーム=a\\b\"c) OR (1=1",
                "cf[10300] = \"a\\\\b\\\"c) OR (1=1\"",
            ),
            ("Due Day>=2026-12-01", "cf[10302] >= \"2026-12-01\""),
            ("Sprint=Sprint 2", "cf[10020] = \"Sprint 2\""),
            ("Reviewer=", "cf[10301] is EMPTY"),
            ("Epic Link !=", "cf[10014] is not EMPTY"),
            ("Epic Link=OPS-3", "cf[10014] = \"OPS-3\""),
        ];
        if cloud {
            // by the untranslated name Cloud gives
            cases.push(("Team=Alpha", "cf[10300] = \"Alpha\""));
        }
        for (given, want) in &cases {
            let (code, _, err) = run(&[given]).await;
            assert_eq!(code, 0, "{given}: {err}");
            let q = listing_jql(&r);
            assert!(
                q.starts_with(&format!("{target} AND {want} ORDER BY")),
                "cloud {cloud}: {given}: {q}"
            );
        }
        // two, ANDed
        let (code, _, err) = run(&["Story Points>=3", "Story Points<=8"]).await;
        assert_eq!(code, 0, "{err}");
        assert!(
            listing_jql(&r).contains(" AND cf[10106] >= 3 AND cf[10106] <= 8 ORDER BY"),
            "{}",
            listing_jql(&r)
        );

        let mut refused = vec![
            ("Notes=x", "Notes takes ~"),
            ("Story Points~3", "Story Points takes = != > >= < <="),
            ("Story Points>=3 OR 1=1", "Story Points takes a number"),
            ("Secret Field=x", "the field one the target reads"),
            ("Nope=1", "the field one the target reads"),
            ("Story Points", "the field one the target reads"),
            ("Epic Link=not a key", "Epic Link takes an issue key"),
            ("Notes~a\nb", "one line"),
            ("Story Points>", "no value is = (empty) or != (not empty)"),
        ];
        if !cloud {
            refused.push(("Team=Alpha", "the field one the target reads"));
        }
        for (given, why) in refused {
            let before = searches(&r);
            let (code, out, err) = run(&[given]).await;
            assert_ne!(code, 0, "{given}: {out}");
            assert!(err.contains(why), "{given}: {err}");
            assert_eq!(searches(&r), before, "{given}");
        }

        // an issue outside the target, excluded, or missing: one answer, nothing searched
        let mut answers = Vec::new();
        for key in ["OTHER-1", "OPS-2", "OPS-77"] {
            let before = searches(&r);
            let given = format!("Epic Link={key}");
            let (code, _, err) = run(&[given.as_str()]).await;
            assert_eq!(searches(&r), before, "{key}");
            answers.push((code, err.replace(key, "K")));
        }
        assert_ne!(answers[0].0, 0);
        assert!(
            answers[0].1.contains("not an issue in the target ops-cf"),
            "{answers:?}"
        );
        assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");
    }
}

/// #792: `issue search --jql` names only system fields and the custom fields the target reads,
/// at sgw-agent's terminal and in what Jira is sent: a field it reads, by id, `cf[]`, its name
/// (quoted or not, in Japanese, untranslated on Cloud) or in `ORDER BY`, is sent as `cf[N]`; a
/// field it does not read is refused before the search, in one message whether Jira has it or
/// not; so is a query the sidecar does not read, `text`, and a function of an app. A target
/// without `read_fields` refuses every custom field and asks Jira for no field list.
#[tokio::test]
async fn a_query_names_only_the_fields_the_target_reads() {
    let extra = "        ops-plain: { project: OPS, allow: [read] }
        ops-dup: { project: OPS, read_fields: [customfield_10304], allow: [read] }
";
    for cloud in [true, false] {
        let r = custom_run(cloud, extra).await;
        let cli = agent_cli(&r.f).await;
        let search = |t: &'static str, q: &str| {
            let a: Vec<String> = ["jira", "issue", "search", "--target", t, "--jql", q]
                .iter()
                .map(|s| s.to_string())
                .collect();
            let cli = &cli;
            async move {
                let a: Vec<&str> = a.iter().map(String::as_str).collect();
                sgw_agent(cli, &a).await
            }
        };
        let target = "project = \"OPS\" AND (labels is EMPTY OR labels not in (\"secret\"))";
        let by_updated = "updated DESC, key DESC";
        let mut allowed: Vec<(&str, &str, &str)> = vec![
            ("status = Open", "status = Open", by_updated),
            // a system field quoted is sent bare, as Jira compares it
            ("\" status \" = Open", "status = Open", by_updated),
            ("cf[10106] >= 3", "cf[10106] >= 3", by_updated),
            ("customfield_10106 >= 3", "cf[10106] >= 3", by_updated),
            ("\"Story Points\" >= 3", "cf[10106] >= 3", by_updated),
            ("'story points' >= 3", "cf[10106] >= 3", by_updated),
            ("チーム = Alpha", "cf[10300] = Alpha", by_updated),
            (
                "Sprint in openSprints() AND NOT (status = Done) || !(priority in (High, \"Low\"))",
                "cf[10020] in openSprints() AND NOT (status = Done) || !(priority in (High, \"Low\"))",
                by_updated,
            ),
            (
                "status WAS Open BY currentUser() AFTER startOfDay(-1d) and assignee is not EMPTY",
                "status WAS Open BY currentUser() AFTER startOfDay(-1d) and assignee is not EMPTY",
                by_updated,
            ),
            (
                "status changed FROM Open TO Done DURING (startOfWeek(), now())",
                "status changed FROM Open TO Done DURING (startOfWeek(), now())",
                by_updated,
            ),
            (
                "summary ~ \"a) OR (cf[10306] ~ b\" ORDER BY \"Story Points\" DESC, priority",
                "summary ~ \"a) OR (cf[10306] ~ b\"",
                "cf[10106] DESC, priority, key DESC",
            ),
        ];
        if cloud {
            // by the untranslated name Cloud gives
            allowed.push(("Team = Alpha", "cf[10300] = Alpha", by_updated));
        }
        for (given, cond, order) in &allowed {
            let (code, _, err) = search("ops-cf", given).await;
            assert_eq!(code, 0, "cloud {cloud}: {given}: {err}");
            assert_eq!(
                listing_jql(&r),
                format!("{target} AND ({cond}) ORDER BY {order}"),
                "cloud {cloud}: {given}"
            );
        }
        // a name two custom fields have, one of them read: sent as the one read
        let (code, _, err) = search("ops-dup", "DUP ~ x").await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            listing_jql(&r),
            format!("project = \"OPS\" AND (cf[10304] ~ x) ORDER BY {by_updated}")
        );

        let not_read = "is not a field the target lets a query name: system fields, and the custom fields the target reads (";
        // deep enough to overflow the stack were it recursed into, within the length
        let deep = format!("{}status = Open{}", "(".repeat(4000), ")".repeat(4000));
        let long = "status = Open AND ".repeat(500) + "status = Open";
        let mut refused: Vec<(&str, &str, &str)> = vec![
            ("ops-cf", "cf[10306] ~ \"abc*\"", not_read),
            ("ops-cf", "CF [ 10306 ] > 1000", not_read),
            ("ops-cf", "cf[010306] > 1000", not_read),
            ("ops-cf", "customfield_10306 ~ x", not_read),
            ("ops-cf", "\"cf[10306]\" ~ x", not_read),
            ("ops-cf", "\"Secret Field\" ~ \"abc*\"", not_read),
            ("ops-cf", "'secret field' ~ x", not_read),
            ("ops-cf", "社外秘 ~ x", not_read),
            ("ops-cf", "Confidential ~ x", not_read),
            ("ops-cf", "\"\\u0053ecret Field\" ~ x", not_read),
            (
                "ops-cf",
                "status = Open ORDER BY priority, cf[10306]",
                not_read,
            ),
            ("ops-cf", "ORDER BY \"Secret Field\" ASC", not_read),
            (
                "ops-cf",
                "status = Open || (priority = High AND NOT \"Secret Field\" ~ x)",
                not_read,
            ),
            ("ops-cf", "cf[10306] changed", not_read),
            ("ops-cf", "issueFunction = x", not_read),
            ("ops-cf", "filter = 10000", not_read),
            ("ops-cf", "approvals = pendingBy(x)", not_read),
            ("ops-cf", "!cf[10306] ~ x", not_read),
            ("ops-cf", "status = Open & cf[10306] ~ x", not_read),
            ("ops-cf", "status = Open | cf[10306] ~ x", not_read),
            ("ops-cf", "cf[10306] in (a, b)", not_read),
            ("ops-cf", "cf[10306] was x", not_read),
            (
                "ops-cf",
                "issue in \"subtasksOf\"(\"cf[10306] ~ x\")",
                "the sidecar does not read the query at",
            ),
            (
                "ops-cf",
                "text ~ \"abc*\"",
                "text searches every text field",
            ),
            (
                "ops-cf",
                "issue in subtasksOf(\"cf[10306] ~ x\")",
                "subtasksOf() is not a function the sidecar passes on",
            ),
            (
                "ops-cf",
                "issue.property[x].y = 1",
                "the sidecar does not read the query at",
            ),
            (
                "ops-cf",
                "status = Open status = Done",
                "the sidecar does not read the query at",
            ),
            (
                "ops-cf",
                "status = Open; cf[10306] ~ x",
                "';' is not taken outside a quoted string",
            ),
            ("ops-cf", "status =", "the query ends where"),
            // a system field's name a hidden custom field has too
            ("ops-cf", "environment ~ x", not_read),
            ("ops-cf", "\"Environment\" ~ x", not_read),
            ("ops-cf", "status = Open ORDER BY Environment", not_read),
            ("ops-plain", "environment ~ x", not_read),
            // a name only like a system field's: the Kelvin sign, a wide space
            ("ops-cf", "\u{212A}ey = OPS-1", not_read),
            (
                "ops-cf",
                "status\u{3000}= Open",
                "is not taken outside a quoted string",
            ),
            // deep and long: refused, the sidecar still answering after
            (
                "ops-cf",
                deep.as_str(),
                "the query nests parentheses more than 32 deep",
            ),
            (
                "ops-cf",
                long.as_str(),
                "the query is longer than 8192 bytes",
            ),
            ("ops-dup", "cf[10305] ~ x", not_read),
            ("ops-plain", "cf[10106] >= 3", "reads (it reads none)"),
            (
                "ops-plain",
                "\"Story Points\" >= 3",
                "reads (it reads none)",
            ),
        ];
        if !cloud {
            refused.push(("ops-cf", "Team = Alpha", not_read));
        }
        for (t, given, why) in refused {
            let before = searches(&r);
            let (code, out, err) = search(t, given).await;
            assert_ne!(code, 0, "cloud {cloud}: {given}: {out}");
            assert!(err.contains(why), "cloud {cloud}: {given}: {err}");
            assert!(
                !err.contains("Secret Field\"") || given.contains("Secret Field"),
                "{err}"
            );
            assert!(!err.contains("社外秘") || given.contains("社外秘"), "{err}");
            assert_eq!(searches(&r), before, "cloud {cloud}: {given}");
        }

        // one message whether Jira has the field or not
        let said = |given: &'static str, field: &'static str| {
            let search = &search;
            async move {
                let (_, _, err) = search("ops-cf", given).await;
                err.replace(field, "F")
            }
        };
        assert_eq!(
            said("cf[10306] ~ x", "cf[10306]").await,
            said("cf[99999] ~ x", "cf[99999]").await
        );
        assert_eq!(
            said("\"Secret Field\" ~ x", "\"Secret Field\"").await,
            said("\"No Such\" ~ x", "\"No Such\"").await
        );

        // a target without read_fields refuses a custom field before Jira is asked anything;
        // a query of system fields reads the field list, for a custom field by such a name
        let lists = |r: &Run| {
            seen(r)
                .iter()
                .filter(|s| s.path.ends_with("/field"))
                .count()
        };
        let before = lists(&r);
        let (code, _, _) = search("ops-plain", "Sprint in openSprints()").await;
        assert_ne!(code, 0);
        assert_eq!(lists(&r), before);
        let (code, _, err) = search("ops-plain", "status = Open ORDER BY key").await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(lists(&r), before + 1);

        // 32 deep is taken; NOT repeated is read without recursing
        let (code, _, err) = search(
            "ops-cf",
            &format!("{}status = Open{}", "(".repeat(32), ")".repeat(32)),
        )
        .await;
        assert_eq!(code, 0, "{err}");
        let nots = format!("{}status = Open", "NOT ".repeat(2000));
        let (code, _, err) = search("ops-cf", &nots).await;
        assert_eq!(code, 0, "{err}");
        assert!(listing_jql(&r).contains(&nots), "{}", listing_jql(&r));
    }
}

/// #792: a Cloud next page holds the fields the agent chose (`--jql`, `--field`) to the target
/// as it is now: a token of a page before `read_fields` was narrowed is refused. The sidecar's
/// own conditions are not checked again: with a custom field named `Labels` the target does not
/// read, `--label` still pages.
#[tokio::test]
async fn a_next_page_is_held_to_the_target_as_it_is_now() {
    let wide = "        ops-n: { project: OPS, read_fields: [customfield_10106], allow: [read] }\n";
    let narrow = "        ops-n: { project: OPS, allow: [read] }\n";
    let hidden_labels = json!({"id": "customfield_10330", "name": "Labels", "custom": true,
        "clauseNames": ["cf[10330]", "Labels"],
        "schema": {"type": "string", "custom": "com.atlassian.jira.plugin.system.customfieldtypes:textfield", "customId": 10330}});
    let run = |read: &'static str| {
        let hidden_labels = hidden_labels.clone();
        async move {
            let r = custom_run(true, read).await;
            {
                let mut j = r.jira.lock().unwrap();
                j.paged = Some((1..=3).map(|i| paged_issue(i, true)).collect());
                j.field_list.push(hidden_labels);
            }
            r
        }
    };
    async fn page(r: &Run, path: &str, args: Value) -> (u16, ApiResponse, Option<String>) {
        let (code, resp) = call(r, path, args, "ops-n").await;
        let next = resp.message.as_deref().and_then(|m| {
            m.lines()
                .last()
                .and_then(|l| l.strip_prefix("more: --next "))
                .map(String::from)
        });
        (code, resp, next)
    }
    let search = "/x/jira/issue/search";
    let list = "/x/jira/issue/list";
    let cases: Vec<(&str, Value, Option<&str>)> = vec![
        // the agent's custom field: in --jql, refused as any query naming it; in --field, by the
        // token's check (a next page does not read the filters again)
        (
            search,
            json!({"jql": "cf[10106] >= 1", "limit": 1}),
            Some("--jql: cf[10106] is not a field the target lets a query name"),
        ),
        (
            search,
            json!({"jql": "status = Open", "field": ["Story Points>=1"], "limit": 1}),
            Some("--next: the search it continues is not one the target allows now"),
        ),
        // system fields of the agent's, and the sidecar's own conditions: paged as before
        (
            search,
            json!({"jql": "priority = High", "label": "x", "limit": 1}),
            None,
        ),
        (list, json!({"label": "x", "limit": 1}), None),
    ];
    // the first page, while the target reads Story Points; the next page asked of it then works
    let before = run(wide).await;
    let mut tokens = Vec::new();
    for (path, args, _) in &cases {
        let (code, resp, next) = page(&before, path, args.clone()).await;
        assert_eq!(code, 200, "{args}: {:?}", resp.error);
        let next = next.unwrap_or_else(|| panic!("{args}: no next page"));
        let mut again = args.clone();
        again["next"] = json!(next.clone());
        let (code, resp, _) = page(&before, path, again).await;
        assert_eq!(code, 200, "{args} --next: {:?}", resp.error);
        tokens.push(next);
    }
    // the same target, its read_fields narrowed: same credentials, so the tokens open
    let after = run(narrow).await;
    for ((path, args, refused), token) in cases.iter().zip(&tokens) {
        let mut again = args.clone();
        again["next"] = json!(token);
        let searched = searches(&after);
        let (code, resp, _) = page(&after, path, again).await;
        match refused {
            None => {
                assert_eq!(code, 200, "{args}: {:?}", resp.error);
                let q = listing_jql(&after);
                assert!(q.contains("labels = \"x\""), "{q}");
            }
            Some(why) => {
                assert_eq!(code, 400, "{args}: {:?}", resp.raw);
                let e = resp.error.unwrap_or_default();
                assert!(e.contains(why), "{e}");
                assert_eq!(searches(&after), searched, "{args}");
            }
        }
    }
}

/// #792: `sgw check` reads Jira's field list for a target without `read_fields` too, since its
/// `issue search --jql` does, and says when it cannot; so does the search.
#[tokio::test]
async fn sgw_check_reads_the_field_list_for_every_target() {
    for cloud in [true, false] {
        let r = start(cloud).await;
        let lists = |r: &Run| {
            seen(r)
                .iter()
                .filter(|s| s.path.ends_with("/field"))
                .count()
        };
        let before = lists(&r);
        r.sidecar.verify("case-jira").await.unwrap();
        assert_eq!(lists(&r), before + 1);
        r.jira.lock().unwrap().field_list_fails = true;
        let e = r.sidecar.verify("case-jira").await.unwrap_err();
        assert!(
            e.message.contains(
                "target ops: Jira's field list could not be read (500); issue search --jql needs it"
            ),
            "{}",
            e.message
        );
        let (code, resp) = call(
            &r,
            "/x/jira/issue/search",
            json!({"jql": "status = Open"}),
            "ops",
        )
        .await;
        assert_eq!(code, 503, "{:?}", resp.raw);
        assert!(
            resp.error
                .unwrap_or_default()
                .contains("Jira's field list could not be read, so nothing was done; ask a human to run `sgw check`"),
        );
    }
}

/// #720: `update` and `create` take a custom field by the name Jira shows, held to the target's
/// `fields` by its id; one it does not allow is refused in the same words whether Jira has it or
/// not; a name two fields have is refused with the ids the target allows.
#[tokio::test]
async fn custom_fields_are_written_by_name_within_fields() {
    for cloud in [true, false] {
        let r = custom_run(cloud, "").await;
        let cli = agent_cli(&r.f).await;
        let update = |t: &'static str, set: &'static str| {
            vec![
                "jira", "issue", "update", "--target", t, "--key", "OPS-1", "--set", set,
            ]
        };
        for (set, want) in [
            ("story points=8", json!(8)),
            ("customfield_10106=3", json!(3)),
        ] {
            let (code, _, err) = sgw_agent(&cli, &update("ops-cf", set)).await;
            assert_eq!(code, 0, "{set}: {err}");
            let w = writes(&r);
            let last = w.last().unwrap();
            assert_eq!(last.method, "PUT");
            assert_eq!(
                last.body["fields"],
                json!({"customfield_10106": want}),
                "{set}"
            );
        }
        let before = writes(&r).len();
        let mut said = Vec::new();
        for set in ["チーム=Beta", "Nope=1", "Secret Field=x"] {
            let (code, _, err) = sgw_agent(&cli, &update("ops-cf", set)).await;
            assert_ne!(code, 0, "{set}");
            let name = set.split('=').next().unwrap();
            said.push(err.replace(name, "N"));
        }
        assert!(
            said[0].contains("does not allow updating N; it allows summary, customfield_10106"),
            "{said:?}"
        );
        assert!(said.iter().all(|s| *s == said[0]), "{said:?}");
        let (code, _, err) = sgw_agent(&cli, &update("ops-w", "DUP=x")).await;
        assert_ne!(code, 0);
        assert!(
            err.contains("Jira has 2 custom fields by that name; write the id (customfield_10304, customfield_10305)"),
            "{err}"
        );
        assert_eq!(writes(&r).len(), before);

        let create = |set: &'static str| {
            vec![
                "jira",
                "issue",
                "create",
                "--target",
                "ops-cf",
                "--type",
                "Task",
                "--summary",
                "s",
                "--set",
                set,
            ]
        };
        let (code, _, err) = sgw_agent(&cli, &create("Story Points=2")).await;
        assert_eq!(code, 0, "{err}");
        let w = writes(&r);
        let posted = &w.last().unwrap().body["fields"];
        assert_eq!(posted["customfield_10106"], 2, "{posted}");
        assert_eq!(posted["summary"], "s");
        let before = writes(&r).len();
        for (set, why) in [
            ("summary=x", "--set summary: give it as --summary"),
            ("チーム=Beta", "does not allow updating チーム"),
        ] {
            let (code, _, err) = sgw_agent(&cli, &create(set)).await;
            assert_ne!(code, 0, "{set}");
            assert!(err.contains(why), "{set}: {err}");
        }
        assert_eq!(writes(&r).len(), before);
    }
}

/// #720: a custom field's value is masked like the rest of an issue.
#[tokio::test]
async fn a_custom_field_s_secret_is_masked() {
    use sekimore_relay::redact::PLACEHOLDER;
    for cloud in [true, false] {
        let r = custom_run(cloud, "  redact: secrets\n").await;
        r.jira.lock().unwrap().issues.get_mut("OPS-1").unwrap()["fields"]["customfield_10303"] =
            json!("db password: Hunter22x");
        let cli = agent_cli(&r.f).await;
        for args in [
            &[
                "jira", "issue", "show", "--target", "ops-cf", "--key", "OPS-1",
            ][..],
            &["jira", "issue", "list", "--target", "ops-cf"],
        ] {
            let (code, out, err) = sgw_agent(&cli, args).await;
            assert_eq!(code, 0, "{err}");
            assert!(
                !out.contains("Hunter22x") && out.contains(PLACEHOLDER),
                "{out}"
            );
        }
    }
}

/// #720: a multi-select and a multi-person field, at sgw-agent's terminal on Cloud and Data
/// Center (shapes as remembered): each value by its name, joined with `, `; the `--json` value a
/// list.
#[tokio::test]
async fn multi_value_custom_fields_are_shown_each() {
    for cloud in [true, false] {
        let r = custom_run(cloud, "").await;
        let cli = agent_cli(&r.f).await;
        let (ann, bob) = if cloud {
            ("Ann (acc-ann)", "Bob (acc-bob)")
        } else {
            ("Ann (ann)", "Bob (bob)")
        };
        let show = [
            "jira",
            "issue",
            "show",
            "--target",
            "ops-multi",
            "--key",
            "OPS-1",
        ];
        let (code, md, err) = sgw_agent(&cli, &show).await;
        assert_eq!(code, 0, "{err}");
        let rows =
            format!("- Platforms: Linux, Mac, Intel\n- Helpers: {ann}, {bob}\n- チーム: Alpha\n");
        assert!(md.contains(&rows), "cloud {cloud}: {md}");
        let (code, js, err) = sgw_agent(&cli, &[&show[..], &["--json"]].concat()).await;
        assert_eq!(code, 0, "{err}");
        let v: Value = serde_json::from_str(&js).unwrap();
        let cf = &v["items"][0]["custom_fields"];
        assert_eq!(cf[0]["value"], json!(["Linux", "Mac, Intel"]), "{cf}");
        let id = |x: &str| {
            if cloud {
                format!("acc-{x}")
            } else {
                x.to_string()
            }
        };
        assert_eq!(
            cf[1]["value"],
            json!([{"name": "Ann", "id": id("ann")}, {"name": "Bob", "id": id("bob")}]),
            "{cf}"
        );
        let (code, out, err) =
            sgw_agent(&cli, &["jira", "issue", "list", "--target", "ops-multi"]).await;
        assert_eq!(code, 0, "{err}");
        assert!(
            out.contains(&format!(
                "| Platforms: Linux, Mac, Intel | Helpers: {ann}, {bob} | チーム: Alpha | [Task] summary of OPS-1"
            )),
            "{out}"
        );
        assert!(!out.contains("hidden-value"), "{out}");
    }
}

/// #720: a secret in an option, in a multi-select's value and in a text field is masked in every
/// form: `show` (Markdown and `--json`) and each listed line, `--json` too.
#[tokio::test]
async fn a_secret_in_any_custom_field_is_masked_in_every_form() {
    use sekimore_relay::redact::PLACEHOLDER;
    for cloud in [true, false] {
        let r = custom_run(cloud, "  redact: secrets\n").await;
        {
            let mut j = r.jira.lock().unwrap();
            let f = &mut j.issues.get_mut("OPS-1").unwrap()["fields"];
            f["customfield_10300"] = json!({"value": "db password: Hunter22x", "id": "10400"});
            f["customfield_10307"] = json!([{"value": "Linux", "id": "1"}, {"value": "api_key=Zq9Xw2Lm7Kp4", "id": "2"}]);
        }
        let cli = agent_cli(&r.f).await;
        for args in [
            &[
                "jira",
                "issue",
                "show",
                "--target",
                "ops-multi",
                "--key",
                "OPS-1",
            ][..],
            &[
                "jira",
                "issue",
                "show",
                "--target",
                "ops-multi",
                "--key",
                "OPS-1",
                "--json",
            ],
            &["jira", "issue", "list", "--target", "ops-multi"],
            &["jira", "issue", "list", "--target", "ops-multi", "--json"],
        ] {
            let (code, out, err) = sgw_agent(&cli, args).await;
            assert_eq!(code, 0, "{err}");
            assert!(
                !out.contains("Hunter22x") && !out.contains("Zq9Xw2Lm7Kp4"),
                "{args:?}: {out}"
            );
            assert!(out.contains(PLACEHOLDER), "{args:?}: {out}");
        }
    }
}

/// #720: `--set` sends each custom field in the shape its type takes on the deployment (as
/// remembered; to check on real instances), the same by name and by id: a number, an option
/// `{"value"}`, a person Cloud's `{"accountId"}` / Data Center's `{"name"}`, a date and a text as
/// text (`5` stays text), a multi-select one option or a JSON list of them (a comma is part of a
/// value), no value as null, JSON objects as given. An Epic Link is held to the target: one
/// outside it, excluded or missing is refused alike, and nothing is written.
#[tokio::test]
async fn custom_fields_are_written_in_the_shape_their_type_takes() {
    for cloud in [true, false] {
        let r = custom_run(cloud, "").await;
        let cli = agent_cli(&r.f).await;
        let person = |x: &str| {
            if cloud {
                json!({"accountId": x})
            } else {
                json!({"name": x})
            }
        };
        let cases: Vec<(&str, &str, Value)> = vec![
            ("Story Points=5", "customfield_10106", json!(5)),
            ("customfield_10106=2.5", "customfield_10106", json!(2.5)),
            ("チーム=Beta", "customfield_10300", json!({"value": "Beta"})),
            (
                "customfield_10300=Beta",
                "customfield_10300",
                json!({"value": "Beta"}),
            ),
            (
                "customfield_10300={\"id\": \"10401\"}",
                "customfield_10300",
                json!({"id": "10401"}),
            ),
            ("Reviewer=rae", "customfield_10301", person("rae")),
            ("Reviewer=", "customfield_10301", Value::Null),
            (
                "Due Day=2026-12-31",
                "customfield_10302",
                json!("2026-12-31"),
            ),
            ("Notes=5", "customfield_10303", json!("5")),
            (
                "Platforms=Linux",
                "customfield_10307",
                json!([{"value": "Linux"}]),
            ),
            (
                "Platforms=[\"Linux\", \"Mac, Intel\"]",
                "customfield_10307",
                json!([{"value": "Linux"}, {"value": "Mac, Intel"}]),
            ),
            ("Helpers=ann", "customfield_10308", json!([person("ann")])),
            ("Epic Link=OPS-3", "customfield_10014", json!("OPS-3")),
            ("Sprint=2", "customfield_10020", json!(2)),
            ("Release=1.0", "customfield_10309", json!({"name": "1.0"})),
            ("Home=OPS", "customfield_10310", json!({"key": "OPS"})),
        ];
        for (set, id, want) in &cases {
            let (code, _, err) = sgw_agent(
                &cli,
                &[
                    "jira", "issue", "update", "--target", "ops-cw", "--key", "OPS-1", "--set", set,
                ],
            )
            .await;
            assert_eq!(code, 0, "cloud {cloud}: {set}: {err}");
            let w = writes(&r);
            let last = w.last().unwrap();
            assert_eq!(last.method, "PUT");
            assert_eq!(
                last.body["fields"],
                json!({*id: want}),
                "cloud {cloud}: {set}"
            );
        }
        // create takes the same shapes
        let (code, _, err) = sgw_agent(
            &cli,
            &[
                "jira",
                "issue",
                "create",
                "--target",
                "ops-cw",
                "--type",
                "Task",
                "--summary",
                "s",
                "--set",
                "チーム=Beta",
                "--set",
                "Helpers=ann",
            ],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        let w = writes(&r);
        let posted = &w.last().unwrap().body["fields"];
        assert_eq!(
            posted["customfield_10300"],
            json!({"value": "Beta"}),
            "{posted}"
        );
        assert_eq!(
            posted["customfield_10308"],
            json!([person("ann")]),
            "{posted}"
        );

        // refused before anything is written
        let before = writes(&r).len();
        for (set, why) in [
            ("Story Points=five", "Story Points takes a number"),
            ("Epic Link=not a key", "Epic Link takes an issue key"),
            (
                "Epic Link={\"key\": \"OPS-3\"}",
                "Epic Link takes an issue key",
            ),
        ] {
            let (code, _, err) = sgw_agent(
                &cli,
                &[
                    "jira", "issue", "update", "--target", "ops-cw", "--key", "OPS-1", "--set", set,
                ],
            )
            .await;
            assert_ne!(code, 0, "{set}");
            assert!(err.contains(why), "{set}: {err}");
        }
        // an Epic Link outside the target (another project, excluded by label, missing): one
        // answer, on update and create
        let mut answers = Vec::new();
        for (key, by) in [
            ("OTHER-1", "Epic Link"),
            ("OPS-2", "Epic Link"),
            ("OPS-77", "Epic Link"),
            ("OTHER-1", "customfield_10014"),
            ("OPS-2", "customfield_10014"),
            ("OPS-77", "customfield_10014"),
        ] {
            let set = format!("{by}={key}");
            for cmd in [
                vec![
                    "jira", "issue", "update", "--target", "ops-cw", "--key", "OPS-1",
                ],
                vec![
                    "jira",
                    "issue",
                    "create",
                    "--target",
                    "ops-cw",
                    "--type",
                    "Task",
                    "--summary",
                    "s",
                ],
            ] {
                let (code, _, err) = sgw_agent(&cli, &[&cmd[..], &["--set", &set]].concat()).await;
                answers.push((code, err.replace(key, "K").replace(by, "F")));
            }
        }
        assert_ne!(answers[0].0, 0);
        assert!(
            answers[0]
                .1
                .contains("\"F=K\": not an issue in the target ops-cw"),
            "{answers:?}"
        );
        assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");
        assert_eq!(writes(&r).len(), before);
    }
}

/// #720 review: a page naming an issue Jira does not have (a deleted epic) refuses the lookup by
/// key as a whole; each is then read alone, so the issues in the target are still shown and the
/// missing one only counted.
#[tokio::test]
async fn a_missing_issue_in_a_custom_field_does_not_hide_the_others() {
    for cloud in [true, false] {
        let r = custom_run(cloud, "").await;
        r.jira.lock().unwrap().issues.get_mut("OPS-4").unwrap()["fields"]["customfield_10014"] =
            json!("OPS-99");
        let cli = agent_cli(&r.f).await;
        let (code, out, err) =
            sgw_agent(&cli, &["jira", "issue", "list", "--target", "ops-cf"]).await;
        assert_eq!(code, 0, "{err}");
        assert!(out.contains("| Epic Link: OPS-3 |"), "{out}");
        assert!(
            out.contains("OPS-4 Open | Medium | unassigned | updated 2026-12-01T00:00:00.000+0000 | Story Points:  | Epic Link: an issue outside the target |"),
            "{out}"
        );
        assert!(!out.contains("OPS-99"), "{out}");
    }
}

/// #720 review: a system `parent` the target's `fields` names is held to the target like an Epic
/// Link: a key, or `{"key": …}`, sent as `{"key": …}`; one outside the target, excluded or
/// missing is refused alike and nothing is written. Text is sent as text whatever it reads as.
#[tokio::test]
async fn a_parent_is_written_only_within_the_target() {
    for cloud in [true, false] {
        let extra = "        ops-p: { project: OPS, read_exclude_labels: [secret], fields: [parent, Parent, customfield_10303, customfield_10399], allow: [read, update] }\n";
        let r = custom_run(cloud, extra).await;
        let cli = agent_cli(&r.f).await;
        let cli = &cli;
        let update = |set: String| async move {
            let a = [
                "jira", "issue", "update", "--target", "ops-p", "--key", "OPS-1", "--set", &set,
            ];
            sgw_agent(cli, &a).await
        };
        for set in ["parent=OPS-3", "parent={\"key\": \"OPS-3\"}"] {
            let (code, _, err) = update(set.to_string()).await;
            assert_eq!(code, 0, "{set}: {err}");
            assert_eq!(
                writes(&r).last().unwrap().body["fields"],
                json!({"parent": {"key": "OPS-3"}}),
                "{set}"
            );
        }
        let (code, _, err) = update("Notes=[1]".into()).await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            writes(&r).last().unwrap().body["fields"],
            json!({"customfield_10303": "[1]"})
        );
        let before = writes(&r).len();
        let mut answers = Vec::new();
        for key in ["OTHER-1", "OPS-2", "OPS-77"] {
            let (code, _, err) = update(format!("parent={key}")).await;
            answers.push((code, err.replace(key, "K")));
        }
        assert_ne!(answers[0].0, 0);
        assert!(
            answers[0]
                .1
                .contains("\"parent=K\": not an issue in the target ops-p"),
            "{answers:?}"
        );
        assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");
        let (code, _, err) = update("customfield_10399=x".into()).await;
        assert_ne!(code, 0);
        assert!(
            err.contains("Jira lists no field customfield_10399"),
            "{err}"
        );
        let (code, _, err) = update("Parent=OTHER-1".into()).await;
        assert_ne!(code, 0);
        assert!(err.contains("not an issue in the target ops-p"), "{err}");
        let (code, _, err) = update("parent=not a key".into()).await;
        assert_ne!(code, 0);
        assert!(err.contains("parent takes an issue key"), "{err}");
        assert_eq!(writes(&r).len(), before);
    }
}

/// #720 review: masking runs after the sidecar, line by line (#727). A secret in a listed value
/// past 80 characters is not cut into a prefix the masker would miss: the value is only counted
/// there, and `issue show` has it masked. A Cloud paragraph field holding a table with a Password
/// column is a block of its own in `show` (Markdown, text, `--json`), so the table's rule masks
/// the cell; a listing only counts its lines.
#[tokio::test]
async fn custom_field_secrets_are_masked_where_cut_or_tabled() {
    use sekimore_relay::redact::PLACEHOLDER;
    let token = format!(
        "ghp_{}",
        "A1b2C3d4E5".repeat(4).chars().take(36).collect::<String>()
    );
    for cloud in [true, false] {
        let r = custom_run(cloud, "  redact: secrets\n").await;
        {
            let mut j = r.jira.lock().unwrap();
            let f = &mut j.issues.get_mut("OPS-1").unwrap()["fields"];
            // the token from character 60: an 80-character cut would leave its first 20
            f["customfield_10303"] = json!(format!("{} {token} end", "x".repeat(58)));
        }
        let cli = agent_cli(&r.f).await;
        let (code, out, err) =
            sgw_agent(&cli, &["jira", "issue", "list", "--target", "ops-cf"]).await;
        assert_eq!(code, 0, "{err}");
        assert!(
            out.contains("| Notes: (103 characters; issue show has it) |"),
            "{out}"
        );
        assert!(!out.contains("ghp_"), "{out}");
        for more in [&[][..], &["--format", "text"], &["--json"]] {
            let (code, out, err) = sgw_agent(
                &cli,
                &[
                    &[
                        "jira", "issue", "show", "--target", "ops-cf", "--key", "OPS-1",
                    ][..],
                    more,
                ]
                .concat(),
            )
            .await;
            assert_eq!(code, 0, "{err}");
            assert!(
                !out.contains("A1b2C3d4") && out.contains(PLACEHOLDER),
                "{more:?}: {out}"
            );
        }
        let (code, out, _) = sgw_agent(
            &cli,
            &["jira", "issue", "list", "--target", "ops-cf", "--json"],
        )
        .await;
        assert_eq!(code, 0);
        assert!(!out.contains("A1b2C3d4"), "{out}");
    }

    // Cloud: a paragraph field in ADF holding a table, one column a password
    let r = {
        let extra = "        ops-acc: { project: OPS, read_fields: [Accounts], allow: [read] }\n";
        let r2 = custom_run(true, &format!("{extra}  redact: secrets\n")).await;
        {
            let mut j = r2.jira.lock().unwrap();
            j.field_list.push(json!({"id": "customfield_10311", "name": "Accounts", "custom": true,
                "schema": {"type": "string", "custom": "com.atlassian.jira.plugin.system.customfieldtypes:textarea", "customId": 10311}}));
            let cell = |t: &str, head: bool| {
                json!({"type": if head { "tableHeader" } else { "tableCell" },
                "content": [{"type": "paragraph", "content": [{"type": "text", "text": t}]}]})
            };
            let row = |a: &str, b: &str, head: bool| json!({"type": "tableRow", "content": [cell(a, head), cell(b, head)]});
            j.issues.get_mut("OPS-1").unwrap()["fields"]["customfield_10311"] = json!({
                "type": "doc", "version": 1,
                "content": [{"type": "table", "content": [
                    row("User", "Password", true),
                    row("svc", "Tr0ub4dor&3x", false),
                ]}]
            });
        }
        r2
    };
    let cli = agent_cli(&r.f).await;
    let show = [
        "jira", "issue", "show", "--target", "ops-acc", "--key", "OPS-1",
    ];
    for more in [&[][..], &["--format", "text"], &["--json"]] {
        let (code, out, err) = sgw_agent(&cli, &[&show[..], more].concat()).await;
        assert_eq!(code, 0, "{err}");
        assert!(!out.contains("Tr0ub4dor"), "{more:?}: {out}");
        assert!(out.contains("svc"), "{more:?}: {out}");
    }
    let (code, md, _) = sgw_agent(&cli, &show).await;
    assert_eq!(code, 0);
    assert!(md.contains("\n## Field: Accounts\n"), "{md}");
    for more in [&[][..], &["--json"]] {
        let (code, out, err) = sgw_agent(
            &cli,
            &[&["jira", "issue", "list", "--target", "ops-acc"][..], more].concat(),
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert!(!out.contains("Tr0ub4dor"), "{out}");
        assert!(out.contains("lines; issue show has it)"), "{out}");
    }
}

/// #720 review: a field of a type not known here (`any`) holding text of several lines, as a
/// table, is a block in `show` too, on Cloud and Data Center: the table's rule masks the
/// password in Markdown, text, raw and `--json`; a listing only counts its lines.
#[tokio::test]
async fn a_multi_line_value_of_any_type_is_masked_as_a_block() {
    use sekimore_relay::redact::PLACEHOLDER;
    for cloud in [true, false] {
        let extra = "        ops-any: { project: OPS, read_fields: [Anything], allow: [read] }\n  redact: secrets\n";
        let r = custom_run(cloud, extra).await;
        {
            let mut j = r.jira.lock().unwrap();
            j.field_list.push(json!({"id": "customfield_10312", "name": "Anything", "custom": true,
                "schema": {"type": "any", "custom": "com.example.jira:anything", "customId": 10312}}));
            j.issues.get_mut("OPS-1").unwrap()["fields"]["customfield_10312"] =
                json!("|| User || Password ||\n| svc | Qx7Pl0ugh9 |");
        }
        let cli = agent_cli(&r.f).await;
        let show = [
            "jira", "issue", "show", "--target", "ops-any", "--key", "OPS-1",
        ];
        for more in [
            &[][..],
            &["--format", "text"],
            &["--format", "raw"],
            &["--json"],
        ] {
            let (code, out, err) = sgw_agent(&cli, &[&show[..], more].concat()).await;
            assert_eq!(code, 0, "{err}");
            assert!(!out.contains("Qx7Pl0ugh9"), "cloud {cloud} {more:?}: {out}");
            assert!(
                out.contains(PLACEHOLDER) && out.contains("svc"),
                "cloud {cloud} {more:?}: {out}"
            );
        }
        let (_, md, _) = sgw_agent(&cli, &show).await;
        assert!(md.contains("\n## Field: Anything\n"), "{md}");
        for more in [&[][..], &["--json"]] {
            let (code, out, err) = sgw_agent(
                &cli,
                &[&["jira", "issue", "list", "--target", "ops-any"][..], more].concat(),
            )
            .await;
            assert_eq!(code, 0, "{err}");
            assert!(!out.contains("Qx7Pl0ugh9"), "{out}");
            assert!(out.contains("(2 lines; issue show has it)"), "{out}");
        }
    }
}

/// #720: a `--field` filter pages like any listing: 0, exactly one page, more, and the last page,
/// on Cloud, Data Center, and Data Center under a context path, for `issue list` and `issue
/// search`; every page's query carries the filter after the target's condition, and each line
/// its field. Cloud's token is bound to the filter: given with another, it is refused.
#[tokio::test]
async fn field_filtered_pages_lose_and_repeat_nothing() {
    for (cloud, under) in [
        (true, None),
        (false, None),
        (false, Some(("/jira", "/jira"))),
    ] {
        let r = custom_run_at(cloud, under, "").await;
        let cli = agent_cli(&r.f).await;
        let base = match (cloud, under) {
            (true, _) => "/rest/api/3",
            (false, None) => "/rest/api/2",
            (false, Some(_)) => "/jira/rest/api/2",
        };
        for (cmd, n, want_pages) in [
            ("list", 0, 1),
            ("list", 2, 1),
            ("list", 5, 3),
            ("list", 4, 2),
            ("search", 5, 3),
        ] {
            r.jira.lock().unwrap().paged = Some(
                (1..=n)
                    .map(|i| {
                        let mut x = paged_issue(i, cloud);
                        x["fields"]["customfield_10106"] = json!(i + 2);
                        x["fields"]["customfield_10014"] = json!("OPS-3");
                        x
                    })
                    .collect(),
            );
            let mut args: Vec<String> =
                ["jira", "issue", cmd, "--target", "ops-cf", "--limit", "2"]
                    .iter()
                    .map(|s| s.to_string())
                    .collect();
            if cmd == "search" {
                args.extend(["--jql".into(), "status = Open".into()]);
            }
            args.extend(["--field".into(), "Story Points>=3".into()]);
            let mut pages: Vec<Vec<String>> = Vec::new();
            let mut next: Option<String> = None;
            loop {
                let mut a = args.clone();
                if let Some(t) = &next {
                    a.extend(["--next".into(), t.clone()]);
                }
                let a: Vec<&str> = a.iter().map(String::as_str).collect();
                let (code, out, err) = sgw_agent(&cli, &a).await;
                assert_eq!(code, 0, "{a:?}: {err}");
                let mut keys = Vec::new();
                for line in out.lines().filter(|l| l.starts_with("OPS-")) {
                    let k = line.split(' ').next().unwrap().to_string();
                    let i: usize = k["OPS-".len()..].parse().unwrap();
                    assert!(
                        line.contains(&format!("| Story Points: {} | Epic Link: OPS-3 |", i + 2)),
                        "{line}"
                    );
                    keys.push(k);
                }
                if keys.is_empty() {
                    assert!(out.starts_with("(no results)"), "{out}");
                }
                pages.push(keys);
                next = out
                    .lines()
                    .find_map(|l| l.strip_prefix("more: --next "))
                    .map(String::from);
                if next.is_none() {
                    break;
                }
                // Cloud's token, given with another filter: refused
                if cloud {
                    let mut other: Vec<String> = args.clone();
                    *other.last_mut().unwrap() = "Story Points>=4".into();
                    other.extend(["--next".into(), next.clone().unwrap()]);
                    let o: Vec<&str> = other.iter().map(String::as_str).collect();
                    let (code, _, err) = sgw_agent(&cli, &o).await;
                    assert_ne!(code, 0);
                    assert!(err.contains("--next is not a token"), "{err}");
                }
                assert!(pages.len() < 10, "{pages:?}");
            }
            let want: Vec<String> = (1..=n).map(|i| format!("OPS-{i}")).collect();
            assert_eq!(pages.concat(), want, "{cloud} {under:?} {cmd} {n}");
            assert_eq!(pages.len(), want_pages, "{cloud} {under:?} {cmd} {n}");
        }
        let target = "project = \"OPS\" AND (labels is EMPTY OR labels not in (\"secret\"))";
        let listings: Vec<Seen> = seen(&r)
            .into_iter()
            .filter(|s| {
                s.path.contains("/search")
                    && s.body["jql"]
                        .as_str()
                        .is_some_and(|q| !q.contains("issuekey in ("))
            })
            .collect();
        assert!(listings.len() >= 10, "{}", listings.len());
        for s in &listings {
            assert!(s.path.starts_with(base), "{}", s.path);
            let q = s.body["jql"].as_str().unwrap();
            assert!(q.starts_with(&format!("{target} AND ")), "{q}");
            assert!(q.contains(" AND cf[10106] >= 3 ORDER BY "), "{q}");
        }
        // the field list, and the issues a page names, under the context path too
        assert!(seen(&r).iter().any(|s| s.path == format!("{base}/field")));
        // and `show`, and what `sgw check` reads
        let (code, out, err) = sgw_agent(
            &cli,
            &[
                "jira", "issue", "show", "--target", "ops-cf", "--key", "OPS-1",
            ],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert!(out.contains("\n- Story Points: 5.0\n"), "{out}");
        let e = r.sidecar.verify("case-jira").await.unwrap_err();
        assert!(
            e.message.contains("target ops-bad: read_fields"),
            "{}",
            e.message
        );
        assert!(seen(&r).iter().all(|s| s.path.starts_with(base)), "{base}");
    }
}

/// The related issues' lookups sent: their query and body.
fn lookups(r: &Run) -> Vec<Seen> {
    seen(r)
        .into_iter()
        .filter(|s| {
            s.method == "POST"
                && s.body["jql"]
                    .as_str()
                    .is_some_and(|q| q.contains("id in ("))
        })
        .collect()
}

/// #714 review: the lookup is the target's condition first (by type id where the target
/// narrows by type), then the ids, each once; Cloud asks for them reconciled. A Jira that
/// answers more than was asked adds nothing; #827: more than 50 related issues are looked up in
/// batches, each read to its last page, none counted as outside; a
/// target narrowed by type counts the other types. Cloud's raw body is the ADF, as JSON.
#[tokio::test]
async fn the_related_issues_lookup_is_the_target_s_and_complete() {
    for cloud in [true, false] {
        let r = start_with(
            cloud,
            None,
            "        ops-t: { project: OPS, read_types: [Task], allow: [read] }\n",
        )
        .await;
        related_issue(&r, cloud);
        let cli = agent_cli(&r.f).await;
        let show = |t: &'static str, k: &'static str| {
            [
                "jira", "issue", "show", "--target", t, "--key", k, "--format", "text",
            ]
        };
        let (code, out, err) = sgw_agent(&cli, &show("ops", "OPS-1")).await;
        assert_eq!(code, 0, "{err}");
        let l = lookups(&r);
        assert_eq!(l.len(), 1);
        let q = l[0].body["jql"].as_str().unwrap();
        assert!(
            q.starts_with(
                "project = \"OPS\" AND (labels is EMPTY OR labels not in (\"secret\")) AND "
            ),
            "{q}"
        );
        // OPS-3 the parent, OPS-4 and OPS-2 sub-tasks and links (once each), OTHER-1
        let ids = q
            .split("id in (")
            .nth(1)
            .unwrap()
            .split(')')
            .next()
            .unwrap();
        assert_eq!(ids, "3, 6, 2, 4", "{q}");
        assert_eq!(
            l[0].body.get("reconcileIssues"),
            cloud.then(|| json!([3, 6, 2, 4])).as_ref(),
            "{}",
            l[0].body
        );

        // a Jira answering every issue: the same, nothing more
        r.jira.lock().unwrap().lookup_all = true;
        let (_, all, _) = sgw_agent(&cli, &show("ops", "OPS-1")).await;
        assert_eq!(all, out);
        assert_eq!(outside_named(&all), None, "{all}");
        r.jira.lock().unwrap().lookup_all = false;

        // narrowed to Task: the Epic parent and the Bug are outside, by type id in the query
        let (code, out, err) = sgw_agent(&cli, &show("ops-t", "OPS-1")).await;
        assert_eq!(code, 0, "{err}");
        let q = lookups(&r).pop().unwrap().body["jql"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            q.starts_with("project = \"OPS\" AND issuetype in (10001) AND "),
            "{q}"
        );
        assert!(
            out.contains("\nparent: an issue outside the target\n")
                && out.contains(
                    "\n- OPS-4 [In Progress] summary of OPS-4\n- 1 sub-task outside the target\n"
                )
                && !out.contains("OPS-3 ["),
            "{out}"
        );

        // Cloud's raw body: the ADF, which parses back
        if cloud {
            let (_, raw, _) = sgw_agent(
                &cli,
                &[
                    "jira", "issue", "show", "--target", "ops", "--key", "OPS-1", "--format", "raw",
                ],
            )
            .await;
            let body = raw
                .split("\ndescription:\n")
                .nth(1)
                .unwrap()
                .split("\n\nsub-tasks:")
                .next()
                .unwrap();
            let v: Value = serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body}"));
            assert_eq!(v["type"], "doc");
        }

        // #827: 101 sub-tasks in the target: every one looked up, 50 to a search, none counted
        // as outside the target; each search read to its last page when Jira gives fewer a
        // page than asked: exactly one page, more pages, a last page that is full
        {
            let mut j = r.jira.lock().unwrap();
            let mut subs = Vec::new();
            for n in 100..201 {
                let key = format!("OPS-{n}");
                let i = issue(1000 + n, &key, "Task", &[]);
                subs.push(json!({"id": i["id"], "key": key, "fields": {"summary": i["fields"]["summary"]}}));
                j.issues.insert(key, i);
            }
            let f = &mut j.issues.get_mut("OPS-3").unwrap()["fields"];
            f["subtasks"] = json!(subs);
        }
        let ids_of = |s: &Seen| -> Vec<String> {
            s.body["jql"]
                .as_str()
                .unwrap()
                .split("id in (")
                .nth(1)
                .unwrap()
                .split(')')
                .next()
                .unwrap()
                .split(", ")
                .map(String::from)
                .collect()
        };
        // (Jira's page, the pages each search of 50, 50 and 1 ids is read in)
        for (page, pages) in [
            (None, [1, 1, 1]),
            (Some(50), [1, 1, 1]),
            (Some(25), [2, 2, 1]),
            (Some(20), [3, 3, 1]),
        ] {
            r.jira.lock().unwrap().lookup_page = page;
            let before = lookups(&r).len();
            let (code, out, err) = sgw_agent(&cli, &show("ops", "OPS-3")).await;
            assert_eq!(code, 0, "{page:?}: {err}");
            let sent = lookups(&r)[before..].to_vec();
            assert_eq!(
                sent.len(),
                pages.iter().sum::<usize>(),
                "{page:?}: {sent:?}"
            );
            let mut at = 0;
            let mut all: Vec<String> = Vec::new();
            for (b, n) in pages.iter().enumerate() {
                let first = ids_of(&sent[at]);
                assert_eq!(first.len(), if b < 2 { 50 } else { 1 }, "{page:?}");
                for p in 0..*n {
                    let s = &sent[at + p];
                    // the same query, from where the page before ended
                    assert_eq!(ids_of(s), first, "{page:?}");
                    let step = page.unwrap_or(50) * p;
                    if cloud {
                        let want = (p > 0).then(|| json!(format!("p{step}")));
                        assert_eq!(s.body.get("nextPageToken"), want.as_ref(), "{page:?}");
                    } else {
                        assert_eq!(s.body["startAt"], json!(step), "{page:?}");
                    }
                }
                all.extend(first);
                at += n;
            }
            let want: Vec<String> = (1100..1201).map(|n| n.to_string()).collect();
            assert_eq!(all, want, "{page:?}");
            assert_eq!(out.matches("\n- OPS-").count(), 101, "{page:?}: {out}");
            assert!(
                out.contains("\n- OPS-200 [Open] summary of OPS-200\n")
                    && !out.contains("sub-task outside")
                    && !out.contains("sub-tasks outside"),
                "{page:?}: {out}"
            );
        }
        // more than one call's 20 requests (Jira giving 5 a page): the first two batches are
        // read, the rest said to be not looked up, with the search that lists them; never
        // counted as outside
        r.jira.lock().unwrap().lookup_page = Some(5);
        let before = lookups(&r).len();
        let (code, out, err) = sgw_agent(&cli, &show("ops", "OPS-3")).await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(lookups(&r).len() - before, 20);
        assert_eq!(out.matches("\n- OPS-").count(), 100, "{out}");
        assert!(
            out.contains("\n- 1 sub-task not looked up (more than one call looks up): issue search --jql 'parent = OPS-3'\n")
                && !out.contains("outside the target"),
            "{out}"
        );
        let (_, js, _) = sgw_agent(
            &cli,
            &[
                "jira", "issue", "show", "--target", "ops", "--key", "OPS-3", "--json",
            ],
        )
        .await;
        let v: Value = serde_json::from_str(&js).unwrap();
        assert_eq!(v["items"][0]["not_looked_up"]["subtasks"], 1, "{js}");
        assert_eq!(v["items"][0]["outside_target"]["subtasks"], 0, "{js}");
        r.jira.lock().unwrap().lookup_page = None;
    }
}

/// #827: the issues the custom fields of a listed page name are looked up whatever their number,
/// 50 keys to a search, each search read to its last page: an Epic Link to the 51st and later
/// issue is named, not said to be outside the target, on Cloud and Data Center.
#[tokio::test]
async fn custom_field_issues_past_a_batch_are_looked_up() {
    for cloud in [true, false] {
        let r = custom_run(cloud, "").await;
        {
            let mut j = r.jira.lock().unwrap();
            for n in 300..360u32 {
                let key = format!("OPS-{n}");
                let mut i = issue(n, &key, "Task", &[]);
                i["fields"]["customfield_10014"] = json!(format!("OPS-{}", n + 100));
                j.issues.insert(key, i);
                let to = format!("OPS-{}", n + 100);
                j.issues
                    .insert(to.clone(), issue(n + 100, &to, "Task", &[]));
            }
        }
        let cli = agent_cli(&r.f).await;
        let keyed = |r: &Run| -> Vec<Seen> {
            seen(r)
                .into_iter()
                .filter(|s| {
                    s.body["jql"]
                        .as_str()
                        .is_some_and(|q| q.contains("issuekey in ("))
                })
                .collect()
        };
        for (page, sent) in [(None, 2), (Some(50), 2), (Some(20), 3 + 1)] {
            r.jira.lock().unwrap().lookup_page = page;
            let before = keyed(&r).len();
            let (code, out, err) =
                sgw_agent(&cli, &["jira", "issue", "list", "--target", "ops-cf"]).await;
            assert_eq!(code, 0, "{err}");
            let mut lookups = keyed(&r)[before..].to_vec();
            assert_eq!(lookups.len(), sent, "{page:?}: {lookups:?}");
            for n in 300..360 {
                let line = format!("Epic Link: OPS-{} |", n + 100);
                assert!(out.contains(&line), "{page:?}: {line}: {out}");
            }
            // every key once over the searches, 50 to a search; a later page the same query
            lookups.dedup_by(|a, b| a.body["jql"] == b.body["jql"]);
            let keys: Vec<usize> = lookups
                .iter()
                .map(|s| {
                    s.body["jql"]
                        .as_str()
                        .unwrap()
                        .split("issuekey in (")
                        .nth(1)
                        .unwrap()
                        .split(')')
                        .next()
                        .unwrap()
                        .split(", ")
                        .count()
                })
                .collect();
            assert_eq!(keys[0], 50, "{page:?}");
            assert_eq!(keys.len(), 2, "{page:?}");
            assert!(keys[1] > 10 && keys[1] <= 50, "{page:?}: {keys:?}");
        }
        // more than one call's 20 requests (Jira giving 2 a page): the rest not looked up,
        // said so; none said to be outside (OPS-3's Epic Link is another project's: outside)
        r.jira.lock().unwrap().lookup_page = Some(2);
        let (code, out, err) =
            sgw_agent(&cli, &["jira", "issue", "list", "--target", "ops-cf"]).await;
        assert_eq!(code, 0, "{err}");
        let mut unread = 0;
        for n in 300..360 {
            let line = out
                .lines()
                .find(|l| l.starts_with(&format!("OPS-{n} ")))
                .unwrap_or_else(|| panic!("OPS-{n}: {out}"));
            if line.contains("Epic Link: an issue not looked up (more than one call looks up) |") {
                unread += 1;
            } else {
                assert!(
                    line.contains(&format!("Epic Link: OPS-{} |", n + 100)),
                    "{line}"
                );
            }
        }
        assert!(unread > 0, "{out}");
        r.jira.lock().unwrap().lookup_page = None;

        // #827 review: a key Jira does not have among them (a deleted epic) refuses the query;
        // asked again without it, the others are shown, in list and show
        {
            let mut j = r.jira.lock().unwrap();
            j.issues.get_mut("OPS-300").unwrap()["fields"]["customfield_10014"] = json!("OPS-999");
        }
        let before = keyed(&r).len();
        let (code, out, err) =
            sgw_agent(&cli, &["jira", "issue", "list", "--target", "ops-cf"]).await;
        assert_eq!(code, 0, "{err}");
        for n in 301..360 {
            assert!(
                out.contains(&format!("Epic Link: OPS-{} |", n + 100)),
                "{n}: {out}"
            );
        }
        assert!(!out.contains("not looked up"), "{out}");
        // the first batch refused, then asked without OPS-999; the second batch
        assert_eq!(keyed(&r).len() - before, 3, "{:?}", &keyed(&r)[before..]);
        let (code, out, err) = sgw_agent(
            &cli,
            &[
                "jira", "issue", "show", "--target", "ops-cf", "--key", "OPS-300",
            ],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert!(
            out.contains("Epic Link: an issue outside the target"),
            "{out}"
        );
    }
}

/// #720 with #714's rules: a custom field's value is Markdown's text in `show` (`<` as `&lt;`),
/// plain in `text`; bidirectional and zero-width characters are dropped everywhere.
#[tokio::test]
async fn a_custom_field_value_keeps_the_markdown_rules() {
    for cloud in [true, false] {
        let r = custom_run(cloud, "").await;
        r.jira.lock().unwrap().issues.get_mut("OPS-1").unwrap()["fields"]["customfield_10303"] =
            json!("<b>x</b>\u{202e}y\u{200b}z ## Comments");
        let cli = agent_cli(&r.f).await;
        let show = [
            "jira", "issue", "show", "--target", "ops-cf", "--key", "OPS-1",
        ];
        let (code, md, err) = sgw_agent(&cli, &show).await;
        assert_eq!(code, 0, "{err}");
        assert!(
            md.contains("\n- Notes: &lt;b>x&lt;/b>yz ## Comments\n"),
            "{md}"
        );
        let sections = md.lines().filter(|l| l.starts_with("## Comments")).count();
        assert_eq!(sections, 1, "{md}");
        let (code, text, _) = sgw_agent(&cli, &[&show[..], &["--format", "text"]].concat()).await;
        assert_eq!(code, 0);
        assert!(text.contains("\nNotes: <b>x</b>yz ## Comments\n"), "{text}");
        let (code, out, _) =
            sgw_agent(&cli, &["jira", "issue", "list", "--target", "ops-cf"]).await;
        assert_eq!(code, 0);
        assert!(out.contains(" | Notes: <b>x</b>yz ## Comments | "), "{out}");
        for o in [&md, &text, &out] {
            assert!(!o.contains('\u{202e}') && !o.contains('\u{200b}'), "{o}");
        }
        // two lines: a block, which takes no heading of its own
        r.jira.lock().unwrap().issues.get_mut("OPS-1").unwrap()["fields"]["customfield_10303"] =
            json!("<b>x</b>\u{202e}y\n## Comments");
        let (code, md, err) = sgw_agent(&cli, &show).await;
        assert_eq!(code, 0, "{err}");
        assert!(md.contains("\n## Field: Notes\n"), "{md}");
        let sections = md.lines().filter(|l| l.starts_with("## Comments")).count();
        assert_eq!(sections, 1, "{md}");
        assert!(!md.contains('\u{202e}'), "{md}");
    }
}

// ---- #685: attachments -------------------------------------------------------------------

/// #685: a target that reads and fetches attachments; it excludes Epic for writing only, which
/// does not hold an attachment back
const ATT_TARGETS: &str = "        ops-att: { project: OPS, read_exclude_labels: [secret], write_exclude_types: [Epic], allow: [read, attachment] }
        ops-nobug: { project: OPS, read_exclude_types: [Bug], allow: [read, attachment] }
";

const DRAWIO_PACKED: &str = include_str!("../src/forge/builtin/testdata/drawio-packed.txt");
const DRAWIO_UNPACKED: &str = r#"<mxGraphModel><root><mxCell id="0"/><mxCell id="2" value="Start &amp; end" vertex="1"/></root></mxGraphModel>"#;
/// #685 review: bytes that are not UTF-8, with a secret in them
const CRED_BIN: &[u8] = b"\xff\xfedb password: Hunter22x\x00";
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x01\x02";

fn mxfile(inner: &str) -> String {
    format!(
        r#"<mxfile host="app.diagrams.net"><diagram id="d1" name="Page-1">{inner}</diagram></mxfile>"#
    )
}

/// #685: attachments as Jira lists them in an issue's `attachment` field (as remembered: `id`,
/// `filename`, `mimeType`, `size`, `author`, `created`, `content`), each served by the mock.
/// OPS-1 has the files the tests fetch; OPS-3 (an Epic) has 25; OPS-5 none; OPS-2 (excluded by
/// label) and OTHER-1 one each.
async fn att_run(cloud: bool, under: Option<(&str, &str)>) -> Run {
    att_run_with(cloud, under, "").await
}

/// [`att_run`], with more configuration (`redact:`). OPS-6 has names a path must not take as
/// they are, two draw.io files of one name, and a text and a binary that hold a secret.
async fn att_run_with(cloud: bool, under: Option<(&str, &str)>, extra: &str) -> Run {
    let r = start_with(cloud, under, &format!("{ATT_TARGETS}{extra}")).await;
    let mut j = r.jira.lock().unwrap();
    j.issues
        .insert("OPS-5".into(), issue(7, "OPS-5", "Task", &[]));
    j.issues
        .insert("OPS-6".into(), issue(8, "OPS-6", "Task", &[]));
    let author = if cloud {
        json!({"accountId": "acc-ann", "displayName": "Ann"})
    } else {
        json!({"name": "ann", "key": "JIRAUSER2", "displayName": "Ann"})
    };
    let mut add =
        |key: &str, id: &str, name: &str, media: &str, bytes: Vec<u8>, size: Option<usize>| {
            let a = json!({"id": id, "filename": name, "mimeType": media,
            "size": size.unwrap_or(bytes.len()), "author": author.clone(),
            "created": "2026-12-01T09:00:00.000+0000",
            "content": format!("https://{HOST}/secure/attachment/{id}/{name}")});
            j.files.insert(id.to_string(), (bytes, media.to_string()));
            let f = &mut j.issues.get_mut(key).unwrap()["fields"];
            if !f["attachment"].is_array() {
                f["attachment"] = json!([]);
            }
            f["attachment"].as_array_mut().unwrap().push(a);
        };
    add(
        "OPS-1",
        "901",
        "notes.md",
        "text/markdown",
        b"# a\nb\n".to_vec(),
        None,
    );
    add("OPS-1", "902", "shot.png", "image/png", PNG.to_vec(), None);
    let packed = mxfile(DRAWIO_PACKED.trim());
    add(
        "OPS-1",
        "903",
        "Flow.drawio",
        "application/vnd.jgraph.mxfile",
        packed.into_bytes(),
        None,
    );
    add(
        "OPS-1",
        "904",
        "big.bin",
        "application/octet-stream",
        vec![1; 5000],
        None,
    );
    add(
        "OPS-1",
        "905",
        "dup.txt",
        "text/plain",
        b"first".to_vec(),
        None,
    );
    add(
        "OPS-1",
        "906",
        "dup.txt",
        "text/plain",
        b"second".to_vec(),
        None,
    );
    // listed smaller than it is
    add(
        "OPS-1",
        "907",
        "lied.txt",
        "text/plain",
        vec![b'x'; ATT_MAX + 1],
        Some(10),
    );
    add("OPS-1", "908", "../x", "text/plain", b"dots".to_vec(), None);
    add(
        "OPS-1",
        "909",
        "at.bin",
        "application/octet-stream",
        vec![7; ATT_MAX],
        None,
    );
    add(
        "OPS-1",
        "910",
        "over.bin",
        "application/octet-stream",
        vec![7; ATT_MAX + 1],
        None,
    );
    for i in 0..25 {
        add(
            "OPS-3",
            &(1000 + i).to_string(),
            &format!("f{i:02}.png"),
            "image/png",
            PNG.to_vec(),
            None,
        );
    }
    add(
        "OPS-2",
        "950",
        "secret.txt",
        "text/plain",
        b"secret".to_vec(),
        None,
    );
    add(
        "OTHER-1",
        "960",
        "other.txt",
        "text/plain",
        b"other".to_vec(),
        None,
    );
    for (id, name) in [
        ("911", ".."),
        ("912", "."),
        ("913", "100%"),
        ("914", "a/b"),
        ("915", "図.png"),
    ] {
        add(
            "OPS-6",
            id,
            name,
            "text/plain",
            format!("file {id}").into_bytes(),
            None,
        );
    }
    let packed = mxfile(DRAWIO_PACKED.trim());
    for id in ["916", "917"] {
        add(
            "OPS-6",
            id,
            "Flow.drawio",
            "application/vnd.jgraph.mxfile",
            packed.clone().into_bytes(),
            None,
        );
    }
    add(
        "OPS-6",
        "918",
        "cred.txt",
        "text/plain",
        b"db password: Hunter22x\n".to_vec(),
        None,
    );
    add(
        "OPS-6",
        "919",
        "cred.bin",
        "application/octet-stream",
        CRED_BIN.to_vec(),
        None,
    );
    drop(j);
    r
}

/// The downloads the mock was asked for
fn downloads(r: &Run) -> Vec<Seen> {
    seen(r)
        .into_iter()
        .filter(|s| s.path.contains("/attachment/"))
        .collect()
}

/// sgw-agent, its files directory set
async fn sgw_agent_files(cli: &AgentCli, dir: &Path, args: &[&str]) -> (i32, String, String) {
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_sgw-agent"));
    c.env_remove("SEKIMORE_TOKEN")
        .env_remove("SEKIMORE_TOKEN_EXPIRES")
        .env_remove("SEKIMORE_ENDPOINT")
        .env_remove("SEKIMORE_ENV_OVERRIDE")
        .env_remove("SEKIMORE_REPO")
        .env("SEKIMORE_AGENT_ENV_FILE", &cli.env_file)
        .env("SEKIMORE_RELAYS_FILE", &cli.relays)
        .env("SEKIMORE_LANG", "en")
        .env("SEKIMORE_FILES_DIR", dir)
        .args(args);
    let out = tokio::task::spawn_blocking(move || c.output().unwrap())
        .await
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// `issue attachments` at sgw-agent's terminal, on Cloud and Data Center: none, exactly one
/// page, and a list in pages of 10 to its last, losing and repeating nothing; one line each.
#[tokio::test]
async fn an_issue_s_attachments_are_listed_a_line_each_and_paged() {
    for cloud in [true, false] {
        let r = att_run(cloud, None).await;
        let cli = agent_cli(&r.f).await;
        let list = |key: &'static str, more: &[&'static str]| {
            let mut a = vec![
                "jira",
                "issue",
                "attachments",
                "--target",
                "ops-att",
                "--key",
                key,
            ];
            a.extend(more);
            a
        };
        let (code, out, err) = sgw_agent(&cli, &list("OPS-5", &[])).await;
        assert_eq!(code, 0, "{err}");
        assert!(!out.contains(" | ") && !out.contains("more:"), "{out}");

        let (code, out, err) = sgw_agent(&cli, &list("OPS-1", &[])).await;
        assert_eq!(code, 0, "{err}");
        let by = if cloud { "Ann (acc-ann)" } else { "Ann (ann)" };
        assert!(
            out.contains(&format!("901 | text/markdown | 6 bytes | updated 2026-12-01T09:00:00.000+0000 by {by} | notes.md\n")),
            "cloud {cloud}: {out}"
        );
        assert_eq!(
            out.lines().filter(|l| l.contains(" | ")).count(),
            10,
            "{out}"
        );

        // exactly one page
        let (code, out, _) = sgw_agent(&cli, &list("OPS-3", &["--limit", "25"])).await;
        assert_eq!(code, 0);
        assert_eq!(
            out.lines().filter(|l| l.contains(" | ")).count(),
            25,
            "{out}"
        );
        assert!(!out.contains("more:"), "{out}");

        // pages of 10: more, more, the last
        let mut names: Vec<String> = Vec::new();
        let mut next: Option<String> = None;
        for want in [10, 10, 5] {
            let mut more = vec!["--limit", "10"];
            let n = next.clone().unwrap_or_default();
            if next.is_some() {
                more.extend(["--next", n.as_str()]);
            }
            let a: Vec<&str> = list("OPS-3", &[]).into_iter().chain(more).collect();
            let (code, out, err) = sgw_agent(&cli, &a).await;
            assert_eq!(code, 0, "{err}");
            let lines: Vec<&str> = out.lines().filter(|l| l.contains(" | ")).collect();
            assert_eq!(lines.len(), want, "{out}");
            names.extend(
                lines
                    .iter()
                    .map(|l| l.rsplit(" | ").next().unwrap().to_string()),
            );
            next = out
                .lines()
                .find_map(|l| l.strip_prefix("more: --next "))
                .map(String::from);
            assert_eq!(next.is_some(), want == 10, "{out}");
        }
        let all: Vec<String> = (0..25).map(|i| format!("f{i:02}.png")).collect();
        assert_eq!(names, all);
        // a bad --next or --limit asks nothing
        for bad in [
            &["--next", "x"][..],
            &["--next", "-1"],
            &["--limit", "0"],
            &["--limit", "101"],
        ] {
            let (code, _, _) = sgw_agent(&cli, &list("OPS-3", bad)).await;
            assert_ne!(code, 0, "{bad:?}");
        }
        assert!(downloads(&r).is_empty());
    }
}

/// An attachment of an issue outside the target (another project, excluded by label, missing),
/// one another issue has, and one the issue does not have: one answer, byte for byte, the
/// gateway's own, whether listed or fetched by id or by name; nothing downloaded. A target
/// without `attachment` lists but does not fetch.
#[tokio::test]
async fn attachments_outside_the_target_answer_alike() {
    for cloud in [true, false] {
        let r = att_run(cloud, None).await;
        let cli = agent_cli(&r.f).await;
        let get = |key: &'static str, pick: &'static str, v: &'static str| {
            vec![
                "jira",
                "attachment",
                "get",
                "--target",
                "ops-att",
                "--key",
                key,
                pick,
                v,
            ]
        };
        let mut answers: Vec<(i32, String, String)> = Vec::new();
        for (key, id, name) in [
            ("OTHER-1", "960", "other.txt"),
            ("OPS-2", "950", "secret.txt"),
            ("OPS-77", "901", "notes.md"),
        ] {
            let (code, out, err) = sgw_agent(
                &cli,
                &[
                    "jira",
                    "issue",
                    "attachments",
                    "--target",
                    "ops-att",
                    "--key",
                    key,
                ],
            )
            .await;
            answers.push((code, out, err.replace("issue attachments", "C")));
            for (pick, v) in [("--id", id), ("--name", name)] {
                let (code, out, err) = sgw_agent(&cli, &get(key, pick, v)).await;
                answers.push((code, out, err.replace("attachment get", "C")));
            }
        }
        for (pick, v) in [
            ("--id", "950"),
            ("--name", "secret.txt"),
            ("--name", "no-such"),
            ("--id", "999"),
        ] {
            let (code, out, err) = sgw_agent(&cli, &get("OPS-1", pick, v)).await;
            answers.push((code, out, err.replace("attachment get", "C")));
        }
        let first = answers[0].clone();
        assert_ne!(first.0, 0);
        assert!(
            first
                .2
                .contains("is refused: what it would act on is not in the target ops-att"),
            "{first:?}"
        );
        assert!(
            answers.iter().all(|a| *a == first),
            "cloud {cloud}: {answers:#?}"
        );
        for (_, out, err) in &answers {
            assert!(
                !out.contains("secret") && !err.contains("secret") && !err.contains("other.txt")
            );
        }
        assert!(downloads(&r).is_empty(), "{:?}", downloads(&r));

        // the Epic OPS-3: excluded for writing only, so fetched
        let dir = tempfile::tempdir().unwrap();
        let (code, out, err) =
            sgw_agent_files(&cli, dir.path(), &get("OPS-3", "--name", "f00.png")).await;
        assert_eq!(code, 0, "{err}");
        assert!(out.contains("f00.png"), "{out}");
        assert_eq!(std::fs::read(dir.path().join("f00.png")).unwrap(), PNG);
        // without `attachment`: listed, not fetched
        let (code, _, err) = sgw_agent(
            &cli,
            &[
                "jira",
                "issue",
                "attachments",
                "--target",
                "ops-read",
                "--key",
                "OPS-1",
            ],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        let (code, _, err) = sgw_agent(
            &cli,
            &[
                "jira",
                "attachment",
                "get",
                "--target",
                "ops-read",
                "--key",
                "OPS-1",
                "--name",
                "notes.md",
            ],
        )
        .await;
        assert_ne!(code, 0);
        assert!(err.contains("attachment"), "{err}");
        // one of --name and --id
        for a in [
            vec![
                "jira",
                "attachment",
                "get",
                "--target",
                "ops-att",
                "--key",
                "OPS-1",
            ],
            vec![
                "jira",
                "attachment",
                "get",
                "--target",
                "ops-att",
                "--key",
                "OPS-1",
                "--name",
                "a",
                "--id",
                "1",
            ],
        ] {
            let (code, _, _) = sgw_agent(&cli, &a).await;
            assert_ne!(code, 0);
        }
    }
}

/// What the agent gets, on Cloud and Data Center: text printed; a binary written under the
/// files directory byte for byte; a draw.io file by the name without `.drawio`, expanded. The
/// path is the sidecar's own: Cloud's content by id without a redirect, Data Center's by id and
/// the name as one segment. Two attachments of one name take `--id`.
#[tokio::test]
async fn an_attachment_reaches_the_agent_as_text_a_file_or_diagram_xml() {
    for cloud in [true, false] {
        let r = att_run(cloud, None).await;
        let cli = agent_cli(&r.f).await;
        let dir = tempfile::tempdir().unwrap();
        let get = |pick: &'static str, v: &'static str| {
            vec![
                "jira",
                "attachment",
                "get",
                "--target",
                "ops-att",
                "--key",
                "OPS-1",
                pick,
                v,
            ]
        };
        let (code, out, err) = sgw_agent_files(&cli, dir.path(), &get("--name", "notes.md")).await;
        assert_eq!(code, 0, "{err}");
        assert!(
            out.ends_with("# a\nb\n") || out.ends_with("# a\nb"),
            "{out:?}"
        );

        let (code, out, err) = sgw_agent_files(&cli, dir.path(), &get("--id", "902")).await;
        assert_eq!(code, 0, "{err}");
        let png = dir.path().join("shot.png");
        assert!(out.contains(&format!("wrote {}", png.display())), "{out}");
        assert_eq!(std::fs::read(&png).unwrap(), PNG);

        let (code, out, err) = sgw_agent_files(&cli, dir.path(), &get("--name", "Flow")).await;
        assert_eq!(code, 0, "{err}");
        assert!(out.contains(&mxfile(DRAWIO_UNPACKED)), "{out}");

        let (code, out, err) = sgw_agent_files(&cli, dir.path(), &get("--name", "../x")).await;
        assert_eq!(code, 0, "{err}");
        assert!(out.contains("dots"), "{out}");

        let (code, _, err) = sgw_agent_files(&cli, dir.path(), &get("--name", "dup.txt")).await;
        assert_ne!(code, 0);
        assert!(
            err.contains("OPS-1 has 2 attachments named \"dup.txt\"; give --id"),
            "{err}"
        );
        let (code, out, _) = sgw_agent_files(&cli, dir.path(), &get("--id", "906")).await;
        assert_eq!(code, 0);
        assert!(out.contains("second"), "{out}");

        let d = downloads(&r);
        let paths: Vec<&str> = d.iter().map(|s| s.path.as_str()).collect();
        let want: Vec<String> = if cloud {
            ["901", "902", "903", "908", "906"]
                .iter()
                .map(|i| format!("/rest/api/3/attachment/content/{i}?redirect=false"))
                .collect()
        } else {
            vec![
                "/secure/attachment/901/notes.md".into(),
                "/secure/attachment/902/shot.png".into(),
                "/secure/attachment/903/Flow.drawio".into(),
                "/secure/attachment/908/..%2Fx".into(),
                "/secure/attachment/906/dup.txt".into(),
            ]
        };
        assert_eq!(paths, want, "cloud {cloud}");
        let auth = if cloud { "Basic " } else { "Bearer dc-secret" };
        assert!(d.iter().all(|s| s.auth.starts_with(auth)), "{d:?}");
    }
}

/// `attachment_max`: at it, returned; over it as listed, refused before the download; listed
/// under it but larger when read, refused while read.
#[tokio::test]
async fn an_attachment_over_the_cap_is_refused() {
    for cloud in [true, false] {
        let r = att_run(cloud, None).await;
        let cli = agent_cli(&r.f).await;
        let dir = tempfile::tempdir().unwrap();
        let get = |v: &'static str| {
            vec![
                "jira",
                "attachment",
                "get",
                "--target",
                "ops-att",
                "--key",
                "OPS-1",
                "--name",
                v,
            ]
        };
        let (code, _, err) = sgw_agent_files(&cli, dir.path(), &get("at.bin")).await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            std::fs::read(dir.path().join("at.bin")).unwrap().len(),
            ATT_MAX
        );
        let before = downloads(&r).len();
        for name in ["over.bin", "big.bin"] {
            let (code, _, err) = sgw_agent_files(&cli, dir.path(), &get(name)).await;
            assert_ne!(code, 0);
            assert!(
                err.contains(&format!("larger than the {ATT_MAX} bytes")),
                "{err}"
            );
        }
        assert_eq!(downloads(&r).len(), before, "refused before the download");
        let (code, _, err) = sgw_agent_files(&cli, dir.path(), &get("lied.txt")).await;
        assert_ne!(code, 0);
        assert!(
            err.contains(&format!("larger than the {ATT_MAX} bytes")),
            "{err}"
        );
        assert!(!dir.path().join("lied.txt").exists());
    }
}

/// A redirect is not followed: to another host, said with that host only (not its token); to
/// a page of Jira's own, said as the credential's.
#[tokio::test]
async fn a_redirected_download_is_said_not_followed() {
    for cloud in [true, false] {
        let r = att_run(cloud, None).await;
        let cli = agent_cli(&r.f).await;
        let get = [
            "jira",
            "attachment",
            "get",
            "--target",
            "ops-att",
            "--key",
            "OPS-1",
            "--name",
            "notes.md",
        ];
        r.jira.lock().unwrap().download_redirect =
            Some("https://media.example/file/9?token=TOPSECRET".into());
        let (code, _, err) = sgw_agent(&cli, &get).await;
        assert_ne!(code, 0);
        assert!(
            err.contains("sent the download of \"notes.md\" to media.example; the sidecar follows no redirect")
                && !err.contains("TOPSECRET"),
            "{err}"
        );
        r.jira.lock().unwrap().download_redirect = Some("/login.jsp?os_destination=x".into());
        let (code, _, err) = sgw_agent(&cli, &get).await;
        assert_ne!(code, 0);
        assert!(
            err.contains("a sign-in page") && err.contains("sgw check"),
            "{err}"
        );
    }
}

/// Data Center under a context path: the download is there too.
#[tokio::test]
async fn a_download_under_a_context_path() {
    let r = att_run(false, Some(("/jira", "/jira"))).await;
    let cli = agent_cli(&r.f).await;
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "jira",
            "attachment",
            "get",
            "--target",
            "ops-att",
            "--key",
            "OPS-1",
            "--name",
            "notes.md",
        ],
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("# a"), "{out}");
    let d = downloads(&r);
    assert_eq!(
        d.last().unwrap().path,
        "/jira/secure/attachment/901/notes.md"
    );
}

/// `issue show` lists the attachments as Confluence's page does: a count, the first 20 a line
/// each, `referenced` where the description shows one, and the command for the rest.
#[tokio::test]
async fn show_lists_the_attachments() {
    for cloud in [true, false] {
        let r = att_run(cloud, None).await;
        {
            let mut j = r.jira.lock().unwrap();
            j.issues.get_mut("OPS-1").unwrap()["fields"]["description"] = if cloud {
                json!({"type": "doc", "version": 1, "content": [{"type": "mediaSingle", "content": [
                    {"type": "media", "attrs": {"type": "file", "id": "uuid-1", "alt": "shot.png"}}]}]})
            } else {
                json!("see !shot.png!")
            };
        }
        let cli = agent_cli(&r.f).await;
        let show = |key: &'static str, more: &'static [&'static str]| {
            let mut a = vec!["jira", "issue", "show", "--target", "ops-att", "--key", key];
            a.extend(more);
            a
        };
        let (code, md, err) = sgw_agent(&cli, &show("OPS-1", &[])).await;
        assert_eq!(code, 0, "{err}");
        assert!(
            md.contains("\n## Attachments\n\nAttachments: 10\n- notes.md | text/markdown | 6 bytes\n- shot.png | image/png | 11 bytes | referenced\n"),
            "cloud {cloud}: {md}"
        );
        let (code, text, _) = sgw_agent(&cli, &show("OPS-1", &["--format", "text"])).await;
        assert_eq!(code, 0);
        assert!(
            text.contains("\nAttachments: 10\n- notes.md | text/markdown | 6 bytes\n"),
            "{text}"
        );
        let (code, md, _) = sgw_agent(&cli, &show("OPS-3", &[])).await;
        assert_eq!(code, 0);
        assert!(
            md.contains("Attachments: 25\n")
                && md.contains("\n5 more: issue attachments --target ops-att --key OPS-3\n"),
            "{md}"
        );
        assert_eq!(
            md.lines().filter(|l| l.starts_with("- f")).count(),
            20,
            "{md}"
        );
        let (code, md, _) = sgw_agent(&cli, &show("OPS-5", &[])).await;
        assert_eq!(code, 0);
        assert!(md.contains("\n## Attachments\n\nAttachments: 0\n"), "{md}");
        let (_, js, _) = sgw_agent(&cli, &show("OPS-1", &["--json"])).await;
        let v: Value = serde_json::from_str(&js).unwrap();
        let a = &v["items"][0]["attachments"];
        assert_eq!(
            (a["count"].clone(), a["more"].clone()),
            (json!(10), json!(false))
        );
        assert_eq!(a["shown"][1]["referenced"], true);
        assert!(downloads(&r).is_empty());
    }
}

/// #685 review: a name a URL would read as a step (`..`, `.`) is not put in Data Center's path
/// (escaped, a URL still reads `%2E%2E` as one): refused, nothing asked. Others go as one
/// segment, as the mock receives it. Cloud fetches each by id. `--name Flow` with two
/// `Flow.drawio` is refused as `find` would pick one: give `--id`.
#[tokio::test]
async fn names_stay_one_segment_and_a_drawio_name_twice_takes_an_id() {
    for cloud in [true, false] {
        let r = att_run(cloud, None).await;
        let cli = agent_cli(&r.f).await;
        let get = |pick: &'static str, v: &'static str| {
            vec![
                "jira",
                "attachment",
                "get",
                "--target",
                "ops-att",
                "--key",
                "OPS-6",
                pick,
                v,
            ]
        };
        for (name, id, dc) in [
            ("100%", "913", "/secure/attachment/913/100%25"),
            ("a/b", "914", "/secure/attachment/914/a%2Fb"),
            ("図.png", "915", "/secure/attachment/915/%E5%9B%B3.png"),
        ] {
            let (code, out, err) = sgw_agent(&cli, &get("--name", name)).await;
            assert_eq!(code, 0, "{name}: {err}");
            assert!(out.contains(&format!("file {id}")), "{name}: {out}");
            let want = if cloud {
                format!("/rest/api/3/attachment/content/{id}?redirect=false")
            } else {
                dc.to_string()
            };
            assert_eq!(downloads(&r).last().unwrap().path, want, "{name}");
        }
        for (name, id) in [("..", "911"), (".", "912")] {
            let before = downloads(&r).len();
            let (code, out, err) = sgw_agent(&cli, &get("--id", id)).await;
            if cloud {
                assert_eq!(code, 0, "{name}: {err}");
                assert!(out.contains(&format!("file {id}")), "{out}");
            } else {
                assert_ne!(code, 0, "{name}: {out}");
                assert!(
                    err.contains("cannot be put in Data Center's download path"),
                    "{err}"
                );
                assert_eq!(downloads(&r).len(), before, "{name}");
            }
        }
        let (code, _, err) = sgw_agent(&cli, &get("--name", "Flow")).await;
        assert_ne!(code, 0);
        assert!(
            err.contains("OPS-6 has 2 attachments named \"Flow\"; give --id"),
            "{err}"
        );
        let (code, out, err) = sgw_agent(&cli, &get("--id", "917")).await;
        assert_eq!(code, 0, "{err}");
        assert!(out.contains("Start &amp; end"), "{out}");
    }
}

/// #685 review: an issue the target leaves out by type, one Jira refuses the sidecar (403) and
/// one in another project answer alike.
#[tokio::test]
async fn an_excluded_type_and_a_jira_403_answer_as_outside() {
    for cloud in [true, false] {
        let r = att_run(cloud, None).await;
        r.jira.lock().unwrap().forbidden = vec!["OPS-5".into()];
        let cli = agent_cli(&r.f).await;
        let mut answers = Vec::new();
        for key in ["OTHER-1", "OPS-2", "OPS-5"] {
            for args in [
                vec![
                    "jira",
                    "issue",
                    "attachments",
                    "--target",
                    "ops-nobug",
                    "--key",
                    key,
                ],
                vec![
                    "jira",
                    "attachment",
                    "get",
                    "--target",
                    "ops-nobug",
                    "--key",
                    key,
                    "--id",
                    "950",
                ],
            ] {
                let (code, out, err) = sgw_agent(&cli, &args).await;
                let err = err
                    .replace("issue attachments", "C")
                    .replace("attachment get", "C");
                answers.push((code, out, err));
            }
        }
        assert_ne!(answers[0].0, 0);
        assert!(
            answers[0].2.contains("not in the target ops-nobug"),
            "{answers:?}"
        );
        assert!(
            answers.iter().all(|a| *a == answers[0]),
            "cloud {cloud}: {answers:#?}"
        );
        assert!(downloads(&r).is_empty());
    }
}

/// #685 review: `--next` at or past the end: no lines, and the count said.
#[tokio::test]
async fn a_next_past_the_end_says_the_count() {
    let r = att_run(false, None).await;
    let cli = agent_cli(&r.f).await;
    for n in ["25", "30"] {
        let (code, out, err) = sgw_agent(
            &cli,
            &[
                "jira",
                "issue",
                "attachments",
                "--target",
                "ops-att",
                "--key",
                "OPS-3",
                "--next",
                n,
            ],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert!(!out.contains(" | "), "{out}");
        assert!(
            out.contains(&format!(
                "OPS-3 has 25 attachments; --next {n} is past the last"
            )),
            "{out}"
        );
    }
}

/// #685 review: a redirect to the Jira host itself, written as a whole URL, is a page of its own.
#[tokio::test]
async fn a_redirect_to_the_jira_host_is_a_sign_in_page() {
    for cloud in [true, false] {
        let r = att_run(cloud, None).await;
        r.jira.lock().unwrap().download_redirect =
            Some(format!("https://{}/login.jsp?x=1", HOST.to_uppercase()));
        let cli = agent_cli(&r.f).await;
        let (code, _, err) = sgw_agent(
            &cli,
            &[
                "jira",
                "attachment",
                "get",
                "--target",
                "ops-att",
                "--key",
                "OPS-1",
                "--name",
                "notes.md",
            ],
        )
        .await;
        assert_ne!(code, 0);
        assert!(
            err.contains("a sign-in page") && err.contains("sgw check"),
            "{err}"
        );
    }
}

/// #685 review: with masking on, a text attachment is masked; a binary (not UTF-8) is written
/// byte for byte, unmasked; the cap's message on a file larger than listed gives no size.
#[tokio::test]
async fn text_is_masked_and_a_binary_is_written_as_it_is() {
    use sekimore_relay::redact::PLACEHOLDER;
    for cloud in [true, false] {
        let r = att_run_with(cloud, None, "  redact: secrets\n").await;
        let cli = agent_cli(&r.f).await;
        let dir = tempfile::tempdir().unwrap();
        let get = |v: &'static str| {
            vec![
                "jira",
                "attachment",
                "get",
                "--target",
                "ops-att",
                "--key",
                "OPS-6",
                "--name",
                v,
            ]
        };
        let (code, out, err) = sgw_agent_files(&cli, dir.path(), &get("cred.txt")).await;
        assert_eq!(code, 0, "{err}");
        assert!(
            !out.contains("Hunter22x") && out.contains(PLACEHOLDER),
            "{out}"
        );
        let (code, _, err) = sgw_agent_files(&cli, dir.path(), &get("cred.bin")).await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            std::fs::read(dir.path().join("cred.bin")).unwrap(),
            CRED_BIN
        );
        let (code, _, err) = sgw_agent_files(
            &cli,
            dir.path(),
            &[
                "jira",
                "attachment",
                "get",
                "--target",
                "ops-att",
                "--key",
                "OPS-1",
                "--name",
                "lied.txt",
            ],
        )
        .await;
        assert_ne!(code, 0);
        assert!(
            err.contains(&format!("\"lied.txt\" is larger than the {ATT_MAX} bytes")),
            "{err}"
        );
    }
}

/// #715: Cloud's raw body with `relay.redact`: masked by its structure, it still parses as JSON,
/// and a `Password` column's cells are masked, as `sgw-agent` prints it.
#[tokio::test]
async fn raw_adf_is_masked_and_stays_json() {
    use sekimore_relay::redact::PLACEHOLDER;
    let r = start_with(true, None, "  redact: secrets\n").await;
    let cell = |t: &str, kind: &str| json!({"type": kind, "content": [{"type": "paragraph", "content": [{"type": "text", "text": t}]}]});
    r.jira.lock().unwrap().issues.get_mut("OPS-1").unwrap()["fields"]["description"] = json!({
        "type": "doc", "version": 1, "content": [
            {"type": "paragraph", "content": [{"type": "text", "text": "db password: Hunter22x"}]},
            {"type": "table", "content": [
                {"type": "tableRow", "content": [cell("User", "tableHeader"), cell("Password", "tableHeader")]},
                {"type": "tableRow", "content": [cell("svc", "tableCell"), cell("Tr0ub4dor9", "tableCell")]}
            ]},
            // escaped line breaks in the raw JSON: decoded before the rules read it
            {"type": "codeBlock", "content": [{"type": "text", "text": "user: svc\npassword: Pl0ugh5x9\ntoken\tghp_a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2"}]}
        ]
    });
    let cli = cli_for(&r).await;
    let (code, raw, err) = sgw_agent(
        &cli,
        &[
            "jira", "issue", "show", "--target", "ops", "--key", "OPS-1", "--format", "raw",
        ],
    )
    .await;
    assert_eq!(code, 0, "{err}");
    for s in ["Hunter22x", "Tr0ub4dor9", "Pl0ugh5x9", "a1B2a1B2"] {
        assert!(!raw.contains(s), "{s} in {raw}");
    }
    let body = raw
        .split("\ndescription:\n")
        .nth(1)
        .unwrap()
        .split("\n\n")
        .next()
        .unwrap();
    let v: Value = serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body}"));
    assert_eq!(
        v["content"][1]["content"][1]["content"][1]["content"][0]["content"][0]["text"],
        PLACEHOLDER
    );
    assert_eq!(
        v["content"][1]["content"][1]["content"][0]["content"][0]["content"][0]["text"],
        "svc"
    );
    assert!(raw.contains("value(s) that look like secrets"), "{raw}");
}

// ---- #743: several instances of the plugin ------------------------------------------------

const OLD_HOST: &str = "jira-old.example";

/// Two instances of the Jira plugin, `jira` (Cloud, at [`HOST`]) and `jira-legacy` (Data
/// Center, at [`OLD_HOST`]), each run as `sekimore-relay sidecar jira --name <instance>` would
/// run it, and configured with `plugin:` (resources and sockets left to the gateway but the
/// socket, which the test puts in a directory of its own).
struct Two {
    f: ApiFixture,
    cloud: Mock,
    dc: Mock,
    legacy: Arc<CommandSidecar>,
}

async fn start_two(legacy_server: impl FnOnce(&Path, SocketAddr)) -> Two {
    start_two_denying(legacy_server, "").await
}

/// #849: [`start_two`], with the project-wide `deny` (the keys, comma-separated)
async fn start_two_denying(legacy_server: impl FnOnce(&Path, SocketAddr), deny: &str) -> Two {
    let (cloud, dc) = (mock_jira(), mock_jira());
    let (a, b) = (
        serve_mock(cloud.clone(), true).await,
        serve_mock(dc.clone(), false).await,
    );
    let tmp = tempfile::tempdir().unwrap();
    // each plugin on its own volume (#743): <root>/<instance>/plugin.sock
    let (sock_a, sock_b) = (
        tmp.path().join("jira/plugin.sock"),
        tmp.path().join("jira-legacy/plugin.sock"),
    );
    for s in [&sock_a, &sock_b] {
        std::fs::create_dir_all(s.parent().unwrap()).unwrap();
    }
    let listener = sekimore_relay::forge::sidecar::bind(&sock_a).unwrap();
    let server = Server::new("jira", builtin::kind("jira").unwrap(), Some(a.to_string()));
    tokio::spawn(builtin::run(listener, Arc::new(server.plain_http())));
    legacy_server(&sock_b, b);
    let text = format!(
        r#"
allow_domains: [{HOST}, {OLD_HOST}]
domain_handlers:
  github.com: {{ handler: github }}
  {HOST}: {{ handler: https-relay }}
  {OLD_HOST}: {{ handler: https-relay }}
relay:
  plugin_socket_root: {root}
  sidecars:
    jira:
      plugin: jira
      socket: {}
      host: {HOST}
      deployment: cloud
      credentials: {{ email: "{{jira/email}}", api_token: "{{jira/api_token}}" }}
    jira-legacy:
      plugin: jira
      socket: {}
      host: {OLD_HOST}
      deployment: datacenter
      credentials: {{ token: "{{jira-legacy/token}}" }}
  project:
    name: case-jira-two
    repos:
      - {{ name: LibOrg/awesome-lib, mode: read-write }}
    permissions:
      allow: [pr:create]
      deny: [{deny}]
      jira:
        ops: {{ project: OPS, allow: [read] }}
      jira-legacy:
        old-ops: {{ project: OPS, allow: [read, comment] }}
"#,
        sock_a.display(),
        sock_b.display(),
        root = tmp.path().display()
    );
    let r = sekimore_relay::config::parse(Path::new("t.yml"), &text)
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(r.relay.sidecars["jira-legacy"].resources, ["jira-legacy"]);
    let vars = Vars::new();
    vars.replace_all(HashMap::from([
        (
            "jira/email".to_string(),
            State::Set("bot@example.com".into()),
        ),
        (
            "jira/api_token".to_string(),
            State::Set("cloud-secret".into()),
        ),
        (
            "jira-legacy/token".to_string(),
            State::Set("old-dc-secret".into()),
        ),
    ]));
    let project = r.project.clone();
    let sidecars = r.relay.sidecars.clone();
    let held: Arc<Mutex<Option<Arc<CommandSidecar>>>> = Arc::default();
    let keep = held.clone();
    let for_sidecars = project.clone();
    let f = start_api_with_commands(
        project,
        BootstrapMode::Auto,
        true,
        vec![],
        None,
        Forge::BuiltIn,
        move |audit| {
            let mut out = BTreeMap::new();
            for (name, s) in &sidecars {
                let c = Arc::new(CommandSidecar::configured(
                    name,
                    s,
                    &for_sidecars,
                    vars.clone(),
                    audit.clone(),
                ));
                if name == "jira-legacy" {
                    *keep.lock().unwrap() = Some(c.clone());
                }
                out.insert(name.clone(), c);
            }
            out
        },
    )
    .await;
    std::mem::forget(tmp);
    let legacy = held.lock().unwrap().take().unwrap();
    Two {
        f,
        cloud,
        dc,
        legacy,
    }
}

async fn call_two(t: &Two, path: &str, args: Value, target: &str) -> (u16, ApiResponse) {
    let req = ApiRequest {
        args: args.as_object().unwrap().clone(),
        target: target.into(),
        ..ApiRequest::default()
    };
    post(t.f.addr, path, Some(&t.f.token), &req).await
}

/// Two instances of one plugin side by side: each reaches its own host with its own
/// credential and deployment, each is granted by its own targets, and a grant on one never
/// reaches the other.
#[tokio::test]
async fn two_instances_of_the_plugin_each_reach_their_own_jira_with_their_own_grants() {
    let t = start_two(|sock, addr| {
        let listener = sekimore_relay::forge::sidecar::bind(sock).unwrap();
        let server = Server::new(
            "jira-legacy",
            builtin::kind("jira").unwrap(),
            Some(addr.to_string()),
        );
        tokio::spawn(builtin::run(listener, Arc::new(server.plain_http())));
    })
    .await;
    // the second instance serves the resource named after it
    let d = t.legacy.describe().await.unwrap();
    assert_eq!(d.resources, ["jira-legacy"]);
    assert!(d.guide.starts_with("## jira-legacy"), "{}", d.guide);

    let show = json!({"format": "text", "key": "OPS-1"});
    let (code, resp) = call_two(&t, "/x/jira/issue/show", show.clone(), "ops").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let (code, resp) = call_two(&t, "/x/jira-legacy/issue/show", show.clone(), "old-ops").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let (cloud, dc) = (
        t.cloud.lock().unwrap().seen.clone(),
        t.dc.lock().unwrap().seen.clone(),
    );
    assert!(!cloud.is_empty() && !dc.is_empty());
    assert!(
        cloud.iter().all(|s| s.host == HOST
            && s.auth.starts_with("Basic ")
            && s.path.starts_with("/rest/api/3/")),
        "{cloud:?}"
    );
    assert!(
        dc.iter().all(|s| s.host == OLD_HOST
            && s.auth == "Bearer old-dc-secret"
            && s.path.starts_with("/rest/api/2/")),
        "{dc:?}"
    );

    // each instance's targets are its own: a comment is granted on old-ops only
    let comment = json!({"key": "OPS-1", "body": "b"});
    let (code, resp) = call_two(&t, "/x/jira/issue/comment", comment.clone(), "ops").await;
    assert_eq!(code, 403, "{:?}", resp.raw);
    let (code, resp) = call_two(
        &t,
        "/x/jira-legacy/issue/comment",
        comment.clone(),
        "old-ops",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    // and a target of one instance is not the other's
    for (path, target) in [
        ("/x/jira/issue/show", "old-ops"),
        ("/x/jira-legacy/issue/show", "ops"),
    ] {
        let (code, resp) = call_two(&t, path, show.clone(), target).await;
        assert_eq!(code, 403, "{path} {target}: {:?}", resp.raw);
    }
    let writes = |m: &Mock| {
        m.lock()
            .unwrap()
            .seen
            .iter()
            .filter(|s| s.method == "POST" && s.path.contains("/comment"))
            .count()
    };
    assert_eq!((writes(&t.cloud), writes(&t.dc)), (0, 1));
}

/// #849: a project-wide deny names an instance by its resource, its name: `jira-legacy:comment`
/// takes `comment` off the `jira-legacy` targets and nothing else, and `jira:read` takes `read`
/// off the `jira` targets and leaves `jira-legacy`'s. At `whoami` and at the call.
#[tokio::test]
async fn a_project_wide_deny_on_one_instance_leaves_the_other_alone() {
    let legacy = |sock: &Path, addr: SocketAddr| {
        let listener = sekimore_relay::forge::sidecar::bind(sock).unwrap();
        let server = Server::new(
            "jira-legacy",
            builtin::kind("jira").unwrap(),
            Some(addr.to_string()),
        );
        tokio::spawn(builtin::run(listener, Arc::new(server.plain_http())));
    };
    let show = json!({"format": "text", "key": "OPS-1"});
    let comment = json!({"key": "OPS-1", "body": "b"});
    async fn whoami(t: &Two) -> String {
        let cli = agent_cli(&t.f).await;
        let (code, out, err) = sgw_agent(&cli, &["whoami"]).await;
        assert_eq!(code, 0, "{err}");
        out
    }

    let t = start_two_denying(legacy, "jira-legacy:comment").await;
    let out = whoami(&t).await;
    assert!(out.lines().any(|l| l == "  jira  ops: read"), "{out}");
    assert!(
        out.lines().any(|l| l == "  jira-legacy  old-ops: read"),
        "{out}"
    );
    let (code, resp) = call_two(&t, "/x/jira-legacy/issue/comment", comment, "old-ops").await;
    assert_eq!(code, 403, "{:?}", resp.raw);
    assert!(
        resp.error
            .as_deref()
            .unwrap_or_default()
            .contains("by the project-wide deny jira-legacy:comment"),
        "{:?}",
        resp.error
    );
    let (code, resp) = call_two(&t, "/x/jira-legacy/issue/show", show.clone(), "old-ops").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let (code, resp) = call_two(&t, "/x/jira/issue/show", show.clone(), "ops").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert!(t
        .dc
        .lock()
        .unwrap()
        .seen
        .iter()
        .all(|s| !(s.method == "POST" && s.path.contains("/comment"))));

    let t = start_two_denying(legacy, "jira:read").await;
    let out = whoami(&t).await;
    assert!(out.lines().any(|l| l == "  jira  ops: (none)"), "{out}");
    assert!(
        out.lines()
            .any(|l| l == "  jira-legacy  old-ops: comment read"),
        "{out}"
    );
    let (code, resp) = call_two(&t, "/x/jira/issue/show", show.clone(), "ops").await;
    assert_eq!(code, 403, "{:?}", resp.raw);
    assert!(
        resp.error
            .as_deref()
            .unwrap_or_default()
            .contains("by the project-wide deny jira:read"),
        "{:?}",
        resp.error
    );
    assert!(t.cloud.lock().unwrap().seen.is_empty());
    let (code, resp) = call_two(&t, "/x/jira-legacy/issue/show", show, "old-ops").await;
    assert_eq!(code, 200, "{:?}", resp.error);
}

/// #743: a Jira sidecar from before plugin instances describes the kind's resource whatever it
/// is named: as `jira-legacy` it claims `jira`, which the configuration does not give it, and is
/// not connected (503, nothing sent), with what to do.
#[tokio::test]
async fn an_older_sidecar_as_a_second_instance_is_refused_until_updated() {
    let t = start_two(|sock, _| {
        let listener = tokio::net::UnixListener::bind(sock).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let svc =
                        hyper::service::service_fn(|_req: Request<hyper::body::Incoming>| async {
                            // the describe of a build that ignores the resources header
                            let d =
                                builtin::describe(builtin::kind("jira").unwrap(), "jira-legacy");
                            Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                                Bytes::from(serde_json::to_vec(&d).unwrap()),
                            )))
                        });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
    })
    .await;
    let (code, resp) = call_two(
        &t,
        "/x/jira-legacy/issue/show",
        json!({"key": "OPS-1"}),
        "old-ops",
    )
    .await;
    assert_eq!(code, 503, "{:?}", resp.raw);
    let e = resp.error.unwrap();
    assert!(e.contains("jira-legacy sidecar is not connected"), "{e}");
    assert!(e.contains("\"jira\""), "{e}");
    assert!(e.contains("as a plugin from before instances did"), "{e}");
    assert!(t.dc.lock().unwrap().seen.is_empty());
    // the first instance is not held back by it
    let (code, resp) = call_two(&t, "/x/jira/issue/show", json!({"key": "OPS-1"}), "ops").await;
    assert_eq!(code, 200, "{:?}", resp.error);
}
