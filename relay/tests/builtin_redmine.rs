//! #595: the Redmine built-in end to end — `config.yml`, the gateway's decision on a target, the
//! built-in sidecar on its socket, and a local mock of Redmine behind it (plain HTTP).
//!
//! The mock's projects:
//!
//! ```text
//! platform (1)            ops (5)        other (6)
//! ├── platform-api (2)
//! └── platform-secret (3)
//!     └── platform-secret-child (4)
//! ```
//!
//! and one issue in each: #10 platform, #11 platform-api, #12 platform-secret,
//! #13 platform-secret-child, #14 ops, #15 other.

mod common;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use common::*;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response};
use hyper_util::rt::TokioIo;
use sekimore_relay::api::types::{ApiRequest, ApiResponse};
use sekimore_relay::config::BootstrapMode;
use sekimore_relay::forge::builtin::{self, Server};
use sekimore_relay::forge::command::CommandSidecar;
use sekimore_relay::vars::{State, Vars};
use serde_json::{json, Value};

const KEY: &str = "redmine/api_key";
const SECRET: &str = "rk-not-for-the-audit";
const HOST: &str = "redmine.test";

const TARGETS: &str = r#"
      redmine:
        ops:
          project: ops
          allow: [read, comment, status, update, create]
          transitions: { New: [In Progress] }
          fields: [subject]
        platform:
          project: platform
          subprojects: true
          exclude: [platform-secret]
          allow: [read, comment]
        plat-only: { project: platform, allow: [read] }
        commenter: { project: ops, allow: [comment] }
        ops-fields: { project: ops, allow: [update], fields: [subject, cf_3, cf_4, is_private, estimated_hours, tracker_id] }
        ops-tracker: { project: ops, allow: [update], transitions: { New: [In Progress] }, fields: [tracker_id] }
        hidden: { project: hidden-child, allow: [read, comment] }
        lost: { project: lost-child, allow: [read, comment] }
"#;

fn config(sock: &Path) -> String {
    config_at(sock, None)
}

fn config_at(sock: &Path, path: Option<&str>) -> String {
    config_with(sock, path, TARGETS)
}

/// #675: with targets of the test's own
fn config_with(sock: &Path, path: Option<&str>, targets: &str) -> String {
    let path = path.map(|p| format!("path: {p}")).unwrap_or_default();
    format!(
        r#"
allow_domains: [{HOST}]
domain_handlers:
  github.com: {{ handler: github }}
  {HOST}: {{ handler: https-relay }}
relay:
  sidecars:
    redmine:
      builtin: redmine
      socket: {}
      resources: [redmine]
      host: {HOST}
      {path}
      credentials:
        api_key: "{{{KEY}}}"
  project:
    name: case-redmine
    repos:
      - {{ name: LibOrg/awesome-lib, mode: read-write }}
    permissions:
      allow: [pr:create]
{targets}"#,
        sock.display()
    )
}

// ---- the mock Redmine ---------------------------------------------------------------------

#[derive(Default)]
struct Mock {
    /// id → (identifier, parent)
    projects: BTreeMap<u64, (String, Option<u64>)>,
    /// id → issue (`project_id`, `subject`, `status_id`, `priority_id`, notes)
    issues: BTreeMap<u64, Value>,
    /// Every request: method, path with query, the key header
    seen: Vec<(String, String, String)>,
    /// A Redmine that ignores `subproject_id` and answers every issue
    leaky: bool,
    /// A Redmine whose workflow drops a status change and still answers 204
    drops_status: bool,
    /// #666: the sub-URI it is served under; anything outside it is a 404
    prefix: String,
    /// #675: a Redmine whose page holds at most this many, whatever `limit` asks
    page_cap: Option<usize>,
    /// #675: a Redmine that answers a listing without `total_count`
    no_total: bool,
    /// #675: projects the key cannot read: id → the status Redmine answers (403, 404)
    hidden: HashMap<u64, u16>,
    /// #675: an older Redmine, whose issue has no `allowed_statuses`
    no_allowed_statuses: bool,
    /// #675: someone else sets this status just before the sidecar's status change lands
    race_status: Option<u64>,
    /// #675: once a PUT is taken, reading an issue fails (500)
    read_back_fails: bool,
    put_taken: bool,
    /// #675: fields a PUT drops, as Redmine does a field the account may not set
    ignores: Vec<String>,
    /// #718: a Redmine behind a rate limit: every request is answered 429 with this
    /// `Retry-After`
    limited: Option<&'static str>,
    /// #905: an older Redmine whose `updated_on` / `created_on` filter takes a date only and
    /// answers a date-time with 422
    dates_by_day: bool,
    /// #905: a Redmine whose `updated_on` / `created_on` filter takes no form at all
    no_date_filter: bool,
    /// #905: the 422's words in Japanese, as Redmine answers in the account's language
    ja: bool,
    /// #905: an older Redmine that ignores `parent_id`
    ignores_parent: bool,
    /// #905: a Redmine that takes `updated_on` / `created_on` and ignores it
    ignores_dates: bool,
    /// #905: a Redmine that ignores `status_id`
    ignores_status: bool,
    /// #905: a Redmine that ignores `due_date`
    ignores_due: bool,
    /// #905: a Redmine that refuses `tracker_id` (422), as it does a value it cannot read
    refuses_tracker: bool,
    /// #903: id → time entry (`project_id`, `issue_id`, `user_id`, `activity_id`, `hours`,
    /// `spent_on`, `comments`)
    time_entries: BTreeMap<u64, Value>,
    /// #903: a Redmine whose page of time entries holds at most this many
    time_page_cap: Option<usize>,
    /// #903: the bodies of every POST and PUT of a time entry, as sent
    time_bodies: Vec<Value>,
    /// #903: a Redmine whose order moves while it is paged: a later page starts one early, as
    /// when an entry is added on top
    time_unstable: bool,
    /// #903 (L4): a PUT of a time entry that also moves it to another issue
    time_moves_on_put: Option<&'static str>,
    /// #903: a Redmine that refuses `id` as a time entry sort key (422)
    sort_rejects_id: bool,
    /// #903: a Redmine that takes `id` as a sort key and ignores it: within a day, its own order
    /// (the lowest id first here)
    sort_ignores_id: bool,
}

/// #903: the time entry activities, as `/enumerations/time_entry_activities.json` lists them
/// (shape from Redmine's API docs, as remembered: `[{id, name, is_default, active}]`); 10 is no
/// longer in use
const ACTIVITIES: &[(u64, &str, bool)] = &[
    (8, "Design", true),
    (9, "Development", true),
    (10, "Retired", false),
];

/// #903 (M2): ops's (5) own activity standing in for the site's Design (8): (id, name, parent,
/// project). Shape as remembered: `project.time_entry_activities: [{id, name, parent_id?}]`
/// 12 is ops's own Development as Redmine may list it: `{id, name}` with no `parent_id`, matched
/// to the site's by its name
const PROJECT_ACTIVITIES: &[(u64, &str, Option<u64>, u64)] =
    &[(11, "Design", Some(8), 5), (12, "Development", None, 5)];

/// #903: the users time is spent by: 1 is the API key's account
fn user_name(id: u64) -> String {
    match id {
        1 => "Bot".into(),
        7 => "Ann".into(),
        n => format!("user {n}"),
    }
}

/// #676: two trackers whose names differ only in case, as an instance may have
const TRACKERS: &[(u64, &str)] = &[(1, "Bug"), (2, "Feature"), (4, "BUG")];
const PRIORITIES: &[(u64, &str)] = &[(1, "Low"), (2, "Normal"), (3, "High")];
/// #716: the trackers each project enables, as `GET /projects/{id}.json?include=trackers` lists
/// them (shape as remembered: `project.trackers: [{id, name}]`); other (6) has one of its own
const PROJECT_TRACKERS: &[(u64, &[u64])] =
    &[(1, &[1, 2]), (2, &[1, 2]), (5, &[1, 2, 4]), (6, &[9])];
/// #716: trackers only some projects enable
const MORE_TRACKERS: &[(u64, &str)] = &[(9, "障害")];
/// #676: (project, list, id, name): versions and categories are a project's own. #716: shared
/// versions ([`SHARED_VERSIONS`]) are listed under the projects they are shared with too, each
/// with its own `project`
const PROJECT_NAMES: &[(u64, &str, u64, &str)] = &[
    (5, "versions", 10, "1.0"),
    (5, "versions", 11, "2.0"),
    (1, "versions", 20, "2026-Q1"),
    (6, "versions", 30, "9.9"),
    (6, "versions", 31, "共有版"),
    (3, "versions", 25, "secret-1.0"),
    (2, "versions", 27, "api-1.0"),
    (5, "issue_categories", 40, "backend"),
    (5, "issue_categories", 41, "frontend"),
    (5, "issue_categories", 42, "画面"),
    (6, "issue_categories", 50, "secret-cat"),
];
/// #716: (version, its `sharing`, the projects it is listed under besides its own; none: every
/// one). 31 is other's, shared system-wide; 25 is platform-secret's and 27 platform-api's, each
/// shared with the platform tree.
const SHARED_VERSIONS: &[(u64, &str, &[u64])] = &[
    (31, "system", &[]),
    (25, "tree", &[1, 2, 3, 4]),
    (27, "tree", &[1, 2, 3, 4]),
];

fn shared_with(version: u64, project: u64) -> Option<&'static str> {
    SHARED_VERSIONS
        .iter()
        .find(|(v, _, to)| *v == version && (to.is_empty() || to.contains(&project)))
        .map(|(_, sharing, _)| *sharing)
}

const STATUSES: &[(u64, &str)] = &[
    (1, "New"),
    (2, "In Progress"),
    (3, "Resolved"),
    (5, "Closed"),
];

impl Mock {
    fn new() -> Self {
        let mut m = Mock::default();
        for (id, ident, parent) in [
            (1, "platform", None),
            (2, "platform-api", Some(1)),
            (3, "platform-secret", Some(1)),
            (4, "platform-secret-child", Some(3)),
            (5, "ops", None),
            (6, "other", None),
            // #675: projects under a parent the key cannot read
            (7, "hidden-child", Some(8)),
            (8, "hidden-parent", None),
            (9, "lost-child", Some(16)),
            (16, "lost-parent", None),
        ] {
            m.projects.insert(id, (ident.to_string(), parent));
        }
        m.hidden.insert(8, 403);
        m.hidden.insert(16, 404);
        // #673: when each changed, who wrote it (user 1 is the API key's account), who has it
        for (id, project, updated, author, assignee) in [
            (10, 1, "2026-12-01T10:00:00Z", 1, Some(7)),
            (11, 2, "2026-11-20T00:00:00Z", 7, None),
            (12, 3, "2026-12-01T10:00:00Z", 1, Some(1)),
            (13, 4, "2026-11-01T00:00:00Z", 7, None),
            (14, 5, "2026-11-30T23:59:59Z", 1, Some(1)),
            (15, 6, "2026-12-01T00:00:00Z", 7, None),
            // #675: in projects whose parent the key cannot read
            (20, 7, "2026-11-01T00:00:00Z", 7, None),
            (21, 9, "2026-11-01T00:00:00Z", 7, None),
        ] {
            m.issues.insert(
                id,
                json!({"project_id": project, "subject": format!("issue {id}"), "status_id": 1,
                       "priority_id": 2, "notes": [], "updated_on": updated,
                       "author_id": author, "assigned_to_id": assignee,
                       "fields": {}, "details": []}),
            );
        }
        // #675: 11 is a child of the excluded 12, was moved from other (6), and relates to 15
        let i = m.issues.get_mut(&11).unwrap();
        i["parent_id"] = json!(12);
        i["details"] = json!([
            {"property": "attr", "name": "project_id", "old_value": "6", "new_value": "2"},
            {"property": "relation", "name": "relates", "new_value": "15"},
            {"property": "attr", "name": "subject", "old_value": "old", "new_value": "issue 11"},
        ]);
        // #675: 14 has a field of several values
        m.issues.get_mut(&14).unwrap()["fields"] = json!({"cf_4": ["a"]});
        // #903: spent time. 113 is on platform (1) but on issue #12, which is in the excluded
        // platform-secret: an entry whose issue is outside the target
        for (id, project, issue, user, activity, hours, on, comments) in [
            (100, 5, Some(14), 1, 9, 1.5, "2026-11-30", "fix"),
            (101, 5, None, 1, 8, 2.0, "2026-12-01", "plan"),
            (
                102,
                5,
                Some(14),
                7,
                9,
                0.5,
                "2026-12-01",
                "review, with \"quotes\"",
            ),
            (103, 5, None, 7, 11, 3.0, "2026-12-02", ""),
            (104, 5, Some(14), 1, 9, 1.0, "2026-12-02", ""),
            (110, 1, Some(10), 1, 9, 1.0, "2026-12-01", ""),
            (111, 2, Some(11), 7, 9, 2.0, "2026-12-01", ""),
            (112, 3, Some(12), 1, 9, 4.0, "2026-12-01", ""),
            (113, 1, Some(12), 1, 9, 8.0, "2026-12-01", ""),
            (120, 6, Some(15), 1, 9, 5.0, "2026-12-01", ""),
        ] {
            m.time_entries.insert(
                id,
                json!({"project_id": project, "issue_id": issue, "user_id": user,
                       "activity_id": activity, "hours": hours, "spent_on": on,
                       "comments": comments}),
            );
        }
        m
    }

    /// #903: a time entry as Redmine answers it (shape from Redmine's API docs, as remembered)
    fn time_entry_json(&self, id: u64) -> Value {
        let e = &self.time_entries[&id];
        let pid = e["project_id"].as_u64().unwrap();
        let uid = e["user_id"].as_u64().unwrap();
        let aid = e["activity_id"].as_u64().unwrap();
        let mut out = json!({
            "id": id,
            "project": {"id": pid, "name": self.projects[&pid].0.to_uppercase()},
            "user": {"id": uid, "name": user_name(uid)},
            "activity": {"id": aid, "name": ACTIVITIES.iter().find(|(a, _, _)| *a == aid).map(|(_, n, _)| *n).or_else(|| PROJECT_ACTIVITIES.iter().find(|(a, ..)| *a == aid).map(|(_, n, ..)| *n)).unwrap_or("?")},
            "hours": e["hours"],
            "comments": e["comments"],
            "spent_on": e["spent_on"],
            "created_on": "2026-12-01T00:00:00Z",
            "updated_on": "2026-12-01T00:00:00Z",
            "custom_fields": [],
        });
        if let Some(i) = e["issue_id"].as_u64() {
            out["issue"] = json!({"id": i});
        }
        out
    }

    /// #673: Redmine's short filter on a user field, as the mock reads it: `me` (user 1), `!*`
    /// (no one), or one id. Anything else matches nothing.
    fn user_matches(want: Option<&String>, have: &Value) -> bool {
        match want.map(String::as_str) {
            None => true,
            Some("me") => have.as_u64() == Some(1),
            Some("!*") => have.is_null(),
            Some(id) => id
                .parse::<u64>()
                .ok()
                .is_some_and(|i| have.as_u64() == Some(i)),
        }
    }

    fn project_json(&self, id: u64) -> Value {
        let (ident, parent) = &self.projects[&id];
        let mut p = json!({"id": id, "identifier": ident, "name": ident.to_uppercase()});
        if let Some(pa) = parent {
            p["parent"] = json!({"id": pa, "name": self.projects[pa].0.to_uppercase()});
        }
        p
    }

    fn project_ref(&self, r: &str) -> Option<u64> {
        r.parse::<u64>()
            .ok()
            .filter(|id| self.projects.contains_key(id))
            .or_else(|| {
                self.projects
                    .iter()
                    .find(|(_, (i, _))| i == r)
                    .map(|(id, _)| *id)
            })
    }

    fn under(&self, mut id: u64, root: u64) -> bool {
        loop {
            if id == root {
                return true;
            }
            match self.projects[&id].1 {
                Some(p) => id = p,
                None => return false,
            }
        }
    }

    fn issue_json(&self, id: u64, include: &str) -> Value {
        let i = &self.issues[&id];
        let pid = i["project_id"].as_u64().unwrap();
        let sid = i["status_id"].as_u64().unwrap();
        let sname = STATUSES.iter().find(|(s, _)| *s == sid).unwrap().1;
        let mut out = json!({
            "id": id,
            "project": {"id": pid, "name": self.projects[&pid].0.to_uppercase()},
            "subject": i["subject"],
            // #905: as a current Redmine writes it
            "status": {"id": sid, "name": sname, "is_closed": sid == 5},
            "priority": {"id": i["priority_id"], "name": PRIORITIES.iter().find(|(p, _)| Some(*p) == i["priority_id"].as_u64()).map_or("P", |(_, n)| n)},
            "tracker": {"id": i["tracker_id"].as_u64().unwrap_or(1), "name": TRACKERS.iter().find(|(t, _)| *t == i["tracker_id"].as_u64().unwrap_or(1)).unwrap().1},
            "due_date": i["due_date"],
            "created_on": i["created_on"],
            "description": format!("the long description of {id}"),
            "author": {"id": i["author_id"], "name": format!("user {}", i["author_id"])},
            "updated_on": i["updated_on"],
        });
        if let Some(a) = i["assigned_to_id"].as_u64() {
            out["assigned_to"] = json!({"id": a, "name": format!("user {a}")});
        }
        if let Some(p) = i["parent_id"].as_u64() {
            out["parent"] = json!({"id": p});
        }
        for (k, obj) in [
            ("fixed_version_id", "fixed_version"),
            ("category_id", "category"),
        ] {
            if let Some(v) = i[k].as_u64() {
                out[obj] = json!({"id": v});
            }
        }
        // #675: what a PUT set, as Redmine answers each kind of field
        let mut custom = Vec::new();
        for (k, v) in i["fields"].as_object().into_iter().flatten() {
            if let Some(cf) = k.strip_prefix("cf_") {
                custom.push(json!({"id": cf.parse::<u64>().unwrap(), "name": k, "value": v}));
            } else if let Some(obj) = k.strip_suffix("_id") {
                out[obj] = json!({"id": v});
            } else {
                out[k.as_str()] = v.clone();
            }
        }
        out["custom_fields"] = json!(custom);
        if include.contains("journals") {
            let mut js: Vec<Value> = i["notes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|n| json!({"notes": n, "details": []}))
                .collect();
            js.extend(
                i["details"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|d| json!({"notes": "", "details": [d]})),
            );
            out["journals"] = json!(js);
        }
        if include.contains("allowed_statuses") && !self.no_allowed_statuses {
            out["allowed_statuses"] = json!(STATUSES
                .iter()
                .map(|(i, n)| json!({"id": i, "name": n}))
                .collect::<Vec<_>>());
        }
        out
    }

    fn answer(&mut self, method: &Method, path: &str, query: &str, body: &Value) -> (u16, Value) {
        let q: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match (method.as_str(), parts.as_slice()) {
            ("GET", ["users", "current.json"]) => (200, json!({"user": {"id": 1, "login": "bot"}})),
            // #903: spent time
            ("GET", ["enumerations", "time_entry_activities.json"]) => (
                200,
                json!({"time_entry_activities": ACTIVITIES.iter().map(|(i, n, active)| json!({"id": i, "name": n, "is_default": *i == 9, "active": active})).collect::<Vec<_>>()}),
            ),
            ("GET", ["time_entries.json"]) => {
                let root = q
                    .get("project_id")
                    .and_then(|p| self.project_ref(p))
                    .expect("time entries are listed by project");
                let all = q.get("subproject_id").map(String::as_str) == Some("*");
                let sort = q.get("sort").map(String::as_str);
                assert!(
                    matches!(sort, Some("spent_on:desc,id:desc" | "spent_on:desc")),
                    "the order time entries are paged in: {sort:?}"
                );
                if self.sort_rejects_id && sort.is_some_and(|s| s.contains("id")) {
                    return (422, json!({"errors": ["Sort is invalid"]}));
                }
                let by_day_only = self.sort_ignores_id || sort == Some("spent_on:desc");
                let eq = |k: &str, v: &Value| {
                    q.get(k)
                        .is_none_or(|w| w.parse::<u64>().ok() == v.as_u64() && v.as_u64().is_some())
                };
                let mut ids: Vec<u64> = self
                    .time_entries
                    .iter()
                    .filter(|(_, e)| {
                        let pid = e["project_id"].as_u64().unwrap();
                        let on = e["spent_on"].as_str().unwrap();
                        (pid == root || (all && self.under(pid, root)))
                            && eq("user_id", &e["user_id"])
                            && eq("activity_id", &e["activity_id"])
                            && eq("issue_id", &e["issue_id"])
                            && q.get("from").is_none_or(|f| on >= f.as_str())
                            && q.get("to").is_none_or(|t| on <= t.as_str())
                    })
                    .map(|(id, _)| *id)
                    .collect();
                // Redmine's default order: the latest day first
                ids.sort_by(|a, b| {
                    let on = |i: &u64| {
                        self.time_entries[i]["spent_on"]
                            .as_str()
                            .unwrap()
                            .to_string()
                    };
                    if by_day_only {
                        // the day alone: within it, this Redmine's own order
                        on(b).cmp(&on(a)).then(a.cmp(b))
                    } else {
                        (on(b), b).cmp(&(on(a), a))
                    }
                });
                let n = ids.len();
                let limit: usize = q.get("limit").map_or(25, |l| l.parse().unwrap());
                let limit = limit.min(self.time_page_cap.unwrap_or(100));
                let offset: usize = q.get("offset").map_or(0, |o| o.parse().unwrap());
                let from = if self.time_unstable {
                    offset.saturating_sub(1)
                } else {
                    offset
                };
                let page: Vec<Value> = ids
                    .into_iter()
                    .skip(from)
                    .take(limit)
                    .map(|id| self.time_entry_json(id))
                    .collect();
                let mut v = json!({"time_entries": page, "total_count": n, "offset": offset, "limit": limit});
                if self.no_total {
                    v.as_object_mut().unwrap().remove("total_count");
                }
                (200, v)
            }
            ("POST", ["time_entries.json"]) => {
                self.time_bodies.push(body.clone());
                let b = &body["time_entry"];
                let issue = b["issue_id"].as_u64();
                let project = match issue {
                    Some(i) => self.issues[&i]["project_id"].as_u64().unwrap(),
                    None => b["project_id"].as_u64().unwrap(),
                };
                let id = self.time_entries.keys().max().unwrap() + 1;
                self.time_entries.insert(
                    id,
                    json!({"project_id": project, "issue_id": issue,
                           // as Redmine does: the key's account unless user_id names another
                           "user_id": b["user_id"].as_u64().unwrap_or(1),
                           "activity_id": b["activity_id"].as_u64().unwrap_or(9),
                           "hours": b["hours"], "spent_on": b["spent_on"],
                           "comments": b["comments"].as_str().unwrap_or("")}),
                );
                (201, json!({"time_entry": self.time_entry_json(id)}))
            }
            (m, ["time_entries", f]) if f.ends_with(".json") => {
                let Some(id) = f
                    .trim_end_matches(".json")
                    .parse::<u64>()
                    .ok()
                    .filter(|i| self.time_entries.contains_key(i))
                else {
                    return (404, Value::Null);
                };
                if m == "GET" {
                    return (200, json!({"time_entry": self.time_entry_json(id)}));
                }
                self.time_bodies.push(body.clone());
                let e = self.time_entries.get_mut(&id).unwrap();
                for (k, v) in body["time_entry"].as_object().unwrap() {
                    e[k.as_str()] = v.clone();
                }
                match self.time_moves_on_put {
                    Some("issue") => e["issue_id"] = json!(10),
                    Some("user") => e["user_id"] = json!(7),
                    Some("project") => e["project_id"] = json!(2),
                    _ => {}
                }
                (204, Value::Null)
            }
            // #903: issues by id, across projects
            ("GET", ["issues.json"])
                if q.contains_key("issue_id") && !q.contains_key("project_id") =>
            {
                let issues: Vec<Value> = q["issue_id"]
                    .split(',')
                    .filter_map(|i| i.parse::<u64>().ok())
                    .filter(|i| self.issues.contains_key(i))
                    .map(|i| self.issue_json(i, ""))
                    .collect();
                let n = issues.len();
                (
                    200,
                    json!({"issues": issues, "total_count": n, "offset": 0, "limit": 100}),
                )
            }
            ("GET", ["trackers.json"]) => (
                200,
                json!({"trackers": TRACKERS.iter().chain(MORE_TRACKERS).map(|(i, n)| json!({"id": i, "name": n})).collect::<Vec<_>>()}),
            ),
            ("GET", ["enumerations", "issue_priorities.json"]) => (
                200,
                json!({"issue_priorities": PRIORITIES.iter().map(|(i, n)| json!({"id": i, "name": n})).collect::<Vec<_>>()}),
            ),
            ("GET", ["projects", p, list @ ("versions.json" | "issue_categories.json")]) => {
                let pid: u64 = p.parse().expect("listed by project id");
                let key = list.trim_end_matches(".json");
                let named: Vec<Value> = PROJECT_NAMES
                    .iter()
                    .filter(|(pr, k, i, _)| {
                        *k == key
                            && (*pr == pid || (key == "versions" && shared_with(*i, pid).is_some()))
                    })
                    .map(|(pr, _, i, n)| {
                        let mut x = json!({"id": i, "name": n, "project": {"id": pr, "name": format!("P{pr}")}});
                        if let Some(sharing) = shared_with(*i, pid) {
                            x["sharing"] = json!(sharing);
                        }
                        x
                    })
                    .collect();
                (200, json!({ key: named }))
            }
            ("GET", ["issue_statuses.json"]) => (
                200,
                json!({"issue_statuses": STATUSES.iter().map(|(i, n)| json!({"id": i, "name": n, "is_closed": *i == 5})).collect::<Vec<_>>()}),
            ),
            ("GET", ["projects", p]) if p.ends_with(".json") => {
                match self.project_ref(p.trim_end_matches(".json")) {
                    Some(id) if self.hidden.contains_key(&id) => (self.hidden[&id], Value::Null),
                    Some(id) => {
                        let mut p = self.project_json(id);
                        if q.get("include")
                            .is_some_and(|i| i.split(',').any(|x| x == "trackers"))
                        {
                            let ids = PROJECT_TRACKERS
                                .iter()
                                .find(|(pr, _)| *pr == id)
                                .map_or(&[][..], |(_, ts)| *ts);
                            p["trackers"] = json!(TRACKERS
                                .iter()
                                .chain(MORE_TRACKERS)
                                .filter(|(i, _)| ids.contains(i))
                                .map(|(i, n)| json!({"id": i, "name": n}))
                                .collect::<Vec<_>>());
                        }
                        if q.get("include")
                            .is_some_and(|i| i.split(',').any(|x| x == "time_entry_activities"))
                        {
                            p["time_entry_activities"] = json!(PROJECT_ACTIVITIES
                                .iter()
                                .filter(|(.., pr)| *pr == id)
                                .map(|(i, n, parent, _)| match parent {
                                    Some(p) => json!({"id": i, "name": n, "parent_id": p}),
                                    None => json!({"id": i, "name": n}),
                                })
                                .collect::<Vec<_>>());
                        }
                        (200, json!({"project": p}))
                    }
                    None => (404, Value::Null),
                }
            }
            ("GET", ["projects", p, "wiki", "index.json"]) => match self.project_ref(p) {
                Some(id) => (
                    200,
                    json!({"wiki_pages": [{"title": format!("Home_{}", self.projects[&id].0)}]}),
                ),
                None => (404, Value::Null),
            },
            ("GET", ["projects", p, "wiki", t]) => match self.project_ref(p) {
                Some(id) => (
                    200,
                    json!({"wiki_page": {"title": t.trim_end_matches(".json"), "text": format!("in {}", self.projects[&id].0)}}),
                ),
                None => (404, Value::Null),
            },
            ("GET", ["issues.json"]) => {
                // #905: an older Redmine refuses a filter value as it validates a query: 422,
                // `{"errors": ["<the field's label> <activerecord's invalid>"]}`, in the account's
                // language (shape and words as remembered; on the real-site check list)
                if self.refuses_tracker && q.contains_key("tracker_id") {
                    return (422, json!({ "errors": ["Tracker is invalid"] }));
                }
                for (k, en, ja) in [
                    ("updated_on", "Updated", "更新日"),
                    ("created_on", "Created", "作成日"),
                ] {
                    let Some(v) = q.get(k) else { continue };
                    if self.no_date_filter || (self.dates_by_day && v.contains('T')) {
                        let said = if self.ja {
                            format!("{ja} は不正な値です")
                        } else {
                            format!("{en} is invalid")
                        };
                        return (422, json!({ "errors": [said] }));
                    }
                }
                let root = q
                    .get("project_id")
                    .and_then(|p| self.project_ref(p))
                    .unwrap();
                let all = q.get("subproject_id").map(String::as_str) == Some("*");
                let text = q
                    .get("any_searchable")
                    .map(|t| t.trim_start_matches('~').to_string());
                let issues: Vec<Value> = self
                    .issues
                    .iter()
                    .filter(|(_, i)| {
                        let pid = i["project_id"].as_u64().unwrap();
                        self.leaky || pid == root || (all && self.under(pid, root))
                    })
                    .filter(|(_, i)| {
                        text.as_ref()
                            .is_none_or(|t| i["subject"].as_str().unwrap().contains(t.as_str()))
                    })
                    // #673: `>=<RFC 3339 UTC>` compares as text
                    .filter(|(_, i)| {
                        self.ignores_dates
                            || q.get("updated_on").is_none_or(|u| {
                                let from = u.strip_prefix(">=").expect("updated_on is >=…");
                                i["updated_on"].as_str().unwrap() >= from
                            })
                    })
                    .filter(|(_, i)| {
                        Self::user_matches(q.get("assigned_to_id"), &i["assigned_to_id"])
                            && Self::user_matches(q.get("author_id"), &i["author_id"])
                    })
                    // #676: the ticket filters, each an id Redmine takes as `=`; anything
                    // else is a fault of the sidecar's
                    .filter(|(_, i)| {
                        [
                            "tracker_id",
                            "priority_id",
                            "fixed_version_id",
                            "category_id",
                            "parent_id",
                        ]
                        .iter()
                        .all(|k| match q.get(*k) {
                            None => true,
                            Some(_) if *k == "parent_id" && self.ignores_parent => true,
                            Some(v) => {
                                let want: u64 = v.parse().unwrap_or_else(|_| {
                                    panic!("{k}={v}: not an id the mock knows")
                                });
                                let have = if *k == "tracker_id" {
                                    i[*k].as_u64().or(Some(1))
                                } else {
                                    i[*k].as_u64()
                                };
                                have == Some(want)
                            }
                        })
                    })
                    .filter(|(_, i)| {
                        self.ignores_due
                            || q.get("due_date").is_none_or(|d| {
                                let to = d.strip_prefix("<=").expect("due_date is <=…");
                                assert_eq!(to.len(), 10, "{to}");
                                i["due_date"].as_str().is_some_and(|due| due <= to)
                            })
                    })
                    .filter(|(_, i)| {
                        q.get("created_on").is_none_or(|c| {
                            let from = c.strip_prefix(">=").expect("created_on is >=…");
                            i["created_on"].as_str().is_some_and(|at| at >= from)
                        })
                    })
                    // #675: open is any status but Closed (5); `*` all; else the id
                    .filter(|(_, i)| {
                        let s = i["status_id"].as_u64().unwrap();
                        match q
                            .get("status_id")
                            .map(String::as_str)
                            .filter(|_| !self.ignores_status)
                        {
                            None | Some("*") => true,
                            Some("open") => s != 5,
                            Some("closed") => s == 5,
                            Some(id) => id.parse::<u64>().ok() == Some(s),
                        }
                    })
                    .map(|(id, _)| self.issue_json(*id, ""))
                    .collect();
                // #675: the order asked for, then the page; the count is of every match, as
                // Redmine's is (before the gateway drops anything)
                let mut issues = issues;
                match q.get("sort").map(String::as_str) {
                    Some("id:desc") => issues.sort_by_key(|i| std::cmp::Reverse(i["id"].as_u64())),
                    Some("updated_on:desc,id:desc") => issues.sort_by(|a, b| {
                        (b["updated_on"].as_str(), b["id"].as_u64())
                            .cmp(&(a["updated_on"].as_str(), a["id"].as_u64()))
                    }),
                    other => {
                        panic!("the sidecar asked for an order the mock does not know: {other:?}")
                    }
                }
                let n = issues.len();
                let limit: usize = q.get("limit").map_or(25, |l| l.parse().unwrap());
                let limit = limit.min(self.page_cap.unwrap_or(100));
                let offset: usize = q.get("offset").map_or(0, |o| o.parse().unwrap());
                let page: Vec<Value> = issues.into_iter().skip(offset).take(limit).collect();
                let mut v =
                    json!({"issues": page, "total_count": n, "offset": offset, "limit": limit});
                if self.no_total {
                    v.as_object_mut().unwrap().remove("total_count");
                }
                (200, v)
            }
            ("POST", ["issues.json"]) => {
                let pid = body["issue"]["project_id"].as_u64().unwrap();
                let id = self.issues.keys().max().unwrap() + 1;
                self.issues.insert(
                    id,
                    json!({"project_id": pid, "subject": body["issue"]["subject"], "status_id": 1, "priority_id": 2, "notes": [], "fields": {}, "details": [], "author_id": 1, "updated_on": "2026-12-02T00:00:00Z"}),
                );
                (201, json!({"issue": self.issue_json(id, "")}))
            }
            (m, ["issues", f]) if f.ends_with(".json") => {
                let Some(id) = f
                    .trim_end_matches(".json")
                    .parse::<u64>()
                    .ok()
                    .filter(|i| self.issues.contains_key(i))
                else {
                    return (404, Value::Null);
                };
                if m == "GET" {
                    if self.read_back_fails && self.put_taken {
                        return (500, Value::Null);
                    }
                    return (
                        200,
                        json!({"issue": self.issue_json(id, q.get("include").map(String::as_str).unwrap_or(""))}),
                    );
                }
                let drops = self.drops_status;
                let race = self.race_status;
                let ignores = self.ignores.clone();
                self.put_taken = true;
                let i = self.issues.get_mut(&id).unwrap();
                let b = &body["issue"];
                if let Some(n) = b["notes"].as_str() {
                    i["notes"].as_array_mut().unwrap().push(json!(n));
                }
                if let (Some(s), false) = (b["status_id"].as_u64(), drops) {
                    // each change journaled as Redmine does, values as strings
                    let set = |i: &mut Value, to: u64| {
                        let from = i["status_id"].as_u64().unwrap();
                        i["details"].as_array_mut().unwrap().push(json!({
                            "property": "attr", "name": "status_id",
                            "old_value": from.to_string(), "new_value": to.to_string()}));
                        i["status_id"] = json!(to);
                    };
                    if let Some(other) = race {
                        set(i, other);
                    }
                    set(i, s);
                }
                if let Some(s) = b["subject"].as_str() {
                    i["subject"] = json!(s);
                }
                // #675: every other field, stored as Redmine keeps it
                for (k, v) in b.as_object().unwrap() {
                    if [
                        "notes",
                        "private_notes",
                        "status_id",
                        "subject",
                        "custom_fields",
                    ]
                    .contains(&k.as_str())
                        || ignores.contains(k)
                    {
                        continue;
                    }
                    let s = v.as_str().unwrap_or_default();
                    let kept = match k.as_str() {
                        "is_private" => json!(s == "1" || s == "true"),
                        "estimated_hours" => json!(match s.split_once(':') {
                            Some((h, m)) =>
                                h.parse::<f64>().unwrap() + m.parse::<f64>().unwrap() / 60.0,
                            None => s.parse::<f64>().unwrap(),
                        }),
                        k if k.ends_with("_id") => json!(s.parse::<u64>().unwrap()),
                        _ => v.clone(),
                    };
                    i["fields"][k.as_str()] = kept;
                }
                for c in b["custom_fields"].as_array().into_iter().flatten() {
                    let k = format!("cf_{}", c["id"]);
                    if !ignores.contains(&k) {
                        i["fields"][k.as_str()] = c["value"].clone();
                    }
                }
                (204, Value::Null)
            }
            _ => (404, Value::Null),
        }
    }
}

type Shared = Arc<Mutex<Mock>>;

async fn start_mock(prefix: &str) -> (Shared, String) {
    let mut m = Mock::new();
    m.prefix = prefix.to_string();
    let mock: Shared = Arc::new(Mutex::new(m));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let m = mock.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let m = m.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let m = m.clone();
                    async move {
                        let method = req.method().clone();
                        let path = req.uri().path().to_string();
                        let query = req.uri().query().unwrap_or("").to_string();
                        let key = req
                            .headers()
                            .get("x-redmine-api-key")
                            .and_then(|h| h.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let raw = req.into_body().collect().await.unwrap().to_bytes();
                        let body: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
                        let (status, v) = {
                            let mut m = m.lock().unwrap();
                            let full = if query.is_empty() {
                                path.clone()
                            } else {
                                format!("{path}?{query}")
                            };
                            m.seen.push((method.to_string(), full, key.clone()));
                            let Some(path) = path
                                .strip_prefix(m.prefix.as_str())
                                .filter(|p| p.starts_with('/'))
                                .map(String::from)
                            else {
                                return Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(404)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                );
                            };
                            if let Some(after) = m.limited {
                                return Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(429)
                                        .header("retry-after", after)
                                        .header("x-ratelimit-remaining", "0")
                                        .body(Full::new(Bytes::from_static(b"<html>busy</html>")))
                                        .unwrap(),
                                );
                            }
                            if key != SECRET {
                                (401, Value::Null)
                            } else if path == "/projects/5/wiki/Moved.json" {
                                // a page moved to another project's wiki, sent on there
                                return Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(302)
                                        .header("location", "/projects/6/wiki/Moved.json")
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                );
                            } else {
                                m.answer(&method, &path, &query, &body)
                            }
                        };
                        let text = if v.is_null() {
                            String::new()
                        } else {
                            v.to_string()
                        };
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(status)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(text)))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (mock, addr)
}

// ---- the gateway and the built-in ---------------------------------------------------------

struct Run {
    f: ApiFixture,
    sidecar: Arc<CommandSidecar>,
    mock: Shared,
    sock: PathBuf,
}

async fn start() -> Run {
    start_keyed(SECRET).await
}

async fn start_keyed(key: &str) -> Run {
    start_at(key, None).await
}

/// #666: `path` set (the first), the mock served under the second
async fn start_at(key: &str, under: Option<(&str, &str)>) -> Run {
    start_with(key, under, TARGETS, "").await
}

/// #675: with targets of the test's own
async fn start_with(key: &str, under: Option<(&str, &str)>, targets: &str, extra: &str) -> Run {
    let (mock, addr) = start_mock(under.map(|(_, p)| p).unwrap_or_default()).await;
    let tmp = tempfile::tempdir().unwrap();
    let sock: PathBuf = tmp.path().join("redmine.sock");
    let listener = sekimore_relay::forge::sidecar::bind(&sock).unwrap();
    let server = Arc::new(
        Server::new("redmine", builtin::kind("redmine").unwrap(), Some(addr)).plain_http(),
    );
    tokio::spawn(builtin::run(listener, server));
    let r = sekimore_relay::config::parse(
        Path::new("t.yml"),
        &config_with(&sock, under.map(|(c, _)| c), targets).replace(
            "      builtin: redmine\n",
            &format!("      builtin: redmine\n{extra}"),
        ),
    )
    .unwrap()
    .resolve()
    .unwrap();
    let project = r.project.clone();
    let s = r.relay.sidecars["redmine"].clone();
    let vars = Vars::new();
    vars.replace_all(HashMap::from([(KEY.to_string(), State::Set(key.into()))]));
    let held: Arc<Mutex<Option<Arc<CommandSidecar>>>> = Arc::default();
    let keep = held.clone();
    let for_sidecar = project.clone();
    let f = start_api_with_commands(
        project,
        BootstrapMode::Auto,
        true,
        vec![],
        None,
        Forge::BuiltIn,
        move |audit| {
            let c = Arc::new(CommandSidecar::configured(
                "redmine",
                &s,
                &for_sidecar,
                vars,
                audit,
            ));
            *keep.lock().unwrap() = Some(c.clone());
            BTreeMap::from([("redmine".to_string(), c)])
        },
    )
    .await;
    std::mem::forget(tmp);
    let sidecar = held.lock().unwrap().take().unwrap();
    Run {
        f,
        sidecar,
        mock,
        sock,
    }
}

/// `POST /command` straight to the built-in's socket, past the gateway's locate: as when an
/// issue moves between the gateway's locate and the write.
async fn command_direct(r: &Run, command: &str, args: Value, settings: Value) -> Value {
    let stream = tokio::net::UnixStream::connect(&r.sock).await.unwrap();
    let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(conn);
    let body = json!({
        "command": command, "permission": "comment", "project": "case-redmine", "args": args,
        "credentials": {"api_key": SECRET},
        "target": {"name": "t", "settings": settings},
        "service": {"host": HOST},
    });
    let req = Request::builder()
        .method("POST")
        .uri("/command")
        .header("host", "sidecar")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap();
    let resp = send.send_request(req).await.unwrap();
    let raw = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&raw).unwrap()
}

async fn call(r: &Run, path: &str, args: Value, target: &str) -> (u16, ApiResponse) {
    let req = ApiRequest {
        args: args.as_object().unwrap().clone(),
        target: target.into(),
        ..ApiRequest::default()
    };
    post(r.f.addr, path, Some(&r.f.token), &req).await
}

fn ids(resp: &ApiResponse) -> Vec<u64> {
    resp.raw.as_ref().unwrap()["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_u64().unwrap())
        .collect()
}

fn writes(r: &Run) -> Vec<String> {
    r.mock
        .lock()
        .unwrap()
        .seen
        .iter()
        .filter(|(m, _, _)| m != "GET")
        .map(|(m, p, _)| format!("{m} {p}"))
        .collect()
}

fn listing_queries(r: &Run) -> Vec<String> {
    r.mock
        .lock()
        .unwrap()
        .seen
        .iter()
        .filter(|(_, p, _)| p.starts_with("/issues.json?"))
        .map(|(_, p, _)| p.clone())
        .collect()
}

fn audit(r: &Run) -> String {
    std::fs::read_to_string(&r.f.audit_path).unwrap()
}

// ---- the tests ----------------------------------------------------------------------------

/// A target without subprojects asks Redmine without them; one with them asks with them, and
/// what is excluded is left out.
#[tokio::test]
async fn a_listing_is_asked_and_held_within_the_target() {
    let r = start().await;
    let (code, resp) = call(&r, "/x/redmine/issue/list", json!({}), "plat-only").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(ids(&resp), [10]);
    let q = listing_queries(&r);
    assert!(q[0].contains("subproject_id=%21*"), "{q:?}");
    assert!(q[0].contains("project_id=1&"), "{q:?}");
    assert!(!q[0].contains(SECRET), "{q:?}");

    let (code, resp) = call(&r, "/x/redmine/issue/list", json!({}), "platform").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(ids(&resp), [11, 10], "the excluded subtree is left out");
    assert!(listing_queries(&r)[1].contains("subproject_id=*"));
    // no count of what was left out reaches the agent
    let raw = resp.raw.unwrap().to_string();
    assert!(
        !raw.contains("total_count") && !raw.contains("platform-secret"),
        "{raw}"
    );
    assert!(audit(&r).contains("item_left_out"));

    // a subproject named inside a target without subprojects is refused before Redmine is asked
    let before = listing_queries(&r).len();
    let (code, _) = call(
        &r,
        "/x/redmine/issue/list",
        json!({"project": "platform-api"}),
        "plat-only",
    )
    .await;
    assert_eq!(code, 403);
    let (code, _) = call(
        &r,
        "/x/redmine/issue/list",
        json!({"project": "platform-secret"}),
        "platform",
    )
    .await;
    assert_eq!(code, 403);
    assert_eq!(listing_queries(&r).len(), before);
}

/// A Redmine that answers more than it was asked for: what is outside the target is dropped.
#[tokio::test]
async fn search_results_outside_the_target_are_left_out() {
    let r = start().await;
    r.mock.lock().unwrap().leaky = true;
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/search",
        json!({"query": "issue 1"}),
        "plat-only",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(ids(&resp), [10]);
    assert!(listing_queries(&r)[0].contains("any_searchable=%7Eissue+1"));
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/search",
        json!({"query": "issue"}),
        "platform",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(ids(&resp), [11, 10]);
}

/// An issue asked for by id is refused when it is outside the target.
#[tokio::test]
async fn an_issue_by_id_is_refused_outside_the_target() {
    let r = start().await;
    for (id, target, code) in [
        (14, "ops", 200),
        (15, "ops", 403),
        (10, "platform", 200),
        (11, "platform", 200),
        (12, "platform", 403),
        (13, "platform", 403),
        (11, "plat-only", 403),
    ] {
        let (got, resp) = call(&r, "/x/redmine/issue/show", json!({"id": id}), target).await;
        assert_eq!(got, code, "#{id} on {target}: {:?}", resp.error);
        if code == 200 {
            assert_eq!(ids(&resp), [id]);
        }
    }
    // the wiki is held the same way
    let (code, resp) = call(
        &r,
        "/x/redmine/wiki/show",
        json!({"page": "Home", "project": "platform-api"}),
        "platform",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let (code, _) = call(
        &r,
        "/x/redmine/wiki/show",
        json!({"page": "Home", "project": "platform-secret-child"}),
        "platform",
    )
    .await;
    assert_eq!(code, 403);
    let (code, resp) = call(&r, "/x/redmine/wiki/list", json!({}), "ops").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(resp.raw.unwrap()["items"][0]["title"], "Home_ops");
    let (code, _) = call(&r, "/x/redmine/wiki/show", json!({"page": "a/b"}), "ops").await;
    assert_eq!(code, 400);
}

/// Where a project is, is read at the time of the call: a project moved under another follows
/// its new parent.
#[tokio::test]
async fn a_moved_project_follows_its_new_parent() {
    let r = start().await;
    let (code, _) = call(&r, "/x/redmine/issue/show", json!({"id": 15}), "platform").await;
    assert_eq!(code, 403);
    r.mock.lock().unwrap().projects.get_mut(&6).unwrap().1 = Some(2);
    let (code, resp) = call(&r, "/x/redmine/issue/show", json!({"id": 15}), "platform").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    // and out again
    r.mock.lock().unwrap().projects.get_mut(&2).unwrap().1 = Some(5);
    let (code, _) = call(&r, "/x/redmine/issue/show", json!({"id": 11}), "platform").await;
    assert_eq!(code, 403);
    let (code, _) = call(&r, "/x/redmine/issue/show", json!({"id": 15}), "platform").await;
    assert_eq!(code, 403);
}

/// A write outside the target is refused before anything is written.
#[tokio::test]
async fn a_write_outside_the_target_writes_nothing() {
    let r = start().await;
    for (path, args, target) in [
        (
            "/x/redmine/issue/comment",
            json!({"id": 12, "text": "x"}),
            "platform",
        ),
        (
            "/x/redmine/issue/comment",
            json!({"id": 15, "text": "x"}),
            "ops",
        ),
        (
            "/x/redmine/issue/status",
            json!({"id": 15, "status": "In Progress"}),
            "ops",
        ),
        (
            "/x/redmine/issue/update",
            json!({"id": 15, "set": ["subject=x"]}),
            "ops",
        ),
        (
            "/x/redmine/issue/create",
            json!({"subject": "x", "project": "other"}),
            "ops",
        ),
    ] {
        let (code, resp) = call(&r, path, args.clone(), target).await;
        assert_eq!(code, 403, "{path} {args}: {:?}", resp.error);
    }
    assert!(writes(&r).is_empty(), "{:?}", writes(&r));
    assert!(audit(&r).contains("target_refused"));
    // inside, a note is added
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/comment",
        json!({"id": 11, "text": "seen"}),
        "platform",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(resp.message.as_deref(), Some("added a note to issue #11"));
    assert_eq!(writes(&r), ["PUT /issues/11.json"]);
    assert_eq!(r.mock.lock().unwrap().issues[&11]["notes"], json!(["seen"]));
}

/// Each permission is its own: a target that allows one grants none of the others.
#[tokio::test]
async fn each_permission_is_granted_on_its_own() {
    let r = start().await;
    let cases = [
        ("/x/redmine/issue/list", json!({}), "read"),
        (
            "/x/redmine/issue/status",
            json!({"id": 14, "status": "In Progress"}),
            "status",
        ),
        (
            "/x/redmine/issue/update",
            json!({"id": 14, "set": ["subject=x"]}),
            "update",
        ),
        ("/x/redmine/issue/create", json!({"subject": "x"}), "create"),
    ];
    for (path, args, name) in &cases {
        let (code, resp) = call(&r, path, args.clone(), "commenter").await;
        assert_eq!(code, 403, "{name} on commenter");
        assert!(resp.error.unwrap().contains("not allowed"), "{name}");
    }
    let (code, _) = call(
        &r,
        "/x/redmine/issue/comment",
        json!({"id": 14, "text": "x"}),
        "plat-only",
    )
    .await;
    assert_eq!(code, 403, "comment on a read-only target");
    assert!(writes(&r).is_empty());
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/comment",
        json!({"id": 14, "text": "x"}),
        "commenter",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    // and on ops, which allows each, each goes through
    for (path, args, name) in &cases {
        let (code, resp) = call(&r, path, args.clone(), "ops").await;
        assert_eq!(code, 200, "{name} on ops: {:?}", resp.error);
    }
    let m = r.mock.lock().unwrap();
    assert_eq!(m.issues[&14]["status_id"], 2);
    assert_eq!(m.issues[&14]["subject"], "x");
    let (_, created) = m.issues.last_key_value().unwrap();
    assert_eq!(created["project_id"], 5, "created in ops");
}

/// A status change is held to the target's transitions and to what Redmine takes; an update to
/// the fields the target names.
#[tokio::test]
async fn status_and_fields_are_held_to_the_target() {
    let r = start().await;
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/status",
        json!({"id": 14, "status": "Closed"}),
        "ops",
    )
    .await;
    assert_eq!(code, 403);
    assert!(resp.error.unwrap().contains("may go to: in progress"));
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/update",
        json!({"id": 14, "set": ["priority_id=3"]}),
        "ops",
    )
    .await;
    assert_eq!(code, 403);
    assert!(resp.error.unwrap().contains("set: subject"));
    let (code, _) = call(
        &r,
        "/x/redmine/issue/update",
        json!({"id": 14, "set": ["project_id=6"]}),
        "ops",
    )
    .await;
    assert_eq!(code, 400);
    assert!(writes(&r).is_empty());
    // a workflow that drops the change is said, not taken for done
    r.mock.lock().unwrap().drops_status = true;
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/status",
        json!({"id": 14, "status": "in progress"}),
        "ops",
    )
    .await;
    assert_eq!(code, 422);
    assert!(resp.error.unwrap().contains("still New"));
}

/// `/verify` names the account a key signs in as, and a wrong key as wrong. The key itself is
/// sent to Redmine only, never into a reply or the audit.
#[tokio::test]
async fn verify_names_the_account_and_a_wrong_key() {
    let r = start().await;
    let said = r.sidecar.verify("case-redmine").await.unwrap();
    assert_eq!(said, "redmine.test: the API key signs in as bot");
    let (_, resp) = call(&r, "/x/redmine/issue/list", json!({}), "ops").await;
    assert!(!serde_json::to_string(&resp).unwrap().contains(SECRET));
    assert!(r
        .mock
        .lock()
        .unwrap()
        .seen
        .iter()
        .all(|(_, _, k)| k == SECRET));
    assert!(!audit(&r).contains(SECRET));

    let bad = start_keyed("wrong").await;
    let e = bad.sidecar.verify("case-redmine").await.unwrap_err();
    assert!(
        e.message.contains("refused the API key (401)"),
        "{}",
        e.message
    );
    assert!(!e.message.contains("wrong"), "{}", e.message);
}

/// #666: Redmine under a sub-URI: every call goes under it, `/verify` included, and the target
/// still holds.
#[tokio::test]
async fn redmine_under_a_sub_uri_is_called_there() {
    let r = start_at(SECRET, Some(("/redmine/", "/redmine"))).await;
    let said = r.sidecar.verify("case-redmine").await.unwrap();
    assert_eq!(said, "redmine.test/redmine: the API key signs in as bot");
    let (code, resp) = call(&r, "/x/redmine/issue/show", json!({"id": 11}), "platform").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let (code, _) = call(&r, "/x/redmine/issue/show", json!({"id": 12}), "platform").await;
    assert_eq!(code, 403, "the target holds under a sub-URI too");
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/comment",
        json!({"id": 11, "text": "seen"}),
        "platform",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(writes(&r), ["PUT /redmine/issues/11.json"]);
    let seen = r.mock.lock().unwrap().seen.clone();
    assert!(
        seen.iter().all(|(_, p, _)| p.starts_with("/redmine/")),
        "{seen:?}"
    );
    assert!(audit(&r).contains("/redmine/issues/11.json"));

    // without `path`, the same instance is not found
    let root = start_at(SECRET, Some(("/", "/redmine"))).await;
    assert!(root.sidecar.verify("case-redmine").await.is_err());
}

/// What `config.yml` may say for a Redmine target is checked when it is loaded.
#[tokio::test]
async fn a_redmine_target_is_checked_when_loaded() {
    let sock = Path::new("/run/s/redmine.sock");
    for (from, to, says) in [
        (
            "plat-only: { project: platform,",
            "plat-only: { project: \"7\",",
            "identifier",
        ),
        (
            "plat-only: { project: platform,",
            "plat-only: { project: platform, exclude: [x],",
            "subprojects: true",
        ),
        ("fields: [subject]", "fields: [project_id]", "not a field"),
        (
            "allow: [read] }",
            "allow: [read, wiki] }",
            "not a permission of the built-in redmine",
        ),
        ("      host: redmine.test\n", "", "needs host"),
        // #676: a zone the sidecar could not read
        (
            "      builtin: redmine\n",
            "      builtin: redmine\n      timezone: Asia/Nowhere\n",
            "timezone \"Asia/Nowhere\" is not a time zone",
        ),
        (
            "      builtin: redmine\n",
            "      builtin: redmine\n      timezone: \"+0900\"\n",
            "is not a time zone",
        ),
        // #718: a pace the sidecar could not keep
        (
            "      builtin: redmine\n",
            "      builtin: redmine\n      rate: { per_second: 0, burst: 20 }\n",
            "rate.per_second 0 is not a number of calls a second from 0.1 to 1000",
        ),
        (
            "      builtin: redmine\n",
            "      builtin: redmine\n      rate: { per_second: 5, burst: 0 }\n",
            "rate.burst 0 is not a number of calls from 1 to 10000",
        ),
    ] {
        let text = config(sock).replace(from, to);
        assert_ne!(text, config(sock), "{from}");
        let e = sekimore_relay::config::parse(Path::new("t.yml"), &text)
            .unwrap()
            .resolve()
            .unwrap_err()
            .to_string();
        assert!(e.contains(says), "{says}: {e}");
    }
}

/// A redirect is not followed, even on the host: a page sent on to another project's wiki would
/// come back under the project that was asked for.
#[tokio::test]
async fn a_redirect_to_another_project_is_not_followed() {
    let r = start().await;
    let (code, resp) = call(&r, "/x/redmine/wiki/show", json!({"page": "Moved"}), "ops").await;
    assert_eq!(code, 502, "{:?}", resp.raw);
    let e = resp.error.unwrap();
    assert!(
        e.contains("has moved") && e.contains("answered 302") && e.contains("outside the target"),
        "{e}"
    );
    let seen = r.mock.lock().unwrap().seen.clone();
    assert!(
        seen.iter()
            .all(|(_, p, _)| !p.starts_with("/projects/6/wiki")),
        "{seen:?}"
    );
}

/// The built-in holds a write to the target itself, just before it writes: an issue that moved
/// out after the gateway located it is not written.
#[tokio::test]
async fn the_built_in_rechecks_a_write_before_it_writes() {
    let r = start().await;
    let reply = command_direct(
        &r,
        "issue comment",
        json!({"id": 15, "text": "x"}),
        json!({"project": "ops"}),
    )
    .await;
    assert_eq!(reply["error"]["status"], 403, "{reply}");
    let reply = command_direct(
        &r,
        "issue comment",
        json!({"id": 13, "text": "x"}),
        json!({"project": "platform", "subprojects": true, "exclude": ["platform-secret"]}),
    )
    .await;
    assert_eq!(reply["error"]["status"], 403, "{reply}");
    assert!(writes(&r).is_empty(), "{:?}", writes(&r));
    // every call it made is in the reply, for the audit, without the key
    assert!(!reply.to_string().contains(SECRET));
    assert!(reply["calls"].as_array().unwrap().len() >= 2, "{reply}");
}

// ---- #673: recent change and people ------------------------------------------------------

fn seen_count(r: &Run) -> usize {
    r.mock.lock().unwrap().seen.len()
}

async fn list_on(r: &Run, args: Value) -> (Vec<u64>, ApiResponse, String) {
    let (code, resp) = call(r, "/x/redmine/issue/list", args.clone(), "platform").await;
    assert_eq!(code, 200, "{args}: {:?}", resp.error);
    (ids(&resp), resp, listing_queries(r).pop().unwrap())
}

/// `--since`, `--sort updated`, `--assignee`, `--author` reach Redmine as its own filters, beside
/// the target's narrowing (never instead of it), and each item shows when it changed and who has
/// and wrote it, as ids that can be given back.
#[tokio::test]
async fn recent_changes_are_asked_with_redmine_s_filters_inside_the_target() {
    let r = start().await;
    // a date is its midnight UTC; 12 (the excluded subtree) is asked for and left out
    let (got, resp, q) = list_on(&r, json!({"since": "2026-12-01"})).await;
    assert_eq!(got, [10]);
    assert!(
        q.contains("project_id=1&subproject_id=*&status_id=open&updated_on=%3E%3D2026-12-01T00%3A00%3A00Z&sort=id%3Adesc&"),
        "{q}"
    );
    let item = &resp.raw.unwrap()["items"][0];
    assert_eq!(item["updated"], "2026-12-01T10:00:00Z");
    assert_eq!(item["author_id"], 1);
    assert_eq!(item["assignee_id"], 7);
    // a date-time with its zone, the day before in UTC: the same instant
    let (_, _, q) = list_on(&r, json!({"since": "2026-12-01T09:00+09:00"})).await;
    assert!(
        q.contains("updated_on=%3E%3D2026-12-01T00%3A00%3A00Z"),
        "{q}"
    );
    // a span: an instant back from now, to the second
    let (_, _, q) = list_on(&r, json!({"since": "3d"})).await;
    assert!(q.contains("updated_on=%3E%3D20") && q.contains("Z&"), "{q}");

    let (_, _, q) = list_on(&r, json!({"sort": "updated"})).await;
    assert!(q.contains("&sort=updated_on%3Adesc%2Cid%3Adesc&"), "{q}");
    assert!(!q.contains("updated_on=%3E"), "no --since, no filter: {q}");

    // people: 11 is no one's and written by 7; 10 is 7's and written by the key's account
    let (got, _, q) = list_on(&r, json!({"assignee": "none"})).await;
    assert_eq!(got, [11]);
    assert!(q.contains("assigned_to_id=%21*"), "{q}");
    assert_eq!(list_on(&r, json!({"assignee": "7"})).await.0, [10]);
    assert_eq!(list_on(&r, json!({"author": "7"})).await.0, [11]);
    let (got, _, q) = list_on(&r, json!({"author": "me", "since": "2026-11-15"})).await;
    assert_eq!(got, [10]);
    assert!(q.contains("author_id=me"), "{q}");
    // the key's account has only the excluded 12: nothing comes back, and nothing is counted
    let (got, resp, _) = list_on(&r, json!({"assignee": "me"})).await;
    assert!(got.is_empty());
    assert_eq!(resp.message, None);

    // search takes them too
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/search",
        json!({"query": "issue", "since": "2026-12-01", "author": "1"}),
        "platform",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(ids(&resp), [10]);

    // a Redmine that answers beyond the project: the target still holds
    r.mock.lock().unwrap().leaky = true;
    assert_eq!(list_on(&r, json!({"since": "2026-12-01"})).await.0, [10]);
}

/// What is not a `<when>` or a Redmine `<who>` is refused before Redmine is asked anything:
/// nothing that reads as a filter operator (`!*`, `|`, `>=`) gets through as a value.
#[tokio::test]
async fn bad_recent_options_are_refused_before_redmine_is_asked() {
    let r = start().await;
    let before = seen_count(&r);
    for (args, says) in [
        (json!({"since": "-3d"}), "is not one of"),
        (json!({"since": "0d"}), "is not one of"),
        (json!({"since": "3日"}), "is not one of"),
        (json!({"since": "3ｗ"}), "is not one of"),
        (json!({"since": "2026-02-30"}), "is not one of"),
        (json!({"since": "2026-12-01|2026-01-01"}), "is not one of"),
        (json!({"since": "><2026-01-01|2026-12-01"}), "is not one of"),
        (json!({"since": "2026-12-01T09:00"}), "has no zone"),
        (json!({"since": "9999-01-01"}), "in the future"),
        (json!({"since": "1969-12-31"}), "before 1970"),
        (json!({"sort": "created"}), "the order taken is updated"),
        (
            json!({"sort": "updated_on:asc"}),
            "the order taken is updated",
        ),
        (json!({"assignee": "!*"}), "a Redmine user id"),
        (json!({"assignee": "5|6"}), "a Redmine user id"),
        (json!({"assignee": "me|5"}), "a Redmine user id"),
        (json!({"assignee": ">=1"}), "a Redmine user id"),
        (json!({"assignee": "0"}), "a Redmine user id"),
        (json!({"assignee": "-1"}), "a Redmine user id"),
        (json!({"assignee": "１"}), "a Redmine user id"),
        (json!({"assignee": "a\nb"}), "no control characters"),
        (json!({"author": "none"}), "--author none"),
        (json!({"author": "*"}), "a Redmine user id"),
        (json!({"updated-by": "me"}), "not supported for Redmine"),
        (json!({"mine": true, "assignee": "7"}), "give one"),
    ] {
        for path in ["/x/redmine/issue/list", "/x/redmine/issue/search"] {
            let mut args = args.clone();
            if path.ends_with("search") {
                args["query"] = json!("issue");
            }
            let (code, resp) = call(&r, path, args.clone(), "platform").await;
            assert_eq!(code, 400, "{path} {args}: {:?}", resp.raw);
            let e = resp.error.unwrap();
            assert!(e.contains(says), "{args}: {e}");
        }
    }
    assert_eq!(seen_count(&r), before, "Redmine was asked");
}

/// #666: under a sub-URI the filters go to the same place, and the target holds.
#[tokio::test]
async fn recent_changes_under_a_sub_uri() {
    let r = start_at(SECRET, Some(("/redmine/", "/redmine"))).await;
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/list",
        json!({"since": "2026-12-01", "author": "me", "sort": "updated"}),
        "platform",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(ids(&resp), [10]);
    let seen = r.mock.lock().unwrap().seen.clone();
    let q = &seen
        .iter()
        .find(|(_, p, _)| p.contains("issues.json?"))
        .unwrap()
        .1;
    assert!(
        q.starts_with("/redmine/issues.json?")
            && q.contains("updated_on=%3E%3D2026-12-01T00%3A00%3A00Z")
            && q.contains("author_id=me"),
        "{q}"
    );
}

// ---- #675: paging -------------------------------------------------------------------------

/// `n` more open issues in ops (5), ids from 100, changed in the order of their ids.
fn add_to_ops(r: &Run, n: u64) {
    let mut m = r.mock.lock().unwrap();
    let first = m
        .issues
        .keys()
        .filter(|k| **k >= 100)
        .max()
        .map_or(100, |k| k + 1);
    for id in first..first + n {
        m.issues.insert(
            id,
            json!({"project_id": 5, "subject": format!("issue {id}"), "status_id": 1,
                   "priority_id": 2, "notes": [], "author_id": 1, "assigned_to_id": null,
                   "updated_on": format!("2026-11-{:02}T00:00:00Z", id - 99)}),
        );
    }
}

/// Every page of a listing as the agent gets it, going on by the `--offset` each page's message
/// gives: the ids of each page and each page's message.
async fn every_page(r: &Run, target: &str, args: Value) -> (Vec<Vec<u64>>, Vec<Option<String>>) {
    let mut pages = Vec::new();
    let mut said = Vec::new();
    let mut args = args;
    loop {
        let (code, resp) = call(r, "/x/redmine/issue/list", args.clone(), target).await;
        assert_eq!(code, 200, "{args}: {:?}", resp.error);
        pages.push(ids(&resp));
        said.push(resp.message.clone());
        let Some(next) = resp
            .message
            .as_deref()
            .and_then(|m| m.strip_prefix("more: --offset "))
            .map(|n| n.parse::<i64>().unwrap())
        else {
            break;
        };
        args["offset"] = json!(next);
        assert!(pages.len() < 10, "{pages:?}");
    }
    (pages, said)
}

/// 0, exactly one page, more, and the last page, at what the agent gets: the issues of each page
/// and `more: --offset <n>` on every page but the last. Nothing lost or repeated, newest first.
#[tokio::test]
async fn a_listing_says_where_to_go_on_until_its_end() {
    let r = start().await;
    // 0: nothing closed
    let (pages, said) = every_page(&r, "ops", json!({"status": "closed", "limit": 2})).await;
    assert_eq!(pages, [Vec::<u64>::new()]);
    assert_eq!(said, [None]);
    // exactly one page
    add_to_ops(&r, 1);
    let (pages, said) = every_page(&r, "ops", json!({"limit": 2})).await;
    assert_eq!(pages, [vec![100, 14]]);
    assert_eq!(said, [None]);
    // more, then the last page
    add_to_ops(&r, 4);
    let (pages, said) = every_page(&r, "ops", json!({"limit": 4})).await;
    assert_eq!(pages, [vec![104, 103, 102, 101], vec![100, 14]]);
    assert_eq!(said, [Some("more: --offset 4".to_string()), None]);
    // and in the order of the last change, the same issues once each
    let (pages, _) = every_page(&r, "ops", json!({"limit": 4, "sort": "updated"})).await;
    let mut all = pages.concat();
    assert_eq!(all.len(), 6, "{pages:?}");
    all.sort();
    all.dedup();
    assert_eq!(all, [14, 100, 101, 102, 103, 104]);
    // no count reaches the agent
    let (_, resp) = call(&r, "/x/redmine/issue/list", json!({"limit": 2}), "ops").await;
    let raw = resp.raw.unwrap().to_string();
    assert!(!raw.contains("total_count"), "{raw}");
    assert_eq!(resp.message.as_deref(), Some("more: --offset 2"));
}

/// A page whose issues are all outside the target comes back empty and still says there is more:
/// an empty page is not the end. Under a sub-URI too.
#[tokio::test]
async fn a_page_of_only_excluded_issues_is_not_the_end() {
    for under in [None, Some(("/redmine/", "/redmine"))] {
        let r = start_at(SECRET, under).await;
        // newest first: 13 and 12 (the excluded subtree), then 11 and 10
        let (pages, said) = every_page(&r, "platform", json!({"limit": 2})).await;
        assert_eq!(pages, [vec![], vec![11, 10]], "{under:?}");
        assert_eq!(said, [Some("more: --offset 2".to_string()), None]);
        // search pages the same way
        let (code, resp) = call(
            &r,
            "/x/redmine/issue/search",
            json!({"query": "issue", "limit": 2}),
            "platform",
        )
        .await;
        assert_eq!(code, 200, "{:?}", resp.error);
        assert!(ids(&resp).is_empty());
        assert_eq!(resp.message.as_deref(), Some("more: --offset 2"));
    }
}

/// A Redmine that answers fewer than `limit` per page goes on past what it answered, so nothing
/// is skipped; one that gives no count goes on while a page is full.
#[tokio::test]
async fn paging_follows_what_redmine_answered() {
    let r = start().await;
    add_to_ops(&r, 1);
    r.mock.lock().unwrap().page_cap = Some(1);
    let (pages, said) = every_page(&r, "ops", json!({"limit": 3})).await;
    assert_eq!(pages, [vec![100], vec![14]]);
    assert_eq!(said, [Some("more: --offset 1".to_string()), None]);

    {
        let mut m = r.mock.lock().unwrap();
        m.page_cap = None;
        m.no_total = true;
    }
    let (pages, said) = every_page(&r, "ops", json!({"limit": 2})).await;
    assert_eq!(pages, [vec![100, 14], vec![]]);
    assert_eq!(said, [Some("more: --offset 2".to_string()), None]);
}

/// `|` in `--query` would split Redmine's filter value; it is refused before Redmine is asked.
#[tokio::test]
async fn a_query_with_a_bar_is_refused() {
    let r = start().await;
    let before = seen_count(&r);
    for q in ["a|b", "|", "x |*"] {
        let (code, resp) = call(&r, "/x/redmine/issue/search", json!({"query": q}), "ops").await;
        assert_eq!(code, 400, "{q}: {:?}", resp.raw);
        assert!(resp.error.unwrap().contains("cannot hold |"));
    }
    assert_eq!(seen_count(&r), before);
}

// ---- #675: the rest of the review ---------------------------------------------------------

fn platform_target(more: &str) -> String {
    format!(
        r#"
      redmine:
        platform:
          project: platform
          subprojects: true
          {more}
          allow: [read]
"#
    )
}

/// `sgw check` (the gateway's verify) fails on a target whose `exclude` names a project the key
/// cannot see or one not under the target's project, and on a project that is not there: each
/// would narrow nothing, without a word.
#[tokio::test]
async fn verify_checks_what_each_target_names() {
    for (more, says) in [
        (
            "exclude: [platfrom-secret]",
            "exclude platfrom-secret is not a Redmine project the API key can see",
        ),
        (
            "exclude: [ops]",
            "exclude ops is not a project under platform",
        ),
        (
            "exclude: [platform]",
            "exclude platform is not a project under platform",
        ),
        (
            "exclude: [platform-api, other]",
            "exclude other is not a project under platform",
        ),
        // under a project the key cannot read: not placed under the root
        (
            "exclude: [hidden-child]",
            "exclude hidden-child is not a project under platform",
        ),
    ] {
        let r = start_with(SECRET, None, &platform_target(more), "").await;
        let e = r.sidecar.verify("case-redmine").await.unwrap_err();
        assert!(
            e.message.contains("target platform: ") && e.message.contains(says),
            "{more}: {}",
            e.message
        );
    }
    let r = start_with(
        SECRET,
        None,
        "\n      redmine:\n        gone: { project: nope, allow: [read] }\n",
        "",
    )
    .await;
    let e = r.sidecar.verify("case-redmine").await.unwrap_err();
    assert!(
        e.message
            .contains("target gone: project nope is not a Redmine project"),
        "{}",
        e.message
    );
    // two levels down is under it
    let r = start_with(
        SECRET,
        None,
        &platform_target("exclude: [platform-secret-child, platform-api]"),
        "",
    )
    .await;
    assert_eq!(
        r.sidecar.verify("case-redmine").await.unwrap(),
        "redmine.test: the API key signs in as bot"
    );
}

/// What an update set is compared with what Redmine answers in Redmine's own forms: a boolean,
/// hours as `1:30`, a field of several values (sent as a list). Something not taken is said;
/// nothing taken is an error, not a message after success.
#[tokio::test]
async fn an_update_is_read_back_in_redmine_s_forms() {
    let r = start().await;
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/update",
        json!({"id": 14, "set": ["cf_4=b, a", "is_private=1", "estimated_hours=1:30", "cf_3=x"]}),
        "ops-fields",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(
        resp.message.as_deref(),
        Some("issue #14: set cf_4, is_private, estimated_hours, cf_3")
    );
    {
        let m = r.mock.lock().unwrap();
        let f = &m.issues[&14]["fields"];
        assert_eq!(f["cf_4"], json!(["b", "a"]), "a list for a list field");
        assert_eq!(f["cf_3"], "x");
        assert_eq!(f["is_private"], true);
    }

    r.mock.lock().unwrap().ignores = vec!["estimated_hours".into()];
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/update",
        json!({"id": 14, "set": ["estimated_hours=2", "subject=y"]}),
        "ops-fields",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let m = resp.message.unwrap();
    assert!(
        m.starts_with("issue #14: set subject; Redmine did not take estimated_hours"),
        "{m}"
    );

    r.mock.lock().unwrap().ignores = vec!["is_private".into()];
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/update",
        json!({"id": 14, "set": ["is_private=0"]}),
        "ops-fields",
    )
    .await;
    assert_eq!(code, 422, "{:?}", resp.raw);
    let e = resp.error.unwrap();
    assert!(
        e.contains("took none of is_private") && e.contains("nothing changed"),
        "{e}"
    );

    // a parent is not a field update sets: another project's issue could be named
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/update",
        json!({"id": 14, "set": ["parent_issue_id=12"]}),
        "ops-fields",
    )
    .await;
    assert_eq!(code, 400, "{:?}", resp.raw);
    assert!(resp.error.unwrap().contains("not a field"));
}

/// A tracker change can bring a status with it: on a target with transitions it is refused
/// before anything is written; without transitions it goes through.
#[tokio::test]
async fn a_tracker_change_is_refused_where_transitions_hold() {
    let r = start().await;
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/update",
        json!({"id": 14, "set": ["tracker_id=2"]}),
        "ops-tracker",
    )
    .await;
    assert_eq!(code, 403, "{:?}", resp.raw);
    assert!(resp.error.unwrap().contains("lists transitions"));
    assert!(writes(&r).is_empty(), "{:?}", writes(&r));
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/update",
        json!({"id": 14, "set": ["tracker_id=2"]}),
        "ops-fields",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
}

/// A write Redmine took whose read-back fails is said as done, so the agent does not do it
/// again.
#[tokio::test]
async fn a_write_whose_read_back_fails_is_said_as_done() {
    for (path, args) in [
        (
            "/x/redmine/issue/update",
            json!({"id": 14, "set": ["subject=z"]}),
        ),
        (
            "/x/redmine/issue/status",
            json!({"id": 14, "status": "In Progress"}),
        ),
    ] {
        let r = start().await;
        r.mock.lock().unwrap().read_back_fails = true;
        let (code, resp) = call(&r, path, args, "ops").await;
        assert_eq!(code, 200, "{path}: {:?}", resp.error);
        let m = resp.message.unwrap();
        assert!(
            m.contains("was sent and Redmine took it") && m.contains("before doing it again"),
            "{m}"
        );
        assert_eq!(writes(&r).len(), 1);
    }
}

/// The status checked against the target's transitions is read before the change; one changed
/// by someone else in between is found in the journal and said.
#[tokio::test]
async fn a_status_changed_meanwhile_is_said() {
    let r = start().await;
    r.mock.lock().unwrap().race_status = Some(3);
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/status",
        json!({"id": 14, "status": "In Progress"}),
        "ops",
    )
    .await;
    assert_eq!(code, 409, "{:?}", resp.raw);
    let e = resp.error.unwrap();
    assert!(
        e.contains("changed while this ran") && e.contains("status 3"),
        "{e}"
    );
}

/// Asking for the status an issue already has changes nothing, whatever an older journal entry
/// into that status says: no write, no false "changed while this ran".
#[tokio::test]
async fn the_status_an_issue_already_has_is_nothing_to_do() {
    let r = start().await;
    let to = json!({"id": 14, "status": "In Progress"});
    let (code, resp) = call(&r, "/x/redmine/issue/status", to.clone(), "ops").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(writes(&r).len(), 1);
    let (code, resp) = call(&r, "/x/redmine/issue/status", to, "ops").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(
        resp.message.as_deref(),
        Some("issue #14 is already In Progress; nothing was done")
    );
    assert_eq!(writes(&r).len(), 1, "{:?}", writes(&r));
}

/// A Redmine without `allowed_statuses` is asked for its statuses instead.
#[tokio::test]
async fn an_older_redmine_s_statuses_are_read_from_the_list() {
    let r = start().await;
    r.mock.lock().unwrap().no_allowed_statuses = true;
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/status",
        json!({"id": 14, "status": "in progress"}),
        "ops",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(
        resp.message.as_deref(),
        Some("issue #14: New -> In Progress")
    );
    let seen = r.mock.lock().unwrap().seen.clone();
    assert!(
        seen.iter().any(|(_, p, _)| p == "/issue_statuses.json"),
        "{seen:?}"
    );
}

/// A project under a parent the key cannot read (403) or that is not there (404) cannot be
/// placed: its issues are refused, read or written, like ones outside the target.
#[tokio::test]
async fn a_project_under_an_unreadable_parent_is_placed_nowhere() {
    let r = start().await;
    for (target, id) in [("hidden", 20), ("lost", 21)] {
        let (code, _) = call(&r, "/x/redmine/issue/show", json!({"id": id}), target).await;
        assert_eq!(code, 403, "{target}");
        let (code, _) = call(&r, "/x/redmine/issue/list", json!({}), target).await;
        assert_eq!(code, 403, "{target}");
        let (code, _) = call(
            &r,
            "/x/redmine/issue/comment",
            json!({"id": id, "text": "x"}),
            target,
        )
        .await;
        assert_eq!(code, 403, "{target}");
    }
    assert!(writes(&r).is_empty(), "{:?}", writes(&r));
}

/// An issue shows nothing that names other issues or projects: no parent, no journal entry of a
/// move between projects or of a relation.
#[tokio::test]
async fn an_issue_names_no_other_issue_or_project() {
    let r = start().await;
    let (code, resp) = call(&r, "/x/redmine/issue/show", json!({"id": 11}), "platform").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let issue = &resp.raw.unwrap()["items"][0];
    assert!(issue.get("parent").is_none(), "{issue}");
    let details: Vec<&Value> = issue["journals"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|j| j["details"].as_array().unwrap())
        .collect();
    assert_eq!(details.len(), 1, "{details:?}");
    assert_eq!(details[0]["name"], "subject");
    let (_, resp) = call(&r, "/x/redmine/issue/list", json!({}), "platform").await;
    let items = resp.raw.unwrap()["items"].clone();
    assert!(
        items
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i.get("parent").is_none()),
        "{items}"
    );
}

/// An issue moved to another project is where it is now: refused, read or written.
#[tokio::test]
async fn an_issue_moved_out_is_refused() {
    let r = start().await;
    let (code, _) = call(&r, "/x/redmine/issue/show", json!({"id": 14}), "ops").await;
    assert_eq!(code, 200);
    r.mock.lock().unwrap().issues.get_mut(&14).unwrap()["project_id"] = json!(6);
    let (code, _) = call(&r, "/x/redmine/issue/show", json!({"id": 14}), "ops").await;
    assert_eq!(code, 403);
    let (code, _) = call(
        &r,
        "/x/redmine/issue/comment",
        json!({"id": 14, "text": "x"}),
        "ops",
    )
    .await;
    assert_eq!(code, 403);
    assert!(writes(&r).is_empty(), "{:?}", writes(&r));
}

/// Under a two-level sub-URI, every command reaches Redmine there.
#[tokio::test]
async fn every_command_under_a_two_level_sub_uri() {
    let r = start_at(SECRET, Some(("/a/redmine", "/a/redmine"))).await;
    for (path, args) in [
        ("/x/redmine/issue/list", json!({})),
        ("/x/redmine/issue/search", json!({"query": "issue"})),
        ("/x/redmine/wiki/list", json!({})),
        ("/x/redmine/wiki/show", json!({"page": "Runbook"})),
        ("/x/redmine/issue/create", json!({"subject": "new"})),
    ] {
        let (code, resp) = call(&r, path, args, "ops").await;
        assert_eq!(code, 200, "{path}: {:?}", resp.error);
    }
    let seen = r.mock.lock().unwrap().seen.clone();
    assert!(
        seen.iter().all(|(_, p, _)| p.starts_with("/a/redmine/")),
        "{seen:?}"
    );
    assert_eq!(writes(&r), ["POST /a/redmine/issues.json"]);
}

async fn cli_for(r: &Run) -> AgentCli {
    agent_cli(&r.f).await
}

/// What the agent sees: a page of only excluded issues prints no issue and where to go on; the
/// next page its issues and nothing more; a write its message; a refusal and a bad option exit
/// non-zero with the reason on stderr and nothing on stdout.
#[tokio::test]
async fn the_agent_sees_pages_writes_and_refusals_on_its_terminal() {
    let r = start().await;
    let cli = cli_for(&r).await;
    let list = [
        "redmine", "issue", "list", "--target", "platform", "--limit", "2",
    ];
    let (code, out, err) = sgw_agent(&cli, &list).await;
    assert_eq!(code, 0, "{err}");
    // #709: a line saying nothing came back, not the empty list as JSON
    assert!(out.starts_with("(no results)\n"), "{out}");
    assert!(out.trim_end().ends_with("more: --offset 2"), "{out}");
    let (code, out, err) = sgw_agent(&cli, &[&list[..], &["--offset", "2"]].concat()).await;
    assert_eq!(code, 0, "{err}");
    // #676: each issue on its line
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2, "{out}");
    assert!(
        lines[0].starts_with("#11 New | Normal | unassigned | updated ")
            && lines[1].starts_with("#10 New | Normal | user 7 (7) | updated "),
        "{out}"
    );
    // #844: --next is the same as --offset, as Jira's lists continue
    let (code, by_next, err) = sgw_agent(&cli, &[&list[..], &["--next", "2"]].concat()).await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(by_next, out);
    // and as JSON with --json
    let (code, out, err) =
        sgw_agent(&cli, &[&list[..], &["--offset", "2", "--json"]].concat()).await;
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("\"id\": 11") && out.contains("\"assignee_id\": 7"),
        "{out}"
    );
    assert!(
        !out.contains("more:") && !out.contains("\"id\": 12"),
        "{out}"
    );

    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine", "issue", "comment", "--target", "ops", "--id", "14", "--text", "hi",
        ],
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("added a note to issue #14"), "{out}");

    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine", "issue", "comment", "--target", "ops", "--id", "15", "--text", "hi",
        ],
    )
    .await;
    assert_ne!(code, 0, "{out}");
    assert!(out.is_empty(), "{out}");
    assert!(err.contains("not in the target ops"), "{err}");

    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine", "issue", "list", "--target", "ops", "--since", "3日",
        ],
    )
    .await;
    assert_ne!(code, 0, "{out}");
    assert!(err.contains("is not one of"), "{err}");
    assert_eq!(writes(&r), ["PUT /issues/14.json"]);
}

/// #718: Redmine rate limits. The agent is told the wait, on stderr and in `--json`'s message;
/// each refusal is audited with the sidecar, the command and the wait, the 429 with what Redmine
/// said; repeated ones make a warning in `sgw check`'s line; and while the wait lasts nothing more
/// is sent to Redmine.
#[tokio::test]
async fn a_rate_limit_is_said_with_its_wait_and_audited() {
    let r = start().await;
    let cli = cli_for(&r).await;
    let list = ["redmine", "issue", "list", "--target", "ops"];
    // a short wait: each next call waits it out and is answered 429 again
    r.mock.lock().unwrap().limited = Some("1");
    for _ in 0..3 {
        let (code, out, err) = sgw_agent(&cli, &list).await;
        assert_ne!(code, 0, "{out}");
        assert!(out.is_empty(), "{out}");
        assert!(
            err.contains("rate limited by Redmine; retry after 1 s"),
            "{err}"
        );
    }
    let log = audit(&r);
    let limited: Vec<Value> = log
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .filter(|v| v["event"] == "rate_limited")
        .collect();
    assert_eq!(limited.len(), 3, "{log}");
    assert_eq!(limited[0]["sidecar"], "redmine");
    assert_eq!(limited[0]["command"], "issue list");
    assert_eq!(limited[0]["wait"], "1s");
    let calls: Vec<Value> = log
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .filter(|v| v["event"] == "api_call" && v["status"] == "429")
        .collect();
    assert_eq!(calls.len(), 3, "{log}");
    assert!(
        calls[0]["detail"]
            .as_str()
            .unwrap()
            .starts_with("429; held back 1 s (retry-after: 1"),
        "{log}"
    );
    // `sgw check`: the sidecar's line says the service limited calls repeatedly
    let e = r.sidecar.verify("case-redmine").await.unwrap_err();
    assert!(
        e.message.starts_with("rate limited by Redmine; retry after 1 s; warning: Redmine rate limited 4 calls in the last 10 min"),
        "{}",
        e.message
    );
    // a long wait: the next call is refused without asking Redmine
    r.mock.lock().unwrap().limited = Some("30");
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (_, _, err) = sgw_agent(&cli, &list).await;
    assert!(
        err.contains("rate limited by Redmine; retry after 30 s"),
        "{err}"
    );
    let asked = seen_count(&r);
    let (code, out, err) = sgw_agent(&cli, &[&list[..], &["--json"]].concat()).await;
    assert_ne!(code, 0, "{out}");
    // with --json too: an error is the same line on stderr, nothing on stdout. The clock is the
    // real one: some of the 30 s may have passed
    assert!(out.is_empty(), "{out}");
    let n: u64 = err
        .strip_prefix("sgw-agent: rate limited by Redmine; retry after ")
        .and_then(|e| e.strip_suffix(" s\n"))
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("{err}"));
    assert!((20..=30).contains(&n), "{err}");
    assert_eq!(seen_count(&r), asked, "nothing sent while the wait lasts");
}

// ---- #676: ticket filters and the short item ----------------------------------------------

/// Issues in ops for the filters: 14 (already there) and 200.. with these settings.
fn add_ops_issues(r: &Run) {
    let mut m = r.mock.lock().unwrap();
    {
        let i = m.issues.get_mut(&14).unwrap();
        i["tracker_id"] = json!(1);
        i["fixed_version_id"] = json!(10);
        i["category_id"] = json!(40);
        i["due_date"] = json!("2026-11-30");
        i["created_on"] = json!("2026-11-01T00:00:00Z");
    }
    for (id, tracker, priority, version, category, due, created, parent, status) in [
        (
            200,
            2,
            3,
            Some(11),
            Some(41),
            Some("2026-12-01"),
            "2026-11-20T00:00:00Z",
            Some(14),
            2,
        ),
        (
            201,
            2,
            2,
            Some(11),
            None,
            Some("2027-01-01"),
            "2026-11-25T00:00:00Z",
            Some(14),
            1,
        ),
        (
            202,
            1,
            1,
            None,
            Some(40),
            None,
            "2026-12-01T00:00:00Z",
            None,
            5,
        ),
    ] {
        m.issues.insert(
            id,
            json!({"project_id": 5, "subject": format!("issue {id}"), "status_id": status,
                   "priority_id": priority, "notes": [], "author_id": 1, "assigned_to_id": 7,
                   "updated_on": "2026-12-01T00:00:00Z", "tracker_id": tracker,
                   "fixed_version_id": version, "category_id": category, "due_date": due,
                   "created_on": created, "parent_id": parent, "fields": {}, "details": []}),
        );
    }
}

/// Each filter goes to Redmine as its own filter, a name as the id Redmine's list has for it,
/// beside the project and the target's narrowing.
#[tokio::test]
async fn ticket_filters_go_to_redmine_as_ids() {
    let r = start().await;
    add_ops_issues(&r);
    let list = |args: Value| {
        let r = &r;
        async move {
            let (code, resp) = call(r, "/x/redmine/issue/list", args.clone(), "ops").await;
            assert_eq!(code, 200, "{args}: {:?}", resp.error);
            (ids(&resp), listing_queries(r).pop().unwrap())
        }
    };
    for (args, want, query) in [
        (json!({"type": "Feature"}), vec![201, 200], "tracker_id=2&"),
        // another case, when it names only one
        (json!({"type": "feature"}), vec![201, 200], "tracker_id=2&"),
        (json!({"priority": "High"}), vec![200], "priority_id=3&"),
        (
            json!({"version": "2.0"}),
            vec![201, 200],
            "fixed_version_id=11&",
        ),
        (
            json!({"label": "backend", "status": "all"}),
            vec![202, 14],
            "category_id=40&",
        ),
        (json!({"status": "In Progress"}), vec![200], "status_id=2&"),
        (json!({"status": "closed"}), vec![202], "status_id=closed&"),
        (json!({"parent": "14"}), vec![201, 200], "parent_id=14&"),
        (json!({"parent": "#14"}), vec![201, 200], "parent_id=14&"),
        (
            json!({"due": "before:2026-12-01"}),
            vec![14],
            "due_date=%3C%3D2026-11-30&",
        ),
        (
            json!({"due": "before:2026-12-02"}),
            vec![200, 14],
            "due_date=%3C%3D2026-12-01&",
        ),
        (
            json!({"created-since": "2026-11-20"}),
            vec![201, 200],
            "created_on=%3E%3D2026-11-20T00%3A00%3A00Z&",
        ),
        (
            json!({"type": "Feature", "priority": "Normal", "assignee": "7", "since": "2026-11-01"}),
            vec![201],
            "tracker_id=2&priority_id=2&",
        ),
    ] {
        let (got, q) = list(args.clone()).await;
        assert_eq!(got, want, "{args}: {q}");
        assert!(q.contains(query), "{args}: {q}");
        assert!(q.contains("project_id=5&subproject_id=%21*"), "{q}");
    }
    // overdue: before today (UTC); a due date in 2027 is not
    let (got, q) = list(json!({"due": "overdue"})).await;
    assert!(q.contains("due_date=%3C%3D20"), "{q}");
    assert!(!got.contains(&201), "{got:?}");
}

/// A name Redmine's list does not have, or has twice in another case, is refused with what it
/// has; a version or category of another project is not taken, by name or by id.
#[tokio::test]
async fn a_name_redmine_does_not_have_is_refused_with_what_it_has() {
    let r = start().await;
    for (args, says) in [
        (json!({"type": "Nope"}), "Redmine has: Bug, Feature, BUG"),
        (json!({"type": "bug"}), "more than one of the trackers"),
        (
            json!({"priority": "Urgent"}),
            "Redmine has: Low, Normal, High",
        ),
        (
            json!({"version": "9.9"}),
            "not one of the project's versions",
        ),
        (
            json!({"version": "30"}),
            "not one of the project's versions",
        ),
        (
            json!({"label": "secret-cat"}),
            "not one of the project's issue categories",
        ),
        (
            json!({"label": "50"}),
            "not one of the project's issue categories",
        ),
        (json!({"status": "Shelved"}), "not one of the statuses"),
    ] {
        let (code, resp) = call(&r, "/x/redmine/issue/list", args.clone(), "ops").await;
        assert_eq!(code, 400, "{args}: {:?}", resp.raw);
        let e = resp.error.unwrap();
        assert!(e.contains(says), "{args}: {e}");
    }
    assert!(listing_queries(&r).is_empty());
    // an id the list has is taken
    let (code, _) = call(&r, "/x/redmine/issue/list", json!({"version": "11"}), "ops").await;
    assert_eq!(code, 200);
}

/// `--parent` names an issue the target lets the agent read; another project's, an excluded
/// one's, or none at all are refused alike, before anything is listed.
#[tokio::test]
async fn a_parent_outside_the_target_is_refused() {
    let r = start().await;
    for (target, parent) in [
        ("ops", 15),
        ("platform", 12),
        ("platform", 13),
        ("ops", 9999),
    ] {
        let (code, resp) = call(
            &r,
            "/x/redmine/issue/list",
            json!({"parent": parent.to_string()}),
            target,
        )
        .await;
        assert_eq!(code, 403, "{target} {parent}: {:?}", resp.raw);
        assert!(
            resp.error.unwrap().contains("not an issue in the target"),
            "{target} {parent}"
        );
    }
    assert!(listing_queries(&r).is_empty());
}

/// What is not a filter's form is refused before Redmine is asked anything.
#[tokio::test]
async fn bad_filter_values_are_refused_before_redmine_is_asked() {
    let r = start().await;
    let before = seen_count(&r);
    for (args, says) in [
        (json!({"parent": "1|2"}), "an issue number"),
        (json!({"parent": "abc"}), "an issue number"),
        (json!({"parent": "0"}), "an issue number"),
        (json!({"parent": "-1"}), "an issue number"),
        (json!({"parent": "OPS-1"}), "an issue number"),
        (json!({"due": "late"}), "overdue, before:<date>"),
        (
            json!({"due": "before:2026-02-30"}),
            "overdue, before:<date>",
        ),
        (json!({"due": "<=2026-12-01"}), "overdue, before:<date>"),
        (json!({"created-since": "3日"}), "--created-since"),
        (json!({"created-since": "-1d"}), "--created-since"),
        (json!({"type": ""}), "a name (or an id)"),
        (json!({"version": "a\nb"}), "a name (or an id)"),
        (json!({"status": " "}), "a name (or an id)"),
        (json!({"label": "x".repeat(256)}), "a name (or an id)"),
    ] {
        let (code, resp) = call(&r, "/x/redmine/issue/list", args.clone(), "ops").await;
        assert_eq!(code, 400, "{args}: {:?}", resp.raw);
        let e = resp.error.unwrap();
        assert!(e.contains(says), "{args}: {e}");
    }
    assert_eq!(seen_count(&r), before, "Redmine was asked");
}

/// A listing's item is short, with the ids that can be given back and one line to read; the
/// whole issue is `issue show`'s.
#[tokio::test]
async fn a_listed_issue_is_short_and_one_line() {
    let r = start().await;
    add_ops_issues(&r);
    r.mock.lock().unwrap().issues.get_mut(&200).unwrap()["subject"] = json!("two\nlines");
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/list",
        json!({"priority": "High"}),
        "ops",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let item = resp.raw.unwrap()["items"][0].clone();
    let mut keys: Vec<&str> = item
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "assignee",
            "assignee_id",
            "author",
            "author_id",
            "due",
            "id",
            "line",
            "priority",
            "status",
            "subject",
            "type",
            "updated"
        ]
    );
    assert_eq!(
        item["line"],
        "#200 In Progress | High | user 7 (7) | due 2026-12-01 | updated 2026-12-01T00:00:00Z | [Feature] two lines"
    );
    assert_eq!(item["assignee_id"], 7);
    // the full issue, with its description, is show's
    let (_, resp) = call(&r, "/x/redmine/issue/show", json!({"id": 200}), "ops").await;
    assert!(resp.raw.unwrap()["items"][0]["description"].is_string());
}

/// 0, exactly one page, more and the last page, with a filter applied.
#[tokio::test]
async fn a_filtered_listing_pages_to_its_end() {
    let r = start().await;
    add_ops_issues(&r);
    let (pages, said) = every_page(&r, "ops", json!({"type": "Feature", "status": "closed"})).await;
    assert_eq!(pages, [Vec::<u64>::new()]);
    assert_eq!(said, [None]);
    let (pages, said) = every_page(&r, "ops", json!({"type": "Feature", "limit": 2})).await;
    assert_eq!(pages, [vec![201, 200]]);
    assert_eq!(said, [None]);
    let (pages, said) = every_page(
        &r,
        "ops",
        json!({"status": "all", "created-since": "2026-11-01", "limit": 2}),
    )
    .await;
    assert_eq!(pages, [vec![202, 201], vec![200, 14]]);
    assert_eq!(said, [Some("more: --offset 2".to_string()), None]);
}

/// Dates are read in `--tz`, else the sidecar's `timezone`, else UTC; a reply whose dates were
/// read in another zone than UTC names it, before where to go on.
#[tokio::test]
async fn dates_are_read_in_the_zone_chosen() {
    let r = start().await;
    add_ops_issues(&r);
    let q = |args: Value| {
        let r = &r;
        async move {
            let (code, resp) = call(r, "/x/redmine/issue/list", args.clone(), "ops").await;
            assert_eq!(code, 200, "{args}: {:?}", resp.error);
            (resp.message, listing_queries(r).pop().unwrap())
        }
    };
    // UTC: as before, and nothing said
    let (said, query) = q(json!({"since": "2026-11-15"})).await;
    assert!(
        query.contains("updated_on=%3E%3D2026-11-15T00%3A00%3A00Z"),
        "{query}"
    );
    assert_eq!(said, None);
    // Tokyo: the day starts 9 hours earlier in UTC, across the month
    let (said, query) = q(json!({"since": "2026-12-01", "tz": "Asia/Tokyo"})).await;
    assert!(
        query.contains("updated_on=%3E%3D2026-11-30T15%3A00%3A00Z"),
        "{query}"
    );
    assert_eq!(said.as_deref(), Some("dates read in Asia/Tokyo"));
    // New York in summer and in winter
    let (_, query) = q(json!({"created-since": "2026-07-01", "tz": "America/New_York"})).await;
    assert!(
        query.contains("created_on=%3E%3D2026-07-01T04%3A00%3A00Z"),
        "{query}"
    );
    let (_, query) = q(json!({"created-since": "2026-01-01", "tz": "America/New_York"})).await;
    assert!(
        query.contains("created_on=%3E%3D2026-01-01T05%3A00%3A00Z"),
        "{query}"
    );
    // a fixed offset; a date-time with its own zone does not move
    let (_, query) = q(json!({"since": "2026-11-10T00:00Z", "tz": "+09:00"})).await;
    assert!(
        query.contains("updated_on=%3E%3D2026-11-10T00%3A00%3A00Z"),
        "{query}"
    );
    // before:<date> is a day, whatever the zone
    let (_, query) = q(json!({"due": "before:2026-12-01", "tz": "Asia/Tokyo"})).await;
    assert!(query.contains("due_date=%3C%3D2026-11-30&"), "{query}");
    // the zone said, then where to go on
    let (said, _) =
        q(json!({"since": "2026-11-01", "tz": "Asia/Tokyo", "status": "all", "limit": 1})).await;
    assert_eq!(
        said.as_deref(),
        Some("dates read in Asia/Tokyo\nmore: --offset 1")
    );
    // no date read: nothing said about the zone
    let (said, _) = q(json!({"tz": "Asia/Tokyo"})).await;
    assert_eq!(said, None);

    // a zone that is not one is refused before Redmine is asked
    let before = seen_count(&r);
    for tz in ["Asia/Nowhere", "../../etc/localtime", "+0900", "JST"] {
        let (code, resp) = call(
            &r,
            "/x/redmine/issue/list",
            json!({"since": "2026-12-01", "tz": tz}),
            "ops",
        )
        .await;
        assert_eq!(code, 400, "{tz}: {:?}", resp.raw);
        assert!(resp.error.unwrap().contains("--tz"), "{tz}");
    }
    assert_eq!(seen_count(&r), before);
}

/// The sidecar's `timezone` is the default; `--tz` wins over it.
#[tokio::test]
async fn the_sidecar_s_zone_is_the_default() {
    let r = start_with(SECRET, None, TARGETS, "      timezone: Asia/Tokyo\n").await;
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/list",
        json!({"since": "2026-12-01"}),
        "ops",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(resp.message.as_deref(), Some("dates read in Asia/Tokyo"));
    assert!(listing_queries(&r)
        .pop()
        .unwrap()
        .contains("updated_on=%3E%3D2026-11-30T15%3A00%3A00Z"));
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/list",
        json!({"since": "2026-12-01", "tz": "UTC"}),
        "ops",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(resp.message, None);
    assert!(listing_queries(&r)
        .pop()
        .unwrap()
        .contains("updated_on=%3E%3D2026-12-01T00%3A00%3A00Z"));
}

/// #715: with `relay.redact`, an issue's notes are masked as the agent reads them, and an
/// update that carries the placeholder back is not sent.
#[tokio::test]
async fn an_issue_s_secrets_are_masked_and_not_written_back() {
    use sekimore_relay::redact::PLACEHOLDER;
    // the sidecar's own section this time
    let r = start_with(SECRET, None, TARGETS, "      redact: secrets\n").await;
    r.mock.lock().unwrap().issues.get_mut(&14).unwrap()["notes"] = json!([
        "*Password:* Hunter22x",
        "|_. Name |_. Token |\n| svc | tk-9a8b7c6d5e |"
    ]);
    let (code, resp) = call(&r, "/x/redmine/issue/show", json!({"id": 14}), "ops").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let raw = resp.raw.as_ref().unwrap().to_string();
    for s in ["Hunter22x", "tk-9a8b7c6d5e"] {
        assert!(!raw.contains(s), "{s} in {raw}");
    }
    assert!(raw.contains("svc"), "{raw}");
    assert!(resp.message.unwrap().contains("2 value(s)"));

    let (code, resp) = call(
        &r,
        "/x/redmine/issue/update",
        json!({"id": 14, "set": [format!("description=pw {PLACEHOLDER}")]}),
        "ops",
    )
    .await;
    assert_eq!(code, 400, "{:?}", resp.raw);
    assert!(resp.error.unwrap().contains("ask a person"));
}

// ---- #716: meta, filters and transitions by id --------------------------------------------

/// `meta` as the agent runs it: one line a value, the project's own trackers, versions (one
/// shared from another project, said as shared without whose) and categories; another
/// project's are not listed. `--kind` narrows it; a bad one exits non-zero before Redmine is
/// asked.
#[tokio::test]
async fn meta_prints_the_project_s_values_one_a_line() {
    let r = start().await;
    let cli = cli_for(&r).await;
    let (code, out, err) = sgw_agent(&cli, &["redmine", "meta", "--target", "ops"]).await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        [
            "tracker 1 Bug",
            "tracker 2 Feature",
            "tracker 4 BUG",
            "status 1 New",
            "status 2 In Progress",
            "status 3 Resolved",
            "status 5 Closed (closed)",
            "priority 1 Low",
            "priority 2 Normal",
            "priority 3 High",
            "version 10 1.0",
            "version 11 2.0",
            "version 31 共有版 (shared)",
            "category 40 backend",
            "category 41 frontend",
            "category 42 画面",
            // #903: the activities in use, not one retired
            "activity 8 Design",
            "activity 9 Development",
        ],
        "{out}"
    );
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine", "meta", "--target", "ops", "--kind", "category", "--json",
        ],
    )
    .await;
    assert_eq!(code, 0, "{err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        v["items"][2],
        json!({"kind": "category", "id": "42", "name": "画面", "line": "category 42 画面"})
    );
    assert_eq!(v["items"].as_array().unwrap().len(), 3, "{out}");

    // a subproject inside the target: its own trackers; none of its categories (none: said)
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine",
            "meta",
            "--target",
            "platform",
            "--project",
            "platform-api",
        ],
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(
        out.starts_with("tracker 1 Bug\ntracker 2 Feature\nstatus 1 New"),
        "{out}"
    );
    assert!(
        out.contains("\nversion 31 共有版 (shared)\n")
            && !out.contains("障害")
            && !out.contains("2026-Q1")
            && !out.contains("version 10"),
        "{out}"
    );
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine",
            "meta",
            "--target",
            "platform",
            "--project",
            "platform-api",
            "--kind",
            "category",
        ],
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(
        out == "(no results)\nno category values in platform-api\n", /* #709: an empty read prints a line */
        "{out}"
    );

    let before = seen_count(&r);
    // an excluded subproject, another project: refused
    for (args, says) in [
        (
            vec!["--target", "platform", "--project", "platform-secret"],
            "not in the target",
        ),
        (
            vec!["--target", "ops", "--project", "other"],
            "not in the target",
        ),
    ] {
        let (code, out, err) = sgw_agent(&cli, &[&["redmine", "meta"][..], &args].concat()).await;
        assert_ne!(code, 0, "{out}");
        assert!(out.is_empty() && err.contains(says), "{args:?}: {err}");
    }
    let after_refusals = seen_count(&r);
    assert!(after_refusals > before);
    let (code, out, err) = sgw_agent(
        &cli,
        &["redmine", "meta", "--target", "ops", "--kind", "trackers"],
    )
    .await;
    assert_ne!(code, 0, "{out}");
    assert!(
        err.contains("--kind \"trackers\": one of tracker, status, priority, version, category"),
        "{err}"
    );
    assert_eq!(
        seen_count(&r),
        after_refusals,
        "a bad --kind asks Redmine nothing"
    );
    assert!(writes(&r).is_empty());
}

/// Every name filter takes the id `meta` prints: another project's version or category id is
/// refused before the listing, and so is an id written with something else around it. A shared
/// version is taken. Trackers are the site's, as before.
#[tokio::test]
async fn filters_take_ids_of_the_project_only() {
    let r = start().await;
    for (args, query) in [
        (json!({"type": "2"}), "tracker_id=2"),
        (json!({"status": "5"}), "status_id=5"),
        (json!({"priority": "3"}), "priority_id=3"),
        (json!({"version": "31"}), "fixed_version_id=31"),
        (json!({"version": "共有版"}), "fixed_version_id=31"),
        (json!({"label": "42"}), "category_id=42"),
        (json!({"label": "画面"}), "category_id=42"),
    ] {
        let (code, resp) = call(&r, "/x/redmine/issue/list", args.clone(), "ops").await;
        assert_eq!(code, 200, "{args}: {:?}", resp.error);
        let q = listing_queries(&r).pop().unwrap();
        assert!(q.contains(query), "{args}: {q}");
    }
    let listed = listing_queries(&r).len();
    for (args, says) in [
        (
            json!({"version": "30"}),
            "not one of the project's versions",
        ),
        (
            json!({"label": "50"}),
            "not one of the project's issue categories",
        ),
        (json!({"type": "2x"}), "not one of the trackers"),
        (json!({"type": "-2"}), "not one of the trackers"),
        (json!({"priority": "03"}), "not one of the priorities"),
        (json!({"status": "99"}), "not one of the statuses"),
    ] {
        let (code, resp) = call(&r, "/x/redmine/issue/list", args.clone(), "ops").await;
        assert_eq!(code, 400, "{args}: {:?}", resp.raw);
        let e = resp.error.unwrap();
        assert!(e.contains(says), "{args}: {e}");
    }
    assert_eq!(listing_queries(&r).len(), listed);
}

/// A target's `transitions` may name statuses by id (as `meta` prints them), and by name as
/// before; `sgw check` names a status Redmine does not have, by name or by id.
#[tokio::test]
async fn transitions_take_status_ids_and_sgw_check_names_an_unknown_one() {
    let targets = r#"
      redmine:
        by-id: { project: ops, allow: [status], transitions: { "1": ["2", Resolved] } }
        by-name: { project: ops, allow: [status], transitions: { new: [in progress] } }
"#;
    let r = start_with(SECRET, None, targets, "").await;
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/status",
        json!({"id": 14, "status": "Closed"}),
        "by-id",
    )
    .await;
    assert_eq!(code, 403, "{:?}", resp.raw);
    assert!(resp
        .error
        .unwrap()
        .contains("from New it may go to: 2, resolved"),);
    assert!(writes(&r).is_empty());
    let (code, resp) = call(
        &r,
        "/x/redmine/issue/status",
        json!({"id": 14, "status": "In Progress"}),
        "by-id",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(writes(&r), ["PUT /issues/14.json"]);
    // from In Progress (2) the id-keyed target allows nothing
    let (code, _) = call(
        &r,
        "/x/redmine/issue/status",
        json!({"id": 14, "status": "Resolved"}),
        "by-id",
    )
    .await;
    assert_eq!(code, 403);
    r.sidecar.verify("case-redmine").await.unwrap();

    for (bad, says) in [
        (
            r#"{ "7": [In Progress] }"#,
            r#"transitions: "7" is not a status Redmine has"#,
        ),
        (
            r#"{ New: [Doing] }"#,
            r#"transitions: "doing" is not a status Redmine has"#,
        ),
        (
            r#"{ "*": ["2", "1x"] }"#,
            r#"transitions: "1x" is not a status Redmine has"#,
        ),
        (
            r#"{ "7": [Doing, "2"] }"#,
            r#"transitions: "7", "doing" is not a status Redmine has"#,
        ),
    ] {
        let targets = format!(
            "\n      redmine:\n        t: {{ project: ops, allow: [status], transitions: {bad} }}\n"
        );
        let r = start_with(SECRET, None, &targets, "").await;
        let e = r.sidecar.verify("case-redmine").await.unwrap_err();
        assert!(
            e.message.contains(says)
                && e.message.contains("in progress (2)")
                && e.message.contains("fix it in config.yml"),
            "{bad}: {}",
            e.message
        );
    }
}

/// #716: a version shared with the listed project is listed and taken only where the target lets
/// the agent see it: not one owned by an excluded subproject (by name or id), while one of a
/// subproject in the target and one shared system-wide from outside are; the refusal does not
/// name the excluded one.
#[tokio::test]
async fn shared_versions_are_those_the_target_sees() {
    let r = start().await;
    let cli = cli_for(&r).await;
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine", "meta", "--target", "platform", "--kind", "version",
        ],
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        [
            "version 20 2026-Q1",
            "version 31 共有版 (shared)",
            "version 27 api-1.0 (shared)",
        ],
        "{out}"
    );
    // a target without subprojects does not see platform-api's either
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine",
            "meta",
            "--target",
            "plat-only",
            "--kind",
            "version",
        ],
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        ["version 20 2026-Q1", "version 31 共有版 (shared)"],
        "{out}"
    );
    let listed = listing_queries(&r).len();
    for v in ["secret-1.0", "25"] {
        let (code, resp) = call(
            &r,
            "/x/redmine/issue/list",
            json!({"version": v}),
            "platform",
        )
        .await;
        assert_eq!(code, 400, "{v}: {:?}", resp.raw);
        let e = resp.error.unwrap();
        assert!(
            e.ends_with("Redmine has: 2026-Q1, 共有版, api-1.0"),
            "{v}: {e}"
        );
    }
    assert_eq!(listing_queries(&r).len(), listed);
    for (v, id) in [("27", "27"), ("共有版", "31")] {
        let (code, resp) = call(
            &r,
            "/x/redmine/issue/list",
            json!({"version": v}),
            "platform",
        )
        .await;
        assert_eq!(code, 200, "{v}: {:?}", resp.error);
        let q = listing_queries(&r).pop().unwrap();
        assert!(q.contains(&format!("fixed_version_id={id}")), "{q}");
    }
}

/// #905: an older Redmine refuses `updated_on=>=<date-time>` (422, in the account's language): the
/// sidecar asks again by the day that covers the time, leaves out what is earlier, and says so.
/// Paging still follows what Redmine answered.
#[tokio::test]
async fn an_older_redmine_is_asked_by_the_day_and_the_rest_trimmed() {
    for ja in [false, true] {
        let r = start().await;
        {
            let mut m = r.mock.lock().unwrap();
            m.dates_by_day = true;
            m.ja = ja;
            // on the day before, in the target (11) and in the excluded subtree (12)
            m.issues.get_mut(&11).unwrap()["updated_on"] = json!("2026-11-30T22:00:00Z");
            m.issues.get_mut(&12).unwrap()["updated_on"] = json!("2026-11-30T20:00:00Z");
        }
        let cli = cli_for(&r).await;
        let list = ["redmine", "issue", "list", "--target", "platform"];
        let (code, out, err) =
            sgw_agent(&cli, &[&list[..], &["--since", "2026-12-01"]].concat()).await;
        assert_eq!(code, 0, "{err}");
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[0].starts_with("#10 "), "{out}");
        // the excluded 12 is not counted
        assert_eq!(
            lines[1..],
            ["this Redmine filters by date only: it was asked by the day, and the sidecar left out issues before --since 2026-12-01T00:00:00Z (1 on this page)"],
            "{out}"
        );
        let q = listing_queries(&r);
        assert_eq!(q.len(), 2, "{q:?}");
        assert!(
            q[0].contains("updated_on=%3E%3D2026-12-01T00%3A00%3A00Z&"),
            "{q:?}"
        );
        // the UTC day of 12 hours before: no later than the time in any zone Redmine reads it in
        assert!(q[1].contains("updated_on=%3E%3D2026-11-30&"), "{q:?}");

        // read in Tokyo, the time is 15:00 the day before: 11 is after it
        let (code, out, err) = sgw_agent(
            &cli,
            &[&list[..], &["--since", "2026-12-01", "--tz", "Asia/Tokyo"]].concat(),
        )
        .await;
        assert_eq!(code, 0, "{err}");
        let lines: Vec<&str> = out.lines().collect();
        assert!(
            lines[0].starts_with("#11 ") && lines[1].starts_with("#10 "),
            "{out}"
        );
        assert_eq!(
            lines[2..],
            [
                "dates read in Asia/Tokyo",
                "this Redmine filters by date only: it was asked by the day, and the sidecar left out issues before --since 2026-11-30T15:00:00Z"
            ],
            "{out}"
        );
        assert!(listing_queries(&r)[3].contains("updated_on=%3E%3D2026-11-30&"));
        // with --json, the note and where to go on are the message, beside the items: a page of
        // 12 (excluded) and 11 (before the time), with 10 behind it
        let (code, out, err) = sgw_agent(
            &cli,
            &[
                &list[..],
                &["--since", "2026-12-01", "--json", "--limit", "2"],
            ]
            .concat(),
        )
        .await;
        assert_eq!(code, 0, "{err}");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["items"], json!([]), "{out}");
        assert_eq!(
            v["message"],
            "this Redmine filters by date only: it was asked by the day, and the sidecar left out issues before --since 2026-12-01T00:00:00Z (1 on this page)\nmore: --offset 2",
            "{out}"
        );

        // --created-since too, paged: asked from 2026-11-25, Redmine answers 202 then 201 (the
        // 25th, 00:00), which is left out; more is judged from what Redmine answered
        add_ops_issues(&r);
        let created = [
            "redmine",
            "issue",
            "list",
            "--target",
            "ops",
            "--status",
            "all",
            "--created-since",
            "2026-11-25T12:00Z",
            "--limit",
            "1",
        ];
        let (code, out, err) = sgw_agent(&cli, &created).await;
        assert_eq!(code, 0, "{err}");
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[0].starts_with("#202 "), "{out}");
        assert_eq!(
            lines[1..],
            [
                "this Redmine filters by date only: it was asked by the day, and the sidecar left out issues before --created-since 2026-11-25T12:00:00Z",
                "more: --offset 1"
            ],
            "{out}"
        );
        assert!(listing_queries(&r)
            .last()
            .unwrap()
            .contains("created_on=%3E%3D2026-11-25&"));
        let (code, out, err) = sgw_agent(&cli, &[&created[..], &["--offset", "1"]].concat()).await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            out.lines().collect::<Vec<_>>(),
            [
                "(no results)",
                "this Redmine filters by date only: it was asked by the day, and the sidecar left out issues before --created-since 2026-11-25T12:00:00Z (1 on this page)"
            ],
            "{out}"
        );
    }
}

/// #905: a Redmine that takes the date but ignores it answers issues from before any zone's
/// reading of the day: refused, not trimmed page after page.
#[tokio::test]
async fn a_redmine_that_ignores_the_date_is_refused() {
    let r = start().await;
    {
        let mut m = r.mock.lock().unwrap();
        m.dates_by_day = true;
        m.ignores_dates = true;
    }
    let cli = cli_for(&r).await;
    // 14 (2026-11-30T23:59:59Z) alone could be the day before: left out
    add_to_ops(&r, 0);
    let list = [
        "redmine",
        "issue",
        "list",
        "--target",
        "ops",
        "--since",
        "2026-12-01",
    ];
    let (code, out, err) = sgw_agent(&cli, &list).await;
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("(no results)\n"), "{out}");
    // 100 (2026-11-01): no day Redmine could have read
    add_to_ops(&r, 1);
    let (code, out, err) = sgw_agent(&cli, &list).await;
    assert_ne!(code, 0, "{out}");
    assert!(out.is_empty(), "{out}");
    assert!(err.contains("does not filter by --since"), "{err}");
}

/// #905: a Redmine that takes neither a date-time nor a date: the listing is refused with
/// Redmine's words and what to do instead.
#[tokio::test]
async fn a_redmine_without_a_date_filter_names_sort_updated() {
    let r = start().await;
    r.mock.lock().unwrap().no_date_filter = true;
    let cli = cli_for(&r).await;
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine", "issue", "list", "--target", "ops", "--since", "2w",
        ],
    )
    .await;
    assert_ne!(code, 0, "{out}");
    assert!(out.is_empty(), "{out}");
    assert!(
        err.contains("takes --since neither as a date-time nor as a date")
            && err.contains("Updated is invalid")
            && err.contains("--sort updated"),
        "{err}"
    );
    assert_eq!(listing_queries(&r).len(), 2);
    // without dates, nothing is asked again
    let (code, _, err) = sgw_agent(&cli, &["redmine", "issue", "list", "--target", "ops"]).await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(listing_queries(&r).len(), 3);
}

/// #905: a Redmine that ignores `parent_id` answers the parent itself and unrelated issues. The
/// listing is refused, whether none or only some of a page fail it, rather than read as the
/// children.
#[tokio::test]
async fn a_redmine_that_ignores_a_filter_is_refused_not_believed() {
    let r = start().await;
    add_ops_issues(&r);
    r.mock.lock().unwrap().ignores_parent = true;
    let cli = cli_for(&r).await;
    let list = [
        "redmine", "issue", "list", "--target", "ops", "--parent", "14",
    ];
    // a mix: 201 and 200 are 14's children; 14 itself is not
    let (code, out, err) = sgw_agent(&cli, &[&list[..], &["--status", "all"]].concat()).await;
    assert_ne!(code, 0, "{out}");
    assert!(out.is_empty(), "{out}");
    assert!(
        err.contains("does not filter by --parent") && err.contains("Nothing is listed"),
        "{err}"
    );
    // only children on the page: nothing to refuse
    let (code, out, err) = sgw_agent(&cli, &[&list[..], &["--limit", "2"]].concat()).await;
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("#201 ") && out.contains("\n#200 "), "{out}");
    // none of them: refused too
    let (code, out, err) = sgw_agent(&cli, &[&list[..], &["--offset", "2"]].concat()).await;
    assert_ne!(code, 0, "{out}");
    assert!(err.contains("does not filter by --parent"), "{err}");
}

/// #905: a Redmine that takes every filter: one request a listing, nothing left out, no note.
#[tokio::test]
async fn a_redmine_that_takes_the_filters_is_asked_once() {
    let r = start().await;
    add_ops_issues(&r);
    let cli = cli_for(&r).await;
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine",
            "issue",
            "list",
            "--target",
            "ops",
            "--status",
            "all",
            "--parent",
            "14",
            "--since",
            "2026-11-01",
            "--created-since",
            "2026-11-20",
            "--type",
            "Feature",
            "--assignee",
            "7",
            "--author",
            "1",
            "--due",
            "before:2027-01-02",
        ],
    )
    .await;
    assert_eq!(code, 0, "{err}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2, "{out}");
    assert!(
        lines[0].starts_with("#201 ") && lines[1].starts_with("#200 "),
        "{out}"
    );
    let q = listing_queries(&r);
    assert_eq!(q.len(), 1, "{q:?}");
    assert!(
        q[0].contains("updated_on=%3E%3D2026-11-01T00%3A00%3A00Z&")
            && q[0].contains("created_on=%3E%3D2026-11-20T00%3A00%3A00Z&"),
        "{q:?}"
    );
}

/// #905: `--since` and `--created-since` together on an older Redmine: both asked by the day, an
/// issue before either time left out, and the note names both.
#[tokio::test]
async fn both_dates_are_asked_by_the_day_together() {
    let r = start().await;
    add_ops_issues(&r);
    {
        let mut m = r.mock.lock().unwrap();
        m.dates_by_day = true;
        // 200 changed late on the 30th, created the 20th; 201 changed on the 1st, created the 25th
        m.issues.get_mut(&200).unwrap()["updated_on"] = json!("2026-11-30T23:00:00Z");
        m.issues.get_mut(&201).unwrap()["created_on"] = json!("2026-11-24T23:00:00Z");
        m.issues.get_mut(&202).unwrap()["created_on"] = json!("2026-11-25T01:00:00Z");
    }
    let cli = cli_for(&r).await;
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine",
            "issue",
            "list",
            "--target",
            "ops",
            "--status",
            "all",
            "--since",
            "2026-12-01",
            "--created-since",
            "2026-11-25",
        ],
    )
    .await;
    assert_eq!(code, 0, "{err}");
    // asked from 11-30 and 11-24: 202 and 201 come back with 200 (not created since); 201 is
    // before --created-since, 202 is after both
    let lines: Vec<&str> = out.lines().collect();
    assert!(lines[0].starts_with("#202 "), "{out}");
    assert_eq!(
        lines[1..],
        ["this Redmine filters by date only: it was asked by the day, and the sidecar left out issues before --since 2026-12-01T00:00:00Z and --created-since 2026-11-25T00:00:00Z (1 on this page)"],
        "{out}"
    );
    let q = listing_queries(&r);
    assert!(
        q[1].contains("updated_on=%3E%3D2026-11-30&")
            && q[1].contains("created_on=%3E%3D2026-11-24&"),
        "{q:?}"
    );
}

/// #905: a 422 that does not name a date is Redmine's own refusal, said as it is: not asked
/// again by the day, and no advice about dates.
#[tokio::test]
async fn a_refusal_of_another_filter_is_not_taken_for_the_dates() {
    let r = start().await;
    r.mock.lock().unwrap().refuses_tracker = true;
    let cli = cli_for(&r).await;
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine", "issue", "list", "--target", "ops", "--since", "2w", "--type", "Bug",
        ],
    )
    .await;
    assert_ne!(code, 0, "{out}");
    assert!(
        err.contains("Redmine did not take it: Tracker is invalid"),
        "{err}"
    );
    assert!(
        !err.contains("--sort updated") && !err.contains("date"),
        "{err}"
    );
    assert_eq!(listing_queries(&r).len(), 1);
}

/// #905: open and closed are held to the issue's `status.is_closed`: a Redmine that ignores
/// `status_id` is refused with `--status all` as what to use.
#[tokio::test]
async fn open_and_closed_are_held_to_is_closed() {
    let r = start().await;
    add_ops_issues(&r);
    let cli = cli_for(&r).await;
    let list = ["redmine", "issue", "list", "--target", "ops"];
    let (code, out, err) = sgw_agent(&cli, &[&list[..], &["--status", "closed"]].concat()).await;
    assert_eq!(code, 0, "{err}");
    assert!(
        out.starts_with("#202 ") && out.lines().count() == 1,
        "{out}"
    );
    let (code, out, err) = sgw_agent(&cli, &list).await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.lines().count(), 3, "{out}");

    r.mock.lock().unwrap().ignores_status = true;
    for status in ["open", "closed"] {
        let (code, out, err) = sgw_agent(&cli, &[&list[..], &["--status", status]].concat()).await;
        assert_ne!(code, 0, "{status}: {out}");
        assert!(
            err.contains("does not filter by --status") && err.contains("use --status all"),
            "{err}"
        );
    }
    let (code, _, err) = sgw_agent(&cli, &[&list[..], &["--status", "all"]].concat()).await;
    assert_eq!(code, 0, "{err}");
}

/// #905: `--due` is held to the day after too, as Redmine reads `<=` in the account's zone; a
/// later due date, or none, is a Redmine that ignored it.
#[tokio::test]
async fn a_due_date_the_day_after_is_taken() {
    let r = start().await;
    add_ops_issues(&r);
    r.mock.lock().unwrap().ignores_due = true;
    let cli = cli_for(&r).await;
    let due = [
        "redmine",
        "issue",
        "list",
        "--target",
        "ops",
        "--due",
        "before:2026-12-01",
    ];
    // 200 is due 2026-12-01, the day after the last day asked
    let (code, out, err) = sgw_agent(&cli, &[&due[..], &["--priority", "High"]].concat()).await;
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("#200 "), "{out}");
    // 201 is due in 2027; 202 has no due date
    for more in [
        &["--priority", "Normal"][..],
        &["--label", "backend", "--status", "all"],
    ] {
        let (code, out, err) = sgw_agent(&cli, &[&due[..], more].concat()).await;
        assert_ne!(code, 0, "{more:?}: {out}");
        assert!(err.contains("does not filter by --due"), "{err}");
    }
}

// ---- #903: spent time ---------------------------------------------------------------------

const TIME_TARGETS: &str = r#"
      redmine:
        time-ops: { project: ops, allow: [read, time_read, time_log] }
        time-plat: { project: platform, subprojects: true, exclude: [platform-secret], allow: [time_read, time_log] }
        time-reader: { project: ops, allow: [time_read] }
        time-denied: { project: ops, allow: [read, time_read], deny: [read] }
        reader: { project: ops, allow: [read] }
"#;

/// A rate that does not hold a long walk back: the budget is the call's, not the pace's.
const FAST: &str = "      rate: { per_second: 1000, burst: 1000 }\n";

async fn start_time() -> Run {
    start_with(SECRET, None, TIME_TARGETS, FAST).await
}

fn time_writes(r: &Run) -> Vec<String> {
    writes(r)
        .into_iter()
        .filter(|w| w.contains("time_entries"))
        .collect()
}

/// `time list` as the agent runs it: no entries, a page that is the whole listing, a page with
/// more behind it, and the last page; each entry on its line, the page's total hours, and where
/// to go on.
#[tokio::test]
async fn time_list_pages_through_the_entries_on_the_agent_s_terminal() {
    let r = start_time().await;
    let cli = cli_for(&r).await;
    let list = ["redmine", "time", "list", "--target", "time-ops"];

    // no entries: a line saying so, not an empty list as JSON
    let (code, out, err) = sgw_agent(&cli, &[&list[..], &["--from", "2027-01-01"]].concat()).await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, "(no results)\n");

    // exactly one page: every entry, the total, and no more
    let (code, out, err) = sgw_agent(&cli, &[&list[..], &["--limit", "5"]].concat()).await;
    assert_eq!(code, 0, "{err}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(
        lines,
        [
            "104 2026-12-02 1.00h | Bot (1) | Development | #14",
            "103 2026-12-02 3.00h | Ann (7) | Design | no issue",
            "102 2026-12-01 0.50h | Ann (7) | Development | #14 | review, with \"quotes\"",
            "101 2026-12-01 2.00h | Bot (1) | Design | no issue | plan",
            "100 2026-11-30 1.50h | Bot (1) | Development | #14 | fix",
            "total 8.00 h in 5 entries on this page",
        ],
        "{out}"
    );

    // more pages: the first says where to go on
    let (code, out, err) = sgw_agent(&cli, &[&list[..], &["--limit", "2"]].concat()).await;
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("104 2026-12-02"), "{out}");
    assert!(out.contains("\n103 2026-12-02"), "{out}");
    assert!(
        out.contains("total 4.00 h in 2 entries on this page\n"),
        "{out}"
    );
    assert!(out.trim_end().ends_with("more: --offset 2"), "{out}");
    let (code, out, err) = sgw_agent(
        &cli,
        &[&list[..], &["--limit", "2", "--next", "2"]].concat(),
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("102 2026-12-01"), "{out}");
    assert!(out.trim_end().ends_with("more: --offset 4"), "{out}");

    // the last page: its entry, and nothing about more
    let (code, out, err) = sgw_agent(
        &cli,
        &[&list[..], &["--limit", "2", "--offset", "4"]].concat(),
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out,
        "100 2026-11-30 1.50h | Bot (1) | Development | #14 | fix\ntotal 1.50 h in 1 entries on this page\n"
    );

    // the filters reach Redmine as its own, and what comes back is held to them
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            &list[..],
            &["--user", "me", "--activity", "development", "--issue", "14"],
        ]
        .concat(),
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.lines().count(), 3, "{out}");
    let q = r
        .mock
        .lock()
        .unwrap()
        .seen
        .iter()
        .rev()
        .find(|(_, p, _)| p.starts_with("/time_entries.json?"))
        .unwrap()
        .1
        .clone();
    for part in [
        "project_id=5&",
        "subproject_id=%21*",
        "user_id=1",
        "activity_id=9",
        "issue_id=14",
    ] {
        assert!(q.contains(part), "{part}: {q}");
    }

    // --json: one document, the entries short, the total and the cursor in its message
    let (code, out, err) =
        sgw_agent(&cli, &[&list[..], &["--limit", "2", "--json"]].concat()).await;
    assert_eq!(code, 0, "{err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["items"][1]["id"], 103);
    assert_eq!(v["items"][1]["user_id"], 7);
    assert_eq!(v["items"][1]["hours"], 3.0);
    assert_eq!(v["items"][1]["issue"], Value::Null);
    assert!(
        v["message"].as_str().unwrap().ends_with("more: --offset 2"),
        "{out}"
    );

    // bad options: refused before Redmine is asked
    let before = seen_count(&r);
    for (args, says) in [
        (
            vec!["--from", "2026-12-31", "--to", "2026-12-01"],
            "is after --to",
        ),
        (vec!["--from", "next week"], "--from \"next week\""),
        (vec!["--user", "!*"], "--user \"!*\""),
        (vec!["--limit", "101"], "--limit is 1 to 100"),
    ] {
        let (code, out, err) = sgw_agent(&cli, &[&list[..], &args].concat()).await;
        assert_ne!(code, 0, "{args:?}: {out}");
        assert!(err.contains(says), "{args:?}: {err}");
    }
    assert_eq!(seen_count(&r), before);
    assert!(time_writes(&r).is_empty());
}

/// Every entry is held to the target by its own project and by its issue's: one in another
/// project, in an excluded subproject, or on an issue in an excluded subproject is left out of
/// a listing and its total, refused by id, and refused as `--issue`.
#[tokio::test]
async fn an_entry_outside_the_target_is_refused_and_left_out() {
    let r = start_time().await;
    let cli = cli_for(&r).await;
    let (code, out, err) =
        sgw_agent(&cli, &["redmine", "time", "list", "--target", "time-plat"]).await;
    assert_eq!(code, 0, "{err}");
    // 112 is in platform-secret; 113 is on platform but on #12, in platform-secret
    assert!(
        out.contains("110 2026-12-01") && out.contains("111 2026-12-01"),
        "{out}"
    );
    assert!(!out.contains("112 ") && !out.contains("113 "), "{out}");
    assert!(
        out.contains("total 3.00 h in 2 entries on this page"),
        "{out}"
    );
    assert!(audit(&r).contains("item_left_out"));

    for (target, id) in [
        ("time-ops", "120"),
        ("time-plat", "112"),
        ("time-plat", "113"),
        ("time-plat", "100"),
    ] {
        let (code, out, err) = sgw_agent(
            &cli,
            &["redmine", "time", "show", "--target", target, "--id", id],
        )
        .await;
        assert_ne!(code, 0, "{target} {id}: {out}");
        assert!(
            out.is_empty() && err.contains("not in the target"),
            "{target} {id}: {err}"
        );
    }
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine", "time", "show", "--target", "time-ops", "--id", "102",
        ],
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out.trim_end(),
        "102 2026-12-01 0.50h | Ann (7) | Development | #14 | review, with \"quotes\""
    );

    // --issue outside the target: refused, whatever Redmine would answer
    for (target, issue) in [("time-ops", "15"), ("time-plat", "12")] {
        for cmd in ["list", "summary"] {
            let (code, _, err) = sgw_agent(
                &cli,
                &["redmine", "time", cmd, "--target", target, "--issue", issue],
            )
            .await;
            assert_ne!(code, 0);
            assert!(
                err.contains("not an issue in the target"),
                "{cmd} {issue}: {err}"
            );
        }
    }
    // the summary leaves them out of every total too
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine",
            "time",
            "summary",
            "--target",
            "time-plat",
            "--by",
            "project",
            "--csv",
        ],
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        [
            "Project,2026-12,Total time",
            "PLATFORM,1.00,1.00",
            "PLATFORM-API,2.00,2.00",
            "Total time,3.00,3.00",
        ],
        "{out}"
    );

    // a target without time_read reads no time; one without time_log logs none
    let (code, _, err) = sgw_agent(&cli, &["redmine", "time", "list", "--target", "reader"]).await;
    assert_ne!(code, 0);
    assert!(err.contains("time_read"), "{err}");
    let (code, _, err) = sgw_agent(
        &cli,
        &[
            "redmine",
            "time",
            "log",
            "--target",
            "time-reader",
            "--hours",
            "1",
        ],
    )
    .await;
    assert_ne!(code, 0);
    assert!(err.contains("time_log"), "{err}");
    assert!(time_writes(&r).is_empty());
}

/// Time is logged as the API key's account only: another user is refused before anything is
/// written, and no `user_id` is ever sent. An entry of another user is not changed.
#[tokio::test]
async fn time_is_logged_and_changed_only_as_the_key_s_own_account() {
    let r = start_time().await;
    let cli = cli_for(&r).await;
    let log = [
        "redmine", "time", "log", "--target", "time-ops", "--issue", "14",
    ];
    for (user, says) in [
        ("7", "only as the API key's own Redmine account (user 1)"),
        ("ann", "--user \"ann\""),
    ] {
        let (code, out, err) = sgw_agent(
            &cli,
            &[&log[..], &["--hours", "1", "--user", user]].concat(),
        )
        .await;
        assert_ne!(code, 0, "{out}");
        assert!(err.contains(says), "{user}: {err}");
    }
    assert!(time_writes(&r).is_empty(), "{:?}", time_writes(&r));

    let (code, out, err) = sgw_agent(
        &cli,
        &[
            &log[..],
            &[
                "--hours",
                "1:30",
                "--date",
                "2026-12-03",
                "--activity",
                "Design",
                "--comment",
                "pairing",
                "--user",
                "me",
            ],
        ]
        .concat(),
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(
        out.trim_end()
            .ends_with("\nlogged 1.50 h on issue #14 for 2026-12-03 as time entry #121"),
        "{out}"
    );
    let sent = r.mock.lock().unwrap().time_bodies.clone();
    assert_eq!(
        sent,
        [
            json!({"time_entry": {"issue_id": 14, "spent_on": "2026-12-03", "hours": 1.5, "activity_id": 8, "comments": "pairing"}})
        ]
    );
    // on the project, today
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine", "time", "log", "--target", "time-ops", "--hours", "0.25",
        ],
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("\nlogged 0.25 h on project ops for 20"),
        "{out}"
    );
    assert!(r.mock.lock().unwrap().time_bodies[1]["time_entry"]
        .get("user_id")
        .is_none());
    // not on another project's issue
    let (code, _, err) = sgw_agent(
        &cli,
        &[
            "redmine", "time", "log", "--target", "time-ops", "--issue", "15", "--hours", "1",
        ],
    )
    .await;
    assert_ne!(code, 0);
    assert!(err.contains("not in the target"), "{err}");
    assert_eq!(time_writes(&r).len(), 2);
    let (code, _, err) = sgw_agent(
        &cli,
        &[&log[..], &["--project", "ops", "--hours", "1"]].concat(),
    )
    .await;
    assert_ne!(code, 0);
    assert!(err.contains("give --issue or --project, not both"), "{err}");

    // update: the account's own entry only
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine", "time", "update", "--target", "time-ops", "--id", "102", "--hours", "2",
        ],
    )
    .await;
    assert_ne!(code, 0, "{out}");
    assert!(err.contains("time entry #102 is user 7's"), "{err}");
    assert_eq!(time_writes(&r).len(), 2);
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine",
            "time",
            "update",
            "--target",
            "time-ops",
            "--id",
            "101",
            "--hours",
            "2.5",
            "--activity",
            "9",
            "--comment",
            "planned",
        ],
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(
        out.trim_end()
            .ends_with("\ntime entry #101: set hours, activity, comment"),
        "{out}"
    );
    assert_eq!(
        r.mock.lock().unwrap().time_bodies[2],
        json!({"time_entry": {"hours": 2.5, "activity_id": 9, "comments": "planned"}})
    );
    let (code, _, err) = sgw_agent(
        &cli,
        &[
            "redmine", "time", "update", "--target", "time-ops", "--id", "101",
        ],
    )
    .await;
    assert_ne!(code, 0);
    assert!(err.contains("give at least one of"), "{err}");
    // another project's entry, though the account's own
    let (code, _, err) = sgw_agent(
        &cli,
        &[
            "redmine", "time", "update", "--target", "time-ops", "--id", "120", "--hours", "1",
        ],
    )
    .await;
    assert_ne!(code, 0);
    assert!(err.contains("not in the target"), "{err}");
    assert_eq!(time_writes(&r).len(), 3);
}

/// `time summary` as Redmine's report: nested criteria, a column per period (the empty ones
/// too), a total column and a total row; as a text table, CSV and JSON.
#[tokio::test]
async fn the_summary_totals_by_criteria_and_period() {
    let r = start_time().await;
    let cli = cli_for(&r).await;
    let base = ["redmine", "time", "summary", "--target", "time-ops"];
    let (code, out, err) = sgw_agent(&cli, &[&base[..], &["--by", "user,activity"]].concat()).await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        [
            "User        Activity     2026-11  2026-12  Total time",
            "Ann                                  3.50        3.50",
            "            Design                   3.00        3.00",
            "            Development              0.50        0.50",
            "Bot                         1.50     3.00        4.50",
            "            Design                   2.00        2.00",
            "            Development     1.50     1.00        2.50",
            "Total time                  1.50     6.50        8.00",
            "5 entries, 8.00 h, every page read",
        ],
        "{out}"
    );

    // weeks, from a day before the entries: the empty weeks are columns too
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            &base[..],
            &[
                "--by",
                "activity",
                "--columns",
                "week",
                "--from",
                "2026-11-16",
                "--csv",
            ],
        ]
        .concat(),
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        [
            "Activity,2026-47,2026-48,2026-49,Total time",
            "Design,,,5.00,5.00",
            "Development,,,3.00,3.00",
            "Total time,,,8.00,8.00",
        ],
        "{out}"
    );

    // by issue: the issue's tracker, number and subject, and [none] last
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            &base[..],
            &["--by", "issue,user", "--columns", "year", "--csv"],
        ]
        .concat(),
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        [
            "Issue,User,2026,Total time",
            "Bug #14: issue 14,,3.00,3.00",
            ",Ann,0.50,0.50",
            ",Bot,2.50,2.50",
            "[none],,5.00,5.00",
            ",Ann,3.00,3.00",
            ",Bot,2.00,2.00",
            "Total time,,8.00,8.00",
        ],
        "{out}"
    );

    // a value with a comma or a quote is quoted
    r.mock.lock().unwrap().issues.get_mut(&14).unwrap()["subject"] = json!("a, \"b\"");
    let (code, out, err) = sgw_agent(
        &cli,
        &[&base[..], &["--by", "issue", "--columns", "year", "--csv"]].concat(),
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("\n\"Bug #14: a, \"\"b\"\"\",3.00,3.00\n"),
        "{out}"
    );

    // --json: the rows with their criteria, hours by column, and the totals
    let (code, out, err) = sgw_agent(
        &cli,
        &[&base[..], &["--by", "user", "--columns", "day", "--json"]].concat(),
    )
    .await;
    assert_eq!(code, 0, "{err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    let items = v["items"].as_array().unwrap();
    assert_eq!(
        items[0]["columns"],
        json!([
            "User",
            "2026-11-30",
            "2026-12-01",
            "2026-12-02",
            "Total time"
        ])
    );
    assert_eq!(items[1]["criteria"], json!({"user": "Ann"}));
    // a nested row carries the rows above it
    let (code, out, err) = sgw_agent(
        &cli,
        &[&base[..], &["--by", "user,activity", "--json"]].concat(),
    )
    .await;
    assert_eq!(code, 0, "{err}");
    let nested: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(nested["items"][2]["level"], 1);
    assert_eq!(
        nested["items"][2]["criteria"],
        json!({"user": "Ann", "activity": "Design"})
    );
    assert_eq!(
        items[1]["hours"],
        json!({"2026-12-01": 0.5, "2026-12-02": 3.0})
    );
    assert_eq!(items[1]["total"], json!(3.5));
    assert_eq!(items[3]["kind"], "total");
    assert_eq!(items[3]["total"], json!(8.0));

    // the summary reads every page: a Redmine that pages by two gives the same totals
    r.mock.lock().unwrap().time_page_cap = Some(2);
    let (code, out, err) = sgw_agent(&cli, &[&base[..], &["--by", "user", "--csv"]].concat()).await;
    assert_eq!(code, 0, "{err}");
    assert!(out.ends_with("\nTotal time,1.50,6.50,8.00\n"), "{out}");

    // an entry on two pages (Redmine's order moved under the walk): no total, but a refusal
    r.mock.lock().unwrap().time_unstable = true;
    let (code, out, err) = sgw_agent(&cli, &[&base[..], &["--by", "user"]].concat()).await;
    assert_ne!(code, 0, "{out}");
    assert!(
        err.contains(
            "the time entries changed while they were read (time entry #103 came on two pages)"
        ),
        "{err}"
    );
    r.mock.lock().unwrap().time_unstable = false;

    // nothing in the range: a line saying so
    let (code, out, err) = sgw_agent(&cli, &[&base[..], &["--from", "2027-01-01"]].concat()).await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, "(no results)\n");

    // bad criteria or columns: refused before Redmine is asked
    let before = seen_count(&r);
    for (args, says) in [
        (vec!["--by", "user,user"], "--by names user twice"),
        (vec!["--by", "author"], "--by \"author\": one or more of"),
        (vec!["--columns", "quarter"], "--columns \"quarter\""),
    ] {
        let (code, _, err) = sgw_agent(&cli, &[&base[..], &args].concat()).await;
        assert_ne!(code, 0);
        assert!(err.contains(says), "{args:?}: {err}");
    }
    assert_eq!(seen_count(&r), before);
    // past Redmine's 100 columns: refused, not cut
    let (code, _, err) = sgw_agent(
        &cli,
        &[&base[..], &["--columns", "day", "--from", "2026-01-01"]].concat(),
    )
    .await;
    assert_ne!(code, 0);
    assert!(err.contains("more than 100 columns"), "{err}");
}

/// A summary that would take more requests than a call may spend fails, saying so, with no
/// partial table.
#[tokio::test]
async fn a_summary_past_the_budget_fails_loudly() {
    let r = start_time().await;
    {
        let mut m = r.mock.lock().unwrap();
        for id in 1000..1150u64 {
            m.time_entries.insert(
                id,
                json!({"project_id": 5, "issue_id": null, "user_id": 1, "activity_id": 8,
                       "hours": 1.0, "spent_on": "2026-10-01", "comments": ""}),
            );
        }
        m.time_page_cap = Some(1);
    }
    let cli = cli_for(&r).await;
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine", "time", "summary", "--target", "time-ops", "--by", "user",
        ],
    )
    .await;
    assert_ne!(code, 0, "{out}");
    assert!(out.is_empty(), "{out}");
    assert!(
        err.contains(
            "it would take more requests to Redmine than the sidecar makes for one call (100 requests"
        ) && err.contains("so there is no answer"),
        "{err}"
    );
    // no count reaches the agent; the audit has how far it got
    assert!(!err.contains("read so far"), "{err}");
    assert!(
        audit(&r).contains("the call's budget is spent after 100 requests"),
        "{}",
        audit(&r)
    );
    // every request of the call counts, the lookups before the pages too: after the gateway's
    // locate (the project, by its identifier), the command made exactly the budget
    let seen: Vec<String> = r
        .mock
        .lock()
        .unwrap()
        .seen
        .iter()
        .map(|(_, p, _)| p.clone())
        .collect();
    assert_eq!(seen[0], "/projects/ops.json", "{seen:?}");
    assert_eq!(seen.len(), 1 + 100, "{seen:?}");
    // a listing is one page, and still answers
    let (code, out, err) =
        sgw_agent(&cli, &["redmine", "time", "list", "--target", "time-ops"]).await;
    assert_eq!(code, 0, "{err}");
    assert!(out.trim_end().ends_with("more: --offset 1"), "{out}");
}

/// `time_read` and `time_log` are permissions of the kind: a project-wide deny takes one off
/// every target (#849), and a misspelt one is refused when the configuration loads (#851).
#[tokio::test]
async fn a_project_wide_deny_reaches_the_time_permissions() {
    let denied = format!("      deny: [redmine:time_log]\n{TIME_TARGETS}");
    let r = start_with(SECRET, None, &denied, FAST).await;
    let cli = cli_for(&r).await;
    let (code, _, err) = sgw_agent(
        &cli,
        &[
            "redmine", "time", "log", "--target", "time-ops", "--hours", "1",
        ],
    )
    .await;
    // hidden from the agent, and refused by the gateway when asked anyway
    assert_ne!(code, 0);
    assert!(err.contains("unrecognized subcommand 'log'"), "{err}");
    let (code, resp) = call(&r, "/x/redmine/time/log", json!({"hours": "1"}), "time-ops").await;
    assert_eq!(code, 403, "{:?}", resp.error);
    assert!(resp.error.unwrap().contains("redmine:time_log"));
    let (code, _, err) =
        sgw_agent(&cli, &["redmine", "time", "list", "--target", "time-ops"]).await;
    assert_eq!(code, 0, "{err}");
    assert!(time_writes(&r).is_empty());

    let sock = PathBuf::from("/run/sekimore-sidecars/redmine.sock");
    let e = sekimore_relay::config::parse(
        Path::new("t.yml"),
        &config_with(
            &sock,
            None,
            &format!("      deny: [redmine:time_lgo]\n{TIME_TARGETS}"),
        ),
    )
    .unwrap()
    .resolve()
    .unwrap_err()
    .to_string();
    assert!(
        e.contains("\"redmine:time_lgo\" is not a permission of"),
        "{e}"
    );
    assert!(e.contains("time_log") && e.contains("time_read"), "{e}");
}

/// #903 (H1): the criteria read from an entry's issue are read's to show: on a target whose
/// grants in effect lack read (not allowed, or denied project-wide), `--by` them is refused
/// before Redmine is asked; user, activity and project work on `time_read` alone.
#[tokio::test]
async fn issue_criteria_need_the_target_s_read() {
    let r = start_time().await;
    let cli = cli_for(&r).await;
    let base = ["redmine", "time", "summary", "--target", "time-reader"];
    let before = seen_count(&r);
    for by in ["issue", "user,status", "version", "tracker", "category"] {
        let (code, out, err) = sgw_agent(&cli, &[&base[..], &["--by", by]].concat()).await;
        assert_ne!(code, 0, "{by}: {out}");
        assert!(
            err.contains("the target time-reader does not grant read"),
            "{by}: {err}"
        );
    }
    assert_eq!(seen_count(&r), before, "nothing is asked of Redmine");
    let (code, out, err) = sgw_agent(
        &cli,
        &[&base[..], &["--by", "user,activity,project", "--csv"]].concat(),
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("User,Activity,Project,"), "{out}");
    assert!(out.ends_with("Total time,,,1.50,6.50,8.00\n"), "{out}");
    // the target's own deny: read is allowed and taken back
    let (code, _, err) = sgw_agent(
        &cli,
        &[
            "redmine",
            "time",
            "summary",
            "--target",
            "time-denied",
            "--by",
            "issue",
        ],
    )
    .await;
    assert_ne!(code, 0);
    assert!(
        err.contains("the target time-denied does not grant read"),
        "{err}"
    );
    // a target that grants read takes them
    let (code, _, err) = sgw_agent(
        &cli,
        &[
            "redmine", "time", "summary", "--target", "time-ops", "--by", "status",
        ],
    )
    .await;
    assert_eq!(code, 0, "{err}");

    // read denied project-wide: the target's own allow is not what it grants in effect
    let denied = format!("      deny: [redmine:read]\n{TIME_TARGETS}");
    let r = start_with(SECRET, None, &denied, FAST).await;
    let cli = cli_for(&r).await;
    let (code, _, err) = sgw_agent(
        &cli,
        &[
            "redmine", "time", "summary", "--target", "time-ops", "--by", "issue",
        ],
    )
    .await;
    assert_ne!(code, 0);
    assert!(
        err.contains("the target time-ops does not grant read"),
        "{err}"
    );
    let (code, _, err) = sgw_agent(
        &cli,
        &[
            "redmine", "time", "summary", "--target", "time-ops", "--by", "user",
        ],
    )
    .await;
    assert_eq!(code, 0, "{err}");
}

/// #903 (H1): a call that does not say what the target grants (a gateway before `grants`, or a
/// call that makes a rule) is taken as not granting read.
#[tokio::test]
async fn a_call_without_grants_takes_no_read() {
    let r = start_time().await;
    let settings = json!({"project": "ops"});
    let mut body = json!({
        "command": "time summary", "permission": "time_read", "project": "case-redmine",
        "args": {"by": "issue"}, "credentials": {"api_key": SECRET},
        "target": {"name": "t", "settings": settings}, "service": {"host": HOST},
    });
    let v = post_sidecar(&r, &body).await;
    assert_eq!(v["error"]["status"], 403, "{v}");
    body["target"]["grants"] = json!(["read", "time_read"]);
    let v = post_sidecar(&r, &body).await;
    assert!(v["error"].is_null(), "{v}");
}

async fn post_sidecar(r: &Run, body: &Value) -> Value {
    let stream = tokio::net::UnixStream::connect(&r.sock).await.unwrap();
    let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(conn);
    let req = Request::builder()
        .method("POST")
        .uri("/command")
        .header("host", "sidecar")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap();
    let resp = send.send_request(req).await.unwrap();
    let raw = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&raw).unwrap()
}

/// #903 (M1): a summary of a Redmine that answers without `total_count` cannot tell its last
/// page from a short one: it fails, with no table.
#[tokio::test]
async fn a_summary_without_redmine_s_count_fails() {
    let r = start_time().await;
    r.mock.lock().unwrap().no_total = true;
    let cli = cli_for(&r).await;
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine", "time", "summary", "--target", "time-ops", "--by", "user",
        ],
    )
    .await;
    assert_ne!(code, 0, "{out}");
    assert!(out.is_empty(), "{out}");
    assert!(err.contains("without total_count"), "{err}");
    // a listing still pages without it
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine", "time", "list", "--target", "time-ops", "--limit", "2",
        ],
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(out.trim_end().ends_with("more: --offset 2"), "{out}");
}

/// #903 (L3): `time activities` lists what `--activity` takes on a target without read.
#[tokio::test]
async fn time_activities_on_a_target_without_read() {
    let r = start_time().await;
    let cli = cli_for(&r).await;
    let (code, out, err) = sgw_agent(
        &cli,
        &["redmine", "time", "activities", "--target", "time-reader"],
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, "activity 8 Design\nactivity 9 Development\n");
}

/// #903 (L4): an entry that names another issue after `time update` wrote it is said, to be told
/// to a human, and audited.
#[tokio::test]
async fn an_entry_moved_by_the_update_is_said() {
    for (moved, id) in [("issue", "100"), ("user", "101"), ("project", "104")] {
        let r = start_time().await;
        r.mock.lock().unwrap().time_moves_on_put = Some(moved);
        let cli = cli_for(&r).await;
        let (code, out, err) = sgw_agent(
            &cli,
            &[
                "redmine", "time", "update", "--target", "time-ops", "--id", id, "--hours", "2",
            ],
        )
        .await;
        assert_ne!(code, 0, "{moved}: {out}");
        assert!(
            err.contains(&format!("time entry #{id}: the change was written"))
                && err.contains(&format!("another {moved}"))
                && err.contains("tell a human"),
            "{moved}: {err}"
        );
        assert!(
            audit(&r).contains(&format!(
                "time entry #{id}: its {moved} changed while time update wrote it"
            )),
            "{moved}: {}",
            audit(&r)
        );
    }
}

/// #903 (M2): a project's own activity that Redmine lists without `parent_id` counts in the site
/// activity of the same name, in one row.
#[tokio::test]
async fn a_project_activity_without_its_parent_counts_by_name() {
    let r = start_time().await;
    r.mock.lock().unwrap().time_entries.insert(
        130,
        json!({"project_id": 5, "issue_id": null, "user_id": 1, "activity_id": 12,
               "hours": 1.0, "spent_on": "2026-12-02", "comments": ""}),
    );
    let cli = cli_for(&r).await;
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine",
            "time",
            "summary",
            "--target",
            "time-ops",
            "--by",
            "activity",
            "--columns",
            "year",
            "--csv",
        ],
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out,
        "Activity,2026,Total time\nDesign,5.00,5.00\nDevelopment,4.00,4.00\nTotal time,9.00,9.00\n"
    );
}

/// #903: a Redmine that refuses `id` as a sort key is asked again by the day alone, once, and
/// the audit says so; the pages after it are asked that way from the start. One that takes the
/// key and ignores it pages in its own order within a day.
#[tokio::test]
async fn the_sort_falls_back_to_the_day_alone() {
    let r = start_time().await;
    {
        let mut m = r.mock.lock().unwrap();
        m.sort_rejects_id = true;
        m.time_page_cap = Some(2);
    }
    let cli = cli_for(&r).await;
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine", "time", "summary", "--target", "time-ops", "--by", "user", "--csv",
        ],
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(out.ends_with("\nTotal time,1.50,6.50,8.00\n"), "{out}");
    let sorts: Vec<String> = r
        .mock
        .lock()
        .unwrap()
        .seen
        .iter()
        .filter(|(_, p, _)| p.starts_with("/time_entries.json?"))
        .map(|(_, p, _)| {
            p.split("sort=")
                .nth(1)
                .unwrap()
                .split('&')
                .next()
                .unwrap()
                .to_string()
        })
        .collect();
    // refused once, then by the day for every page: 5 entries, 2 a page
    assert_eq!(
        sorts,
        [
            "spent_on%3Adesc%2Cid%3Adesc",
            "spent_on%3Adesc",
            "spent_on%3Adesc",
            "spent_on%3Adesc"
        ]
    );
    assert!(
        audit(&r).contains(
            "sort=spent_on:desc,id:desc was refused (422); asked again with sort=spent_on:desc"
        ),
        "{}",
        audit(&r)
    );

    let r = start_time().await;
    r.mock.lock().unwrap().sort_ignores_id = true;
    let cli = cli_for(&r).await;
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            "redmine", "time", "list", "--target", "time-ops", "--limit", "2",
        ],
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(
        out.starts_with("103 2026-12-02") && out.contains("\n104 2026-12-02"),
        "{out}"
    );
    assert!(!audit(&r).contains("asked again with sort"));
}

/// #903: `--csv` with no entries is the header alone, never `(no results)`: a table to read.
#[tokio::test]
async fn an_empty_csv_summary_is_its_header() {
    let r = start_time().await;
    let cli = cli_for(&r).await;
    let base = [
        "redmine", "time", "summary", "--target", "time-ops", "--csv",
    ];
    let (code, out, err) = sgw_agent(
        &cli,
        &[&base[..], &["--by", "user", "--from", "2027-01-01"]].concat(),
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, "User,Total time\n");
    let (code, out, err) = sgw_agent(
        &cli,
        &[
            &base[..],
            &[
                "--by",
                "user,activity",
                "--from",
                "2027-01-01",
                "--to",
                "2027-02-10",
            ],
        ]
        .concat(),
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, "User,Activity,2027-1,2027-2,Total time\n");
}
