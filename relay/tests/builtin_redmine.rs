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
"#;

fn config(sock: &Path) -> String {
    config_at(sock, None)
}

fn config_at(sock: &Path, path: Option<&str>) -> String {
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
{TARGETS}"#,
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
        ] {
            m.projects.insert(id, (ident.to_string(), parent));
        }
        for (id, project) in [(10, 1), (11, 2), (12, 3), (13, 4), (14, 5), (15, 6)] {
            m.issues.insert(
                id,
                json!({"project_id": project, "subject": format!("issue {id}"), "status_id": 1,
                       "priority_id": 2, "notes": []}),
            );
        }
        m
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
            "status": {"id": sid, "name": sname},
            "priority": {"id": i["priority_id"], "name": "P"},
        });
        if include.contains("journals") {
            out["journals"] = json!(i["notes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|n| json!({"notes": n}))
                .collect::<Vec<_>>());
        }
        if include.contains("allowed_statuses") {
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
            ("GET", ["issue_statuses.json"]) => (
                200,
                json!({"issue_statuses": STATUSES.iter().map(|(i, n)| json!({"id": i, "name": n})).collect::<Vec<_>>()}),
            ),
            ("GET", ["projects", p]) if p.ends_with(".json") => {
                match self.project_ref(p.trim_end_matches(".json")) {
                    Some(id) => (200, json!({"project": self.project_json(id)})),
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
                    .map(|(id, _)| self.issue_json(*id, ""))
                    .collect();
                let n = issues.len();
                (200, json!({"issues": issues, "total_count": n}))
            }
            ("POST", ["issues.json"]) => {
                let pid = body["issue"]["project_id"].as_u64().unwrap();
                let id = self.issues.keys().max().unwrap() + 1;
                self.issues.insert(
                    id,
                    json!({"project_id": pid, "subject": body["issue"]["subject"], "status_id": 1, "priority_id": 2, "notes": []}),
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
                    return (
                        200,
                        json!({"issue": self.issue_json(id, q.get("include").map(String::as_str).unwrap_or(""))}),
                    );
                }
                let drops = self.drops_status;
                let i = self.issues.get_mut(&id).unwrap();
                let b = &body["issue"];
                if let Some(n) = b["notes"].as_str() {
                    i["notes"].as_array_mut().unwrap().push(json!(n));
                }
                if let (Some(s), false) = (b["status_id"].as_u64(), drops) {
                    i["status_id"] = json!(s);
                }
                if let Some(s) = b["subject"].as_str() {
                    i["subject"] = json!(s);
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
    let (mock, addr) = start_mock(under.map(|(_, p)| p).unwrap_or_default()).await;
    let tmp = tempfile::tempdir().unwrap();
    let sock: PathBuf = tmp.path().join("redmine.sock");
    let listener = sekimore_relay::forge::sidecar::bind(&sock).unwrap();
    let server = Arc::new(
        Server::new("redmine", builtin::kind("redmine").unwrap(), Some(addr)).plain_http(),
    );
    tokio::spawn(builtin::run(listener, server));
    let r =
        sekimore_relay::config::parse(Path::new("t.yml"), &config_at(&sock, under.map(|(c, _)| c)))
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
    assert_eq!(ids(&resp), [10, 11], "the excluded subtree is left out");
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
    assert_eq!(ids(&resp), [10, 11]);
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
    assert_eq!(m.issues[&16]["project_id"], 5, "created in ops");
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
    assert!(resp.error.unwrap().contains("answered 302"));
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
