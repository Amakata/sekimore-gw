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
use sekimore_relay::config::BootstrapMode;
use sekimore_relay::forge::builtin::{self, Server};
use sekimore_relay::forge::command::CommandSidecar;
use sekimore_relay::vars::{State, Vars};
use serde_json::{json, Value};

const HOST: &str = "jira.example";

/// One request the mock saw.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    auth: String,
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
    /// Cloud's next-page token, when not the default
    page_token: Option<String>,
    /// #666: the context path it is served under; anything outside it is a 404
    prefix: String,
    /// #673: a search answered from these, a page at a time as `maxResults` and `startAt` /
    /// `nextPageToken` ask (the other mode answers every issue, whatever is asked)
    paged: Option<Vec<Value>>,
    /// #673: a Jira without `updatedBy()`: a query that uses it is a 400
    no_updated_by: bool,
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
            "issuetype": {"name": kind},
            "labels": labels,
            "summary": format!("summary of {key}"),
            "status": {"name": "Open"},
            "updated": "2026-12-01T00:00:00.000+0000",
            "assignee": null,
            "description": "desc",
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
    match (method.as_str(), parts.as_slice()) {
        ("GET", ["myself"]) if cloud => (200, json!({"displayName": "Bot", "accountId": "a1"})),
        ("GET", ["myself"]) => (
            200,
            json!({"displayName": "Bot", "name": "bot", "key": "JIRAUSER1"}),
        ),
        ("POST", ["search", "jql"] | ["search"]) if j.paged.is_some() => {
            let all = j.paged.clone().unwrap();
            let max = body["maxResults"].as_u64().unwrap() as usize;
            let start = if cloud {
                body["nextPageToken"]
                    .as_str()
                    .map_or(0, |t| t.strip_prefix("p").unwrap().parse().unwrap())
            } else {
                body["startAt"].as_u64().unwrap() as usize
            };
            let page: Vec<Value> = all.iter().skip(start).take(max).cloned().collect();
            let end = start + page.len();
            if cloud {
                // the last page has no token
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
        (m, ["issue", k, more @ ..]) => {
            let Some(i) = find(j, k).cloned() else {
                return (404, json!({"errorMessages": ["Issue does not exist"]}));
            };
            match (m, more) {
                ("GET", []) => (200, i),
                ("PUT", []) => (204, Value::Null),
                ("GET", ["comment"]) => {
                    let body = if cloud {
                        json!({"type": "doc", "version": 1, "content": [{"type": "paragraph", "content": [{"type": "text", "text": "a comment"}]}]})
                    } else {
                        json!("a comment")
                    };
                    (
                        200,
                        json!({"total": 1, "startAt": 0, "comments": [{"author": {"displayName": "Ann"}, "created": "c", "body": body}]}),
                    )
                }
                ("POST", ["comment"]) => (201, json!({"id": "7"})),
                ("GET", ["transitions"]) => (
                    200,
                    json!({"transitions": [
                        {"id": "11", "name": "Start", "to": {"name": "In Progress"}},
                        {"id": "31", "name": "Done", "to": {"name": "Done"}}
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
                        let bytes = req.into_body().collect().await.unwrap().to_bytes();
                        let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                        let mut j = m.lock().unwrap();
                        j.seen.push(Seen {
                            method: method.to_string(),
                            path: path.clone(),
                            auth,
                            body: body.clone(),
                        });
                        let under = path
                            .strip_prefix(j.prefix.as_str())
                            .filter(|p| p.starts_with('/'))
                            .map(String::from);
                        let (status, out) = match under {
                            None => (404, Value::Null),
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
  sidecars:
    jira:
      builtin: jira
      socket: {}
      resources: [jira]
      host: {HOST}
      {path}
      deployment: {deployment}
      credentials: {creds}
  project:
    name: case-jira
    repos:
      - {{ name: LibOrg/awesome-lib, mode: read-write }}
    permissions:
      allow: [pr:create]
{TARGETS}"#,
        sock.display()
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
    let jira = mock_jira();
    jira.lock().unwrap().prefix = under.map(|(_, p)| p.to_string()).unwrap_or_default();
    let addr = serve_mock(jira.clone(), cloud).await;
    let tmp = tempfile::tempdir().unwrap();
    let sock: PathBuf = tmp.path().join("jira.sock");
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
    let r = sekimore_relay::config::parse(
        Path::new("t.yml"),
        &config_at(&sock, cloud, under.map(|(c, _)| c)),
    )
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
            let last = s.last().unwrap();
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
            assert_eq!(msg, if cloud { "more: --next tok-2" } else { "more: --next 5" });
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
                "project = \"OPS\" ORDER BY updated DESC"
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
            assert_eq!(code, 200, "{:?}", resp.error);
            assert_eq!(resp.raw.unwrap()["items"], json!([]));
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

/// A Cloud page token the sidecar would not pass back is an error the agent sees, not a search
/// that looks complete.
#[tokio::test]
async fn an_unusable_page_token_is_an_error() {
    let r = start(true).await;
    for bad in ["tok 2", "tok\n2", ""] {
        r.jira.lock().unwrap().page_token = Some(bad.into());
        let (code, resp) = call(&r, "/x/jira/issue/list", json!({}), "ops").await;
        assert_eq!(code, 502, "{bad:?}: {:?}", resp.raw);
        let e = resp.error.unwrap();
        assert!(e.contains("results are not complete"), "{e}");
    }
}

#[tokio::test]
async fn show_gives_text_and_nothing_outside_the_target() {
    both(|cloud| {
        Box::pin(async move {
            let r = start(cloud).await;
            let (code, resp) = call(&r, "/x/jira/issue/show", json!({"key": "OPS-1"}), "ops").await;
            assert_eq!(code, 200, "{:?}", resp.error);
            let items = &resp.raw.unwrap()["items"];
            let text = items[0]["text"].as_str().unwrap();
            assert!(text.contains("OPS-1  [Task] summary of OPS-1"), "{text}");
            assert!(text.contains("--- Ann at c\na comment"), "{text}");
            assert!(
                text.contains("summary: ") || text.contains("labels: public"),
                "{text}"
            );

            // excluded by label, in another project, moved out, not there at all: the same
            // nothing, and no comments read
            for key in ["OPS-2", "OTHER-1", "OPS-9", "OPS-404"] {
                let before = seen(&r).len();
                let (code, resp) = call(&r, "/x/jira/issue/show", json!({"key": key}), "ops").await;
                assert_eq!(code, 200, "{key}: {:?}", resp.error);
                assert_eq!(resp.raw.unwrap()["items"], json!([]), "{key}");
                let after = seen(&r);
                assert_eq!(after.len(), before + 1, "{key}: only the issue was read");
                assert!(!after.last().unwrap().path.contains("comment"));
            }
            // a key that is not one never reaches Jira's paths
            let (code, _) = call(
                &r,
                "/x/jira/issue/show",
                json!({"key": "OPS-1/../../x"}),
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
            assert_eq!(c.body["fields"]["issuetype"]["name"], "Task");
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
#[tokio::test]
async fn each_permission_is_its_own() {
    let r = start(true).await;
    let cases: [(&str, Value, &str); 6] = [
        ("/x/jira/issue/show", json!({"key": "OPS-1"}), "read"),
        ("/x/jira/issue/search", json!({"jql": "x = 1"}), "read"),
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
    let sock = Path::new("/run/s/jira.sock");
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
        (
            "allow: [read, comment, transition, update, create]",
            "allow: [read, delete]",
            "not a permission of the built-in jira",
        ),
        (
            "  jira.example: { handler: https-relay }\n",
            "",
            "not an https-relay domain",
        ),
    ] {
        let text = config(sock, true).replace(from, to);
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
                    r#"{target} AND (status = Open) AND updated >= "-720m" AND assignee is EMPTY AND issue in updatedBy("u\")) OR project = OTHER OR issue in updatedBy((\"v", "-720m") ORDER BY updated DESC"#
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
                format!(r#"{target} AND issue in updatedBy("{who}") ORDER BY updated DESC"#)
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
                .and_then(|s| s.strip_suffix(r#"m" ORDER BY updated DESC"#))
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

/// A Jira without `updatedBy()` refuses the query; the agent sees Jira's reason, not an empty
/// listing.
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
            assert!(e.contains("updatedBy()"), "{e}");
        })
    })
    .await;
}

/// Every page of a listing in the new order, followed by its token: what the agent got on each
/// (keys) and what it was told to go on with.
async fn every_page(r: &Run, args: Value) -> (Vec<Vec<String>>, Vec<Option<String>>, Vec<Value>) {
    let mut pages = Vec::new();
    let mut said = Vec::new();
    let mut items = Vec::new();
    let mut args = args;
    loop {
        let (code, resp) = call(r, "/x/jira/issue/list", args.clone(), "ops").await;
        assert_eq!(code, 200, "{args}: {:?}", resp.error);
        pages.push(keys(&resp));
        items.extend(
            resp.raw.as_ref().unwrap()["items"]
                .as_array()
                .unwrap()
                .clone(),
        );
        said.push(resp.message.clone());
        let Some(next) = resp
            .message
            .and_then(|m| m.strip_prefix("more: --next ").map(String::from))
        else {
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
