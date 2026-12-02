//! #596: the Confluence built-in, end to end, on both deployments: the agent's call to the
//! gateway, the decision on the target, `/locate`, the built-in sidecar, a local mock of
//! Confluence (Cloud's v2 and v1 API, Data Center's), and what comes back held to the target.
//!
//! The mock answers every search with each page of the space that matches the text: it applies
//! none of the target's narrowing, so what the agent gets shows what the gateway and the sidecar
//! hold back on their own.
#![cfg(feature = "test-hooks")]

mod common;

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use common::*;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use sekimore_relay::api::types::{ApiRequest, ApiResponse};
use sekimore_relay::config::BootstrapMode;
use sekimore_relay::forge::builtin::{self, Server};
use sekimore_relay::forge::command::CommandSidecar;
use sekimore_relay::vars::{State, Vars};
use serde_json::{json, Value};

const HOST: &str = "wiki.test";
const SECRET: &str = "TOPSECRET-TEXT";

#[derive(Clone, Copy, PartialEq, Debug)]
enum Dep {
    Cloud,
    DataCenter,
}

impl Dep {
    fn word(self) -> &'static str {
        match self {
            Dep::Cloud => "cloud",
            Dep::DataCenter => "datacenter",
        }
    }
}

#[derive(Clone)]
struct MockPage {
    space: &'static str,
    parent: Option<String>,
    title: String,
    body: String,
    labels: Vec<String>,
    status: &'static str,
    author: &'static str,
}

#[derive(Default)]
struct Mock {
    pages: BTreeMap<String, MockPage>,
    /// Every request: `METHOD path` (no query)
    log: Vec<String>,
    /// The same, with the query
    full: Vec<String>,
    /// After this many requests to this path, move the page under the parent
    move_after: Option<(String, usize, String, String)>,
    comments: Vec<(String, String)>,
}

fn space_id(key: &str) -> &'static str {
    match key {
        "HB" => "100",
        _ => "200",
    }
}

impl Mock {
    fn ancestors(&self, id: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut at = self.pages.get(id).and_then(|p| p.parent.clone());
        while let Some(p) = at {
            at = self.pages.get(&p).and_then(|x| x.parent.clone());
            out.push(p);
        }
        out.reverse();
        out
    }

    fn v1(&self, id: &str, body: bool) -> Value {
        let p = &self.pages[id];
        let mut v = json!({
            "id": id, "type": "page", "status": p.status, "title": p.title,
            "space": {"key": p.space},
            "ancestors": self.ancestors(id).iter().map(|a| json!({"id": a})).collect::<Vec<_>>(),
            "metadata": {"labels": {
                "results": p.labels.iter().map(|l| json!({"prefix": "global", "name": l})).collect::<Vec<_>>(),
                "start": 0, "limit": 200, "size": p.labels.len()
            }},
            "version": {"number": 1},
            "history": {"createdBy": {"userKey": p.author, "accountId": p.author}}
        });
        if body {
            v["body"] = json!({"storage": {"value": p.body, "representation": "storage"}});
        }
        v
    }

    /// The search: the space and the text, and the agent's `--under`, nothing else
    fn search(&self, cql: &str) -> Vec<Value> {
        let quoted = |after: &str| -> Option<String> {
            let at = cql.find(after)? + after.len();
            let rest = &cql[at..];
            let end = rest.find('"')?;
            Some(rest[..end].to_string())
        };
        let space = quoted("space = \"").unwrap_or_default();
        let text = quoted("text ~ \"");
        let under = cql.find(" and (id = ").map(|i| {
            cql[i + 11..]
                .split(' ')
                .next()
                .unwrap_or_default()
                .to_string()
        });
        self.pages
            .iter()
            .filter(|(_, p)| p.space == space)
            .filter(|(_, p)| {
                text.as_ref()
                    .is_none_or(|t| p.body.contains(t.as_str()) || p.title.contains(t.as_str()))
            })
            .filter(|(id, _)| {
                under
                    .as_ref()
                    .is_none_or(|u| *id == u || self.ancestors(id).contains(u))
            })
            .map(|(id, _)| self.v1(id, false))
            .collect()
    }
}

fn page(space: &'static str, parent: Option<&str>, title: &str, labels: &[&str]) -> MockPage {
    MockPage {
        space,
        parent: parent.map(String::from),
        title: title.into(),
        body: format!("<p>{title} text</p>"),
        labels: labels.iter().map(|s| s.to_string()).collect(),
        status: "current",
        author: "someone",
    }
}

fn site() -> Mock {
    let mut m = Mock::default();
    let mut add = |id: &str, p: MockPage| {
        m.pages.insert(id.into(), p);
    };
    add("1", page("HB", None, "Home", &[]));
    let mut guide = page("HB", Some("1"), "Guide", &["public"]);
    guide.body = r#"<h1>Guide</h1><p>Read this.</p><ac:structured-macro ac:name="include"><ac:parameter ac:name=""><ac:link><ri:page ri:content-title="Secret child"/></ac:link></ac:parameter></ac:structured-macro>"#.into();
    add("10", guide);
    add("11", page("HB", Some("10"), "Guide child", &["public"]));
    add("20", page("HB", Some("1"), "Secret tree", &["public"]));
    let mut secret = page("HB", Some("20"), "Secret child", &["public"]);
    secret.body = format!("<p>{SECRET}</p>");
    add("21", secret);
    let mut labelled = page("HB", Some("10"), "Labelled secret", &["public", "secret"]);
    labelled.body = format!("<p>{SECRET} by label</p>");
    add("30", labelled);
    add("40", page("HB", Some("10"), "Writable", &["public"]));
    add("41", page("HB", Some("40"), "Writable child", &["public"]));
    let mut other = page("XX", None, "Other space", &["public"]);
    other.body = format!("<p>{SECRET} elsewhere</p>");
    add("50", other);
    let mut draft = page("HB", Some("10"), "Draft", &["public"]);
    draft.status = "draft";
    add("60", draft);
    add("70", page("HB", Some("10"), "Moving", &["public"]));
    m
}

fn reply(status: u16, v: Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(v.to_string())))
        .unwrap()
}

fn answer(
    m: &mut Mock,
    dep: Dep,
    method: &str,
    path: &str,
    query: &str,
    body: Value,
) -> (u16, Value) {
    let q: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    let seg: Vec<&str> = path.trim_matches('/').split('/').collect();
    let page_of = |m: &Mock, id: &str| m.pages.get(id).cloned();
    match (dep, method, seg.as_slice()) {
        (Dep::Cloud, "GET", ["wiki", "api", "v2", "pages", id]) => match page_of(m, id) {
            Some(p) => {
                let mut v = json!({
                    "id": id, "status": p.status, "title": p.title,
                    "spaceId": space_id(p.space), "parentId": p.parent,
                    "authorId": p.author, "version": {"number": 1}
                });
                if q.get("body-format").map(String::as_str) == Some("storage") {
                    v["body"] = json!({"storage": {"representation": "storage", "value": p.body}});
                }
                (200, v)
            }
            None => (404, json!({"errors": [{"status": 404}]})),
        },
        (Dep::Cloud, "GET", ["wiki", "api", "v2", "pages", id, "ancestors"]) => (
            200,
            json!({"results": m.ancestors(id).iter().map(|a| json!({"id": a, "type": "page"})).collect::<Vec<_>>(), "_links": {}}),
        ),
        (Dep::Cloud, "GET", ["wiki", "api", "v2", "pages", id, "labels"]) => (
            200,
            json!({"results": m.pages[*id].labels.iter().map(|l| json!({"id": "9", "name": l, "prefix": "global"})).collect::<Vec<_>>(), "_links": {}}),
        ),
        (Dep::Cloud, "GET", ["wiki", "api", "v2", "spaces", sid]) => {
            let key = if *sid == "100" { "HB" } else { "XX" };
            (200, json!({"id": sid, "key": key}))
        }
        (Dep::Cloud, "GET", ["wiki", "rest", "api", "content", "search"])
        | (Dep::DataCenter, "GET", ["rest", "api", "content", "search"]) => {
            let results = m.search(&q["cql"]);
            (
                200,
                json!({"results": results, "size": results.len(), "_links": {}}),
            )
        }
        (Dep::Cloud, "GET", ["wiki", "rest", "api", "user", "current"]) => (
            200,
            json!({"type": "known", "accountId": "agent-account", "displayName": "AI agent"}),
        ),
        (Dep::DataCenter, "GET", ["rest", "api", "user", "current"]) => (
            200,
            json!({"type": "known", "userKey": "agent-key", "username": "ai", "displayName": "AI agent"}),
        ),
        (Dep::DataCenter, "GET", ["rest", "api", "content", id]) => match page_of(m, id) {
            Some(p) if p.status == "current" => {
                let expand = q.get("expand").cloned().unwrap_or_default();
                (200, m.v1(id, expand.contains("body.storage")))
            }
            _ => (404, json!({"statusCode": 404})),
        },
        (Dep::Cloud, "POST", ["wiki", "api", "v2", "footer-comments"]) => {
            let page = body["pageId"].as_str().unwrap_or_default().to_string();
            let text = body["body"]["value"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            m.comments.push((page, text));
            (200, json!({"id": "9001"}))
        }
        (Dep::DataCenter, "POST", ["rest", "api", "content"]) => {
            assert_eq!(body["type"], "comment");
            let page = body["container"]["id"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let text = body["body"]["storage"]["value"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            m.comments.push((page, text));
            (200, json!({"id": "9002", "type": "comment"}))
        }
        _ => (404, json!({"message": format!("mock: no {method} {path}")})),
    }
}

/// The mock Confluence on a local port.
async fn mock_confluence(dep: Dep, state: Arc<Mutex<Mock>>) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let state = state.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    let state = state.clone();
                    async move {
                        let method = req.method().to_string();
                        let path = req.uri().path().to_string();
                        let query = req.uri().query().unwrap_or_default().to_string();
                        let auth = req
                            .headers()
                            .get("authorization")
                            .and_then(|h| h.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        let bytes = req.into_body().collect().await.unwrap().to_bytes();
                        let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                        let want = match dep {
                            Dep::Cloud => {
                                use base64::Engine;
                                format!(
                                    "Basic {}",
                                    base64::engine::general_purpose::STANDARD
                                        .encode("me@example.com:cloud-token")
                                )
                            }
                            Dep::DataCenter => "Bearer dc-pat".to_string(),
                        };
                        let mut m = state.lock().unwrap();
                        m.log.push(format!("{method} {path}"));
                        m.full.push(format!("{method} {path}?{query}"));
                        let (status, v) = if auth != want {
                            (401, json!({"message": "unauthorized"}))
                        } else {
                            answer(&mut m, dep, &method, &path, &query, body)
                        };
                        if let Some((at, n, id, parent)) = m.move_after.clone() {
                            let seen = m.log.iter().filter(|l| l.ends_with(&at)).count();
                            if seen >= n {
                                m.pages.get_mut(&id).unwrap().parent = Some(parent);
                                m.move_after = None;
                            }
                        }
                        Ok::<_, std::convert::Infallible>(reply(status, v))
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
      confluence:
        hb:
          space: HB
          read:
            exclude: { trees: ["20"], labels: [secret] }
          write:
            trees: ["40"]
          allow: [read, comment]
        guide:
          space: HB
          read: { trees: ["10"] }
          allow: [read]
        public:
          space: HB
          read: { labels: [public] }
          allow: [read]
        commentonly:
          space: HB
          allow: [comment]
"#;

fn config(sock: &Path, dep: Dep, targets: &str) -> String {
    let credentials = match dep {
        Dep::Cloud => r#"{ email: "{confluence/email}", api_token: "{confluence/api_token}" }"#,
        Dep::DataCenter => r#"{ token: "{confluence/token}" }"#,
    };
    format!(
        r#"
allow_domains: [{HOST}]
domain_handlers:
  github.com: {{ handler: github }}
  {HOST}: {{ handler: https-relay }}
relay:
  sidecars:
    confluence:
      builtin: confluence
      socket: {}
      resources: [confluence]
      host: {HOST}
      deployment: {}
      credentials: {credentials}
  project:
    name: case-confluence
    repos:
      - {{ name: LibOrg/awesome-lib, mode: read-write }}
    permissions:
      allow: [pr:create]
{targets}"#,
        sock.display(),
        dep.word()
    )
}

struct Run {
    f: ApiFixture,
    sidecar: Arc<CommandSidecar>,
    mock: Arc<Mutex<Mock>>,
}

fn vars(dep: Dep, good: bool) -> Vars {
    let v = Vars::new();
    let set = |s: &str| State::Set(s.to_string());
    let mut m = HashMap::new();
    match dep {
        Dep::Cloud => {
            m.insert("confluence/email".to_string(), set("me@example.com"));
            m.insert(
                "confluence/api_token".to_string(),
                set(if good { "cloud-token" } else { "wrong" }),
            );
        }
        Dep::DataCenter => {
            m.insert(
                "confluence/token".to_string(),
                set(if good { "dc-pat" } else { "wrong" }),
            );
        }
    }
    v.replace_all(m);
    v
}

async fn start(dep: Dep) -> Run {
    start_with(dep, TARGETS, true).await
}

async fn start_with(dep: Dep, targets: &str, good: bool) -> Run {
    let tmp = tempfile::tempdir().unwrap();
    let sock: PathBuf = tmp.path().join("confluence.sock");
    let mock = Arc::new(Mutex::new(site()));
    let addr = mock_confluence(dep, mock.clone()).await;
    let listener = sekimore_relay::forge::sidecar::bind(&sock).unwrap();
    let server = Arc::new(
        Server::new(
            "confluence",
            builtin::kind("confluence").unwrap(),
            Some(addr.to_string()),
        )
        .plain_http(),
    );
    tokio::spawn(builtin::run(listener, server));
    let r = sekimore_relay::config::parse(Path::new("t.yml"), &config(&sock, dep, targets))
        .unwrap()
        .resolve()
        .unwrap();
    let project = r.project.clone();
    let s = r.relay.sidecars["confluence"].clone();
    let for_sidecar = project.clone();
    let held: Arc<Mutex<Option<Arc<CommandSidecar>>>> = Arc::default();
    let keep = held.clone();
    let v = vars(dep, good);
    let f = start_api_with_commands(
        project,
        BootstrapMode::Auto,
        true,
        vec![],
        None,
        Forge::BuiltIn,
        move |audit| {
            let c = Arc::new(CommandSidecar::configured(
                "confluence",
                &s,
                &for_sidecar,
                v,
                audit,
            ));
            *keep.lock().unwrap() = Some(c.clone());
            BTreeMap::from([("confluence".to_string(), c)])
        },
    )
    .await;
    std::mem::forget(tmp);
    let sidecar = held.lock().unwrap().take().unwrap();
    Run { f, sidecar, mock }
}

async fn call(r: &Run, path: &str, args: Value, target: &str) -> (u16, ApiResponse) {
    let req = ApiRequest {
        args: args.as_object().unwrap().clone(),
        target: target.into(),
        ..ApiRequest::default()
    };
    post(r.f.addr, path, Some(&r.f.token), &req).await
}

fn ids(resp: &ApiResponse) -> Vec<String> {
    let mut out: Vec<String> = resp.raw.as_ref().unwrap()["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap().to_string())
        .collect();
    out.sort();
    out
}

fn writes(r: &Run) -> Vec<String> {
    r.mock
        .lock()
        .unwrap()
        .log
        .iter()
        .filter(|l| !l.starts_with("GET "))
        .cloned()
        .collect()
}

fn audit(r: &Run) -> String {
    std::fs::read_to_string(&r.f.audit_path).unwrap()
}

const BOTH: [Dep; 2] = [Dep::Cloud, Dep::DataCenter];

#[tokio::test]
async fn a_page_in_the_space_reads_as_text_and_an_include_brings_nothing_in() {
    for dep in BOTH {
        let r = start(dep).await;
        let (code, resp) = call(&r, "/x/confluence/page/show", json!({"page": "10"}), "hb").await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        let raw = resp.raw.unwrap();
        let p = &raw["items"][0];
        assert_eq!(p["id"], "10");
        assert_eq!(p["space"], "HB");
        assert_eq!(p["parent"], "1");
        assert_eq!(p["labels"], json!(["public"]));
        let text = p["text"].as_str().unwrap();
        assert!(text.starts_with("# Guide\nRead this."), "{dep:?} {text}");
        // the include names the excluded page; its text stays out
        assert!(text.contains("[include]"), "{text}");
        assert!(!raw.to_string().contains(SECRET), "{dep:?} {raw}");
    }
}

#[tokio::test]
async fn an_excluded_or_outside_page_is_refused_by_id_the_same_as_a_missing_one() {
    for dep in BOTH {
        let r = start(dep).await;
        // the excluded tree and what is under it, the excluded label, another space, a draft,
        // and a page that does not exist: one refusal for all
        for id in ["20", "21", "30", "50", "60", "999"] {
            let (code, resp) = call(&r, "/x/confluence/page/show", json!({"page": id}), "hb").await;
            assert_eq!(code, 403, "{dep:?} {id}: {:?}", resp.raw);
            let e = resp.error.unwrap();
            assert!(e.contains("not in the target hb"), "{e}");
            assert!(!e.contains(SECRET) && !e.contains("Secret"), "{e}");
        }
        // the body was never asked for
        let full = r.mock.lock().unwrap().full.join("\n");
        assert!(
            full.contains("GET /wiki/api/v2/pages/21?")
                || full.contains("GET /rest/api/content/21?"),
            "{full}"
        );
        assert!(
            !full.contains("body-format=storage") && !full.contains("body.storage"),
            "{full}"
        );
        let (code, resp) = call(&r, "/x/confluence/page/show", json!({"page": "../1"}), "hb").await;
        assert_eq!(code, 400, "{:?}", resp.error);
    }
}

#[tokio::test]
async fn a_listing_and_a_search_leave_out_what_the_target_excludes() {
    for dep in BOTH {
        let r = start(dep).await;
        let (code, resp) = call(&r, "/x/confluence/page/list", json!({}), "hb").await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        // the mock answers with the whole space, 20/21 (tree), 30 (label) and the draft among it
        assert_eq!(ids(&resp), ["1", "10", "11", "40", "41", "70"], "{dep:?}");
        let a = audit(&r);
        assert!(a.contains("item_left_out"), "{a}");
        // the agent's --under narrows further
        let (_, resp) = call(&r, "/x/confluence/page/list", json!({"under": "40"}), "hb").await;
        assert_eq!(ids(&resp), ["40", "41"]);
        // a search that matches only excluded pages, and another space's, returns nothing
        let (code, resp) = call(
            &r,
            "/x/confluence/page/search",
            json!({"text": SECRET}),
            "hb",
        )
        .await;
        assert_eq!(code, 200, "{:?}", resp.error);
        assert!(ids(&resp).is_empty(), "{dep:?} {:?}", resp.raw);
        assert!(!resp.raw.unwrap().to_string().contains(SECRET));
        // the CQL asked within the target, the agent's text quoted
        let (_, resp) = call(
            &r,
            "/x/confluence/page/search",
            json!({"text": "Guide\" or space = \"XX"}),
            "hb",
        )
        .await;
        assert!(ids(&resp).is_empty(), "{:?}", resp.raw);
    }
}

#[tokio::test]
async fn a_target_narrowed_by_tree_or_label_holds_to_it() {
    for dep in BOTH {
        let r = start(dep).await;
        let (_, resp) = call(&r, "/x/confluence/page/list", json!({}), "guide").await;
        assert_eq!(ids(&resp), ["10", "11", "30", "40", "41", "70"], "{dep:?}");
        let (code, _) = call(&r, "/x/confluence/page/show", json!({"page": "1"}), "guide").await;
        assert_eq!(code, 403, "{dep:?}: above the tree");
        let (code, _) = call(
            &r,
            "/x/confluence/page/show",
            json!({"page": "1"}),
            "public",
        )
        .await;
        assert_eq!(code, 403, "{dep:?}: without the label");
        let (code, _) = call(
            &r,
            "/x/confluence/page/show",
            json!({"page": "11"}),
            "public",
        )
        .await;
        assert_eq!(code, 200, "{dep:?}");
    }
}

#[tokio::test]
async fn a_moved_page_is_held_to_where_it_is_now() {
    for dep in BOTH {
        let r = start(dep).await;
        let (code, _) = call(&r, "/x/confluence/page/show", json!({"page": "70"}), "hb").await;
        assert_eq!(code, 200);
        r.mock.lock().unwrap().pages.get_mut("70").unwrap().parent = Some("20".into());
        let (code, _) = call(&r, "/x/confluence/page/show", json!({"page": "70"}), "hb").await;
        assert_eq!(code, 403, "{dep:?}: moved under the excluded tree");
        let (_, resp) = call(&r, "/x/confluence/page/list", json!({}), "hb").await;
        assert!(!ids(&resp).contains(&"70".to_string()));
    }
}

#[tokio::test]
async fn a_comment_goes_where_writing_is_allowed_and_nowhere_else() {
    for dep in BOTH {
        let r = start(dep).await;
        let (code, resp) = call(
            &r,
            "/x/confluence/page/comment",
            json!({"page": "41", "text": "looks <good>\n& done"}),
            "hb",
        )
        .await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        assert_eq!(resp.message.as_deref(), Some("commented on page 41"));
        let comments = r.mock.lock().unwrap().comments.clone();
        assert_eq!(
            comments,
            [(
                "41".to_string(),
                "<p>looks &lt;good&gt;</p><p>&amp; done</p>".to_string()
            )],
            "the text goes as escaped paragraphs, no markup of the agent's"
        );
        // readable, not writable; excluded; another space: refused before any write
        for id in ["11", "10", "21", "50", "999"] {
            let (code, resp) = call(
                &r,
                "/x/confluence/page/comment",
                json!({"page": id, "text": "x"}),
                "hb",
            )
            .await;
            assert_eq!(code, 403, "{dep:?} {id}: {:?}", resp.raw);
        }
        assert_eq!(writes(&r).len(), 1, "{dep:?}: {:?}", writes(&r));
        assert!(audit(&r).contains("target_refused"));
    }
}

/// A page that moves out of where writing is allowed after `/locate` is refused by the built-in
/// itself, before the write.
#[tokio::test]
async fn a_page_moved_after_locate_is_not_written() {
    for dep in BOTH {
        let r = start(dep).await;
        // the last call locate makes for the page; the move lands right after it
        let at = match dep {
            Dep::Cloud => "/wiki/api/v2/pages/41/labels",
            Dep::DataCenter => "/rest/api/content/41",
        };
        r.mock.lock().unwrap().move_after =
            Some((at.to_string(), 1, "41".to_string(), "20".to_string()));
        let (code, resp) = call(
            &r,
            "/x/confluence/page/comment",
            json!({"page": "41", "text": "x"}),
            "hb",
        )
        .await;
        assert_eq!(code, 403, "{dep:?} {:?}", resp.raw);
        // the built-in's own refusal, not the gateway's at locate
        let e = resp.error.unwrap();
        assert!(
            e.contains("page 41 is not in the target hb; nothing was done"),
            "{e}"
        );
        assert!(writes(&r).is_empty(), "{dep:?}: {:?}", writes(&r));
    }
}

#[tokio::test]
async fn each_permission_is_granted_on_its_own() {
    for dep in BOTH {
        let r = start(dep).await;
        // guide allows read only
        let (code, resp) = call(
            &r,
            "/x/confluence/page/comment",
            json!({"page": "11", "text": "x"}),
            "guide",
        )
        .await;
        assert_eq!(code, 403);
        assert!(resp
            .error
            .unwrap()
            .contains("not allowed on the confluence target"));
        // commentonly allows comment only
        let (code, _) = call(
            &r,
            "/x/confluence/page/show",
            json!({"page": "11"}),
            "commentonly",
        )
        .await;
        assert_eq!(code, 403);
        let (code, resp) = call(
            &r,
            "/x/confluence/page/comment",
            json!({"page": "11", "text": "x"}),
            "commentonly",
        )
        .await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        assert_eq!(writes(&r).len(), 1);
    }
}

#[tokio::test]
async fn verify_signs_in_and_a_wrong_credential_says_so() {
    for dep in BOTH {
        let r = start(dep).await;
        let said = r.sidecar.verify("case-confluence").await.unwrap();
        assert!(said.contains("signed in as AI agent"), "{said}");
        assert!(said.contains(dep.word()), "{said}");
        let bad = start_with(dep, TARGETS, false).await;
        let e = bad.sidecar.verify("case-confluence").await.unwrap_err();
        assert_eq!(e.status.as_u16(), 503, "{}", e.message);
        assert!(
            e.message.contains("credential was not accepted"),
            "{}",
            e.message
        );
        // never the credential itself
        assert!(!e.message.contains("wrong"), "{}", e.message);
        let (code, resp) = call(&bad, "/x/confluence/page/show", json!({"page": "10"}), "hb").await;
        assert_eq!(code, 503, "{:?}", resp.raw);
    }
}

#[tokio::test]
async fn the_configuration_is_held_to_the_deployment() {
    let sock = Path::new("/run/s/confluence.sock");
    for (from, to, says) in [
        (
            "deployment: cloud",
            "deployment: server",
            "not one of cloud, datacenter",
        ),
        (
            "      deployment: cloud\n",
            "",
            "needs deployment: one of cloud, datacenter",
        ),
        (
            "deployment: cloud",
            "deployment: datacenter",
            "takes the credentials [token]",
        ),
        (
            "host: wiki.test",
            "host: other.test",
            "not an https-relay domain",
        ),
        (
            "read: { trees: [\"10\"] }",
            "read: { tree: [\"10\"] }",
            "\"tree\" is not a setting",
        ),
        (
            "allow: [comment]",
            "allow: [comment, update]",
            "\"update\" is not a permission of the built-in confluence",
        ),
    ] {
        let text = config(sock, Dep::Cloud, TARGETS).replace(from, to);
        let e = sekimore_relay::config::parse(Path::new("t.yml"), &text)
            .unwrap()
            .resolve()
            .unwrap_err()
            .to_string();
        assert!(e.contains(says), "{says}: {e}");
    }
}
