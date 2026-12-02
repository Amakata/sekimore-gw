//! #329: the github forge relay as a sidecar — what the socket transport adds over the built-in one.
//! The whole API suite also runs over the socket (`SEKIMORE_TEST_FORGE=socket`); these are the
//! cases only a sidecar has.

mod common;

use std::sync::Arc;

use bytes::Bytes;
use common::*;
use http_body_util::Full;
use hyper::{Response, StatusCode};
use hyper_util::rt::TokioIo;
use sekimore_relay::api::types::ApiRequest;
use sekimore_relay::config::BootstrapMode;
use sekimore_relay::forge::sidecar;

fn status_req() -> ApiRequest {
    ApiRequest {
        repo: "LibOrg/awesome-lib".into(),
        number: 1,
        ..Default::default()
    }
}

async fn start(forge: Forge) -> ApiFixture {
    start_api_on(
        project_case_a(&["pr:read"]),
        BootstrapMode::Auto,
        true,
        vec![board(TEST_BOARD_NUMBER, TEST_BOARD)],
        None,
        forge,
    )
    .await
}

fn audit_events(f: &ApiFixture) -> Vec<serde_json::Value> {
    std::fs::read_to_string(&f.audit_path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

fn has(events: &[serde_json::Value], edge: &str, event: &str) -> bool {
    events.iter().any(|e| {
        e.get("edge").and_then(|v| v.as_str()) == Some(edge)
            && e.get("event").and_then(|v| v.as_str()) == Some(event)
    })
}

/// The sidecar makes the upstream call and the gateway writes it down, on the sidecar's edge —
/// not on the built-in client's, which made no call.
#[tokio::test]
async fn the_gateway_audits_the_calls_the_sidecar_made() {
    let f = start(Forge::Sidecar).await;
    let (code, resp) = post(f.addr, "/pr/status", Some(&f.token), &status_req()).await;
    assert_eq!(code, 200, "{resp:?}");
    assert!(
        !recorded(&f.recorder).is_empty(),
        "the call reached the upstream"
    );
    let events = audit_events(&f);
    assert!(
        has(&events, "sidecar.api", "api_call"),
        "the sidecar's upstream calls are in the gateway's audit: {events:?}"
    );
    assert!(
        !has(&events, "relay.github.api", "api_call"),
        "the built-in client made no call here: {events:?}"
    );
}

/// The permission is still decided by the gateway: a request the policy refuses never reaches the
/// sidecar, let alone the upstream.
#[tokio::test]
async fn a_refused_request_never_reaches_the_sidecar() {
    let f = start(Forge::Sidecar).await;
    let mut r = status_req();
    r.method = String::new();
    let (code, _) = post(f.addr, "/pr/merge", Some(&f.token), &r).await;
    assert_eq!(code, 403);
    assert!(recorded(&f.recorder).is_empty(), "nothing reached upstream");
    assert!(
        !has(&audit_events(&f), "sidecar.api", "api_call"),
        "and nothing went to the sidecar"
    );
}

/// A sidecar that is not up makes the API unavailable — and says where to look — without
/// remembering the failure: once it is up, the next call goes through.
#[tokio::test]
async fn a_sidecar_that_is_not_up_yet_is_retried() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("github.sock");
    let f = start(Forge::SocketAt(sock.clone())).await;

    let (code, resp) = post(f.addr, "/pr/status", Some(&f.token), &status_req()).await;
    assert_eq!(code, 503, "{resp:?}");
    let msg = resp.error.unwrap_or_default();
    assert!(msg.contains("does not answer"), "{msg}");
    assert!(
        msg.contains("sekimore-github"),
        "it names the service: {msg}"
    );
    assert!(has(
        &audit_events(&f),
        "relay.sidecar",
        "sidecar_unavailable"
    ));

    let listener = sidecar::bind(&sock).unwrap();
    tokio::spawn(sidecar::run(
        listener,
        Arc::new(sidecar::Sidecar::new(None)),
    ));
    let (code, resp) = post(f.addr, "/pr/status", Some(&f.token), &status_req()).await;
    assert_eq!(code, 200, "{resp:?}");
}

/// A stand-in sidecar that answers `/describe` with what it is given and nothing else.
async fn fake_sidecar(sock: std::path::PathBuf, describe: serde_json::Value) {
    let listener = sidecar::bind(&sock).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let body = describe.to_string();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |_req| {
                    let body = body.clone();
                    async move {
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(body)))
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
}

/// What a sidecar claims is checked against config.yml, not trusted: one that claims a resource
/// the operator did not list is not connected.
#[tokio::test]
async fn a_sidecar_claiming_more_than_configured_is_not_connected() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("github.sock");
    fake_sidecar(
        sock.clone(),
        serde_json::json!({
            "name": "github", "version": "0", "protocol": 1, "guide": "g",
            "resources": ["pr", "s3"]
        }),
    )
    .await;
    let f = start(Forge::SocketAt(sock)).await;
    let (code, resp) = post(f.addr, "/pr/status", Some(&f.token), &status_req()).await;
    assert_eq!(code, 503, "{resp:?}");
    let msg = resp.error.unwrap_or_default();
    assert!(msg.contains("not connected") && msg.contains("s3"), "{msg}");
    assert!(has(&audit_events(&f), "relay.sidecar", "sidecar_refused"));
}

/// The same for a sidecar that names itself as another relay, or gives no guide.
#[tokio::test]
async fn a_sidecar_that_is_not_what_was_configured_is_not_connected() {
    for (describe, says) in [
        (
            serde_json::json!({"name": "gitlab", "version": "0", "protocol": 1, "guide": "g", "resources": ["pr"]}),
            "gitlab",
        ),
        (
            serde_json::json!({"name": "github", "version": "0", "protocol": 1, "guide": " ", "resources": ["pr"]}),
            "guide",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("github.sock");
        fake_sidecar(sock.clone(), describe).await;
        let f = start(Forge::SocketAt(sock)).await;
        let (code, resp) = post(f.addr, "/pr/status", Some(&f.token), &status_req()).await;
        assert_eq!(code, 503, "{resp:?}");
        let msg = resp.error.unwrap_or_default();
        assert!(msg.contains(says), "{msg}");
    }
}

/// A locked store is the gateway's to report, as it is built in: the sidecar is never asked to
/// make a call it has no credential for.
#[tokio::test]
async fn without_an_upstream_token_the_sidecar_is_not_called() {
    let f = start_api_on(
        project_case_a(&["pr:read"]),
        BootstrapMode::Auto,
        false,
        vec![board(TEST_BOARD_NUMBER, TEST_BOARD)],
        None,
        Forge::Sidecar,
    )
    .await;
    let (code, resp) = post(f.addr, "/pr/status", Some(&f.token), &status_req()).await;
    assert_eq!(code, 503, "{resp:?}");
    assert!(recorded(&f.recorder).is_empty());
    assert!(!has(&audit_events(&f), "sidecar.api", "api_call"));
}

// ---- #553: the merge check, with the answer coming from a sidecar ----

type Seen = Arc<std::sync::Mutex<Vec<(String, serde_json::Value)>>>;

/// A stand-in github sidecar: `/describe` as the real one, `/query` answered by `query`, and a
/// `/call` answered as merged. Every `POST` is kept, with its body.
/// How a stand-in sidecar answers a query.
type Answering = fn(&serde_json::Value) -> serde_json::Value;

async fn scripted_sidecar(sock: std::path::PathBuf, query: Answering) -> Seen {
    scripted_sidecar_with(
        sock,
        query,
        |_| serde_json::json!({"response": {"ok": true, "message": "merged"}}),
    )
    .await
}

/// #644: the same, with a `/call` answered by `call`, which is handed the request body.
async fn scripted_sidecar_with(
    sock: std::path::PathBuf,
    query: Answering,
    call: Answering,
) -> Seen {
    scripted_sidecar_of(sock, serde_json::json!(1), query, call).await
}

/// The same, with `protocol` in its describe (`null`: a sidecar of 0.3.0 or 0.3.1, which sends none).
async fn scripted_sidecar_of(
    sock: std::path::PathBuf,
    protocol: serde_json::Value,
    query: Answering,
    call: Answering,
) -> Seen {
    use http_body_util::BodyExt;
    let seen: Seen = Default::default();
    let listener = sidecar::bind(&sock).unwrap();
    let kept = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let kept = kept.clone();
            let protocol = protocol.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let kept = kept.clone();
                        let protocol = protocol.clone();
                        async move {
                            let path = req.uri().path().to_string();
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let body: serde_json::Value =
                                serde_json::from_slice(&body).unwrap_or_default();
                            let reply = match path.as_str() {
                                "/describe" => {
                                    let mut d = serde_json::json!({
                                        "name": "github", "version": "0", "guide": "g",
                                        "resources": ["pr", "issue", "project", "repo", "ci", "release", "search", "security"]
                                    });
                                    if !protocol.is_null() {
                                        d["protocol"] = protocol;
                                    }
                                    d
                                }
                                "/query" => query(&body["query"]),
                                _ => call(&body),
                            };
                            if path != "/describe" {
                                kept.lock().unwrap().push((path, body));
                            }
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(reply.to_string())))
                                    .unwrap(),
                            )
                        }
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    seen
}

/// The queries a github sidecar knew before #553, read as it read them.
#[derive(serde::Deserialize)]
#[serde(tag = "query", rename_all = "snake_case")]
#[allow(dead_code)]
enum QueryBefore553 {
    NamesAPullRequest {
        number: u64,
    },
    ReleaseForEdit {
        tag: String,
    },
    BoardId {
        org: Option<String>,
        user: Option<String>,
        number: u32,
    },
    DefaultBranch,
    CommitExists {
        sha: String,
    },
    IsAncestor {
        base: String,
        head: String,
    },
}

async fn merge_through(sock: std::path::PathBuf, number: u64) -> (u16, String) {
    let f = start_api_on(
        project_case_a(&["pr:merge"]),
        BootstrapMode::Auto,
        true,
        vec![board(TEST_BOARD_NUMBER, TEST_BOARD)],
        None,
        Forge::SocketAt(sock),
    )
    .await;
    let r = ApiRequest {
        number,
        ..status_req()
    };
    let (code, resp) = post(f.addr, "/pr/merge", Some(&f.token), &r).await;
    (code, resp.error.unwrap_or_default())
}

fn calls(seen: &Seen) -> Vec<serde_json::Value> {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|(p, _)| p == "/call")
        .map(|(_, b)| b.clone())
        .collect()
}

/// #594: a sidecar of the same protocol, built before the merge check's question was added,
/// answers it as unsupported. The merge is not made, and the agent is told why and what fixes
/// it — it is not merged unchecked.
#[tokio::test]
async fn a_sidecar_older_than_the_merge_check_fails_the_merge_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("github.sock");
    let seen = scripted_sidecar(sock.clone(), |q| {
        match serde_json::from_value::<QueryBefore553>(q.clone()) {
            Ok(_) => serde_json::json!({"answer": {"bool": true}}),
            Err(_) => serde_json::json!({"unsupported": format!("the query {}", q["query"])}),
        }
    })
    .await;
    let (code, err) = merge_through(sock, 42).await;
    assert_eq!(code, 501, "{err}");
    assert!(err.contains("does not support"), "{err}");
    assert!(err.contains("merge_target"), "{err}");
    assert!(err.contains("not done"), "{err}");
    assert!(err.contains("sgw recreate"), "{err}");
    assert!(calls(&seen).is_empty(), "nothing was merged");
}

/// #594: a github sidecar of 0.3.0 or 0.3.1 (no `protocol` in its describe) beside a newer
/// gateway, as `sgw update` can leave it (#645), keeps working as it did beside a 0.3.1 gateway.
#[tokio::test]
async fn a_sidecar_without_a_protocol_version_is_used_as_before() {
    fn target(q: &serde_json::Value) -> serde_json::Value {
        serde_json::json!({"answer": {"merge_target": {
            "number": q["number"], "base": "main", "head": "sekimore/topic",
            "head_repo": "LibOrg/awesome-lib", "head_sha": "c0ffee"
        }}})
    }
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("github.sock");
    let seen = scripted_sidecar_of(
        sock.clone(),
        serde_json::Value::Null,
        target,
        |_| serde_json::json!({"response": {"ok": true, "message": "merged"}}),
    )
    .await;
    let (code, err) = merge_through(sock, 42).await;
    assert_eq!(code, 200, "{err}");
    let calls = calls(&seen);
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(calls[0]["resolved"]["merge_target"]["head_sha"], "c0ffee");
}

/// #594: a github sidecar of 0.3.0 (no `protocol`, and no `merge_target` yet) answers the merge
/// check's question with its own parse error. The merge is refused as 0.3.1 refused it, never
/// made unchecked.
#[tokio::test]
async fn a_sidecar_without_a_protocol_version_and_the_merge_check_refuses_the_merge() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("github.sock");
    // what the old sidecar answers: its own parse error, as a 400 in `error`
    let seen = scripted_sidecar_of(
        sock.clone(),
        serde_json::Value::Null,
        |q| match serde_json::from_value::<QueryBefore553>(q.clone()) {
            Ok(_) => serde_json::json!({"answer": {"bool": true}}),
            Err(e) => serde_json::json!({"error": {"status": 400, "message": e.to_string()}}),
        },
        |_| serde_json::json!({"response": {"ok": true, "message": "merged"}}),
    )
    .await;
    let (code, err) = merge_through(sock, 42).await;
    assert_eq!(code, 503, "{err}");
    assert!(err.contains("older than the gateway"), "{err}");
    assert!(err.contains("merge_target"), "{err}");
    assert!(err.contains("sgw recreate"), "{err}");
    assert!(calls(&seen).is_empty(), "nothing was merged");
}

/// #594: only a sidecar without a protocol version is read for "unknown variant". One that speaks
/// a protocol answers with `unsupported`; its errors are passed on as they are. Still not merged.
#[tokio::test]
async fn a_protocol_sidecars_error_is_passed_on() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("github.sock");
    let seen = scripted_sidecar(sock.clone(), |q| {
        match serde_json::from_value::<QueryBefore553>(q.clone()) {
            Ok(_) => serde_json::json!({"answer": {"bool": true}}),
            Err(e) => serde_json::json!({"error": {"status": 400, "message": e.to_string()}}),
        }
    })
    .await;
    let (code, err) = merge_through(sock, 42).await;
    assert_eq!(code, 400, "{err}");
    assert!(err.contains("unknown variant"), "{err}");
    assert!(calls(&seen).is_empty(), "nothing was merged");
}

/// #594: the gateway's own sidecar answers a query or an operation it does not have as
/// unsupported — not as a request it could not read — and one it has but cannot read as a 400.
#[tokio::test]
async fn the_sidecar_answers_what_it_does_not_have_as_unsupported() {
    use http_body_util::BodyExt;
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("github.sock");
    let listener = sidecar::bind(&sock).unwrap();
    tokio::spawn(sidecar::run(
        listener,
        Arc::new(sidecar::Sidecar::new(None)),
    ));
    let up = serde_json::json!({"api_base": "http://127.0.0.1:9/", "graphql_base": "http://127.0.0.1:9/graphql"});
    let ask = |path: &'static str, body: serde_json::Value| {
        let sock = sock.clone();
        async move {
            let stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
            let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .unwrap();
            tokio::spawn(conn);
            let req = hyper::Request::builder()
                .method(if path == "/describe" { "GET" } else { "POST" })
                .uri(path)
                .header("host", "sidecar")
                .body(Full::new(Bytes::from(body.to_string())))
                .unwrap();
            let resp = send.send_request(req).await.unwrap();
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()
        }
    };
    let d = ask("/describe", serde_json::Value::Null).await;
    assert_eq!(d["protocol"], 1, "{d}");

    let r = ask(
        "/query",
        serde_json::json!({"query": {"query": "from_a_later_release", "x": 1}, "upstream": up, "token": "t"}),
    )
    .await;
    assert_eq!(r["unsupported"], "the query from_a_later_release", "{r}");
    assert!(r.get("error").is_none(), "{r}");

    let r = ask(
        "/query",
        serde_json::json!({"query": {"query": "merge_target", "number": "x"}, "upstream": up, "token": "t"}),
    )
    .await;
    assert_eq!(r["error"]["status"], 400, "{r}");
    assert!(r.get("unsupported").is_none(), "{r}");

    let r = ask(
        "/call",
        serde_json::json!({"op": "/pr/from-a-later-release", "upstream": up, "token": "t",
            "grants": [{"repo": "LibOrg/awesome-lib", "permission": "pr:read"}], "req": {}}),
    )
    .await;
    assert_eq!(
        r["unsupported"], "the operation /pr/from-a-later-release",
        "{r}"
    );
}

/// #594: a forge sidecar of another protocol version is not connected; the agent is told both
/// versions and which side to update, and the upstream is never called.
#[tokio::test]
async fn a_forge_sidecar_of_another_protocol_is_not_connected() {
    for (protocol, says) in [
        (serde_json::json!(0), "update the github sidecar"),
        (serde_json::json!(2), "update the gateway"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("github.sock");
        fake_sidecar(
            sock.clone(),
            serde_json::json!({"name": "github", "version": "9.9.9", "protocol": protocol,
                "guide": "g", "resources": ["pr"]}),
        )
        .await;
        let f = start(Forge::SocketAt(sock)).await;
        let (code, resp) = post(f.addr, "/pr/status", Some(&f.token), &status_req()).await;
        assert_eq!(code, 503, "{resp:?}");
        let msg = resp.error.unwrap_or_default();
        assert!(msg.contains(says), "{msg}");
        assert!(msg.contains("github 9.9.9"), "{msg}");
        assert!(msg.contains("speaks protocol 1"), "{msg}");
        assert!(recorded(&f.recorder).is_empty());
        assert!(has(&audit_events(&f), "relay.sidecar", "sidecar_refused"));
    }
}

/// The gateway checks the answer it was given and sends exactly that back to be merged: the base
/// and head rules hold against what the sidecar said, a target for another number is not taken,
/// and the commit the merge is pinned to is the one that was checked.
#[tokio::test]
async fn the_gateway_decides_on_the_sidecars_answer_and_merges_what_it_checked() {
    fn target(number: u64, base: &str, head_repo: &str) -> serde_json::Value {
        serde_json::json!({"answer": {"merge_target": {
            "number": number, "base": base, "head": "sekimore/topic",
            "head_repo": head_repo, "head_sha": "c0ffee"
        }}})
    }
    let cases: [(Answering, u16, &str); 4] = [
        (
            |q| {
                target(
                    q["number"].as_u64().unwrap(),
                    "release",
                    "LibOrg/awesome-lib",
                )
            },
            403,
            "bases",
        ),
        (
            |q| {
                target(
                    q["number"].as_u64().unwrap(),
                    "main",
                    "attacker/awesome-lib",
                )
            },
            403,
            "fork",
        ),
        (
            |_| target(1, "main", "LibOrg/awesome-lib"),
            502,
            "MergeTarget",
        ),
        (
            |q| target(q["number"].as_u64().unwrap(), "main", "LibOrg/awesome-lib"),
            200,
            "",
        ),
    ];
    for (answer, want, says) in cases {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("github.sock");
        let seen = scripted_sidecar(sock.clone(), answer).await;
        let (code, err) = merge_through(sock, 42).await;
        assert_eq!(code, want, "{err}");
        assert!(err.contains(says), "{err}");
        let calls = calls(&seen);
        if want != 200 {
            assert!(calls.is_empty(), "refused before the merge: {calls:?}");
            continue;
        }
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0]["op"], "/pr/merge");
        assert_eq!(
            calls[0]["resolved"]["merge_target"],
            serde_json::json!({"number": 42, "base": "main", "head": "sekimore/topic",
                "head_repo": "LibOrg/awesome-lib", "head_sha": "c0ffee"})
        );
    }
}

// ---- #644: a listing field added on one side of the socket only ----

/// `issue list` and `pr list` gained `assignees` in #644. The sidecar renders the listing and the
/// gateway passes its answer on without reading the items, so a sidecar and a gateway of either
/// age still list: an older sidecar's items come through without the field and its lines as it
/// wrote them, and a newer sidecar's come through whole. The gateway's side of this is the code
/// 0.3.0 shipped, so the second case is also a newer sidecar beside a 0.3.0 gateway.
#[tokio::test]
async fn a_listing_passes_through_whichever_side_is_older() {
    async fn list_through(
        sock: std::path::PathBuf,
        op: &str,
    ) -> (u16, Option<String>, serde_json::Value) {
        let f = start_api_on(
            project_case_a(&["issue:read", "pr:read"]),
            BootstrapMode::Auto,
            true,
            vec![board(TEST_BOARD_NUMBER, TEST_BOARD)],
            None,
            Forge::SocketAt(sock),
        )
        .await;
        let r = ApiRequest {
            repo: "LibOrg/awesome-lib".into(),
            ..Default::default()
        };
        let (code, resp) = post(f.addr, op, Some(&f.token), &r).await;
        (code, resp.message, resp.raw.unwrap_or_default())
    }
    // What a sidecar built before #644 answers: no `assignees` on an item.
    let before: Answering = |call| match call["op"].as_str() {
        Some("/issue/list") => serde_json::json!({"response": {"ok": true,
            "message": "#52 [open] Retry the upload (alice, 0 comments)",
            "raw": [{"number": 52, "title": "Retry the upload", "state": "open", "author": "alice",
                     "labels": [], "comments": 0, "html_url": "https://github.example/issues/52"}]}}),
        _ => serde_json::json!({"response": {"ok": true,
            "message": "#43 [open] Tidy the parser (alice, main ← sekimore/parser)",
            "raw": [{"number": 43, "title": "Tidy the parser", "state": "open", "draft": false,
                     "author": "alice", "head": "sekimore/parser", "base": "main",
                     "html_url": "https://github.example/pr/43"}]}}),
    };
    // What one built after it answers.
    let after: Answering = |call| match call["op"].as_str() {
        Some("/issue/list") => serde_json::json!({"response": {"ok": true,
            "message": "#52 [open] Retry the upload (alice, 0 comments, assignees: bob)",
            "raw": [{"number": 52, "title": "Retry the upload", "state": "open", "author": "alice",
                     "labels": [], "assignees": ["bob"], "comments": 0,
                     "html_url": "https://github.example/issues/52"}]}}),
        _ => serde_json::json!({"response": {"ok": true,
            "message": "#43 [open] Tidy the parser (alice, main ← sekimore/parser, assignees: bob)",
            "raw": [{"number": 43, "title": "Tidy the parser", "state": "open", "draft": false,
                     "author": "alice", "head": "sekimore/parser", "base": "main",
                     "assignees": ["bob"], "html_url": "https://github.example/pr/43"}]}}),
    };
    for (answer, assigned) in [(before, false), (after, true)] {
        for op in ["/issue/list", "/pr/list"] {
            let dir = tempfile::tempdir().unwrap();
            let sock = dir.path().join("github.sock");
            let seen =
                scripted_sidecar_with(sock.clone(), |_| serde_json::Value::Null, answer).await;
            let (code, msg, raw) = list_through(sock, op).await;
            assert_eq!(code, 200, "{op}: {msg:?}");
            assert_eq!(calls(&seen).len(), 1, "{op}");
            let msg = msg.unwrap_or_default();
            assert_eq!(msg.contains("assignees: bob"), assigned, "{op}: {msg}");
            match raw[0].get("assignees") {
                Some(a) => assert!(assigned && a == &serde_json::json!(["bob"]), "{op}: {raw}"),
                None => assert!(!assigned, "{op}: {raw}"),
            }
        }
    }
}
