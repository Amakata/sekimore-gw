//! #743 phase 2, decision 1 (A): a plugin turns a target's settings into the rule the gateway
//! enforces (`POST /rule`, the feature `rule`). The gateway holds the rule's shape, enforces it on
//! every item, and never falls back to its own code for a plugin that makes its rules; a plugin
//! that does not (an older one) is held to the gateway's code for its kind, as before.
//!
//! The plugin here stands in for the `echo` example: its describe is the real one, it locates
//! and returns each item where the agent says it is, and its `/rule` answers what the test
//! gives it — so a rule that differs from the gateway's own code shows which of them was used.

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use common::*;
use sekimore_relay::api::types::{ApiRequest, ApiResponse};
use sekimore_relay::config::BootstrapMode;
use sekimore_relay::forge::builtin;
use sekimore_relay::forge::command::CommandSidecar;
use sekimore_relay::vars::Vars;
use serde_json::{json, Value};

type Seen = Arc<Mutex<Vec<(String, Value)>>>;

/// What the stand-in answers `/rule` with, and whether it lists the feature.
#[derive(Clone)]
struct Plugin {
    rule: Option<Value>,
    target_schema: Option<Value>,
}

fn scope(path: &str) -> Value {
    json!({"path": path.split('/').filter(|s| !s.is_empty()).collect::<Vec<_>>()})
}

fn serve(sock: &Path, p: Plugin) -> Seen {
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::TokioIo;
    let seen: Seen = Arc::default();
    let mut d =
        serde_json::to_value(builtin::describe(builtin::kind("echo").unwrap(), "echo")).unwrap();
    if p.rule.is_none() {
        d["features"] = json!(["targets"]);
    }
    if let Some(s) = &p.target_schema {
        d["target_schema"] = s.clone();
    }
    let (d, p) = (Arc::new(d), Arc::new(p));
    let listener = tokio::net::UnixListener::bind(sock).unwrap();
    let keep = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (d, p, seen) = (d.clone(), p.clone(), keep.clone());
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let (d, p, seen) = (d.clone(), p.clone(), seen.clone());
                        async move {
                            let path = req.uri().path().to_string();
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let v: Value = serde_json::from_slice(&body).unwrap_or_default();
                            let at = v["args"]["path"].as_str().unwrap_or_default().to_string();
                            let reply = match path.as_str() {
                                "/describe" => (*d).clone(),
                                "/rule" => p.rule.clone().unwrap_or(json!({"calls": []})),
                                "/locate" => json!({"items": [{"scope": scope(&at)}], "calls": []}),
                                _ => {
                                    json!({"items": [{"scope": scope(&at), "data": {"path": at}}], "calls": []})
                                }
                            };
                            if path != "/describe" {
                                seen.lock().unwrap().push((path, v));
                            }
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                                bytes::Bytes::from(reply.to_string()),
                            )))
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

fn config(sock: &Path, target: &str) -> String {
    format!(
        r#"
allow_domains: [github.com]
domain_handlers:
  github.com: {{ handler: github }}
relay:
  plugin_socket_root: {root}
  sidecars:
    echo:
      plugin: echo
      socket: {}
  project:
    name: case-rule
    repos:
      - {{ name: LibOrg/awesome-lib, mode: read-write }}
    permissions:
      allow: [pr:create]
      echo:
        t: {{ {target}, allow: [read] }}
"#,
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
    seen: Seen,
    sidecar: Arc<CommandSidecar>,
    project: sekimore_relay::policy::Project,
}

async fn start(target: &str, p: Plugin) -> Run {
    start_denying(target, p, "").await
}

/// #849: [`start`], with the project-wide `deny` (the keys, comma-separated) beside its allow
async fn start_denying(target: &str, p: Plugin, deny: &str) -> Run {
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("echo/plugin.sock");
    std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
    let seen = serve(&sock, p);
    let text = config(&sock, target).replace(
        "      allow: [pr:create]\n",
        &format!("      allow: [pr:create]\n      deny: [{deny}]\n"),
    );
    let r = sekimore_relay::config::parse(Path::new("t.yml"), &text)
        .unwrap()
        .resolve()
        .unwrap();
    let project = r.project.clone();
    let s = r.relay.sidecars["echo"].clone();
    let (for_sidecar, keep) = (project.clone(), Arc::new(Mutex::new(None)));
    let held = keep.clone();
    let f = start_api_with_commands(
        project.clone(),
        BootstrapMode::Auto,
        true,
        vec![],
        None,
        Forge::BuiltIn,
        move |audit| {
            let c = Arc::new(CommandSidecar::configured(
                "echo",
                &s,
                &for_sidecar,
                Vars::new(),
                audit,
            ));
            *held.lock().unwrap() = Some(c.clone());
            BTreeMap::from([("echo".to_string(), c)])
        },
    )
    .await;
    std::mem::forget(tmp);
    let sidecar = keep.lock().unwrap().take().unwrap();
    Run {
        f,
        seen,
        sidecar,
        project,
    }
}

async fn show(r: &Run, path: &str) -> (u16, ApiResponse) {
    let req = ApiRequest {
        args: json!({"path": path}).as_object().unwrap().clone(),
        target: "t".into(),
        ..ApiRequest::default()
    };
    post(r.f.addr, "/x/echo/item/show", Some(&r.f.token), &req).await
}

fn sent(r: &Run, to: &str) -> Vec<Value> {
    r.seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(p, _)| p == to)
        .map(|(_, v)| v.clone())
        .collect()
}

fn audit_lines(r: &Run, event: &str) -> Vec<String> {
    std::fs::read_to_string(&r.f.audit_path)
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains(&format!("\"{event}\"")))
        .map(String::from)
        .collect()
}

/// The target is space B and what is under it. The plugin's rule is narrower: it also leaves
/// out B/secret. The gateway enforces the plugin's rule: B/x is shown, B/secret/x refused before
/// anything is done — the gateway's own code would have shown it.
#[tokio::test]
async fn a_narrower_rule_the_plugin_makes_is_enforced() {
    let r = start(
        "space: b, subtree: true",
        Plugin {
            rule: Some(
                json!({"rule": {"root": "b", "subtree": true, "exclude": ["secret"]}, "calls": []}),
            ),
            target_schema: None,
        },
    )
    .await;
    let (code, resp) = show(&r, "b/x").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(resp.raw.unwrap()["items"][0]["path"], "b/x");
    let (code, resp) = show(&r, "b/secret/x").await;
    assert_eq!(code, 403, "{:?}", resp.raw);
    assert_eq!(sent(&r, "/command").len(), 1, "b/secret/x reached /command");
    // what the gateway asked: the target's settings and the permission, no credential
    let asked = sent(&r, "/rule");
    assert_eq!(
        asked[0]["target"],
        json!({"name": "t", "settings": {"space": "b", "subtree": true}})
    );
    assert_eq!(asked[0]["permission"], "read");
    assert_eq!(asked[0]["credentials"], json!({}));
    // each command's rule is audited, with the gateway's own beside it where it differs
    let lines = audit_lines(&r, "plugin_rule");
    assert_eq!(lines.len(), 2, "one a command");
    for field in [
        "\"rule\":\"b and below; not secret\"",
        "\"differs\":\"yes\"",
        "\"own\":\"b and below\"",
        "\"target\":\"t\"",
    ] {
        assert!(lines[0].contains(field), "{field}: {}", lines[0]);
    }
    // `sgw check` shows the rule the plugin made
    let rules = r.sidecar.plugin_rules(&r.project).await.unwrap();
    assert_eq!(rules.len(), 1);
    let (t, p, rule) = &rules[0];
    assert_eq!((t.as_str(), p.as_str()), ("t", "read"));
    assert_eq!(rule.as_ref().unwrap().summary(), "b and below; not secret");
}

/// #849: a permission the project-wide deny (`echo:read`) takes off the target has no rule in
/// `sgw check`, and its call is refused before the plugin is asked for a rule.
#[tokio::test]
async fn a_project_wide_deny_leaves_no_rule_to_show() {
    let r = start_denying(
        "space: b, subtree: true",
        Plugin {
            rule: Some(json!({"rule": {"root": "b", "subtree": true}})),
            target_schema: None,
        },
        "echo:read",
    )
    .await;
    assert_eq!(r.sidecar.plugin_rules(&r.project).await.unwrap(), vec![]);
    let (code, resp) = show(&r, "b/x").await;
    assert_eq!(code, 403, "{:?}", resp.raw);
    assert!(
        resp.error
            .as_deref()
            .unwrap_or_default()
            .contains("by the project-wide deny echo:read"),
        "{:?}",
        resp.error
    );
    assert!(sent(&r, "/rule").is_empty() && sent(&r, "/command").is_empty());
}

/// The plugin's rule is the gateway's own: it passes, audited as not differing.
#[tokio::test]
async fn a_rule_equal_to_the_gateway_s_passes() {
    let r = start(
        "space: b, subtree: true",
        Plugin {
            rule: Some(json!({"rule": {"root": "b", "subtree": true}})),
            target_schema: None,
        },
    )
    .await;
    let (code, resp) = show(&r, "b/x/y").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let lines = audit_lines(&r, "plugin_rule");
    assert!(lines[0].contains("\"differs\":\"no\""), "{}", lines[0]);
    assert!(!lines[0].contains("\"own\""), "{}", lines[0]);
}

/// Operator decision (2026-12-10): for a kind the gateway knows, a plugin's rule wider than the
/// gateway's own for the target is refused (502, `rule_wider`), nothing located or sent, and
/// `sgw check` fails on it. Here: another root, what is under the root where the target takes
/// none, and an exclusion of the target dropped.
#[tokio::test]
async fn a_rule_wider_than_the_gateway_s_is_refused() {
    for (target, rule, says) in [
        (
            "space: b",
            json!({"root": "a", "subtree": true}),
            "its root is \"a\", and the target's is \"b\"",
        ),
        (
            "space: b",
            json!({"root": "b", "subtree": true}),
            "it takes what is under b, and the target does not",
        ),
        (
            "space: b, subtree: true, exclude: [secret]",
            json!({"root": "b", "subtree": true}),
            "it leaves out the target's exclude secret",
        ),
    ] {
        let r = start(
            target,
            Plugin {
                rule: Some(json!({ "rule": rule })),
                target_schema: None,
            },
        )
        .await;
        for path in ["a/x", "b", "b/x"] {
            let (code, resp) = show(&r, path).await;
            assert_eq!(code, 502, "{target} {rule} {path}: {:?}", resp.raw);
            let e = resp.error.unwrap();
            assert!(e.contains("is wider than the gateway's own"), "{e}");
            assert!(e.contains("(rule_wider)"), "{e}");
            assert!(e.contains(says), "{target} {rule}: {e}");
        }
        assert!(sent(&r, "/locate").is_empty() && sent(&r, "/command").is_empty());
        let wider = audit_lines(&r, "rule_wider");
        assert_eq!(wider.len(), 3, "{wider:?}");
        assert!(audit_lines(&r, "plugin_rule").is_empty());
        let rules = r.sidecar.plugin_rules(&r.project).await.unwrap();
        assert!(
            rules[0].2.as_ref().unwrap_err().contains("rule_wider"),
            "{rules:?}"
        );
    }
}

/// A rule the plugin closes refuses the command (403), as a target the gateway closes does.
#[tokio::test]
async fn a_closed_rule_refuses_the_command() {
    let r = start(
        "space: a",
        Plugin {
            rule: Some(json!({"rule": {"root": "a", "closed": "a tree did not resolve"}})),
            target_schema: None,
        },
    )
    .await;
    let (code, resp) = show(&r, "a/x").await;
    assert_eq!(code, 403, "{:?}", resp.raw);
    assert!(resp.error.unwrap().contains("closed"));
    assert!(sent(&r, "/locate").is_empty() && sent(&r, "/command").is_empty());
}

/// Anything but a rule the gateway can read refuses the command (502), nothing is sent, and
/// the gateway does not fall back to its own code.
#[tokio::test]
async fn a_rule_the_gateway_cannot_read_refuses_the_command() {
    for (answer, says) in [
        (
            json!({"rule": {"root": "a", "subtree": true, "everything": true}}),
            "unknown field `everything`",
        ),
        (json!({"rule": {"root": ""}}), "the rule's root is empty"),
        (json!({"rule": {"subtree": true}}), "missing field `root`"),
        (
            json!({"rule": {"root": "a", "exclude": ["x\u{1b}[2J"]}}),
            "the rule's exclude is not a plain name",
        ),
        (json!({"calls": []}), "its answer has no rule"),
        // the plugin's text reaches the agent and the operator escaped
        (
            json!({"rule": {"root": "a", "x\u{1b}[2J": true}}),
            "unknown field `x\\u{1b}[2J`",
        ),
        // a 503 of its own is the rule's refusal, audited as such
        (
            json!({"error": {"status": 503, "message": "busy"}}),
            "(busy)",
        ),
        (
            json!({"error": {"status": 400, "message": "space: required"}}),
            "space: required",
        ),
        (
            json!({"unsupported": "the endpoint /rule"}),
            "does not support",
        ),
    ] {
        let r = start(
            "space: a",
            Plugin {
                rule: Some(answer.clone()),
                target_schema: None,
            },
        )
        .await;
        let (code, resp) = show(&r, "a/x").await;
        assert_eq!(code, 502, "{answer}: {:?}", resp.raw);
        let e = resp.error.unwrap();
        assert!(
            e.contains("did not give a rule the gateway can hold the target t to"),
            "{e}"
        );
        assert!(e.contains(says), "{answer}: {e}");
        assert!(
            sent(&r, "/locate").is_empty() && sent(&r, "/command").is_empty(),
            "{answer}"
        );
        // and check says it
        let rules = r.sidecar.plugin_rules(&r.project).await.unwrap();
        assert!(rules[0].2.is_err(), "{answer}");
    }
}

/// A plugin that does not make its rules (one from before the feature) is held to the gateway's
/// code for its kind, as before: the target names B, so B is shown and A refused, and `/rule` is
/// never asked.
#[tokio::test]
async fn an_older_plugin_is_held_to_the_gateway_s_own_rule() {
    let r = start(
        "space: b, subtree: true",
        Plugin {
            rule: None,
            target_schema: None,
        },
    )
    .await;
    let (code, resp) = show(&r, "b/x").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let (code, _) = show(&r, "a/x").await;
    assert_eq!(code, 403);
    assert!(sent(&r, "/rule").is_empty());
    assert!(r.sidecar.plugin_rules(&r.project).await.is_none());
}

/// `builtin:` is held to the gateway's code even when its sidecar lists `rule`: as before, and
/// without the round trip.
#[tokio::test]
async fn builtin_is_held_to_the_gateway_s_own_rule() {
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("echo/plugin.sock");
    std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
    let seen = serve(
        &sock,
        Plugin {
            rule: Some(json!({"rule": {"root": "a", "subtree": true}})),
            target_schema: None,
        },
    );
    let text = config(&sock, "space: b, subtree: true")
        .replace("plugin: echo", "builtin: echo\n      resources: [echo]");
    let r = sekimore_relay::config::parse(Path::new("t.yml"), &text)
        .unwrap()
        .resolve()
        .unwrap();
    let (project, s) = (r.project.clone(), r.relay.sidecars["echo"].clone());
    let for_sidecar = project.clone();
    let f = start_api_with_commands(
        project,
        BootstrapMode::Auto,
        true,
        vec![],
        None,
        Forge::BuiltIn,
        move |audit| {
            let c = CommandSidecar::configured("echo", &s, &for_sidecar, Vars::new(), audit);
            BTreeMap::from([("echo".to_string(), Arc::new(c))])
        },
    )
    .await;
    let req = |path: &str| ApiRequest {
        args: json!({"path": path}).as_object().unwrap().clone(),
        target: "t".into(),
        ..ApiRequest::default()
    };
    let (code, resp) = post(f.addr, "/x/echo/item/show", Some(&f.token), &req("b/x")).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let (code, _) = post(f.addr, "/x/echo/item/show", Some(&f.token), &req("a/x")).await;
    assert_eq!(code, 403);
    assert!(!seen.lock().unwrap().iter().any(|(p, _)| p == "/rule"));
    drop(tmp);
}

/// A target setting the gateway does not know is the plugin's to make a rule of: taken when
/// `config.yml` loads (the ones it knows are checked there), sent to `/rule`, and refused for a
/// plugin that does not make its rules, which would leave it out.
#[tokio::test]
async fn a_new_target_setting_needs_a_plugin_that_makes_its_rules() {
    let schema = json!({"type": "object", "additionalProperties": false, "required": ["space"],
        "properties": {"space": {"type": "string"}, "subtree": {"type": "boolean"}, "only": {"type": "string"}}});
    let r = start(
        "space: b, subtree: true, only: c",
        Plugin {
            rule: Some(json!({"rule": {"root": "b", "subtree": true, "only_under": ["c"]}})),
            target_schema: Some(schema.clone()),
        },
    )
    .await;
    let (code, resp) = show(&r, "b/c/x").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let (code, _) = show(&r, "b/d/x").await;
    assert_eq!(code, 403);
    assert_eq!(sent(&r, "/rule")[0]["target"]["settings"]["only"], "c");

    let r = start(
        "space: b, subtree: true, only: c",
        Plugin {
            rule: None,
            target_schema: Some(schema),
        },
    )
    .await;
    let (code, resp) = show(&r, "b/c/x").await;
    assert_eq!(code, 503, "{:?}", resp.raw);
    let e = resp.error.unwrap();
    assert!(
        e.contains("relay.project.permissions.echo.t.only: not a setting this gateway knows, and the sidecar"),
        "{e}"
    );
    assert!(e.contains("does not make its targets' rules"), "{e}");
    assert!(sent(&r, "/command").is_empty());

    // builtin: still refuses it when it loads
    let e = sekimore_relay::config::parse(
        Path::new("t.yml"),
        &config(Path::new("/run/s/echo/plugin.sock"), "space: b, only: c")
            .replace("plugin: echo", "builtin: echo\n      resources: [echo]"),
    )
    .unwrap()
    .resolve()
    .unwrap_err()
    .to_string();
    assert!(
        e.contains("\"only\" is not a setting of this target"),
        "{e}"
    );
}

/// `check` (what `sgw check` prints) shows the rule each target gets from the plugin, the
/// operator's view of what it decided.
#[test]
fn check_shows_the_rules_the_plugin_makes() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let sock = dir.path().join("echo/plugin.sock");
    std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    {
        let _guard = rt.enter();
        let listener = sekimore_relay::forge::sidecar::bind(&sock).unwrap();
        let server = Arc::new(builtin::Server::new(
            "echo",
            builtin::kind("echo").unwrap(),
            None,
        ));
        rt.spawn(builtin::run(listener, server));
    }
    let at = dir.path().join("config.yml");
    std::fs::write(
        &at,
        config(&sock, "space: ops, subtree: true, exclude: [ops-secret]").replace(
            "relay:\n",
            &format!("relay:\n  state_dir: {}\n", state.display()),
        ),
    )
    .unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sekimore-relay"))
        .env("SEKIMORE_CONFIG_PATH", &at)
        .env("SEKIMORE_LANG", "en")
        .arg("check")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("  rule echo t read:  ops and below; not ops-secret (the plugin's)"),
        "{stdout}"
    );
}

/// The built-in sidecar answers `/rule` with its kind's rule: through it, the gateway holds the
/// target as it did with its own code.
#[tokio::test]
async fn the_built_in_answers_rule_with_its_kind_s_rule() {
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("echo/plugin.sock");
    std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
    let listener = sekimore_relay::forge::sidecar::bind(&sock).unwrap();
    let server = Arc::new(builtin::Server::new(
        "echo",
        builtin::kind("echo").unwrap(),
        None,
    ));
    tokio::spawn(builtin::run(listener, server));
    let ask = |settings: Value| {
        let sock = sock.clone();
        async move {
            let body = json!({"command": "", "permission": "read", "project": "p", "args": {},
                "credentials": {}, "target": {"name": "t", "settings": settings}});
            let mut stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
            let text = body.to_string();
            let req = format!(
                "POST /rule HTTP/1.1\r\nHost: sidecar\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                text.len()
            );
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut out = String::new();
            stream.read_to_string(&mut out).await.unwrap();
            let body = out.split("\r\n\r\n").nth(1).unwrap().to_string();
            serde_json::from_str::<Value>(&body).unwrap()
        }
    };
    let v = ask(json!({"space": "ops", "subtree": true, "exclude": ["ops-secret"]})).await;
    assert_eq!(
        v["rule"],
        json!({"root": "ops", "subtree": true, "exclude": ["ops-secret"], "only_under": [],
            "labels_exclude": [], "labels_only": [], "kinds_exclude": [], "kinds_only": [],
            "root_first": false})
    );
    let v = ask(json!({"spaec": "ops"})).await;
    assert_eq!(v["error"]["status"], 400, "{v}");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("spaec"),
        "{v}"
    );
    drop(tmp);
}

// ---- the gateway's code for a kind it knows still holds ---------------------------------------

/// A stand-in Confluence plugin that makes its rules: `/resolve` answers the target's settings
/// with the excluded tree's title turned into `resolved_to` (or left a title: not resolved), and
/// `/rule` always the whole space, open.
fn serve_confluence(sock: &Path, resolved_to: Value) -> Seen {
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::TokioIo;
    let seen: Seen = Arc::default();
    let d = Arc::new(
        serde_json::to_value(builtin::describe(
            builtin::kind("confluence").unwrap(),
            "confluence",
        ))
        .unwrap(),
    );
    let resolved_to = Arc::new(resolved_to);
    let listener = tokio::net::UnixListener::bind(sock).unwrap();
    let keep = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (d, seen, to) = (d.clone(), keep.clone(), resolved_to.clone());
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let (d, seen, to) = (d.clone(), seen.clone(), to.clone());
                        async move {
                            let path = req.uri().path().to_string();
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let v: Value = serde_json::from_slice(&body).unwrap_or_default();
                            let reply = match path.as_str() {
                                "/describe" => (*d).clone(),
                                "/resolve" => {
                                    let mut s = v["target"]["settings"].clone();
                                    s["read"]["exclude"]["trees"][0] = (*to).clone();
                                    let unresolved: Vec<&str> = if to.is_string() {
                                        vec!["read.exclude.trees \"Secret\": no such page"]
                                    } else {
                                        vec![]
                                    };
                                    json!({"data": {"settings": s, "said": [], "unresolved": unresolved, "names": []}, "calls": []})
                                }
                                "/rule" => {
                                    json!({"rule": {"root": "HB", "subtree": true, "root_first": true}})
                                }
                                _ => {
                                    json!({"items": [{"scope": {"path": ["HB", "1001"]}, "data": {"id": "1001"}}], "calls": []})
                                }
                            };
                            if path != "/describe" {
                                seen.lock().unwrap().push((path, v));
                            }
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                                bytes::Bytes::from(reply.to_string()),
                            )))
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

/// `page show` on a Confluence target that excludes the tree `Secret`, through the stand-in.
async fn confluence_show(resolved_to: Value) -> (u16, String, Vec<(String, Value)>, String) {
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("confluence/plugin.sock");
    std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
    let seen = serve_confluence(&sock, resolved_to);
    let text = format!(
        r#"
allow_domains: [github.com, wiki.example]
domain_handlers:
  github.com: {{ handler: github }}
  wiki.example: {{ handler: https-relay }}
relay:
  plugin_socket_root: {root}
  sidecars:
    confluence:
      plugin: confluence
      host: wiki.example
      deployment: cloud
      credentials: {{ email: "{{c/e}}", api_token: "{{c/t}}" }}
  project:
    name: case-rule-closed
    repos:
      - {{ name: LibOrg/awesome-lib, mode: read-write }}
    permissions:
      allow: [pr:create]
      confluence:
        t: {{ space: HB, read: {{ exclude: {{ trees: [Secret] }} }}, allow: [read] }}
"#,
        root = tmp.path().display()
    );
    let r = sekimore_relay::config::parse(Path::new("t.yml"), &text)
        .unwrap()
        .resolve()
        .unwrap();
    let (project, s) = (r.project.clone(), r.relay.sidecars["confluence"].clone());
    let vars = Vars::new();
    vars.replace_all(std::collections::HashMap::from([
        (
            "c/e".to_string(),
            sekimore_relay::vars::State::Set("bot@example.com".into()),
        ),
        (
            "c/t".to_string(),
            sekimore_relay::vars::State::Set("t".into()),
        ),
    ]));
    let for_sidecar = project.clone();
    let f = start_api_with_commands(
        project,
        BootstrapMode::Auto,
        true,
        vec![],
        None,
        Forge::BuiltIn,
        move |audit| {
            let c = CommandSidecar::configured("confluence", &s, &for_sidecar, vars, audit);
            BTreeMap::from([("confluence".to_string(), Arc::new(c))])
        },
    )
    .await;
    let req = ApiRequest {
        args: json!({"id": "1001"}).as_object().unwrap().clone(),
        target: "t".into(),
        ..ApiRequest::default()
    };
    let (code, resp) = post(f.addr, "/x/confluence/page/show", Some(&f.token), &req).await;
    let audit = std::fs::read_to_string(&f.audit_path).unwrap_or_default();
    let seen = seen.lock().unwrap().clone();
    std::mem::forget(tmp);
    (code, resp.error.unwrap_or_default(), seen, audit)
}

/// The excluded tree's title did not resolve, so the gateway's code for Confluence closes the
/// target. The plugin's rule says the whole space is open; the target stays closed: refused
/// (403, `target_closed`), nothing located or sent.
#[tokio::test]
async fn what_the_kind_s_code_closes_stays_closed_whatever_the_plugin_s_rule() {
    let (code, said, seen, audit) = confluence_show(json!("Secret")).await;
    assert_eq!(code, 403, "{said}");
    assert!(said.contains("closed"), "{said}");
    assert!(audit.contains("\"target_closed\""), "{audit}");
    let asked: Vec<&str> = seen.iter().map(|(p, _)| p.as_str()).collect();
    assert!(asked.contains(&"/rule"), "{asked:?}");
    assert!(
        !asked.contains(&"/locate") && !asked.contains(&"/command"),
        "{asked:?}"
    );
}

/// Settings the gateway's code for the kind cannot make a rule of (here a tree resolved to an
/// id that is not a page id) refuse the command (502, `rule_refused`) rather than be left to the
/// plugin's rule.
#[tokio::test]
async fn settings_the_kind_s_code_refuses_refuse_the_command() {
    let (code, said, seen, audit) = confluence_show(json!(-1)).await;
    assert_eq!(code, 502, "{said}");
    assert!(
        said.contains("the gateway's own rule for its settings does not hold"),
        "{said}"
    );
    assert!(audit.contains("\"rule_refused\""), "{audit}");
    assert!(!seen.iter().any(|(p, _)| p == "/locate" || p == "/command"));
    // a tree that resolved: the plugin's rule opens the whole space, dropping the excluded tree
    // the gateway's own rule keeps out, so it is wider (operator decision 2026-12-10)
    let (code, said, seen, audit) = confluence_show(json!(77)).await;
    assert_eq!(code, 502, "{said}");
    assert!(
        said.contains("it leaves out the target's exclude 77") && said.contains("(rule_wider)"),
        "{said}"
    );
    assert!(audit.contains("\"rule_wider\""), "{audit}");
    assert!(!seen.iter().any(|(p, _)| p == "/locate" || p == "/command"));
}
