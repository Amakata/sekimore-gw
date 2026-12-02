//! #595 / #596 / #651: a built-in command sidecar with targets, end to end — `config.yml`, the
//! describe, the decision on the target, the call, the reply held to the target, and the audit.
//! The built-in is `echo`, which reaches no service: each item it returns is where the agent
//! said it is, so the tests can put one anywhere.

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use common::*;
use sekimore_relay::api::types::{ApiRequest, ApiResponse};
use sekimore_relay::config::BootstrapMode;
use sekimore_relay::forge::builtin::{self, Server};
use sekimore_relay::forge::command::{CommandSidecar, RelayList};
use sekimore_relay::vars::Vars;
use serde_json::{json, Value};

const TARGETS: &str = r#"
      echo:
        ops:
          space: ops
          subtree: true
          exclude: [ops-secret]
          allow: [read, write]
          deny: [write]
        docs: { space: docs, allow: [read, write] }
"#;

fn config(sock: &Path, targets: &str) -> String {
    format!(
        r#"
domain_handlers:
  github.com: {{ handler: github }}
relay:
  sidecars:
    echo:
      builtin: echo
      socket: {}
      resources: [echo]
  project:
    name: case-echo
    repos:
      - {{ name: LibOrg/awesome-lib, mode: read-write }}
    permissions:
      allow: [pr:create, echo:ping]
{targets}"#,
        sock.display()
    )
}

struct Run {
    f: ApiFixture,
}

/// The gateway's API from `config.yml`, and the echo built-in on its socket.
async fn start(targets: &str, widen: Option<&[&str]>) -> Run {
    let tmp = tempfile::tempdir().unwrap();
    let sock: PathBuf = tmp.path().join("echo.sock");
    let listener = sekimore_relay::forge::sidecar::bind(&sock).unwrap();
    let server = Arc::new(Server::new("echo", builtin::kind("echo").unwrap(), None));
    tokio::spawn(builtin::run(listener, server));
    let r = sekimore_relay::config::parse(Path::new("t.yml"), &config(&sock, targets))
        .unwrap()
        .resolve()
        .unwrap();
    let mut project = r.project.clone();
    // a project-wide grant of every name the targets use: it must reach no target
    if let Some(w) = widen {
        let w: Vec<String> = w.iter().map(|s| s.to_string()).collect();
        project.set_extensions(&w, &[]);
    }
    let s = r.relay.sidecars["echo"].clone();
    let for_sidecar = project.clone();
    let f = start_api_with_commands(
        project,
        BootstrapMode::Auto,
        true,
        vec![],
        None,
        Forge::BuiltIn,
        move |audit| {
            BTreeMap::from([(
                "echo".to_string(),
                Arc::new(CommandSidecar::configured(
                    "echo",
                    &s,
                    &for_sidecar,
                    Vars::new(),
                    audit,
                )),
            )])
        },
    )
    .await;
    std::mem::forget(tmp);
    Run { f }
}

fn req(args: Value, target: &str) -> ApiRequest {
    ApiRequest {
        args: args.as_object().unwrap().clone(),
        target: target.into(),
        ..ApiRequest::default()
    }
}

async fn call(r: &Run, path: &str, args: Value, target: &str) -> (u16, ApiResponse) {
    post(r.f.addr, path, Some(&r.f.token), &req(args, target)).await
}

fn audit(r: &Run) -> String {
    std::fs::read_to_string(&r.f.audit_path).unwrap()
}

#[tokio::test]
async fn a_listing_keeps_what_is_in_the_target_and_leaves_out_the_rest() {
    let r = start(TARGETS, None).await;
    let paths = json!({"path": ["ops", "ops/api", "ops/ops-secret/x", "other", "docs", "top/ops"]});
    let (code, resp) = call(&r, "/x/echo/item/list", paths, "ops").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let raw = resp.raw.unwrap();
    assert_eq!(raw["target"], "ops");
    assert_eq!(
        raw["items"],
        json!([{"path": "ops"}, {"path": "ops/api"}, {"path": "top/ops"}])
    );
    // what was left out is the audit's, and not counted to the agent
    assert!(raw.get("left_out").is_none(), "{raw}");
    let a = audit(&r);
    assert!(
        a.contains("item_left_out") && a.contains("\"count\":\"3\""),
        "{a}"
    );
    assert!(a.contains("ops-secret is excluded"), "{a}");

    // a target without subtree takes its own items only
    let (code, resp) = call(
        &r,
        "/x/echo/item/list",
        json!({"path": ["docs", "docs/child"]}),
        "docs",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(resp.raw.unwrap()["items"], json!([{"path": "docs"}]));
}

#[tokio::test]
async fn the_target_s_settings_reach_the_sidecar_as_written() {
    let r = start(TARGETS, None).await;
    let (code, resp) = call(&r, "/x/echo/item/show", json!({"path": "ops/api"}), "ops").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(
        resp.raw.unwrap()["items"][0],
        json!({"path": "ops/api", "target": "ops", "settings": {
            "space": "ops", "subtree": true, "exclude": ["ops-secret"]
        }})
    );
}

#[tokio::test]
async fn an_item_outside_the_target_is_refused_before_the_call() {
    let r = start(TARGETS, None).await;
    for (path, target, says) in [
        ("ops/ops-secret/x", "ops", "ops-secret is excluded"),
        ("other", "ops", "not in ops"),
        ("ops/x", "docs", "not in docs"),
    ] {
        let (code, resp) = call(&r, "/x/echo/item/show", json!({"path": path}), target).await;
        assert_eq!(code, 403, "{path}");
        let e = resp.error.unwrap();
        assert!(
            e.contains(&format!("not in the target {target}")) && e.contains("nothing was done"),
            "{e}"
        );
        // why is the audit's: it can name what is excluded
        assert!(!e.contains("ops-secret"), "{e}");
        assert!(audit(&r).contains(says), "{says}");
    }
    let (code, resp) = call(
        &r,
        "/x/echo/item/add",
        json!({"path": "ops/x", "text": "hi"}),
        "docs",
    )
    .await;
    assert_eq!(code, 403);
    assert!(resp.message.is_none());
    assert!(audit(&r).contains("target_refused"));
    // inside, a write goes through
    let (code, resp) = call(
        &r,
        "/x/echo/item/add",
        json!({"path": "docs", "text": "hi"}),
        "docs",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(resp.message.as_deref(), Some("added docs on docs"));
}

#[tokio::test]
async fn the_target_decides_and_a_deny_wins() {
    let r = start(TARGETS, None).await;
    // ops allows write and denies it
    let (code, resp) = call(
        &r,
        "/x/echo/item/add",
        json!({"path": "ops/x", "text": "hi"}),
        "ops",
    )
    .await;
    assert_eq!(code, 403);
    let e = resp.error.unwrap();
    assert!(e.contains("not allowed on the echo target \"ops\""), "{e}");
    assert!(e.contains("the targets that grant it: docs"), "{e}");
    // a name the project does not have, with the ones that would do
    let (code, resp) = call(&r, "/x/echo/item/list", json!({"path": ["x"]}), "nowhere").await;
    assert_eq!(code, 403);
    let e = resp.error.unwrap();
    assert!(e.contains("the targets that grant it: ops, docs"), "{e}");
    // the real name is not a logical name
    let (code, _) = call(&r, "/x/echo/item/list", json!({"path": ["x"]}), "Ops").await;
    assert_eq!(code, 403);
    let a = audit(&r);
    assert!(
        a.contains("not allowed on the echo target") && a.contains("\"target\":\"nowhere\""),
        "{a}"
    );
}

#[tokio::test]
async fn a_command_with_a_target_needs_one_and_one_without_takes_none() {
    let r = start(TARGETS, None).await;
    let (code, resp) = call(&r, "/x/echo/item/list", json!({"path": ["ops"]}), "").await;
    assert_eq!(code, 400);
    assert!(resp.error.unwrap().contains("--target"));
    let (code, resp) = call(&r, "/x/echo/ping", json!({"text": "hi"}), "ops").await;
    assert_eq!(code, 400);
    assert!(resp.error.unwrap().contains("does not act on a target"));
    // the command without a target is decided project-wide, as before
    let (code, resp) = call(&r, "/x/echo/ping", json!({"text": "hi"}), "").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(resp.raw.unwrap(), json!({"text": "hi"}));
}

/// A grant on the project-wide keys reaches no target: a command with a target is decided on the
/// target alone.
#[tokio::test]
async fn a_project_wide_grant_does_not_widen_to_a_target() {
    let none = "      echo:\n        docs: { space: docs, allow: [] }\n";
    let r = start(none, Some(&["read", "write", "echo:ping"])).await;
    let (code, resp) = call(&r, "/x/echo/item/list", json!({"path": ["docs"]}), "docs").await;
    assert_eq!(code, 403, "{:?}", resp.raw);
    assert!(resp
        .error
        .unwrap()
        .contains("no target of this project grants it"));
}

#[tokio::test]
async fn relays_lists_each_command_with_the_targets_that_allow_it() {
    let r = start(TARGETS, None).await;
    let (_, resp) = post(
        r.f.addr,
        "/relays",
        Some(&r.f.token),
        &ApiRequest::default(),
    )
    .await;
    let list: RelayList = serde_json::from_value(resp.raw.unwrap()).unwrap();
    let echo = list.relays.iter().find(|x| x.name == "echo").unwrap();
    assert!(echo.available, "{:?}", echo.reason);
    let cmd = |n: &str| echo.commands.iter().find(|c| c.spec.name == n).unwrap();
    assert_eq!(cmd("item list").targets, ["ops", "docs"]);
    assert_eq!(cmd("item add").targets, ["docs"]);
    assert!(cmd("item add").granted && cmd("item add").spec.target);
    assert!(cmd("ping").granted && !cmd("ping").spec.target);
    assert!(echo.guide.contains("untrusted"), "{}", echo.guide);
    // the real names of the targets are not in what the agent is given
    let text = serde_json::to_string(echo).unwrap();
    assert!(!text.contains("ops-secret"), "{text}");
}

/// The configuration of a built-in is held to its kind when it is loaded.
#[tokio::test]
async fn a_built_in_s_configuration_is_checked_when_it_is_loaded() {
    let sock = Path::new("/run/s/echo.sock");
    for (targets, says) in [
        (
            "      echo:\n        ops: { space: ops, allow: [read], deny: [wirte] }\n",
            "\"wirte\" is not a permission of the built-in echo",
        ),
        (
            "      echo:\n        ops: { space: ops, excludes: [x], allow: [read] }\n",
            "\"excludes\" is not a setting",
        ),
        (
            "      echo:\n        ops: { allow: [read] }\n",
            "space is required",
        ),
    ] {
        let e = sekimore_relay::config::parse(Path::new("t.yml"), &config(sock, targets))
            .unwrap()
            .resolve()
            .unwrap_err()
            .to_string();
        assert!(e.contains(says), "{says}: {e}");
    }
    for (from, to, says) in [
        ("builtin: echo", "builtin: nope", "not a built-in sidecar"),
        (
            "resources: [echo]",
            "resources: [notes]",
            "write resources: [echo]",
        ),
        (
            "builtin: echo",
            "builtin: echo\n      host: x.example",
            "reaches no service",
        ),
        (
            "builtin: echo",
            "builtin: echo\n      credentials: { api_key: \"{k}\" }",
            "takes the credentials []",
        ),
    ] {
        let text = config(sock, TARGETS).replace(from, to);
        let e = sekimore_relay::config::parse(Path::new("t.yml"), &text)
            .unwrap()
            .resolve()
            .unwrap_err()
            .to_string();
        assert!(e.contains(says), "{says}: {e}");
    }
    // host and deployment are a built-in's only
    let text = config(sock, "")
        .replace("      builtin: echo\n", "")
        .replace("socket:", "host: x.example\n      socket:");
    let e = sekimore_relay::config::parse(Path::new("t.yml"), &text)
        .unwrap()
        .resolve()
        .unwrap_err()
        .to_string();
    assert!(e.contains("for a built-in sidecar"), "{e}");
    // and never on the forge relay
    let text = config(sock, "").replace(
        "  sidecars:\n",
        "  sidecars:\n    github: { socket: /run/s/gh.sock, resources: [pr], builtin: echo }\n",
    );
    let e = sekimore_relay::config::parse(Path::new("t.yml"), &text)
        .unwrap()
        .resolve()
        .unwrap_err()
        .to_string();
    assert!(e.contains("a forge relay is built in already"), "{e}");
}
