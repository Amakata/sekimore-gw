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
    config_max(sock, targets, None)
}

/// #685: with `attachment_max`, where given
fn config_max(sock: &Path, targets: &str, max: Option<u64>) -> String {
    let max = max
        .map(|n| format!("attachment_max: {n}"))
        .unwrap_or_default();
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
      {max}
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
    sidecar: Arc<CommandSidecar>,
}

/// A sidecar that describes itself as the echo built-in and answers every POST with nothing:
/// no items, no error. Stands for a kind that forgets to locate.
fn silent_echo(sock: &Path) {
    use http_body_util::Full;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    let listener = tokio::net::UnixListener::bind(sock).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let svc = service_fn(|req: hyper::Request<hyper::body::Incoming>| async move {
                    let body = if req.method() == hyper::Method::GET {
                        // #743: its rules the gateway's (a kind before POST /rule)
                        let mut d = builtin::describe(builtin::kind("echo").unwrap(), "echo");
                        d.features.retain(|f| f != "rule");
                        serde_json::to_string(&d).unwrap()
                    } else {
                        r#"{"calls": []}"#.to_string()
                    };
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                        bytes::Bytes::from(body),
                    )))
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
}

/// The gateway's API from `config.yml`, and the echo built-in on its socket. `widen` is a
/// project-wide allow over the config's.
async fn start(targets: &str, widen: Option<&[&str]>) -> Run {
    start_with(targets, widen.unwrap_or_default(), &[], false).await
}

/// [`start`], with project-wide allow / deny keys set over the config's, and the silent sidecar
/// when `silent`.
async fn start_with(targets: &str, allow: &[&str], deny: &[&str], silent: bool) -> Run {
    start_full(targets, allow, deny, silent, None).await
}

/// [`start_with`], the sidecar's `attachment_max` set (#685)
async fn start_full(
    targets: &str,
    allow: &[&str],
    deny: &[&str],
    silent: bool,
    max: Option<u64>,
) -> Run {
    let tmp = tempfile::tempdir().unwrap();
    let sock: PathBuf = tmp.path().join("echo.sock");
    if silent {
        silent_echo(&sock);
    } else {
        let listener = sekimore_relay::forge::sidecar::bind(&sock).unwrap();
        let server = Arc::new(Server::new("echo", builtin::kind("echo").unwrap(), None));
        tokio::spawn(builtin::run(listener, server));
    }
    let r = sekimore_relay::config::parse(Path::new("t.yml"), &config_max(&sock, targets, max))
        .unwrap()
        .resolve()
        .unwrap();
    let mut project = r.project.clone();
    if !allow.is_empty() || !deny.is_empty() {
        let v = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        project.set_extensions(
            &v(allow),
            &v(deny),
            sekimore_relay::config::command_resources(&r.relay),
        );
    }
    let s = r.relay.sidecars["echo"].clone();
    let for_sidecar = project.clone();
    let held: Arc<std::sync::Mutex<Option<Arc<CommandSidecar>>>> = Arc::default();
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
                "echo",
                &s,
                &for_sidecar,
                Vars::new(),
                audit,
            ));
            *keep.lock().unwrap() = Some(c.clone());
            BTreeMap::from([("echo".to_string(), c)])
        },
    )
    .await;
    std::mem::forget(tmp);
    let sidecar = held.lock().unwrap().take().unwrap();
    Run { f, sidecar }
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
    // host, path and deployment are a built-in's only
    for key in ["host: x.example", "path: /x"] {
        let text = config(sock, "")
            .replace("      builtin: echo\n", "")
            .replace("socket:", &format!("{key}\n      socket:"));
        let e = sekimore_relay::config::parse(Path::new("t.yml"), &text)
            .unwrap()
            .resolve()
            .unwrap_err()
            .to_string();
        assert!(e.contains("for a built-in sidecar"), "{key}: {e}");
    }
    // #666: a path needs a host to be under
    let text = config(sock, "").replace("socket:", "path: /x\n      socket:");
    let e = sekimore_relay::config::parse(Path::new("t.yml"), &text)
        .unwrap()
        .resolve()
        .unwrap_err()
        .to_string();
    assert!(e.contains("has no host"), "{e}");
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

/// A project-wide deny of a name wins over every target that allows it. #849: written as config
/// takes it, `<resource>:<name>` (`echo:read`), and the refusal names it.
#[tokio::test]
async fn a_project_wide_deny_wins_over_a_target() {
    let r = start_with(TARGETS, &[], &["echo:read"], false).await;
    let (code, resp) = call(&r, "/x/echo/item/list", json!({"path": ["ops"]}), "ops").await;
    assert_eq!(code, 403, "{:?}", resp.raw);
    let e = resp.error.unwrap();
    assert!(
        e.contains("read is denied on every echo target by the project-wide deny echo:read"),
        "{e}"
    );
    // and the command is listed as granted nowhere
    let (_, resp) = post(
        r.f.addr,
        "/relays",
        Some(&r.f.token),
        &ApiRequest::default(),
    )
    .await;
    let list: RelayList = serde_json::from_value(resp.raw.unwrap()).unwrap();
    let echo = list.relays.iter().find(|x| x.name == "echo").unwrap();
    let list_cmd = echo
        .commands
        .iter()
        .find(|c| c.spec.name == "item list")
        .unwrap();
    assert!(!list_cmd.granted && list_cmd.targets.is_empty());
}

/// A locate that answers no items has located nothing: the command is refused, not run
/// unchecked.
#[tokio::test]
async fn a_locate_without_items_refuses_the_command() {
    let r = start_with(TARGETS, &[], &[], true).await;
    let (code, resp) = call(&r, "/x/echo/item/show", json!({"path": "ops"}), "ops").await;
    assert_eq!(code, 502, "{:?}", resp.raw);
    assert!(resp.error.unwrap().contains("without items"));
}

/// `/verify`, the hook for `sgw verify` / `sgw check`, needs no command and no target.
#[tokio::test]
async fn a_built_in_answers_verify() {
    let r = start(TARGETS, None).await;
    assert_eq!(
        r.sidecar.verify("case-echo").await.unwrap(),
        "nothing to check"
    );
}

const FILES: &str = r#"
      echo:
        files:
          space: ops
          subtree: true
          exclude: [ops-secret]
          allow: [read, attachment]
        readonly: { space: ops, subtree: true, allow: [read] }
"#;

/// #685: a file comes back where its item is in the target, as `sgw-agent` prints or writes
/// it; an item outside the target or excluded is refused as one that is not there, and a target
/// without `attachment` does not get it.
#[tokio::test]
async fn a_file_is_held_to_the_target_and_reaches_the_agent_as_text_or_bytes() {
    use sekimore_relay::cli::agent::sidecars::{deliver_file, FileOut};
    let r = start_full(FILES, &[], &[], false, None).await;
    let text = "# Notes\r\nline two\n\n";
    let (code, resp) = call(
        &r,
        "/x/echo/item/file",
        json!({"path": "ops/api", "name": "notes.md", "text": text, "type": "text/markdown"}),
        "files",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let printed = deliver_file(&resp, &FileOut::default(), false).unwrap();
    assert!(printed.ends_with("# Notes\nline two"), "{printed:?}");
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("files");
    let f = FileOut {
        out: Some("n.md".into()),
        force: false,
        base: Some(base.clone()),
    };
    deliver_file(&resp, &f, false).unwrap();
    assert_eq!(std::fs::read(base.join("n.md")).unwrap(), text.as_bytes());
    // binary: written under the files directory, by its own name, byte for byte
    let bytes: &[u8] = b"\x89PNG\x00\xff";
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    let (code, resp) = call(
        &r,
        "/x/echo/item/file",
        json!({"path": "ops/api", "name": "../.a.png", "base64": b64, "type": "image/png"}),
        "files",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let f = FileOut {
        out: None,
        force: false,
        base: Some(base.clone()),
    };
    let printed = deliver_file(&resp, &f, false).unwrap();
    let png = base.join("a.png");
    assert!(
        printed.starts_with(&format!("wrote {} (6 bytes, image/png)", png.display())),
        "{printed}"
    );
    assert_eq!(std::fs::read(&png).unwrap(), bytes);
    // again: the file is there, and is kept
    assert!(deliver_file(&resp, &f, false).is_err());
    assert_eq!(std::fs::read(&png).unwrap(), bytes);
    // excluded, outside, and a target that does not allow it: refused before the call
    for (path, target, says) in [
        ("ops/ops-secret/x", "files", "not in the target"),
        ("docs/x", "files", "not in the target"),
        ("ops/api", "readonly", "not allowed"),
    ] {
        let (code, resp) = call(
            &r,
            "/x/echo/item/file",
            json!({"path": path, "name": "a.txt", "text": "secret"}),
            target,
        )
        .await;
        assert_eq!(code, 403, "{path} {target}: {:?}", resp.raw);
        let e = resp.error.unwrap();
        assert!(e.contains(says), "{path} {target}: {e}");
        assert!(!e.contains("secret\""), "{e}");
    }
}

/// #685: `attachment_max` caps what a file may be: at it and under it, returned; over it,
/// refused with the cap; and the configuration refuses a cap a reply could not carry.
#[tokio::test]
async fn a_file_over_the_sidecar_s_cap_is_refused() {
    let r = start_full(FILES, &[], &[], false, Some(4)).await;
    for (text, ok) in [("abc", true), ("abcd", true), ("abcde", false)] {
        let (code, resp) = call(
            &r,
            "/x/echo/item/file",
            json!({"path": "ops/a", "name": "a.txt", "text": text}),
            "files",
        )
        .await;
        if ok {
            assert_eq!(code, 200, "{text}: {:?}", resp.error);
        } else {
            assert_eq!(code, 413, "{text}");
            let e = resp.error.unwrap();
            assert!(e.contains("larger than the 4 bytes"), "{e}");
        }
    }
    let sock = Path::new("/run/x.sock");
    let max = sekimore_relay::forge::builtin::attachment::MAX_MAX;
    for (n, ok) in [(0, false), (1, true), (max, true), (max + 1, false)] {
        let parsed =
            sekimore_relay::config::parse(Path::new("t.yml"), &config_max(sock, FILES, Some(n)))
                .and_then(|c| c.resolve().map(|_| ()));
        assert_eq!(parsed.is_ok(), ok, "{n}: {parsed:?}");
    }
}

/// #739: `check` asks the upstream's token and each built-in's `/verify` at once and says them
/// in the order it always did; how long each took goes to stderr when asked (`--timing`),
/// never stdout (`sgw verify` reads it). Here the store and the sidecar each take four
/// seconds to fail: one after the other that was eight.
#[test]
fn check_asks_the_slow_things_at_once_and_says_them_in_order() {
    use std::os::unix::net::UnixListener;
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    // a store and a sidecar that answer nothing for four seconds, then hang up
    for sock in [state.join("control.sock"), dir.path().join("echo.sock")] {
        let l = UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(4));
                    drop(s);
                });
            }
        });
    }
    let config = dir.path().join("config.yml");
    std::fs::write(
        &config,
        format!(
            "allow_domains: [github.com]\ndomain_handlers:\n  github.com: {{ handler: github }}\nrelay:\n  state_dir: {}\n  sidecars:\n    echo:\n      builtin: echo\n      socket: {}\n      resources: [echo]\n  project:\n    name: x\n    repos:\n      - {{ name: ExampleOrg/app, mode: read-write }}\n",
            state.display(),
            dir.path().join("echo.sock").display()
        ),
    )
    .unwrap();
    let run = |args: &[&str]| {
        let started = std::time::Instant::now();
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_sekimore-relay"))
            .env("SEKIMORE_CONFIG_PATH", &config)
            .env("SEKIMORE_LANG", "en")
            .args(args)
            .output()
            .unwrap();
        (out, started.elapsed())
    };
    let (out, took) = run(&["check"]);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    // side by side the two waits take 4 s, one after the other 8 s; the rest is the command's
    // start, which a busy machine stretches
    assert!(took < std::time::Duration::from_secs(7), "{took:?}");
    let at = |s: &str| stdout.find(s).unwrap_or_else(|| panic!("{s} in {stdout}"));
    assert!(at("upstream token:") < at("authorized_keys:"));
    assert!(at("project tokens:") < at("sidecar echo:"));
    assert!(at("sidecar echo:") < at("redact echo:"));
    assert!(!stdout.contains("timing:"), "{stdout}");
    // unasked, not to a pipe: `sgw verify` reads check's stderr, and an older sgw would show
    // the lines in its report
    assert!(!stderr.contains("timing:"), "{stderr}");
    let (out, _) = run(&["check", "--timing"]);
    assert_eq!(String::from_utf8_lossy(&out.stdout), stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    for l in [
        "timing: upstream github.com token ",
        "timing: sidecar echo /verify ",
        "timing: total ",
    ] {
        assert!(stderr.lines().any(|x| x.starts_with(l)), "{l}: {stderr}");
    }
}

/// #849: the operator's `config` shows, on each target, what the project-wide deny takes off it
/// and with which key: `echo-old:read` on `echo-old`'s target, nothing on `echo`'s.
#[test]
fn config_shows_what_the_project_wide_deny_takes_off_a_target() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let config = dir.path().join("config.yml");
    std::fs::write(
        &config,
        format!(
            "allow_domains: [github.com]\ndomain_handlers:\n  github.com: {{ handler: github }}\nrelay:\n  state_dir: {s}\n  plugin_socket_root: {d}\n  sidecars:\n    echo:\n      plugin: echo\n    echo-old:\n      plugin: echo\n  project:\n    name: x\n    repos:\n      - {{ name: ExampleOrg/app, mode: read-write }}\n    permissions:\n      allow: [pr:read]\n      deny: [echo-old:read]\n      echo:\n        docs: {{ space: docs, allow: [read, write] }}\n      echo-old:\n        old: {{ space: old, allow: [read, write], deny: [write] }}\n",
            s = state.display(),
            d = dir.path().display()
        ),
    )
    .unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sekimore-relay"))
        .env("SEKIMORE_CONFIG_PATH", &config)
        .env("SEKIMORE_LANG", "en")
        .args(["config"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let line = |t: &str| {
        stdout
            .lines()
            .find(|l| l.trim_start().starts_with(&format!("{t} ")))
            .unwrap_or_else(|| panic!("{t}: {stdout}"))
            .split_whitespace()
            .skip(1)
            .collect::<Vec<_>>()
            .join(" ")
    };
    assert_eq!(line("echo.docs"), "allow=read write");
    assert_eq!(
        line("echo-old.old"),
        "allow=read write deny=write project-deny=read(echo-old:read)"
    );
}

/// #743: the operator's commands take `plugin:` as they take `builtin:`: `check` verifies each
/// instance of a kind (two `echo`, one with its own resource), and `redact-test` names one.
#[test]
fn check_and_redact_test_take_plugin_instances() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    for name in ["echo", "echo-old"] {
        let sock = dir.path().join(name).join("plugin.sock");
        std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
        let _guard = rt.enter();
        let listener = sekimore_relay::forge::sidecar::bind(&sock).unwrap();
        let server = Arc::new(Server::new(name, builtin::kind("echo").unwrap(), None));
        rt.spawn(builtin::run(listener, server));
    }
    let config = dir.path().join("config.yml");
    std::fs::write(
        &config,
        format!(
            "allow_domains: [github.com]\ndomain_handlers:\n  github.com: {{ handler: github }}\nrelay:\n  state_dir: {s}\n  plugin_socket_root: {d}\n  sidecars:\n    echo:\n      plugin: echo\n    echo-old:\n      plugin: echo\n      redact: {{ mode: secrets, keys: [社員番号] }}\n  project:\n    name: x\n    repos:\n      - {{ name: ExampleOrg/app, mode: read-write }}\n",
            s = state.display(),
            d = dir.path().display()
        ),
    )
    .unwrap();
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_sekimore-relay"))
            .env("SEKIMORE_CONFIG_PATH", &config)
            .env("SEKIMORE_LANG", "en")
            .args(args)
            .output()
            .unwrap()
    };
    let out = run(&["check"]);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    for name in ["echo", "echo-old"] {
        let line = stdout
            .lines()
            .find(|l| l.trim_start().starts_with(&format!("sidecar {name}:")))
            .unwrap_or_else(|| panic!("{name}: {stdout}"));
        assert!(line.contains(" ok "), "{line}");
    }
    assert!(
        stdout.contains("redact echo-old:") && stdout.contains("社員番号"),
        "{stdout}"
    );
    let text = dir.path().join("t.txt");
    std::fs::write(&text, "社員番号: 00123456\n").unwrap();
    let out = run(&[
        "redact-test",
        "--sidecar",
        "echo-old",
        text.to_str().unwrap(),
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!stdout.contains("00123456"), "{stdout}");
}
