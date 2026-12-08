//! #715: secrets masked in what a built-in sidecar returns, end to end — `config.yml`, the
//! gateway's reply, the audit, `sgw-agent`'s stdout and `--json`, the refusal of a write that
//! carries the placeholder back, and `sekimore-relay redact-test`. The built-in is `echo`, which
//! returns what it is given, so a test can put any text in a reply.
#![cfg(unix)]

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use common::*;
use sekimore_relay::api::types::{ApiRequest, ApiResponse};
use sekimore_relay::config::BootstrapMode;
use sekimore_relay::forge::builtin::{self, Server};
use sekimore_relay::forge::command::CommandSidecar;
use sekimore_relay::redact::PLACEHOLDER;
use sekimore_relay::vars::Vars;
use serde_json::{json, Value};

const SECRET: &str = "Hunter22x";
const GH: &str = "ghp_a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2";
const OWN: &str = "REF-4821";

/// `relay.redact` and the sidecar's `redact`, each a YAML line or nothing.
fn config(sock: &Path, relay_redact: &str, sidecar_redact: &str) -> String {
    format!(
        r#"
domain_handlers:
  github.com: {{ handler: github }}
relay:
  {relay_redact}
  sidecars:
    echo:
      builtin: echo
      socket: {}
      resources: [echo]
      {sidecar_redact}
  project:
    name: case-redact
    repos:
      - {{ name: LibOrg/awesome-lib, mode: read-write }}
    permissions:
      allow: [pr:create, echo:ping]
      echo:
        ops: {{ space: ops, subtree: true, allow: [read, write, attachment] }}
"#,
        sock.display()
    )
}

struct Run {
    f: ApiFixture,
    _sidecar: Arc<CommandSidecar>,
}

async fn start(relay_redact: &str, sidecar_redact: &str) -> Run {
    let tmp = tempfile::tempdir().unwrap();
    let sock: PathBuf = tmp.path().join("echo.sock");
    let listener = sekimore_relay::forge::sidecar::bind(&sock).unwrap();
    let server = Arc::new(Server::new("echo", builtin::kind("echo").unwrap(), None));
    tokio::spawn(builtin::run(listener, server));
    let r = sekimore_relay::config::parse(
        Path::new("t.yml"),
        &config(&sock, relay_redact, sidecar_redact),
    )
    .unwrap()
    .resolve()
    .unwrap();
    let project = r.project.clone();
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
    Run {
        f,
        _sidecar: sidecar,
    }
}

async fn call(r: &Run, path: &str, args: Value, target: &str) -> (u16, ApiResponse) {
    let req = ApiRequest {
        args: args.as_object().unwrap().clone(),
        target: target.into(),
        ..ApiRequest::default()
    };
    post(r.f.addr, path, Some(&r.f.token), &req).await
}

fn audit(r: &Run) -> String {
    std::fs::read_to_string(&r.f.audit_path).unwrap()
}

fn text_with_secrets() -> String {
    format!("password: {SECRET}\ntoken {GH}\nsee {OWN}\nplain line")
}

const OWN_RULE: &str =
    r#"redact: { rules: [{ name: ticket ref, pattern: "REF-\\d{4}" }], allow: ["dummy-.*"] }"#;

#[tokio::test]
async fn a_reply_without_a_target_is_masked_counted_and_audited_without_values() {
    let r = start("", OWN_RULE).await;
    let (code, resp) = call(&r, "/x/echo/ping", json!({"text": text_with_secrets()}), "").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let text = resp.raw.as_ref().unwrap()["text"].as_str().unwrap();
    for s in [SECRET, GH, OWN] {
        assert!(!text.contains(s), "{s} in {text}");
    }
    assert!(text.contains("plain line"), "{text}");
    assert_eq!(text.matches(PLACEHOLDER).count(), 3, "{text}");
    let m = resp.message.unwrap();
    assert!(
        m.starts_with("3 value(s)") && m.contains(PLACEHOLDER),
        "{m}"
    );
    // the rule names are config: never in what the agent reads
    assert!(!m.contains("ticket ref"), "{m}");

    let a = audit(&r);
    assert!(a.contains("secrets_masked"), "{a}");
    assert!(a.contains(r#""count":"3""#), "{a}");
    assert!(
        a.contains("github-token 1, key-value 1, ticket ref 1"),
        "{a}"
    );
    // the audit has the call's arguments nowhere and the values nowhere
    for s in [SECRET, GH, OWN] {
        assert!(!a.contains(s), "{s} in the audit: {a}");
    }

    // an allowed value and a reply with nothing to mask: as it was, no notice, no audit line
    let (_, resp) = call(
        &r,
        "/x/echo/ping",
        json!({"text": "password: dummy-pass"}),
        "",
    )
    .await;
    assert_eq!(resp.raw.unwrap()["text"], "password: dummy-pass");
    assert!(resp.message.is_none(), "{:?}", resp.message);
    assert_eq!(audit(&r).matches("secrets_masked").count(), 1);
}

#[tokio::test]
async fn a_target_s_items_and_message_are_masked() {
    let r = start("redact: secrets", "").await;
    let (code, resp) = call(
        &r,
        "/x/echo/item/add",
        json!({"path": "ops/a", "text": text_with_secrets()}),
        "ops",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let raw = resp.raw.unwrap();
    let item = raw["items"][0]["text"].as_str().unwrap();
    assert!(!item.contains(SECRET) && !item.contains(GH), "{item}");
    // no own rule here: relay.redact has none
    assert!(item.contains(OWN), "{item}");
    let m = resp.message.unwrap();
    // the notice first, the sidecar's own message after it (a cursor stays last)
    assert_eq!(
        m.lines().collect::<Vec<_>>()[1],
        "added ops/a on ops",
        "{m}"
    );
    assert!(m.starts_with("2 value(s)"), "{m}");
    let a = audit(&r);
    assert!(
        a.contains("secrets_masked") && a.contains(r#""target":"ops""#),
        "{a}"
    );
}

#[tokio::test]
async fn off_by_default_and_off_when_the_sidecar_says_so() {
    for (relay, sidecar) in [("", ""), ("redact: secrets", "redact: off")] {
        let r = start(relay, sidecar).await;
        let (_, resp) = call(&r, "/x/echo/ping", json!({"text": text_with_secrets()}), "").await;
        assert_eq!(
            resp.raw.unwrap()["text"],
            text_with_secrets(),
            "{relay} / {sidecar}"
        );
        assert!(resp.message.is_none());
        assert!(!audit(&r).contains("secrets_masked"));
    }
}

#[tokio::test]
async fn a_write_carrying_the_placeholder_back_is_refused_whatever_the_mode() {
    for redact in [OWN_RULE, ""] {
        let r = start("", redact).await;
        let body = format!("<p>password: {PLACEHOLDER}</p>");
        let (code, resp) = call(
            &r,
            "/x/echo/item/add",
            json!({"path": "ops/a", "text": body}),
            "ops",
        )
        .await;
        assert_eq!(code, 400, "{resp:?}");
        let e = resp.error.unwrap();
        assert!(
            e.contains("--text") && e.contains("nothing was done"),
            "{e}"
        );
        assert!(audit(&r).contains("masked_value_refused"));
        // in a list argument too
        let (code, _) = call(
            &r,
            "/x/echo/item/list",
            json!({"path": ["ops/a", PLACEHOLDER]}),
            "ops",
        )
        .await;
        assert_eq!(code, 400);
        // a text that only looks alike is taken
        let (code, resp) = call(
            &r,
            "/x/echo/item/add",
            json!({"path": "ops/a", "text": "[masked secret] see it"}),
            "ops",
        )
        .await;
        assert_eq!(code, 200, "{resp:?}");
    }
}

#[test]
fn the_configuration_is_checked_when_it_is_loaded() {
    let sock = Path::new("/tmp/echo.sock");
    let refused = |relay: &str, sidecar: &str, want: &str| {
        let e =
            match sekimore_relay::config::parse(Path::new("t.yml"), &config(sock, relay, sidecar))
                .and_then(|l| l.resolve())
            {
                Ok(_) => panic!("{relay} / {sidecar} loaded"),
                Err(e) => e.to_string(),
            };
        assert!(e.contains(want), "{relay} / {sidecar}: {e}");
    };
    refused(
        "",
        r#"redact: { rules: [{ name: a, pattern: "(?<=x)y" }] }"#,
        "relay.sidecars.echo.redact: rules[0].pattern",
    );
    refused(r#"redact: { allow: ["(x"] }"#, "", "relay.redact: allow[0]");
    refused("", "redact: sometimes", "secrets or off");
    refused("", "redact: { mode: secrets, rule: [] }", "unknown field");
    refused(
        r#"redact: { rules: [{ name: a, pattern: "x" }] }"#,
        r#"redact: { rules: [{ name: a, pattern: "y" }] }"#,
        "relay.redact and",
    );
}

#[test]
fn a_sidecar_of_one_s_own_or_a_forge_relay_takes_no_redact() {
    let yaml = |name: &str, extra: &str| {
        format!(
            r#"
domain_handlers:
  github.com: {{ handler: github }}
relay:
  sidecars:
    {name}:
      socket: /tmp/x.sock
      resources: [{res}]
      redact: secrets
      {extra}
  project:
    name: p
    repos:
      - {{ name: LibOrg/awesome-lib, mode: read-write }}
"#,
            res = if name == "github" { "pr" } else { "notes" }
        )
    };
    for name in ["notes", "github"] {
        let e = sekimore_relay::config::parse(Path::new("t.yml"), &yaml(name, ""))
            .and_then(|l| l.resolve())
            .err()
            .unwrap_or_else(|| panic!("{name} loaded"))
            .to_string();
        assert!(e.contains("redact"), "{name}: {e}");
    }
}

/// `sgw-agent echo …` against the gateway, with the env and relays files agent setup writes.
async fn agent(r: &Run, args: &[&str]) -> (String, String, Option<i32>) {
    let dir = tempfile::tempdir().unwrap();
    let env_file = dir.path().join("env");
    std::fs::write(
        &env_file,
        format!(
            "SEKIMORE_ENDPOINT=http://{}\nSEKIMORE_TOKEN={}\nSEKIMORE_TOKEN_EXPIRES=2999-01-01T00:00:00Z\nSEKIMORE_REPO=LibOrg/awesome-lib\n",
            r.f.addr, r.f.token
        ),
    )
    .unwrap();
    let relays = dir.path().join("relays.json");
    std::fs::write(
        &relays,
        json!({"relays": [{
            "name": "echo", "kind": "command", "available": true,
            "commands": [
                {"name": "ping", "about": "Echo", "permission": "echo:ping", "granted": true,
                 "args": [{"name": "text", "kind": "string", "required": true}]},
                {"name": "item add", "about": "Add", "permission": "write", "target": true,
                 "locate": true, "granted": true, "targets": ["ops"],
                 "args": [{"name": "path", "kind": "string", "required": true},
                          {"name": "text", "kind": "string", "required": true}]}
            ]
        }]})
        .to_string(),
    )
    .unwrap();
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_sgw-agent"))
        .env_remove("SEKIMORE_TOKEN")
        .env_remove("SEKIMORE_TOKEN_EXPIRES")
        .env_remove("SEKIMORE_ENDPOINT")
        .env_remove("SEKIMORE_ENV_OVERRIDE")
        .env_remove("SEKIMORE_REPO")
        .env("SEKIMORE_RELAYS_FILE", &relays)
        .env("SEKIMORE_AGENT_ENV_FILE", &env_file)
        .env("SEKIMORE_LANG", "en")
        .args(args)
        .output()
        .await
        .unwrap();
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn what_sgw_agent_prints_is_masked_as_text_and_as_json() {
    let r = start("", OWN_RULE).await;
    let text = text_with_secrets();
    // (--json is a target command's: ping has none)
    let cases: [&[&str]; 3] = [
        &["echo", "ping", "--text", &text],
        &[
            "echo", "item", "add", "--target", "ops", "--path", "ops/a", "--text", &text,
        ],
        &[
            "echo", "item", "add", "--target", "ops", "--path", "ops/a", "--text", &text, "--json",
        ],
    ];
    for args in cases {
        let (stdout, stderr, code) = agent(&r, args).await;
        assert_eq!(code, Some(0), "{args:?}: {stdout}{stderr}");
        let all = format!("{stdout}{stderr}");
        for s in [SECRET, GH, OWN] {
            assert!(!all.contains(s), "{args:?}: {s} printed: {all}");
        }
        assert!(stdout.contains(PLACEHOLDER), "{args:?}: {stdout}");
        assert!(all.contains("3 value(s)"), "{args:?}: {all}");
        if args.contains(&"--json") {
            // one document; the count is in its message
            let doc: Value =
                serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{args:?}: {e}\n{stdout}"));
            assert!(doc.to_string().contains("3 value(s)"), "{args:?}: {doc}");
        }
    }
    // writing the placeholder back: refused, exit 1, nothing on stdout
    let body = format!("password: {PLACEHOLDER}");
    let (stdout, stderr, code) = agent(
        &r,
        &[
            "echo", "item", "add", "--target", "ops", "--path", "ops/a", "--text", &body,
        ],
    )
    .await;
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(stderr.contains("nothing was done"), "{stderr}");
}

fn relay_cli(config: &Path, args: &[&str], stdin: &str) -> (String, String, Option<i32>) {
    use std::io::Write;
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sekimore-relay"))
        .env("SEKIMORE_LANG", "en")
        .arg("--config")
        .arg(config)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code(),
    )
}

#[test]
fn redact_test_shows_the_masked_text_and_the_counts_by_rule() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("config.yml");
    // mode off: the dry run shows what `secrets` would do, and says the mode
    std::fs::write(
        &cfg,
        config(
            &dir.path().join("echo.sock"),
            "redact: { mode: off, keys: [社員番号] }",
            OWN_RULE,
        ),
    )
    .unwrap();
    let input = format!("{}\n社員番号: 00123456\n", text_with_secrets());
    let file = dir.path().join("page.txt");
    std::fs::write(&file, &input).unwrap();

    let (stdout, stderr, code) = relay_cli(
        &cfg,
        &["redact-test", "--sidecar", "echo", file.to_str().unwrap()],
        "",
    );
    assert_eq!(code, Some(0), "{stderr}");
    for s in [SECRET, GH, OWN, "00123456"] {
        assert!(!stdout.contains(s), "{s}: {stdout}");
    }
    assert!(stdout.contains("plain line"), "{stdout}");
    assert_eq!(
        stderr.trim(),
        "redact-test: mode off; masked 4 (github-token 1, key-value 2, ticket ref 1); the text above is what the agent would read with redact on"
    );

    // stdin, project-wide only: the sidecar's own rule is not in it
    let (stdout, stderr, code) = relay_cli(&cfg, &["redact-test", "-"], &input);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains(OWN) && !stdout.contains(SECRET), "{stdout}");
    assert!(stderr.contains("masked 3"), "{stderr}");

    // nothing to mask
    let (stdout, stderr, _) = relay_cli(&cfg, &["redact-test", "-"], "hello\n");
    assert_eq!(stdout, "hello\n");
    assert!(stderr.contains("masked 0 (-)"), "{stderr}");

    // a sidecar that is not a built-in
    let (_, stderr, code) = relay_cli(&cfg, &["redact-test", "--sidecar", "nope", "-"], "");
    assert_ne!(code, Some(0));
    assert!(
        stderr.contains("no built-in nope") && stderr.contains("echo"),
        "{stderr}"
    );
}

// ---- #727: a long text masked whole, then cut into parts ------------------------------------

/// A text with a token, a key/value pair and a private key block, and headings.
fn long_text() -> String {
    format!(
        "# Intro\nsome words here\npassword: {SECRET}\n# Keys\nthe token {GH} is here\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n# End\nlast line\n"
    )
}

/// `sgw-agent echo item text … --json`, as one document.
async fn text_part(cli: &AgentCli, text: &str, more: &[&str]) -> Value {
    let mut args = vec![
        "echo", "item", "text", "--target", "ops", "--path", "ops/a", "--text", text, "--json",
    ];
    args.extend(more);
    let (code, out, err) = sgw_agent(cli, &args).await;
    assert_eq!(code, 0, "{more:?}: {err}");
    serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_secret_across_a_cut_is_masked_in_every_part_and_the_parts_join() {
    let r = start("redact: secrets", "").await;
    let cli = agent_cli(&r.f).await;
    let text = long_text();
    let whole = sekimore_relay::redact::Redactor::always(None, None)
        .unwrap()
        .mask(&text, &mut Default::default());
    for max in [7usize, 16, 25, 60] {
        let mut joined = String::new();
        let mut offset = 0usize;
        loop {
            let doc = text_part(
                &cli,
                &text,
                &["--offset", &offset.to_string(), "--max", &max.to_string()],
            )
            .await;
            let all = doc.to_string();
            for s in [SECRET, "Hunter", "22x", &GH[..10], "MIIEvQ", "BADANB"] {
                assert!(!all.contains(s), "max {max} at {offset}: {s} in {all}");
            }
            let item = &doc["items"][0];
            assert_eq!(item["size"], whole.chars().count());
            assert_eq!(item["offset"], offset);
            let part = item["text"].as_str().unwrap();
            joined.push_str(part);
            offset += part.chars().count();
            let m = doc["message"].as_str().unwrap_or_default();
            if offset < whole.chars().count() {
                assert!(
                    m.contains(&format!("the next part: --offset {offset}")),
                    "{m}"
                );
                assert_eq!(item["complete"], false);
            } else {
                break;
            }
        }
        assert_eq!(joined, whole, "max {max}");
    }
    // the masks are counted to the agent and audited, by what each part shows
    let a = audit(&r);
    assert!(a.contains("secrets_masked") && !a.contains(SECRET), "{a}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_outline_points_at_headings_of_the_masked_text() {
    let r = start("redact: secrets", "").await;
    let cli = agent_cli(&r.f).await;
    let text = long_text();
    let doc = text_part(&cli, &text, &["--outline"]).await;
    let outline = doc["items"][0]["outline"].as_array().unwrap().clone();
    assert_eq!(
        outline
            .iter()
            .map(|o| o["heading"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["# Intro", "# Keys", "# End"]
    );
    assert!(doc["message"].as_str().unwrap().contains("3 headings"));
    // a part from each offset starts with its heading
    for o in &outline {
        let at = o["offset"].as_u64().unwrap().to_string();
        let part = text_part(&cli, &text, &["--offset", &at, "--max", "5"]).await;
        let t = part["items"][0]["text"].as_str().unwrap();
        assert!(o["heading"].as_str().unwrap().starts_with(t), "{at}: {t:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn with_masking_off_a_part_is_what_it_was() {
    let r = start("", "").await;
    let cli = agent_cli(&r.f).await;
    let text = long_text();
    let size = text.chars().count();
    let (a, b) = (10usize, 40usize);
    let doc = text_part(
        &cli,
        &text,
        &["--offset", &a.to_string(), "--max", &(b - a).to_string()],
    )
    .await;
    let part: String = text.chars().skip(a).take(b - a).collect();
    assert_eq!(
        doc,
        json!({"target": "ops", "items": [{"path": "ops/a", "text": part, "size": size, "offset": a, "complete": false, "part": true}],
               "message": format!("item ops/a is {size} characters; this is {a} to {b}; the next part: --offset {b} (--outline for its headings)")})
    );
    // without --json: the item, then the message, as before
    let (code, out, _) = sgw_agent(
        &cli,
        &[
            "echo", "item", "text", "--target", "ops", "--path", "ops/a", "--text", &text,
            "--offset", "10", "--max", "30",
        ],
    )
    .await;
    assert_eq!(code, 0);
    assert!(out.ends_with(&format!("item ops/a is {size} characters; this is 10 to 40; the next part: --offset 40 (--outline for its headings)\n")), "{out}");
    assert!(
        out.contains(&serde_json::to_string(&part).unwrap()[1..10]),
        "{out}"
    );
    // the whole text: no part, no message; an offset past the end is refused with the size
    let doc = text_part(&cli, &text, &[]).await;
    assert_eq!(doc["items"][0]["text"], text);
    assert_eq!(doc["items"][0]["complete"], true);
    assert!(doc["items"][0].get("part").is_none());
    assert!(doc.get("message").is_none());
    let (code, _, err) = sgw_agent(
        &cli,
        &[
            "echo", "item", "text", "--target", "ops", "--path", "ops/a", "--text", "abc",
            "--offset", "4",
        ],
    )
    .await;
    assert_ne!(code, 0);
    assert!(
        err.contains("--offset: 0 to 3, the item's size in characters"),
        "{err}"
    );
}

/// #727: a text file is masked whether it comes as text or (escaping it would be larger) as
/// base64, in what is printed and in what is written; a binary file is left as it is.
#[tokio::test]
async fn a_text_file_is_masked_as_text_or_as_base64_and_a_binary_one_is_not() {
    use base64::Engine;
    use sekimore_relay::cli::agent::sidecars::{deliver_file, FileOut};
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    // a small cap, so a text file of a few hundred bytes takes the base64 path
    let r = start("", "redact: secrets\n      attachment_max: 230").await;
    let plain = format!("password: {SECRET}\n");
    // many control characters: escaped for JSON it is larger than its base64
    let noisy = format!("password: {SECRET}\n{}", "\u{1}".repeat(200));
    for (body, as_b64) in [(plain.clone(), false), (noisy.clone(), true)] {
        let (code, resp) = call(
            &r,
            "/x/echo/item/file",
            json!({"path": "ops/a", "name": "notes.txt", "base64": b64(body.as_bytes()), "type": "text/plain"}),
            "ops",
        )
        .await;
        assert_eq!(code, 200, "{:?}", resp.error);
        let item = &resp.raw.as_ref().unwrap()["items"][0];
        assert_eq!(item.get("content_base64").is_some(), as_b64, "{item}");
        let dir = tempfile::tempdir().unwrap();
        let f = FileOut {
            out: Some("n.txt".into()),
            force: false,
            base: Some(dir.path().to_path_buf()),
        };
        deliver_file(&resp, &f, false).unwrap();
        let written = std::fs::read_to_string(dir.path().join("n.txt")).unwrap();
        assert!(!written.contains(SECRET), "{written:?}");
        assert!(
            written.starts_with(&format!("password: {PLACEHOLDER}")),
            "{written:?}"
        );
    }
    // not text: as it was, byte for byte
    let bin = format!("\u{89}PNG password: {SECRET}");
    let (_, resp) = call(
        &r,
        "/x/echo/item/file",
        json!({"path": "ops/a", "name": "a.png", "base64": b64(bin.as_bytes()), "type": "image/png"}),
        "ops",
    )
    .await;
    assert_eq!(
        resp.raw.unwrap()["items"][0]["content_base64"],
        b64(bin.as_bytes())
    );
}

/// #727: what a part shows is what is counted: a part with no mask in it has no notice and
/// writes no audit line; the part with one has both, counted once.
#[tokio::test(flavor = "multi_thread")]
async fn a_part_counts_only_the_masks_it_shows() {
    let r = start("redact: secrets", "").await;
    let cli = agent_cli(&r.f).await;
    let text = format!("{}\npassword: {SECRET}\n", "plain words ".repeat(10));
    let first = text_part(&cli, &text, &["--offset", "0", "--max", "40"]).await;
    assert!(!first.to_string().contains("value(s)"), "{first}");
    assert_eq!(audit(&r).matches("secrets_masked").count(), 0);
    let last = text_part(&cli, &text, &["--offset", "100", "--max", "200"]).await;
    assert!(
        last["message"].as_str().unwrap().starts_with("1 value(s)"),
        "{last}"
    );
    let a = audit(&r);
    assert_eq!(a.matches("secrets_masked").count(), 1, "{a}");
    assert!(a.contains("key-value 1"), "{a}");
}
