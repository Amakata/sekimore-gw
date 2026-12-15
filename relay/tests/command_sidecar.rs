//! #366: a command sidecar end to end — the gateway's API, a fake sidecar on a Unix socket, and
//! what crosses between them.

mod common;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use common::*;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Response};
use hyper_util::rt::TokioIo;
use sekimore_relay::api::types::ApiRequest;
use sekimore_relay::config::BootstrapMode;
use sekimore_relay::forge::command::CommandSidecar;
use sekimore_relay::vars::{State, Vars};
use serde_json::{json, Value};

const KEY: &str = "notes/api_key";
const SECRET: &str = "k-not-for-the-audit";

/// What the fake sidecar was sent: the path and the JSON body of each request.
type Seen = Arc<Mutex<Vec<(String, Value)>>>;

fn describe() -> Value {
    json!({
        "name": "notes",
        "version": "1.0.0",
        "protocol": 1,
        "resources": ["notes"],
        "about": "Short notes for this project",
        "guide": "## Notes\n\nsgw-agent notes note add --text …   [notes:write]\n",
        "commands": [
            {
                "name": "note add",
                "about": "Add a note",
                "permission": "notes:write",
                "args": [
                    {"name": "text", "kind": "string", "required": true},
                    {"name": "tag", "kind": "list"}
                ]
            },
            {"name": "note list", "about": "List the notes", "permission": "notes:read"}
        ]
    })
}

/// A sidecar that answers `describe` with what it is given and every command with `reply`, or by
/// default with what it got. For `describe` it keeps the protocol headers the gateway sent.
fn fake_sidecar(sock: &Path, describe: Value, reply: Option<Value>) -> Seen {
    let seen: Seen = Arc::default();
    let listener = tokio::net::UnixListener::bind(sock).unwrap();
    let s = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (s, d, r) = (s.clone(), describe.clone(), reply.clone());
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let (s, d, r) = (s.clone(), d.clone(), r.clone());
                    async move {
                        let path = req.uri().path().to_string();
                        let get = req.method() == Method::GET;
                        let header = |n: &str| {
                            req.headers()
                                .get(n)
                                .and_then(|v| v.to_str().ok())
                                .map(String::from)
                        };
                        let headers = json!({
                            "sekimore-protocol": header("sekimore-protocol"),
                            "sekimore-features": header("sekimore-features"),
                        });
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let v: Value = serde_json::from_slice(&body).unwrap_or(headers);
                        s.lock().unwrap().push((path.clone(), v.clone()));
                        let out = if get && path == "/describe" {
                            d
                        } else if let Some(r) = r {
                            r
                        } else {
                            json!({
                                "message": format!("added {}", v["args"]["text"].as_str().unwrap_or("")),
                                "calls": [{"method": "POST", "path": "/v1/notes", "status": 201}]
                            })
                        };
                        Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(
                            out.to_string(),
                        ))))
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    seen
}

struct Run {
    f: ApiFixture,
    seen: Seen,
}

async fn run(grants: &[&str], describe: Value, credential: State) -> Run {
    run_replying(grants, describe, credential, None).await
}

async fn run_replying(
    grants: &[&str],
    describe: Value,
    credential: State,
    reply: Option<Value>,
) -> Run {
    run_with(grants, describe, credential, reply, false).await
}

/// `run_replying`, the sidecar `optional` (#894) or not.
async fn run_with(
    grants: &[&str],
    describe: Value,
    credential: State,
    reply: Option<Value>,
    optional: bool,
) -> Run {
    let tmp = tempfile::tempdir().unwrap();
    let sock: PathBuf = tmp.path().join("notes.sock");
    let seen = fake_sidecar(&sock, describe, reply);
    let f = start_with(sock, grants, credential, optional).await;
    // the socket's directory lives as long as the fixture
    std::mem::forget(tmp);
    Run { f, seen }
}

/// The gateway's API with the `notes` sidecar at `sock`.
async fn start(sock: PathBuf, grants: &[&str], credential: State) -> ApiFixture {
    start_with(sock, grants, credential, false).await
}

/// `start`, the sidecar `optional` (#894) or not.
async fn start_with(
    sock: PathBuf,
    grants: &[&str],
    credential: State,
    optional: bool,
) -> ApiFixture {
    let vars = Vars::new();
    vars.replace_all(HashMap::from([(KEY.to_string(), credential)]));
    let mut project = project_case_a(&["pr:create"]);
    let grants: Vec<String> = grants.iter().map(|g| g.to_string()).collect();
    project.set_extensions(
        &grants,
        &[],
        [("notes".to_string(), "notes".to_string())].into(),
    );
    start_api_with_commands(
        project,
        BootstrapMode::Auto,
        true,
        vec![],
        None,
        Forge::BuiltIn,
        move |audit| {
            BTreeMap::from([(
                "notes".to_string(),
                Arc::new(
                    CommandSidecar::new(
                        "notes",
                        &sock,
                        vec!["notes".into()],
                        BTreeMap::from([("api_key".to_string(), KEY.to_string())]),
                        vars,
                        audit,
                    )
                    .optional(optional),
                ),
            )])
        },
    )
    .await
}

fn add(text: Value) -> ApiRequest {
    ApiRequest {
        args: json!({"text": text, "tag": ["a", "b"]})
            .as_object()
            .unwrap()
            .clone(),
        ..ApiRequest::default()
    }
}

fn commands_sent(seen: &Seen) -> Vec<Value> {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|(p, _)| p == "/command")
        .map(|(_, v)| v.clone())
        .collect()
}

#[tokio::test]
async fn an_allowed_command_reaches_the_sidecar_checked_and_with_its_credential() {
    let r = run(&["notes:write"], describe(), State::Set(SECRET.into())).await;
    let (code, resp) = post(
        r.f.addr,
        "/x/notes/note/add",
        Some(&r.f.token),
        &add(json!("hi")),
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(resp.message.as_deref(), Some("added hi"));
    let sent = commands_sent(&r.seen);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["command"], "note add");
    assert_eq!(sent[0]["permission"], "notes:write");
    assert_eq!(sent[0]["args"], json!({"text": "hi", "tag": ["a", "b"]}));
    assert_eq!(sent[0]["credentials"], json!({"api_key": SECRET}));
    // the sidecar's upstream call and the agent's call are both on the record; the credential is not
    let audit = std::fs::read_to_string(&r.f.audit_path).unwrap();
    assert!(audit.contains("\"/v1/notes\""), "{audit}");
    assert!(audit.contains("/x/notes/note/add"), "{audit}");
    assert!(!audit.contains(SECRET), "{audit}");
}

#[tokio::test]
async fn a_command_the_project_does_not_grant_is_refused_before_the_sidecar_hears_of_it() {
    let r = run(&["notes:read"], describe(), State::Set(SECRET.into())).await;
    let (code, resp) = post(
        r.f.addr,
        "/x/notes/note/add",
        Some(&r.f.token),
        &add(json!("hi")),
    )
    .await;
    assert_eq!(code, 403);
    assert!(resp.error.unwrap().contains("notes:write"));
    assert!(commands_sent(&r.seen).is_empty());
}

#[tokio::test]
async fn arguments_are_checked_by_the_gateway() {
    let r = run(&["notes:write"], describe(), State::Set(SECRET.into())).await;
    let (code, resp) = post(
        r.f.addr,
        "/x/notes/note/add",
        Some(&r.f.token),
        &add(json!(3)),
    )
    .await;
    assert_eq!(code, 400);
    assert!(resp.error.unwrap().contains("--text must be a string"));
    let (code, _) = post(
        r.f.addr,
        "/x/notes/note/add",
        Some(&r.f.token),
        &ApiRequest::default(),
    )
    .await;
    assert_eq!(code, 400);
    assert!(commands_sent(&r.seen).is_empty());
}

#[tokio::test]
async fn a_locked_store_stops_a_command_that_needs_a_credential() {
    let r = run(&["notes:write"], describe(), State::Locked).await;
    let (code, resp) = post(
        r.f.addr,
        "/x/notes/note/add",
        Some(&r.f.token),
        &add(json!("hi")),
    )
    .await;
    assert_eq!(code, 503);
    assert!(resp.error.unwrap().contains("sgw unlock"));
    assert!(commands_sent(&r.seen).is_empty());
}

/// #894: an optional sidecar without its credential is not set up for this person: the agent's
/// call is refused as that, naming what sets it up, and the sidecar hears nothing of it.
#[tokio::test]
async fn an_optional_sidecar_without_its_credential_is_refused_as_not_set_up() {
    let r = run_with(&["notes:write"], describe(), State::Missing, None, true).await;
    let cli = agent_cli(&r.f).await;
    let (code, stdout, stderr) = sgw_agent(&cli, &["notes", "note", "add", "--text", "hi"]).await;
    assert_ne!(code, 0, "{stdout}");
    assert!(
        stderr.contains("the notes sidecar is not set up: it is optional, and {notes/api_key} is not set for this person; the operator sets it on the host running docker: sgw var set notes/api_key"),
        "{stderr}"
    );
    assert!(commands_sent(&r.seen).is_empty());
    let (code, resp) = post(
        r.f.addr,
        "/x/notes/note/add",
        Some(&r.f.token),
        &add(json!("hi")),
    )
    .await;
    assert_eq!(code, 503);
    assert!(resp.error.unwrap().contains("is not set up"));
    assert!(commands_sent(&r.seen).is_empty());
    // on the record as a refused call
    let audit = std::fs::read_to_string(&r.f.audit_path).unwrap();
    assert!(
        audit
            .lines()
            .any(|l| l.contains("api_error") && l.contains("/x/notes/note/add")),
        "{audit}"
    );
}

/// #894: `optional: true` in config.yml reaches the sidecar the gateway builds from it
/// (`CommandSidecar::configured`, as `serve` does).
#[tokio::test]
async fn optional_in_config_yml_makes_the_configured_sidecar_refuse_as_not_set_up() {
    let tmp = tempfile::tempdir().unwrap();
    let sock: PathBuf = tmp.path().join("notes.sock");
    let seen = fake_sidecar(&sock, describe(), None);
    let text = format!(
        "domain_handlers:\n  github.com: {{ handler: github }}\nrelay:\n  sidecars:\n    notes:\n      socket: {}\n      resources: [notes]\n      optional: true\n      credentials: {{ api_key: \"{{{KEY}}}\" }}\n  project:\n    name: case-a\n    repos:\n      - {{ name: LibOrg/awesome-lib, mode: read-write }}\n    permissions: [pr:create, notes:write]\n",
        sock.display()
    );
    let r = sekimore_relay::config::parse(Path::new("t.yml"), &text)
        .unwrap()
        .resolve()
        .unwrap();
    let vars = Vars::new();
    vars.replace_all(HashMap::from([(KEY.to_string(), State::Missing)]));
    let s = r.relay.sidecars["notes"].clone();
    let project = r.project.clone();
    let f = start_api_with_commands(
        r.project.clone(),
        BootstrapMode::Auto,
        true,
        vec![],
        None,
        Forge::BuiltIn,
        move |audit| {
            BTreeMap::from([(
                "notes".to_string(),
                Arc::new(CommandSidecar::configured(
                    "notes", &s, &project, vars, audit,
                )),
            )])
        },
    )
    .await;
    let (code, resp) = post(
        f.addr,
        "/x/notes/note/add",
        Some(&f.token),
        &add(json!("hi")),
    )
    .await;
    assert_eq!(code, 503);
    assert!(resp
        .error
        .unwrap()
        .starts_with("the notes sidecar is not set up: it is optional"),);
    assert!(commands_sent(&seen).is_empty());
}

/// #894: with its credential set, an optional sidecar works as any other.
#[tokio::test]
async fn an_optional_sidecar_with_its_credential_is_used() {
    let r = run_with(
        &["notes:write"],
        describe(),
        State::Set(SECRET.into()),
        None,
        true,
    )
    .await;
    let (code, resp) = post(
        r.f.addr,
        "/x/notes/note/add",
        Some(&r.f.token),
        &add(json!("hi")),
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(
        commands_sent(&r.seen)[0]["credentials"],
        json!({"api_key": SECRET})
    );
}

/// #894: a sidecar that is not optional, without its credential, is refused where the call needs
/// it, with the command that sets it (as before 0.3.4).
#[tokio::test]
async fn a_needed_credential_with_no_value_stops_the_command() {
    let r = run(&["notes:write"], describe(), State::Missing).await;
    let cli = agent_cli(&r.f).await;
    let (code, _, stderr) = sgw_agent(&cli, &["notes", "note", "add", "--text", "hi"]).await;
    assert_ne!(code, 0);
    assert!(
        stderr.contains("the notes sidecar's credential api_key: {notes/api_key} has no value in the secret store; the operator sets it on the host running docker: sgw var set notes/api_key"),
        "{stderr}"
    );
    assert!(commands_sent(&r.seen).is_empty());
}

#[tokio::test]
async fn a_sidecar_that_claims_more_than_it_was_given_is_not_connected() {
    let mut d = describe();
    d["resources"] = json!(["notes", "pr"]);
    let r = run(&["notes:write"], d, State::Set(SECRET.into())).await;
    let (code, resp) = post(
        r.f.addr,
        "/x/notes/note/add",
        Some(&r.f.token),
        &add(json!("hi")),
    )
    .await;
    assert_eq!(code, 503);
    assert!(resp.error.unwrap().contains("does not list"));
    assert!(commands_sent(&r.seen).is_empty());
}

/// #594: the gateway says which protocol versions it speaks, and a sidecar of another version is
/// not connected, with both versions and what to update named.
#[tokio::test]
async fn a_sidecar_of_another_protocol_is_not_connected_and_says_what_to_update() {
    for (protocol, says) in [
        (json!(0), "update the notes sidecar"),
        (json!(2), "update the gateway"),
    ] {
        let mut d = describe();
        d["protocol"] = protocol.clone();
        let r = run(&["notes:write"], d, State::Set(SECRET.into())).await;
        let (code, resp) = post(
            r.f.addr,
            "/x/notes/note/add",
            Some(&r.f.token),
            &add(json!("hi")),
        )
        .await;
        assert_eq!(code, 503, "{protocol}");
        let msg = resp.error.unwrap();
        assert!(msg.contains(says), "{msg}");
        assert!(msg.contains("speaks protocol 1"), "the gateway's: {msg}");
        assert!(msg.contains("notes 1.0.0"), "the sidecar's: {msg}");
        assert!(
            msg.contains(&format!("speaks protocol {protocol},")),
            "{msg}"
        );
        assert!(commands_sent(&r.seen).is_empty());
        let (path, headers) = r.seen.lock().unwrap()[0].clone();
        assert_eq!(path, "/describe");
        assert_eq!(headers["sekimore-protocol"], "1");
    }
}

/// #594: a sidecar of 0.3.0 or 0.3.1 sends no `protocol`. It is used as it was by a 0.3.1
/// gateway, without optional features: what it sends as features is not read.
#[tokio::test]
async fn a_sidecar_without_a_protocol_version_is_used_as_before() {
    for protocol in [None, Some(Value::Null)] {
        let mut d = describe();
        match protocol {
            None => {
                d.as_object_mut().unwrap().remove("protocol");
            }
            Some(p) => d["protocol"] = p,
        }
        d["features"] = json!(["Not A Word"]);
        let r = run(&["notes:write"], d, State::Set(SECRET.into())).await;
        let (code, resp) = post(
            r.f.addr,
            "/x/notes/note/add",
            Some(&r.f.token),
            &add(json!("hi")),
        )
        .await;
        assert_eq!(code, 200, "{:?}", resp.error);
        assert_eq!(resp.message.as_deref(), Some("added hi"));
        assert_eq!(commands_sent(&r.seen).len(), 1);
    }
}

/// #594: a sidecar newer than the gateway that also speaks its protocol is connected. What it
/// adds that the gateway does not know — features, fields — is ignored.
#[tokio::test]
async fn a_newer_sidecar_speaking_the_gateways_protocol_is_connected() {
    let mut d = describe();
    d["features"] = json!(["streaming", "batch-v2"]);
    d["schema"] = json!({"from": "a later release"});
    d["commands"][0]["examples"] = json!(["note add --text hi"]);
    let reply = json!({"message": "added", "data": {}, "calls": [], "trace": "abc"});
    let r = run_replying(&["notes:write"], d, State::Set(SECRET.into()), Some(reply)).await;
    let (code, resp) = post(
        r.f.addr,
        "/x/notes/note/add",
        Some(&r.f.token),
        &add(json!("hi")),
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(resp.message.as_deref(), Some("added"));

    // a feature that is not a word is refused, like the describe's other names
    let mut d = describe();
    d["features"] = json!(["Bad Feature"]);
    let r = run(&["notes:write"], d, State::Set(SECRET.into())).await;
    let (code, resp) = post(
        r.f.addr,
        "/x/notes/note/add",
        Some(&r.f.token),
        &add(json!("hi")),
    )
    .await;
    assert_eq!(code, 503);
    assert!(resp.error.unwrap().contains("Bad Feature"));
}

/// #594: "unsupported" is an answer of its own. The agent is told the command was not done and
/// what fixes it; the sidecar's calls are audited all the same.
#[tokio::test]
async fn an_unsupported_answer_is_a_refusal_that_names_the_fix() {
    let reply = json!({"unsupported": "--tag on this server\n\u{1b}[2J", "calls": [
        {"method": "GET", "path": "/v1/version", "status": 200}
    ]});
    let r = run_replying(
        &["notes:write"],
        describe(),
        State::Set(SECRET.into()),
        Some(reply),
    )
    .await;
    let (code, resp) = post(
        r.f.addr,
        "/x/notes/note/add",
        Some(&r.f.token),
        &add(json!("hi")),
    )
    .await;
    assert_eq!(code, 501);
    let msg = resp.error.unwrap();
    assert!(
        msg.contains("does not support --tag on this server"),
        "{msg}"
    );
    assert!(msg.contains("note add is not done"), "{msg}");
    // the sidecar's text reaches the agent's terminal escaped
    assert!(!msg.contains(['\n', '\u{1b}']), "{msg}");
    assert!(msg.contains("sgw recreate"), "{msg}");
    let audit = std::fs::read_to_string(&r.f.audit_path).unwrap();
    assert!(audit.contains("/v1/version"), "{audit}");
}

#[tokio::test]
async fn an_unknown_sidecar_or_command_is_named_with_what_there_is() {
    let r = run(&["notes:write"], describe(), State::Set(SECRET.into())).await;
    let (code, resp) = post(
        r.f.addr,
        "/x/s3/ls",
        Some(&r.f.token),
        &ApiRequest::default(),
    )
    .await;
    assert_eq!(code, 404);
    assert!(resp.error.unwrap().contains("notes"));
    let (code, resp) = post(
        r.f.addr,
        "/x/notes/note/drop",
        Some(&r.f.token),
        &ApiRequest::default(),
    )
    .await;
    assert_eq!(code, 404);
    assert!(resp.error.unwrap().contains("note add"));
}

#[tokio::test]
async fn whoami_lists_a_sidecar_s_permissions_apart_from_the_repositories() {
    let r = run(
        &["notes:read", "notes:write"],
        describe(),
        State::Set(SECRET.into()),
    )
    .await;
    let (code, resp) = post(
        r.f.addr,
        "/whoami",
        Some(&r.f.token),
        &ApiRequest::default(),
    )
    .await;
    assert_eq!(code, 200);
    let msg = resp.message.unwrap();
    assert!(
        msg.contains("sidecar permissions (sgw-agent <sidecar> …): notes:read notes:write"),
        "{msg}"
    );
    // a repository line says only how it differs from the project; it has no say over these
    assert!(!msg.contains("-notes:"), "{msg}");
}

#[tokio::test]
async fn relays_lists_each_sidecar_with_what_the_project_may_run() {
    use sekimore_relay::forge::command::RelayList;
    let r = run(&["notes:read"], describe(), State::Set(SECRET.into())).await;
    let (code, resp) = post(
        r.f.addr,
        "/relays",
        Some(&r.f.token),
        &ApiRequest::default(),
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let list: RelayList = serde_json::from_value(resp.raw.unwrap()).unwrap();
    let names: Vec<&str> = list.relays.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["github", "notes"]);
    let notes = &list.relays[1];
    assert!(notes.available && notes.guide.contains("## Notes"));
    // #480: the sidecar's line in `sgw-agent --help`
    assert_eq!(notes.about, "Short notes for this project");
    let granted: Vec<(&str, bool)> = notes
        .commands
        .iter()
        .map(|c| (c.spec.name.as_str(), c.granted))
        .collect();
    assert_eq!(granted, [("note add", false), ("note list", true)]);
    // nothing is sent to run a command just to list them
    assert!(commands_sent(&r.seen).is_empty());
}

#[tokio::test]
async fn relays_says_why_a_sidecar_is_not_there() {
    use sekimore_relay::forge::command::RelayList;
    let mut d = describe();
    d["name"] = json!("other");
    let r = run(&["notes:read"], d, State::Set(SECRET.into())).await;
    let (_, resp) = post(
        r.f.addr,
        "/relays",
        Some(&r.f.token),
        &ApiRequest::default(),
    )
    .await;
    let list: RelayList = serde_json::from_value(resp.raw.unwrap()).unwrap();
    let notes = &list.relays[1];
    assert!(!notes.available);
    assert!(notes.reason.as_deref().unwrap().contains("names itself"));
    assert!(notes.commands.is_empty());
}

/// The template sidecar (examples/sidecar-template), a stopped child when dropped.
struct Template(std::process::Child);

impl Drop for Template {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The template's directory.
fn template_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples/sidecar-template")
}

/// Builds the Go template into `dir` with `go build` (`GO` names a toolchain other than `go` on
/// PATH). `None` where there is no Go: skipped, or a failure when `SEKIMORE_E2E_REQUIRED` is set,
/// as CI and `mise run ci` set it.
fn build_template(dir: &Path) -> Option<PathBuf> {
    let go = std::env::var("GO").unwrap_or_else(|_| "go".into());
    let has_go = std::process::Command::new(&go)
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !has_go {
        if std::env::var("SEKIMORE_E2E_REQUIRED").is_ok() {
            panic!("no {go} to build the template with: install Go, or name it with GO");
        }
        eprintln!("skipped: no {go} to build the template with");
        return None;
    }
    let bin = dir.join("notes");
    let out = std::process::Command::new(&go)
        .args(["build", "-o"])
        .arg(&bin)
        .arg(".")
        .current_dir(template_dir())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "go build: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Some(bin)
}

/// #331, #499: the template a third party copies is built and run as it is, through the gateway,
/// which reads its describe with the real checks.
#[tokio::test]
async fn the_template_sidecar_works_through_the_gateway() {
    let tmp = tempfile::tempdir().unwrap();
    let Some(bin) = build_template(tmp.path()) else {
        return;
    };
    let sock = tmp.path().join("notes.sock");
    let mut child = Template(
        std::process::Command::new(&bin)
            .arg("--socket")
            .arg(&sock)
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    for _ in 0..200 {
        if sock.exists() {
            break;
        }
        assert!(child.0.try_wait().unwrap().is_none(), "the template exited");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let f = start(
        sock,
        &["notes:read", "notes:write"],
        State::Set(SECRET.into()),
    )
    .await;
    // the gateway connects it: its describe passes check_describe, the optional about included
    let (_, resp) = post(f.addr, "/relays", Some(&f.token), &ApiRequest::default()).await;
    let list: sekimore_relay::forge::command::RelayList =
        serde_json::from_value(resp.raw.unwrap()).unwrap();
    let notes = list.relays.iter().find(|r| r.name == "notes").unwrap();
    assert!(notes.available, "{:?}", notes.reason);
    assert_eq!(notes.about, "Short notes kept for this project");

    let (code, resp) = post(
        f.addr,
        "/x/notes/note/add",
        Some(&f.token),
        &ApiRequest {
            args: json!({"text": "hi", "tag": ["a"], "pin": true})
                .as_object()
                .unwrap()
                .clone(),
            ..ApiRequest::default()
        },
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(resp.message.as_deref(), Some("added note 1"));
    let (code, resp) = post(
        f.addr,
        "/x/notes/note/list",
        Some(&f.token),
        &ApiRequest::default(),
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(resp.message.as_deref(), Some("1: hi"));
    assert_eq!(resp.raw.unwrap()[0]["tags"], json!(["a"]));
    // the gateway's argument check comes before the template's own
    let (code, resp) = post(
        f.addr,
        "/x/notes/note/list",
        Some(&f.token),
        &ApiRequest {
            args: json!({"limit": "1"}).as_object().unwrap().clone(),
            ..ApiRequest::default()
        },
    )
    .await;
    assert_eq!(code, 400);
    assert!(resp.error.unwrap().contains("an integer"));
    // and a failure the template reports keeps its status
    let (code, _) = post(
        f.addr,
        "/x/notes/note/list",
        Some(&f.token),
        &ApiRequest {
            args: json!({"limit": 0}).as_object().unwrap().clone(),
            ..ApiRequest::default()
        },
    )
    .await;
    assert_eq!(code, 400);
    let audit = std::fs::read_to_string(&f.audit_path).unwrap();
    assert!(!audit.contains(SECRET), "{audit}");
    drop(child);
}

/// #499: the Go version is written in four places, and they move together: the template's
/// go.mod (the language version, `major.minor`, so a copy builds with any patch release), the
/// golang image its Dockerfile builds in, mise.toml, and the setup-go step of relay.yml. Dependabot
/// bumps the Dockerfile alone; this fails until the other three follow.
#[test]
fn the_go_version_agrees_across_the_files() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let read = |p: &str| std::fs::read_to_string(root.join(p)).unwrap();
    // the value after `prefix` on the first line that starts with it, up to `end`
    let find = |text: &str, prefix: &str, end: &[char]| -> String {
        text.lines()
            .map(str::trim)
            .find_map(|l| l.strip_prefix(prefix))
            .map(|v| v.split(end).next().unwrap().to_string())
            .unwrap_or_else(|| panic!("no line starting {prefix:?}"))
    };
    let mise = find(&read("mise.toml"), "go = \"", &['"']);
    let docker = find(
        &read("examples/sidecar-template/Dockerfile"),
        "FROM golang:",
        &['@', ' '],
    );
    // every setup-go of relay.yml: the template's own job and the test job
    let workflow = read(".github/workflows/relay.yml");
    let ci: Vec<&str> = workflow
        .lines()
        .filter_map(|l| l.trim().strip_prefix("go-version: \""))
        .map(|v| v.split('"').next().unwrap())
        .collect();
    let go_mod = find(&read("examples/sidecar-template/go.mod"), "go ", &[' ']);
    assert_eq!(docker, mise, "the Dockerfile's golang image and mise.toml");
    assert_eq!(ci.len(), 2, "relay.yml's setup-go steps: {ci:?}");
    for v in ci {
        assert_eq!(v, mise, "relay.yml's setup-go and mise.toml");
    }
    let minor: Vec<&str> = mise.split('.').take(2).collect();
    assert_eq!(go_mod, minor.join("."), "go.mod's go line and mise.toml");
}

/// #595: every request offers the `targets` feature; a sidecar that does not list it is used as
/// before, whatever its commands say about targets.
#[tokio::test]
async fn a_target_is_read_only_from_a_sidecar_that_lists_the_feature() {
    let mut d = describe();
    d["commands"][0]["target"] = json!(true);
    d["commands"][0]["locate"] = json!(true);
    let r = run(&["notes:write"], d.clone(), State::Set(SECRET.into())).await;
    let (code, resp) = post(
        r.f.addr,
        "/x/notes/note/add",
        Some(&r.f.token),
        &add(json!("hi")),
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let sent = commands_sent(&r.seen);
    assert_eq!(sent.len(), 1);
    assert!(sent[0].get("target").is_none(), "{}", sent[0]);
    let (path, headers) = r.seen.lock().unwrap()[0].clone();
    assert_eq!(path, "/describe");
    assert_eq!(headers["sekimore-features"], "targets,rule");

    // a call that names a target for a command without one is refused, and nothing is sent
    let mut req = add(json!("hi"));
    req.target = "ops".into();
    let (code, resp) = post(r.f.addr, "/x/notes/note/add", Some(&r.f.token), &req).await;
    assert_eq!(code, 400);
    assert!(resp.error.unwrap().contains("does not act on a target"));
    assert_eq!(commands_sent(&r.seen).len(), 1);

    // a sidecar of 0.3.0 / 0.3.1 (no protocol) is not read for features at all
    d.as_object_mut().unwrap().remove("protocol");
    d["features"] = json!(["targets"]);
    let r = run(&["notes:write"], d, State::Set(SECRET.into())).await;
    let (code, resp) = post(
        r.f.addr,
        "/x/notes/note/add",
        Some(&r.f.token),
        &add(json!("hi")),
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
}

/// #595: in 0.3.x only a built-in sidecar's commands act on a target. A sidecar of one's own that
/// declares one is not connected, rather than run with nothing to hold its items to.
#[tokio::test]
async fn a_sidecar_of_ones_own_with_targets_is_not_connected() {
    let mut d = describe();
    d["features"] = json!(["targets"]);
    d["commands"][1]["target"] = json!(true);
    d["commands"][1]["permission"] = json!("read");
    let r = run(&["notes:write"], d, State::Set(SECRET.into())).await;
    let (code, resp) = post(
        r.f.addr,
        "/x/notes/note/add",
        Some(&r.f.token),
        &add(json!("hi")),
    )
    .await;
    assert_eq!(code, 503);
    assert!(resp.error.unwrap().contains("only a built-in sidecar"));
    assert!(commands_sent(&r.seen).is_empty());
    assert!(std::fs::read_to_string(&r.f.audit_path)
        .unwrap()
        .contains("sidecar_refused"));
}

/// #595: a config of 0.3.1's shape — list permissions, a sidecar of one's own — goes through
/// `CommandSidecar::configured` and decides as before: no target, no service in the request.
#[tokio::test]
async fn a_0_3_1_config_runs_its_sidecar_as_before() {
    let tmp = tempfile::tempdir().unwrap();
    let sock: PathBuf = tmp.path().join("notes.sock");
    let seen = fake_sidecar(&sock, describe(), None);
    let text = format!(
        "domain_handlers:\n  github.com: {{ handler: github }}\nrelay:\n  sidecars:\n    notes:\n      socket: {}\n      resources: [notes]\n      credentials: {{ api_key: \"{{{KEY}}}\" }}\n  project:\n    name: case-a\n    repos:\n      - {{ name: LibOrg/awesome-lib, mode: read-write }}\n    permissions: [pr:create, notes:write]\n",
        sock.display()
    );
    let r = sekimore_relay::config::parse(Path::new("t.yml"), &text)
        .unwrap()
        .resolve()
        .unwrap();
    assert!(r.project.targets.is_empty());
    let vars = Vars::new();
    vars.replace_all(HashMap::from([(
        KEY.to_string(),
        State::Set(SECRET.into()),
    )]));
    let s = r.relay.sidecars["notes"].clone();
    let project = r.project.clone();
    let f = start_api_with_commands(
        r.project.clone(),
        BootstrapMode::Auto,
        true,
        vec![],
        None,
        Forge::BuiltIn,
        move |audit| {
            BTreeMap::from([(
                "notes".to_string(),
                Arc::new(CommandSidecar::configured(
                    "notes", &s, &project, vars, audit,
                )),
            )])
        },
    )
    .await;
    let (code, resp) = post(
        f.addr,
        "/x/notes/note/add",
        Some(&f.token),
        &add(json!("hi")),
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let sent = commands_sent(&seen);
    assert_eq!(sent.len(), 1);
    let keys: Vec<&String> = sent[0].as_object().unwrap().keys().collect();
    assert_eq!(
        keys,
        ["args", "command", "credentials", "permission", "project"],
        "{}",
        sent[0]
    );
    assert_eq!(sent[0]["credentials"], json!({"api_key": SECRET}));
    let (code, _) = post(
        f.addr,
        "/x/notes/note/list",
        Some(&f.token),
        &ApiRequest::default(),
    )
    .await;
    assert_eq!(code, 403, "notes:read is not granted");
    drop(tmp);
}

/// #727: `slice` is the built-ins' word with the gateway; a sidecar of one's own that sends one
/// has its data passed through as it sent it: not cut, not read.
#[tokio::test]
async fn a_slice_from_a_sidecar_of_one_s_own_is_passed_through_untouched() {
    let data = json!({"text": "0123456789", "slice": {"key": "text", "offset": 2, "max": 3,
        "label": "note 1", "noun": "note", "bogus": true}});
    let reply = json!({"message": "added", "data": data.clone(), "calls": []});
    let r = run_replying(
        &["notes:write"],
        describe(),
        State::Set(SECRET.into()),
        Some(reply),
    )
    .await;
    let (code, resp) = post(
        r.f.addr,
        "/x/notes/note/add",
        Some(&r.f.token),
        &add(json!("hi")),
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(resp.raw.unwrap(), data);
    assert_eq!(resp.message.as_deref(), Some("added"));
}
