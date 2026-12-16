//! #902: a built-in's site behind HTTP Basic auth at a reverse proxy, end to end — `config.yml`,
//! the gateway, the built-in sidecar on its socket, and a local mock of the proxy and Redmine
//! behind it (plain HTTP).
//!
//! The mock is a proxy that, when it guards the site, answers 401 with
//! `WWW-Authenticate: Basic realm="Restricted"` and an HTML page to a request without its Basic
//! credentials, and Redmine behind it, which answers 401 with
//! `WWW-Authenticate: Basic realm="Redmine API"` and no body to a wrong API key. (Both shapes as
//! remembered of Apache / nginx and of Redmine's `require_login`; to be confirmed on a real
//! site.)

mod common;

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex};

use base64::Engine;
use bytes::Bytes;
use common::*;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use sekimore_relay::api::types::{ApiRequest, ApiResponse};
use sekimore_relay::config::BootstrapMode;
use sekimore_relay::forge::builtin::{self, Server};
use sekimore_relay::forge::command::CommandSidecar;
use sekimore_relay::vars::{State, Vars};
use serde_json::{json, Value};

const API_KEY: &str = "rk-api-key-902";
const USER: &str = "proxy-user";
const PASSWORD: &str = "pw-not-for-the-audit-902";

fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

/// One request the mock saw: path, `Authorization`, `X-Redmine-API-Key`.
type Seen = Arc<Mutex<Vec<(String, String, String)>>>;

/// The proxy and Redmine behind it. `guard`: the `Authorization` the proxy takes; `None`, no
/// proxy in front. Its address, and what it saw.
async fn site(guard: Option<String>) -> (String, Seen) {
    site_with(guard, Some("Basic realm=\"Restricted\"")).await
}

/// [`site`], the proxy's 401 with `challenge` as its `WWW-Authenticate` (none: no header).
async fn site_with(guard: Option<String>, challenge: Option<&'static str>) -> (String, Seen) {
    let seen: Seen = Arc::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let s = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (s, guard) = (s.clone(), guard.clone());
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let (s, guard) = (s.clone(), guard.clone());
                    async move {
                        let header = |n: &str| {
                            req.headers()
                                .get(n)
                                .and_then(|h| h.to_str().ok())
                                .unwrap_or("")
                                .to_string()
                        };
                        let (auth, key) = (header("authorization"), header("x-redmine-api-key"));
                        let path = req.uri().path().to_string();
                        s.lock()
                            .unwrap()
                            .push((path.clone(), auth.clone(), key.clone()));
                        let answer = |status: u16, challenge: Option<&str>, body: String| {
                            let mut r = Response::builder()
                                .status(status)
                                .header("content-type", "application/json");
                            if let Some(c) = challenge {
                                r = r.header("www-authenticate", c);
                            }
                            Ok::<_, std::convert::Infallible>(
                                r.body(Full::new(Bytes::from(body))).unwrap(),
                            )
                        };
                        if guard.as_deref().is_some_and(|g| g != auth) {
                            return answer(
                                401,
                                challenge,
                                "<html><body>401 Authorization Required</body></html>".into(),
                            );
                        }
                        if key != API_KEY {
                            return answer(401, Some("Basic realm=\"Redmine API\""), String::new());
                        }
                        let project =
                            json!({"project": {"id": 5, "identifier": "ops", "name": "Ops"}});
                        match path.as_str() {
                            "/users/current.json" => {
                                answer(200, None, json!({"user": {"login": "bot"}}).to_string())
                            }
                            "/projects/ops.json" | "/projects/5.json" => {
                                answer(200, None, project.to_string())
                            }
                            "/issues/14.json" => answer(
                                200,
                                None,
                                json!({"issue": {"id": 14, "subject": "Disk full",
                                    "project": {"id": 5, "name": "Ops"},
                                    "status": {"id": 1, "name": "New"}}})
                                .to_string(),
                            ),
                            _ => answer(404, None, String::new()),
                        }
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, seen)
}

/// The built-in `redmine` as the instance `name`, on its plugin socket under `root`
/// (`relay.plugin_socket_root`), reaching `site`.
fn serve(root: &Path, name: &str, site: &str) {
    std::fs::create_dir_all(root.join(name)).unwrap();
    let sock = root.join(name).join("plugin.sock");
    let listener = sekimore_relay::forge::sidecar::bind(&sock).unwrap();
    let server = Arc::new(
        Server::new(name, builtin::kind("redmine").unwrap(), Some(site.into())).plain_http(),
    );
    tokio::spawn(builtin::run(listener, server));
}

/// A Redmine plugin instance: `name` on `host`, with Basic auth when `with_basic`.
fn instance(name: &str, host: &str, with_basic: bool) -> String {
    let basic = if with_basic {
        format!(", basic_username: \"{{{name}/basic_username}}\", basic_password: \"{{{name}/basic_password}}\"")
    } else {
        String::new()
    };
    format!(
        "    {name}: {{ plugin: redmine, host: {host}, credentials: {{ api_key: \"{{{name}/api_key}}\"{basic} }} }}\n"
    )
}

fn config(root: &Path, sidecars: &str, hosts: &[&str], targets: &str) -> String {
    let handlers: String = hosts
        .iter()
        .map(|h| format!("  {h}: {{ handler: https-relay }}\n"))
        .collect();
    format!(
        "allow_domains: [{}]\ndomain_handlers:\n  github.com: {{ handler: github }}\n{handlers}relay:\n  plugin_socket_root: {}\n  sidecars:\n{sidecars}  project:\n    name: case-basic\n    permissions:\n      allow: [pr:create]\n{targets}",
        hosts.join(", "),
        root.display()
    )
}

struct Run {
    f: ApiFixture,
    sidecars: BTreeMap<String, Arc<CommandSidecar>>,
}

/// The gateway with these sidecars, the secret store holding `values`.
async fn gateway(config: &str, values: &[(&str, &str)]) -> Run {
    let r = sekimore_relay::config::parse(Path::new("t.yml"), config)
        .unwrap()
        .resolve()
        .unwrap();
    let project = r.project.clone();
    let vars = Vars::new();
    vars.replace_all(
        values
            .iter()
            .map(|(k, v)| (k.to_string(), State::Set(v.to_string())))
            .collect::<HashMap<_, _>>(),
    );
    let held: Arc<Mutex<Commands>> = Arc::default();
    let keep = held.clone();
    let for_sidecar = project.clone();
    let sidecars = r.relay.sidecars.clone();
    let f = start_api_with_commands(
        project,
        BootstrapMode::Auto,
        true,
        vec![],
        None,
        Forge::BuiltIn,
        move |audit| {
            let out: Commands = sidecars
                .iter()
                .map(|(name, s)| {
                    let c = Arc::new(CommandSidecar::configured(
                        name,
                        s,
                        &for_sidecar,
                        vars.clone(),
                        audit.clone(),
                    ));
                    (name.clone(), c)
                })
                .collect();
            *keep.lock().unwrap() = out.clone();
            out
        },
    )
    .await;
    let sidecars = held.lock().unwrap().clone();
    Run { f, sidecars }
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

/// The values of one instance: its API key, and Basic auth when given.
fn values(name: &str, basic: Option<(&str, &str)>) -> Vec<(String, String)> {
    let mut v = vec![(format!("{name}/api_key"), API_KEY.to_string())];
    if let Some((u, p)) = basic {
        v.push((format!("{name}/basic_username"), u.to_string()));
        v.push((format!("{name}/basic_password"), p.to_string()));
    }
    v
}

async fn one(with_basic: bool, guard: Option<String>, basic: Option<(&str, &str)>) -> (Run, Seen) {
    one_keyed(with_basic, guard, basic, API_KEY).await
}

/// One instance `redmine` on its own site, its API key `key`.
async fn one_keyed(
    with_basic: bool,
    guard: Option<String>,
    basic: Option<(&str, &str)>,
    key: &str,
) -> (Run, Seen) {
    let (addr, seen) = site(guard).await;
    let dir = tempfile::tempdir().unwrap();
    serve(dir.path(), "redmine", &addr);
    let cfg = config(
        dir.path(),
        &instance("redmine", "redmine.example.com", with_basic),
        &["redmine.example.com"],
        "      redmine:\n        ops: { project: ops, allow: [read] }\n",
    );
    let mut vals = values("redmine", basic);
    vals[0].1 = key.to_string();
    let vals: Vec<(&str, &str)> = vals.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let r = gateway(&cfg, &vals).await;
    std::mem::forget(dir);
    (r, seen)
}

/// The proxy wants Basic and Redmine its API key: both travel on every request, `sgw check`'s
/// verify and the agent's command alike, and neither the password nor its header reaches the
/// agent or the audit.
#[tokio::test]
async fn basic_and_the_api_key_travel_together() {
    let (r, seen) = one(true, Some(basic(USER, PASSWORD)), Some((USER, PASSWORD))).await;
    let said = r.sidecars["redmine"].verify("case-basic").await.unwrap();
    assert_eq!(said, "redmine.example.com: the API key signs in as bot");
    let (code, resp) = call(&r, "/x/redmine/issue/show", json!({"id": 14}), "ops").await;
    assert_eq!(code, 200, "{resp:?}");
    let seen = seen.lock().unwrap().clone();
    assert!(
        seen.iter().any(|(p, _, _)| p == "/issues/14.json"),
        "{seen:?}"
    );
    for (path, auth, key) in &seen {
        assert_eq!(auth, &basic(USER, PASSWORD), "{path}");
        assert_eq!(key, API_KEY, "{path}");
    }
    let header = basic(USER, PASSWORD);
    let encoded = header.trim_start_matches("Basic ");
    let reply = serde_json::to_string(&resp).unwrap();
    for text in [reply, audit(&r)] {
        assert!(
            !text.contains(PASSWORD) && !text.contains(encoded),
            "{text}"
        );
    }
}

/// The proxy alone refuses: without Basic set, the 401 is said as the proxy's (by its
/// `WWW-Authenticate: Basic` that is not Redmine's), never as a wrong API key; with a wrong one,
/// as the Basic credentials refused. A wrong API key behind a proxy that let the call through
/// is still the API key's.
#[tokio::test]
async fn a_proxy_s_401_is_told_from_a_wrong_api_key() {
    let guard = Some(basic(USER, PASSWORD));

    let (r, seen) = one(false, guard.clone(), None).await;
    let e = r.sidecars["redmine"]
        .verify("case-basic")
        .await
        .unwrap_err()
        .message;
    assert!(
        e.contains("redmine.example.com asks for HTTP Basic auth (401, WWW-Authenticate: Basic): a proxy in front of the service refused the call")
            && e.contains("relay.sidecars.redmine.credentials.basic_username and basic_password"),
        "{e}"
    );
    assert!(!e.contains("API key"), "{e}");
    assert!(seen.lock().unwrap().iter().all(|(_, a, _)| a.is_empty()));
    // the agent is told the same, and the audit has the proxy's challenge
    let (code, resp) = call(&r, "/x/redmine/issue/show", json!({"id": 14}), "ops").await;
    assert_ne!(code, 200);
    let said = serde_json::to_string(&resp).unwrap();
    assert!(said.contains("asks for HTTP Basic auth"), "{said}");
    assert!(
        audit(&r).contains("Basic realm=\\\"Restricted\\\""),
        "{}",
        audit(&r)
    );

    // wrong Basic credentials
    let (r, _) = one(true, guard.clone(), Some((USER, "wrong"))).await;
    let e = r.sidecars["redmine"]
        .verify("case-basic")
        .await
        .unwrap_err()
        .message;
    assert!(
        e.contains(
            "redmine.example.com refused the HTTP Basic credentials (401, WWW-Authenticate: Basic)"
        ),
        "{e}"
    );
    assert!(!e.contains("wrong"), "{e}");

    // Basic taken, the API key not: Redmine's own 401 (realm "Redmine API")
    let (r, _) = one_keyed(true, guard, Some((USER, PASSWORD)), "wrong-key").await;
    let e = r.sidecars["redmine"]
        .verify("case-basic")
        .await
        .unwrap_err()
        .message;
    assert!(e.contains("refused the API key (401)"), "{e}");
    assert!(!e.contains("WWW-Authenticate"), "{e}");
}

/// Two instances of the kind, each its own host and its own Basic credentials, and a third with
/// none: each site sees only its own instance's, the third none at all.
#[tokio::test]
async fn each_instance_s_credentials_reach_its_own_host_only() {
    let (a_addr, a_seen) = site(Some(basic("a-user", "a-pass"))).await;
    let (b_addr, b_seen) = site(Some(basic("b-user", "b-pass"))).await;
    let (c_addr, c_seen) = site(None).await;
    let dir = tempfile::tempdir().unwrap();
    serve(dir.path(), "redmine", &a_addr);
    serve(dir.path(), "legacy", &b_addr);
    serve(dir.path(), "open", &c_addr);
    let cfg = config(
        dir.path(),
        &format!(
            "{}{}{}",
            instance("redmine", "redmine.example.com", true),
            instance("legacy", "legacy.example.com", true),
            instance("open", "open.example.com", false)
        ),
        &["redmine.example.com", "legacy.example.com", "open.example.com"],
        "      redmine:\n        ops: { project: ops, allow: [read] }\n      legacy:\n        ops: { project: ops, allow: [read] }\n      open:\n        ops: { project: ops, allow: [read] }\n",
    );
    let mut vals = values("redmine", Some(("a-user", "a-pass")));
    vals.extend(values("legacy", Some(("b-user", "b-pass"))));
    vals.extend(values("open", None));
    let vals: Vec<(&str, &str)> = vals.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let r = gateway(&cfg, &vals).await;
    for name in ["redmine", "legacy", "open"] {
        r.sidecars[name].verify("case-basic").await.unwrap();
        let (code, resp) = call(
            &r,
            &format!("/x/{name}/issue/show"),
            json!({"id": 14}),
            "ops",
        )
        .await;
        assert_eq!(code, 200, "{name}: {resp:?}");
    }
    for (seen, want) in [
        (&a_seen, basic("a-user", "a-pass")),
        (&b_seen, basic("b-user", "b-pass")),
        (&c_seen, String::new()),
    ] {
        let seen = seen.lock().unwrap();
        assert!(seen.len() >= 3, "{seen:?}");
        assert!(seen.iter().all(|(_, a, _)| *a == want), "{seen:?}");
    }
}

// ---- through the commands a person runs on the host ---------------------------------------

/// An unlocked store on `dir`'s control socket, holding `values`.
async fn store_with(dir: &Path, values: &[(&str, &str)]) {
    use sekimore_relay::store::{self, crypto};
    let mut s = store::SecretStore::open(&dir.join("secrets-test.db")).unwrap();
    s.initialise(
        &crypto::Secret::new(b"pw".to_vec()),
        crypto::Kdf::Argon2id,
        crypto::KdfParams {
            memory_kib: 8,
            iterations: 1,
            parallelism: 1,
        },
    )
    .unwrap();
    let sock = dir.join("control.sock");
    let s = Arc::new(tokio::sync::Mutex::new(s));
    let at = sock.clone();
    tokio::spawn(async move { store::control::serve(at, s, Arc::new(|| {})).await });
    for _ in 0..200 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    for (k, v) in values {
        let body = json!({"op": "set", "namespace": sekimore_relay::vars::NAMESPACE, "name": k, "value": v}).to_string();
        let (ok, message) = store::control::call(&sock, &body).await.unwrap();
        assert!(ok, "{message}");
    }
}

/// `sekimore-relay <args>` on `dir/config.yml`, with no terminal: (stdout, stderr).
async fn relay(dir: &Path, cfg: &str, args: &[&str]) -> (String, String) {
    let at = dir.join("config.yml");
    std::fs::write(
        &at,
        cfg.replace(
            "relay:\n",
            &format!("relay:\n  state_dir: {}\n", dir.display()),
        ),
    )
    .unwrap();
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_sekimore-relay"));
    c.env("SEKIMORE_CONFIG_PATH", &at)
        .env("SEKIMORE_LANG", "en")
        .env("NO_COLOR", "1")
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .env_remove("ALL_PROXY")
        .stdin(std::process::Stdio::null())
        .args(args);
    let out = tokio::task::spawn_blocking(move || c.output().unwrap())
        .await
        .unwrap();
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// `sekimore-relay check` (what `sgw check` reads) says a proxy's 401 as the proxy's, and a
/// wrong API key behind it as the key's.
#[tokio::test(flavor = "multi_thread")]
async fn check_tells_the_proxy_from_the_api_key() {
    let (addr, _) = site(Some(basic(USER, PASSWORD))).await;
    let dir = tempfile::tempdir().unwrap();
    serve(dir.path(), "redmine", &addr);
    let cfg = |with_basic| {
        config(
            dir.path(),
            &instance("redmine", "redmine.example.com", with_basic),
            &["redmine.example.com"],
            "",
        )
    };
    store_with(dir.path(), &[("redmine/api_key", API_KEY)]).await;
    let (stdout, _) = relay(dir.path(), &cfg(false), &["check"]).await;
    assert!(
        stdout.contains("  sidecar redmine:  ERROR — redmine.example.com asks for HTTP Basic auth (401, WWW-Authenticate: Basic): a proxy in front of the service refused the call before the service read it; ask a human to set relay.sidecars.redmine.credentials.basic_username and basic_password (sgw check)\n"),
        "{stdout}"
    );

    let dir2 = tempfile::tempdir().unwrap();
    serve(dir2.path(), "redmine", &addr);
    store_with(
        dir2.path(),
        &[
            ("redmine/api_key", "wrong-key"),
            ("redmine/basic_username", USER),
            ("redmine/basic_password", PASSWORD),
        ],
    )
    .await;
    let cfg2 = config(
        dir2.path(),
        &instance("redmine", "redmine.example.com", true),
        &["redmine.example.com"],
        "",
    );
    let (stdout, _) = relay(dir2.path(), &cfg2, &["check"]).await;
    assert!(
        stdout
            .contains("  sidecar redmine:  ERROR — redmine.example.com refused the API key (401)"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("WWW-Authenticate") && !stdout.contains(PASSWORD),
        "{stdout}"
    );
}

/// `sgw login` asks for the Basic credentials as for any other: without a terminal, one with no
/// value stops it, named.
#[tokio::test(flavor = "multi_thread")]
async fn login_names_basic_credentials_without_a_value() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(
        dir.path(),
        &instance("redmine", "redmine.example.com", true),
        &["redmine.example.com"],
        "",
    );
    store_with(dir.path(), &[("redmine/api_key", API_KEY)]).await;
    let (_, stderr) = relay(dir.path(), &cfg, &["login"]).await;
    assert!(
        stderr.contains("config.yml refers to {redmine/basic_password}, {redmine/basic_username} with no value yet"),
        "{stderr}"
    );
}

/// A proxy's 401 without `WWW-Authenticate: Basic` cannot be told from Redmine's own: it is said
/// as the API key refused, as before #902.
#[tokio::test]
async fn a_401_without_a_basic_challenge_is_redmine_s_own() {
    let (addr, _) = site_with(Some(basic(USER, PASSWORD)), None).await;
    let dir = tempfile::tempdir().unwrap();
    serve(dir.path(), "redmine", &addr);
    let cfg = config(
        dir.path(),
        &instance("redmine", "redmine.example.com", false),
        &["redmine.example.com"],
        "",
    );
    let vals = values("redmine", None);
    let vals: Vec<(&str, &str)> = vals.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let r = gateway(&cfg, &vals).await;
    let e = r.sidecars["redmine"]
        .verify("case-basic")
        .await
        .unwrap_err()
        .message;
    assert!(e.contains("refused the API key (401)"), "{e}");
    assert!(!e.contains("HTTP Basic"), "{e}");
}

/// An optional sidecar whose API key is set and whose Basic credentials are not is not set up,
/// and `check` names both keys.
#[tokio::test(flavor = "multi_thread")]
async fn an_optional_sidecar_without_its_basic_values_is_not_set_up() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(
        dir.path(),
        &instance("redmine", "redmine.example.com", true)
            .replace("plugin: redmine,", "plugin: redmine, optional: true,"),
        &["redmine.example.com"],
        "",
    );
    store_with(dir.path(), &[("redmine/api_key", API_KEY)]).await;
    let (stdout, _) = relay(dir.path(), &cfg, &["check"]).await;
    assert!(
        stdout.contains("  sidecar redmine:  not set up — no value for {redmine/basic_password}, {redmine/basic_username}; it is optional and not used until set (sgw var set redmine/basic_password; sgw var set redmine/basic_username)\n"),
        "{stdout}"
    );
}
