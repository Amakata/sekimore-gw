//! #743 phase 2: a plugin publishes the schema of its settings in its describe, and the gateway
//! holds a `plugin:` instance's configuration to it when the plugin connects, so a plugin adds a
//! setting without an update of the gateway. The plugin here is a stand-in for a newer (or an
//! older) build of the `echo` example: its describe is the real one with the schema changed, and
//! it records what the gateway sends.

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use common::*;
use sekimore_relay::api::types::ApiRequest;
use sekimore_relay::config::BootstrapMode;
use sekimore_relay::forge::builtin;
use sekimore_relay::forge::command::CommandSidecar;
use sekimore_relay::vars::Vars;
use serde_json::{json, Value};

type Seen = Arc<Mutex<Vec<(String, Value)>>>;

/// The echo describe, changed by `edit`; every POST is recorded and answered with a message.
fn plugin(sock: &Path, edit: impl Fn(&mut Value) + Send + Sync + 'static) -> Seen {
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::TokioIo;
    let seen: Seen = Arc::default();
    let mut d =
        serde_json::to_value(builtin::describe(builtin::kind("echo").unwrap(), "echo")).unwrap();
    edit(&mut d);
    let d = Arc::new(d);
    let listener = tokio::net::UnixListener::bind(sock).unwrap();
    let keep = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (d, seen) = (d.clone(), keep.clone());
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let (d, seen) = (d.clone(), seen.clone());
                        async move {
                            let path = req.uri().path().to_string();
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let reply = if path == "/describe" {
                                (*d).clone()
                            } else {
                                let v: Value = serde_json::from_slice(&body).unwrap_or_default();
                                seen.lock().unwrap().push((path, v));
                                json!({"message": "done", "calls": []})
                            };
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

/// A describe of a newer echo: a setting `color` (blue or green), and `mirror`, a host.
fn newer(d: &mut Value) {
    let props = d["config_schema"]["properties"].as_object_mut().unwrap();
    props.insert("color".into(), json!({"enum": ["blue", "green"]}));
    props.insert(
        "mirror".into(),
        json!({"type": "string", "x-sekimore-host": true}),
    );
}

/// A describe from before plugins published their settings.
fn older(d: &mut Value) {
    let o = d.as_object_mut().unwrap();
    o.remove("config_schema");
    o.remove("target_schema");
}

fn config(sock: &Path, key: &str, settings: &str, targets: &str) -> String {
    format!(
        r#"
allow_domains: [github.com, mirror.example]
domain_handlers:
  github.com: {{ handler: github }}
  mirror.example: {{ handler: https-relay }}
relay:
  plugin_socket_root: {root}
  sidecars:
    echo:
      {key}: echo
      socket: {}
      resources: [echo]
{settings}
  project:
    name: case-schema
    repos:
      - {{ name: LibOrg/awesome-lib, mode: read-write }}
    permissions:
      allow: [pr:create, echo:ping]
{targets}"#,
        sock.display(),
        root = sock
            .parent()
            .and_then(Path::parent)
            .unwrap_or(sock)
            .display()
    )
}

/// The gateway's API with the plugin from `config.yml`; the result of `ping`, and what reached
/// the plugin.
async fn ping(
    settings: &str,
    targets: &str,
    edit: impl Fn(&mut Value) + Send + Sync + 'static,
) -> (u16, String, Vec<(String, Value)>) {
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("echo/plugin.sock");
    std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
    let seen = plugin(&sock, edit);
    let r = sekimore_relay::config::parse(
        Path::new("t.yml"),
        &config(&sock, "plugin", settings, targets),
    )
    .unwrap()
    .resolve()
    .unwrap();
    let project = r.project.clone();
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
            let c = CommandSidecar::configured("echo", &s, &for_sidecar, Vars::new(), audit);
            BTreeMap::from([("echo".to_string(), Arc::new(c))])
        },
    )
    .await;
    let req = ApiRequest {
        args: json!({"text": "hi"}).as_object().unwrap().clone(),
        ..ApiRequest::default()
    };
    let (code, resp) = post(f.addr, "/x/echo/ping", Some(&f.token), &req).await;
    let said = resp.error.or(resp.message).unwrap_or_default();
    let seen = seen.lock().unwrap().clone();
    drop(tmp);
    (code, said, seen)
}

/// A setting the gateway does not know reaches the plugin when the plugin's schema has it: no
/// gateway update for a plugin's new setting.
#[tokio::test]
async fn a_new_setting_the_plugin_publishes_needs_no_gateway_update() {
    let (code, said, seen) = ping("      color: blue\n", "", newer).await;
    assert_eq!(code, 200, "{said}");
    let (path, body) = seen.last().unwrap();
    assert_eq!(path, "/command");
    assert_eq!(body["service"]["color"], "blue", "{body}");
}

/// What the plugin's schema refuses refuses the plugin (503, nothing sent), with where and
/// whose schema.
#[tokio::test]
async fn a_setting_the_plugin_s_schema_refuses_is_named_and_nothing_is_sent() {
    for (settings, says) in [
        (
            "      color: purple\n",
            "relay.sidecars.echo: /color: \"purple\" is not one of \"blue\", \"green\"",
        ),
        (
            "      colour: blue\n",
            "/colour: \"colour\" is not a setting here; the settings are attachment_max, color, mirror, rate, timezone",
        ),
        (
            "      mirror: elsewhere.example\n",
            "relay.sidecars.echo: /mirror: elsewhere.example is not an https-relay domain",
        ),
    ] {
        let (code, said, seen) = ping(settings, "", newer).await;
        assert_eq!(code, 503, "{settings}: {said}");
        assert!(said.contains("the echo sidecar is not connected"), "{said}");
        assert!(said.contains(says), "{settings}: {said}");
        assert!(
            said.contains("(the schema echo ") || settings.contains("mirror"),
            "{said}"
        );
        assert!(seen.is_empty(), "{settings}: {seen:?}");
    }
    // a host that is an https-relay domain is taken
    let (code, said, _) = ping("      mirror: mirror.example\n", "", newer).await;
    assert_eq!(code, 200, "{said}");
}

/// An older plugin publishes no schema: what the gateway knows is checked as before, and a
/// setting it does not know cannot be checked, so it refuses the plugin.
#[tokio::test]
async fn an_older_plugin_without_a_schema_is_connected_as_before() {
    let (code, said, _) = ping("      timezone: Asia/Tokyo\n", "", older).await;
    assert_eq!(code, 200, "{said}");
    let (code, said, seen) = ping("      color: blue\n", "", older).await;
    assert_eq!(code, 503, "{said}");
    assert!(
        said.contains(
            "relay.sidecars.echo.color: not a setting this gateway knows, and the sidecar"
        ),
        "{said}"
    );
    assert!(said.contains("publishes no config_schema"), "{said}");
    assert!(seen.is_empty());
}

/// A target's settings are held to the plugin's target schema.
#[tokio::test]
async fn a_target_is_held_to_the_plugin_s_target_schema() {
    let targets = "      echo:\n        ab: { space: abc, allow: [read] }\n";
    let (code, said, _) = ping("", targets, |_| {}).await;
    assert_eq!(code, 200, "{said}");
    let (code, said, seen) = ping("", targets, |d| {
        d["target_schema"]["properties"]["space"] = json!({"type": "string", "maxLength": 2});
    })
    .await;
    assert_eq!(code, 503, "{said}");
    assert!(
        said.contains("relay.project.permissions.echo.ab: /space: longer than 2 characters"),
        "{said}"
    );
    assert!(seen.is_empty());
    // a target setting the schema marks as a host is an https-relay domain too
    let host = |d: &mut Value| {
        d["target_schema"]["properties"]["space"] =
            json!({"type": "string", "x-sekimore-host": true});
    };
    let (code, said, _) = ping("", targets, host).await;
    assert_eq!(code, 503, "{said}");
    assert!(
        said.contains(
            "relay.project.permissions.echo.ab: /space: abc is not an https-relay domain"
        ),
        "{said}"
    );
    let at_mirror = "      echo:\n        ab: { space: mirror.example, allow: [read] }\n";
    let (code, said, _) = ping("", at_mirror, host).await;
    assert_eq!(code, 200, "{said}");
}

/// A value JSON cannot hold is refused when the configuration is loaded: it would reach the
/// plugin as null.
#[test]
fn a_plugin_s_own_setting_is_a_json_value() {
    let e = sekimore_relay::config::parse(
        Path::new("t.yml"),
        &config(
            Path::new("/run/s/echo/plugin.sock"),
            "plugin",
            "      ratio: .nan\n",
            "",
        ),
    )
    .unwrap()
    .resolve()
    .unwrap_err()
    .to_string();
    assert!(e.contains("ratio: .nan and .inf are not values"), "{e}");
}

/// A schema outside what the gateway reads refuses the plugin rather than check less.
#[tokio::test]
async fn a_schema_the_gateway_cannot_read_refuses_the_plugin() {
    let (code, said, _) = ping("", "", |d| {
        d["config_schema"]["properties"]["timezone"] = json!({"type": "string", "format": "tz"});
    })
    .await;
    assert_eq!(code, 503, "{said}");
    assert!(
        said.contains("its config_schema /properties/timezone/format: \"format\" is not a keyword the gateway reads"),
        "{said}"
    );
    // a secret outside the credentials would have the operator write it into config.yml, which
    // dev reads: the plugin is refused, and the setting never sent
    let (code, said, seen) = ping("      api_secret: hunter2\n", "", |d| {
        d["config_schema"]["properties"]["api_secret"] =
            json!({"type": "string", "x-sekimore-secret": true});
    })
    .await;
    assert_eq!(code, 503, "{said}");
    assert!(
        said.contains(
            "its config_schema /properties/api_secret/x-sekimore-secret: only a credential"
        ),
        "{said}"
    );
    assert!(!said.contains("hunter2"), "{said}");
    assert!(seen.is_empty());
}

/// `builtin:` (and a sidecar of one's own) takes no setting the gateway does not know: refused
/// when the configuration is loaded, as before.
#[test]
fn a_setting_the_gateway_does_not_know_is_a_plugin_s_only() {
    let sock = Path::new("/run/s/echo/plugin.sock");
    let e = sekimore_relay::config::parse(
        Path::new("t.yml"),
        &config(sock, "builtin", "      color: blue\n", ""),
    )
    .unwrap()
    .resolve()
    .unwrap_err()
    .to_string();
    assert!(
        e.contains("relay.sidecars.echo: unknown field `color`; a setting the gateway does not know is taken with plugin: <kind>"),
        "{e}"
    );
    // a key the gateway knows is still checked when it loads, plugin: or not
    let e = sekimore_relay::config::parse(
        Path::new("t.yml"),
        &config(sock, "plugin", "      timezone: Mars/Base\n", ""),
    )
    .unwrap()
    .resolve()
    .unwrap_err()
    .to_string();
    assert!(e.contains("timezone"), "{e}");
}

/// `check` (what `sgw check` and `sgw verify` read) says a setting the plugin's schema refuses,
/// on the plugin's line, and exits 1.
#[test]
fn check_names_a_setting_the_plugin_s_schema_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let sock = dir.path().join("echo/plugin.sock");
    std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    {
        let _guard = rt.enter();
        plugin(&sock, newer);
    }
    let config_at = dir.path().join("config.yml");
    let text = config(&sock, "plugin", "      color: purple\n", "").replace(
        "relay:\n",
        &format!("relay:\n  state_dir: {}\n", state.display()),
    );
    std::fs::write(&config_at, text).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sekimore-relay"))
        .env("SEKIMORE_CONFIG_PATH", &config_at)
        .env("SEKIMORE_LANG", "en")
        .arg("check")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    let line = stdout
        .lines()
        .find(|l| l.trim_start().starts_with("sidecar echo:"))
        .unwrap_or_else(|| panic!("{stdout}"));
    assert!(
        line.contains("/color: \"purple\" is not one of \"blue\", \"green\""),
        "{line}"
    );
}
