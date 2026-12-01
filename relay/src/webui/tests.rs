//! The boundary between the Web UI and the rest of `serve` (0.3.0 plan, "`serve` の中での分離"
//! 1–3). The sentinel test (5) is `relay/tests/webui.rs`, against a running `serve`.

use std::path::{Path, PathBuf};

use super::http::Req;
use super::*;

/// `UiView`, field by field with its type. Adding a field makes this fail to compile: write down
/// here, next to the new line, why the field cannot reach the store, a token or a credential.
#[test]
fn ui_view_is_exactly_these_fields() {
    let (_tx, rx) = watch::channel(CredentialState::Unreachable);
    let view = UiView::from_env(PathBuf::from("/nonexistent/config.yml"), rx);
    let UiView {
        // paths: the UI opens them itself, read only
        config_path,
        db_path,
        squid_config_path,
        iptables,
        // a boolean: whether a variable is set, not its value
        env_proxy_username_set,
        // a receiver of a value with nothing secret in it
        credential,
    } = view;
    let _: PathBuf = config_path;
    let _: PathBuf = db_path;
    let _: PathBuf = squid_config_path;
    let _: PathBuf = iptables;
    let _: bool = env_proxy_username_set;
    let _: watch::Receiver<CredentialState> = credential;
    // and the value carries no data: every variant is a bare name
    let all = [
        CredentialState::Unreachable,
        CredentialState::Locked,
        CredentialState::NotSet,
        CredentialState::Unusable,
        CredentialState::Set,
    ];
    assert_eq!(std::mem::size_of::<CredentialState>(), 1, "{all:?}");
}

/// The modules of the crate a Web UI file may name, and what in them.
const ALLOWED: &[&str] = &[
    // YAML as PyYAML reads it, Python's built-ins, pydantic's lax conversions: parsers with no
    // state, and nothing in them holds a secret
    "settings::yaml11",
    "settings::py",
    "settings::lax",
    // two plain functions and a list of three names from the Python reading of the config
    "settings::merge_no_proxy",
    "settings::NO_PROXY_ALWAYS",
    // the ledger's name for the UI's edge, a string constant
    "paths::DEV_WEBUI",
    // #497: a permission key's parser and a repository's mode, so the listing drops the writes a
    // read-only repository refuses by the relay's own rule; plain values, no state
    "policy::parse_permission",
    "policy::Mode",
];

/// What no file of the Web UI may name, whatever the list above says.
const FORBIDDEN: &[&str] = &[
    "store",
    "proxy_credential",
    "tokens",
    "vars",
    "github",
    "ssh",
    "git",
    "forge",
    "api",
    "config",
    "cli",
    "audit",
    "agent_setup",
    "passthrough",
    "netutil",
];

fn webui_sources() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/webui");
    let mut out = Vec::new();
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "rs") {
            out.push((
                p.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read_to_string(&p).unwrap(),
            ));
        }
    }
    assert!(out.len() >= 10, "found {} files", out.len());
    out
}

/// Every path into the crate a source names: `crate::a::b`, with a `{…}` group expanded.
fn crate_paths(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = src;
    while let Some(i) = rest.find("crate::") {
        let after = &rest[i + "crate::".len()..];
        let end = after
            .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':'))
            .unwrap_or(after.len());
        let path = &after[..end];
        if path.ends_with("::") && after[end..].starts_with('{') {
            let close = after[end..].find('}').map_or(after.len(), |c| end + c);
            for item in after[end + 1..close].split(',') {
                let item = item.trim();
                if !item.is_empty() {
                    out.push(format!("{}{item}", path));
                }
            }
            rest = &after[close..];
        } else {
            out.push(path.trim_end_matches(':').to_string());
            rest = &after[end..];
        }
    }
    out
}

#[test]
fn webui_imports_only_what_it_may() {
    for (file, src) in webui_sources() {
        // a test file may name what it checks
        if file == "tests.rs" {
            continue;
        }
        assert!(
            !src.contains("super::super"),
            "{file}: reaches out of webui through super::super"
        );
        assert!(
            !src.contains("sekimore_relay::"),
            "{file}: names the crate by its name"
        );
        for path in crate_paths(&src) {
            let first = path.split("::").next().unwrap_or_default();
            assert!(
                !FORBIDDEN.contains(&first),
                "{file}: uses crate::{path}, which the Web UI may not reach"
            );
            let path = path.trim_end_matches("::self").to_string();
            let allowed = ALLOWED
                .iter()
                .any(|a| path == *a || path.starts_with(&format!("{a}::")));
            assert!(
                allowed,
                "{file}: uses crate::{path}, which is not on the list in webui/tests.rs"
            );
        }
    }
}

#[test]
fn the_import_check_reads_paths_as_written() {
    let src = "use crate::settings::{lax, merge_no_proxy};\nuse crate::store::SecretStore;\nlet x = crate::settings::py::strip(s);";
    assert_eq!(
        crate_paths(src),
        [
            "settings::lax",
            "settings::merge_no_proxy",
            "store::SecretStore",
            "settings::py::strip",
        ]
    );
}

/// Static assertion that a type does not implement `Serialize` (the `static_assertions` trick:
/// two blanket impls that become ambiguous when the bound holds).
trait AmbiguousIfSerialize<A> {
    fn some_item() {}
}
impl<T: ?Sized> AmbiguousIfSerialize<()> for T {}
#[allow(dead_code)]
struct Invalid;
impl<T: ?Sized + serde::Serialize> AmbiguousIfSerialize<Invalid> for T {}

/// The relay's configuration types are not serializable: nobody can take the shortcut of turning
/// one into JSON whole. Adding `Serialize` to any of them stops this from compiling.
#[test]
fn the_config_types_are_not_serializable() {
    let _ = <crate::config::RelayConfig as AmbiguousIfSerialize<_>>::some_item;
    let _ = <crate::config::ProxyConfig as AmbiguousIfSerialize<_>>::some_item;
    let _ = <crate::config::ProxySpec as AmbiguousIfSerialize<_>>::some_item;
    let _ = <crate::config::Resolved as AmbiguousIfSerialize<_>>::some_item;
    let _ = <crate::settings::Settings as AmbiguousIfSerialize<_>>::some_item;
    let _ = <crate::settings::Secret as AmbiguousIfSerialize<_>>::some_item;
}

fn view() -> UiView {
    let (_tx, rx) = watch::channel(CredentialState::Unreachable);
    UiView::from_env(PathBuf::from("/nonexistent/config.yml"), rx)
}

/// Every path string literal in the API's sources.
fn api_paths() -> Vec<String> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/api");
    let mut out = Vec::new();
    for e in std::fs::read_dir(&dir).unwrap() {
        let src = std::fs::read_to_string(e.unwrap().path()).unwrap();
        for piece in src.split('"').skip(1).step_by(2) {
            if piece.starts_with('/')
                && piece.len() > 1
                && piece
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '/' || c == '-' || c == '_')
            {
                out.push(piece.to_string());
            }
        }
    }
    out.sort();
    out.dedup();
    assert!(out.len() > 30, "found only {out:?}");
    out
}

/// The UI's router shares no route with the API's: every path the API serves is a 404 here, for
/// any method. The mirror (every UI path refused by the API) is in `relay/tests/webui.rs`.
#[test]
fn every_api_path_is_a_404_here() {
    let v = view();
    for p in api_paths() {
        assert!(
            !ROUTES.contains(&p.as_str()) && p != WS_ROUTE,
            "{p} is in both"
        );
        for m in ["GET", "POST"] {
            let r = dispatch(&v, m, &Req::new(&p, None, None, None, None), 0.0, "x");
            assert_eq!(r.status, 404, "{m} {p}");
        }
    }
}

/// Inputs built to break a handler answer, and never panic (a panic aborts `serve`).
#[test]
fn hostile_requests_get_an_answer() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.yml"),
        "relay: {state_dir: /nonexistent}\n",
    )
    .unwrap();
    let (_tx, rx) = watch::channel(CredentialState::Unreachable);
    let mut v = UiView::from_env(dir.path().join("config.yml"), rx);
    v.db_path = dir.path().join("none.db");
    let long = "x".repeat(1 << 20);
    let queries = [
        format!("limit={long}"),
        format!("limit=9{long}"),
        "limit=-99999999999999999999999999999999999999999999".to_string(),
        "limit=%ff%fe".to_string(),
        "limit=%".to_string(),
        "kind=%00&limit=1e9999".to_string(),
        format!("lang={long}"),
        "&&&==&=".to_string(),
    ];
    for route in ROUTES {
        for q in &queries {
            let r = dispatch(
                &v,
                "GET",
                &Req::new(route, Some(q), Some(&long), Some(&long), Some(&long)),
                0.0,
                "x",
            );
            assert!(
                [200, 422, 500].contains(&r.status),
                "{route}?{}: {}",
                &q[..q.len().min(40)],
                r.status
            );
        }
    }
    for path in [
        format!("/{long}"),
        "/%".into(),
        "/%ff".into(),
        "/api/%00".into(),
        format!("/api/stats{}", "/".repeat(1000)),
    ] {
        let r = dispatch(
            &v,
            "GET",
            &Req::new(&path, None, None, None, None),
            0.0,
            "x",
        );
        assert!([404, 307].contains(&r.status), "{}", r.status);
    }
}

/// A config written to break the reading: deep nesting, huge numbers, every YAML type where a
/// mapping or a list was expected.
#[test]
fn hostile_configs_get_an_answer() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("config.yml");
    let (_tx, rx) = watch::channel(CredentialState::Unreachable);
    let v = UiView::from_env(cfg.clone(), rx);
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    let texts = [
        format!("name: {deep}\n"),
        "proxy: {port: 99999999999999999999999999999999999999999999999999}\n".to_string(),
        "proxy: {port: -1e400}\nrelay: {https_max_upload_bytes: .nan}\n".to_string(),
        "domain_handlers: {a: {handler: github, ssh_port: 1e308, max_upload_bytes: .inf}}\nrelay: {}\n".to_string(),
        "relay: {project: {repos: 5, permissions: {allow: 7}}}\ndomain_handlers: {a: {handler: github}}\n".to_string(),
        "relay: {state_dir: \"\\0\"}\ndomain_handlers: {a: {handler: github}}\n".to_string(),
        "allow_domains: !!binary aGVsbG8=\n".to_string(),
        "? [a, b]\n: c\n".to_string(),
        "&a [*a]\n".to_string(),
        "ui: {language: !!set {a, b}}\n".to_string(),
    ];
    for t in &texts {
        std::fs::write(&cfg, t).unwrap();
        for route in ROUTES {
            let r = dispatch(
                &v,
                "GET",
                &Req::new(route, None, None, None, None),
                0.0,
                "x",
            );
            assert!(
                [200, 500].contains(&r.status),
                "{t:?} {route}: {}",
                r.status
            );
        }
    }
}

// ---- the dashboard -------------------------------------------------------------------------------

/// The Relay tab offers a fixed list of permission keys (`allPerms`); it has to be the relay's own
/// set, rebuilt here from `valid_actions()` in `policy.rs`.
#[test]
fn the_dashboard_offers_every_permission_the_relay_defines() {
    let html = DASHBOARD;
    let start = html.find("const allPerms = [").expect("allPerms") + "const allPerms = [".len();
    let end = start + html[start..].find("];").expect("the end of allPerms");
    let shown: std::collections::BTreeSet<String> = html[start..end]
        .split('\'')
        .skip(1)
        .step_by(2)
        .filter(|k| k.contains(':'))
        .map(String::from)
        .collect();

    let policy =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/policy.rs"))
            .unwrap();
    let snake = |camel: &str| {
        let mut out = String::new();
        for (i, c) in camel.chars().enumerate() {
            if c.is_ascii_uppercase() && i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        }
        out
    };
    let mut defined = std::collections::BTreeSet::new();
    let mut rest = policy.as_str();
    while let Some(i) = rest.find("Resource::") {
        let after = &rest[i + "Resource::".len()..];
        let name_end = after
            .find(|c: char| !c.is_alphanumeric())
            .unwrap_or(after.len());
        let (res, tail) = after.split_at(name_end);
        if let Some(body) = tail.strip_prefix(" => &[") {
            let close = body.find(']').unwrap();
            for action in body[..close]
                .split(',')
                .map(str::trim)
                .filter(|a| !a.is_empty())
            {
                defined.insert(format!("{}:{}", res.to_ascii_lowercase(), snake(action)));
            }
        }
        rest = tail;
    }
    assert!(defined.len() > 20, "{defined:?}");
    assert_eq!(
        defined, shown,
        "the dashboard is out of step with policy.rs"
    );
}

#[test]
fn the_dashboard_has_the_relay_tab_with_destination_and_edge() {
    for needle in [
        "id=\"tab-relay\"",
        "switchTab('relay')",
        "/api/relay/audit",
        "e.destination",
        "relay.to_destination",
        "e.edge",
        "new WebSocket(",
        "/api/i18n",
    ] {
        assert!(DASHBOARD.contains(needle), "{needle}");
    }
}

/// A credential state the dashboard cannot name shows a raw key to the operator (#194).
#[test]
fn every_credential_state_has_a_name_in_both_locales() {
    for lang in ["en", "ja"] {
        let strings = super::i18n::strings(lang);
        for state in ["none", "locked", "set", "config", "unavailable"] {
            let key = format!("config.upstream_auth_{state}");
            assert!(strings.iter().any(|(k, _)| *k == key), "{lang}: {key}");
        }
    }
}

/// The `maint.*` strings `/api/i18n` has always served are the ones `sekimore-relay maint` prints
/// (`relay/locales/`, moved there from the Python CLI's `src/locales/` in 0.3.0-alpha.5). Both
/// copies are kept: the Web UI imports no CLI module.
#[test]
fn the_cli_strings_are_the_same_in_both_dictionaries() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for lang in ["en", "ja"] {
        let cli: serde_json::Map<String, serde_json::Value> = serde_json::from_str(
            &std::fs::read_to_string(root.join(format!("locales/{lang}.json"))).unwrap(),
        )
        .unwrap();
        let cli: Vec<(&String, &serde_json::Value)> = cli
            .iter()
            .filter(|(k, _)| k.starts_with("maint.") && *k != "maint.help")
            .collect();
        assert!(cli.len() > 30, "{lang}: {}", cli.len());
        let ours = super::i18n::strings(lang);
        let ours_maint: Vec<&String> = ours
            .iter()
            .filter(|(k, _)| k.starts_with("maint."))
            .map(|(k, _)| k)
            .collect();
        assert_eq!(ours_maint.len(), cli.len(), "{lang}");
        for (k, v) in cli {
            let mine = ours.iter().find(|(x, _)| x == k).map(|(_, v)| v.as_str());
            assert_eq!(mine, v.as_str(), "{lang}: {k}");
        }
    }
}

/// `SEKIMORE_WEB_HOST` / `SEKIMORE_WEB_PORT` choose the listener, as they chose uvicorn's.
#[test]
fn the_listener_follows_the_environment() {
    let env = |pairs: &'static [(&'static str, &'static str)]| {
        move |k: &str| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        }
    };
    assert_eq!(listen_addr_from(env(&[])), Ok(("0.0.0.0".into(), 8080)));
    assert_eq!(
        listen_addr_from(env(&[
            ("SEKIMORE_WEB_HOST", "127.0.0.1"),
            ("SEKIMORE_WEB_PORT", "9999")
        ])),
        Ok(("127.0.0.1".into(), 9999))
    );
    assert!(listen_addr_from(env(&[("SEKIMORE_WEB_PORT", "http")])).is_err());
    assert!(listen_addr_from(env(&[("SEKIMORE_WEB_PORT", "70000")])).is_err());
}

/// `from_accept_language` and `resolve_lang`, with the cases the Python tests had.
#[test]
fn the_language_resolves_as_it_did() {
    use super::i18n::{from_accept_language, resolve_lang};
    assert_eq!(
        from_accept_language(Some("fr-FR,fr;q=0.9,ja;q=0.8,en;q=0.7")),
        Some("ja")
    );
    assert_eq!(
        from_accept_language(Some("en-US,en;q=0.9,ja;q=0.8")),
        Some("en")
    );
    assert_eq!(from_accept_language(Some("de")), None);
    assert_eq!(from_accept_language(None), None);
    assert_eq!(resolve_lang(None, None, None, "auto"), "en");
    assert_eq!(resolve_lang(None, None, Some("ja,en;q=0.5"), "auto"), "ja");
    assert_eq!(resolve_lang(None, None, Some("ja"), "en"), "en");
    assert_eq!(resolve_lang(None, Some("en"), None, "ja"), "en");
    assert_eq!(resolve_lang(Some("ja"), Some("en"), None, "auto"), "ja");
    assert_eq!(
        resolve_lang(Some("xx"), Some("yy"), Some("zz"), "auto"),
        "en"
    );
}

/// Every key the dashboard uses is in the English dictionary, and the dashboard has no Japanese
/// written into it outside comments and the language switcher.
#[test]
fn the_dashboard_uses_only_keys_the_dictionary_has() {
    let en = super::i18n::strings("en");
    let mut used = Vec::new();
    for marker in ["data-i18n=\"", "data-i18n-html=\"", "tr('"] {
        let close = if marker.ends_with('\'') { '\'' } else { '"' };
        let mut rest = DASHBOARD;
        while let Some(i) = rest.find(marker) {
            let after = &rest[i + marker.len()..];
            let end = after.find(close).unwrap();
            used.push(after[..end].to_string());
            rest = &after[end..];
        }
    }
    assert!(used.len() > 50, "{}", used.len());
    let missing: Vec<&String> = used
        .iter()
        .filter(|k| !en.iter().any(|(x, _)| x == *k))
        .collect();
    assert!(missing.is_empty(), "{missing:?}");

    let japanese =
        |c: char| ('\u{3040}'..='\u{30ff}').contains(&c) || ('\u{4e00}'..='\u{9fff}').contains(&c);
    let offenders: Vec<&str> = DASHBOARD
        .lines()
        .map(str::trim)
        .filter(|l| {
            !(l.starts_with("//")
                || l.starts_with("/*")
                || l.starts_with('*')
                || l.starts_with("<!--")
                || l.contains("日本語"))
        })
        .filter(|l| {
            let code = l.split(" //").next().unwrap_or(l);
            code.chars().any(japanese)
        })
        .collect();
    assert!(offenders.is_empty(), "{offenders:?}");
}

/// The home page is the dashboard in English until the page asks for another language.
#[test]
fn the_dashboard_is_english_by_default() {
    assert!(DASHBOARD.contains("<html lang=\"en\">"));
    assert!(
        DASHBOARD.contains("data-i18n=\"tab.dashboard\"")
            && DASHBOARD.contains("id=\"lang-select\"")
    );
}

/// #587: a hostile line of Squid's log, recorded by the gateway's follower, is served inertly: the
/// API returns its text as JSON strings (control characters escaped, markup as text), the rows the
/// gateway records beyond Python's are told apart, and the page puts every field of a log entry
/// through `escapeLog` (`escapeHtml`, and controls written out: #607).
#[test]
fn a_hostile_proxy_line_is_served_inertly() {
    use crate::gateway::pytext::Line;
    use crate::gateway::{logdb, proxy_log};
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("gw.db");
    {
        let mut conn = logdb::open(&db).unwrap();
        logdb::init_proxy(&mut conn).unwrap();
        let long = "a".repeat(15_000);
        let hostile = format!(
            "1.5 0 10.0.0.2 TCP_DENIED/403 0 <img/src/onerror=alert(1)> \
             http://x/\u{1b}]0;t\u{7}\u{0}\u{8}</script><script>alert(1)</script>\
             \u{fffd}\u{2028}{long}"
        );
        for line in [
            Line {
                text: hostile,
                undecodable: true,
                truncated: true,
            },
            Line::text("2.5 0 10.0.0.2 TCP_MISS_ABORTED/200 0 GET http://x/<b>\n"),
            Line::text("<svg onload=alert(1)>\u{1b}[2J\n"),
        ] {
            assert_ne!(
                proxy_log::handle(&mut conn, &line),
                proxy_log::Outcome::Failed
            );
        }
    }
    let mut v = view();
    v.db_path = db.clone();
    let r = dispatch(
        &v,
        "GET",
        &Req::new("/api/proxy-logs", Some("limit=10"), None, None, None),
        0.0,
        "x",
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.content_type, Some("application/json"));
    assert!(
        !r.body.iter().any(|&b| b < 0x20),
        "a raw control character in the answer"
    );
    let body = String::from_utf8(r.body.clone()).unwrap();
    assert!(
        body.contains("\\u001b]0;t\\u0007\\u0000\\b</script>"),
        "{}",
        &body[..300]
    );
    let entries: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let by_ts = |ts: f64| {
        entries
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["timestamp"].as_f64() == Some(ts))
            .unwrap_or_else(|| panic!("no entry at {ts}: {entries}"))
            .clone()
    };
    let e = by_ts(1.5);
    assert_eq!(e["action"], "BLOCKED");
    let domain = e["domain"].as_str().unwrap();
    assert!(domain.starts_with("http://x/\u{1b}]0;t\u{7}\u{0}\u{8}</script><script>"));
    assert!(domain.len() < 16 * 1024);
    assert_eq!(
        e["reason"],
        "<img/src/onerror=alert(1)> blocked by proxy (TCP_DENIED/403); \
         bytes that are not UTF-8 shown as U+FFFD; line cut short"
    );
    let e = by_ts(2.5);
    assert_eq!(e["action"], "UNKNOWN");
    assert_eq!(
        e["reason"],
        "GET through proxy, result not classified (TCP_MISS_ABORTED/200)"
    );
    let unparsed = entries
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["src_ip"].is_null())
        .unwrap();
    assert_eq!(unparsed["action"], "UNKNOWN");
    assert_eq!(unparsed["domain"], "<svg onload=alert(1)>\u{1b}[2J");
    assert_eq!(unparsed["reason"], "Squid log line not read as an entry");
    // the blocked list has only the blocked row, as before
    let r = dispatch(
        &v,
        "GET",
        &Req::new("/api/proxy-blocks", Some("limit=10"), None, None, None),
        0.0,
        "x",
    );
    let blocked: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(blocked.as_array().unwrap().len(), 1);
    // the live log says the same
    let snap: serde_json::Value =
        serde_json::from_str(&stream::snapshot(&db, 50).unwrap()).unwrap();
    let actions: Vec<&str> = snap["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions.len(), 3);
    assert_eq!(actions.iter().filter(|a| **a == "UNKNOWN").count(), 2);

    // the page: every `${log.…}` in a log entry's markup is escaped (#607: controls written out
    // too), or only tested
    let html = include_str!("dashboard.html");
    let start = html.find("function buildLogEntry(log)").unwrap();
    let body = &html[start..start + html[start..].find("return entry;").unwrap()];
    let markup = &body[body.find("entry.innerHTML = `").unwrap()..];
    let mut uses = 0;
    for (i, _) in markup.match_indices("log.") {
        let before = &markup[..i];
        let after = &markup[i..];
        let field_end = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
            .unwrap();
        let rest = after[field_end..].trim_start();
        let escaped = before.ends_with("escapeLog(") || before.ends_with("escapeLog(String(");
        let tested = rest.starts_with('?') || rest.starts_with("||");
        assert!(
            escaped || tested,
            "unescaped: {}",
            &after[..field_end.max(1)]
        );
        uses += 1;
    }
    assert!(uses >= 8, "{uses}");
    let esc = html.find("function escapeHtml(str)").unwrap();
    assert!(html[esc..esc + 200].contains("div.textContent = str;"));
}

/// #607: a log field on the page has its control characters (C0, DEL, C1: `char::is_control`) and
/// the bidirectional controls written out as `\u{…}`, after it is escaped as HTML, and no other
/// character: a raw VT or ESC is invisible, and U+202E reorders what the operator reads.
#[test]
fn a_log_field_shows_control_and_bidi_characters_written_out() {
    const BIDI: [char; 12] = [
        '\u{61c}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}',
        '\u{202e}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
    ];
    let html = include_str!("dashboard.html");
    let f = &html[html.find("function escapeLog(str)").unwrap()..];
    let f = &f[..f.find("\n        }\n").unwrap()];
    assert!(f.contains("return escapeHtml(str).replace("), "{f}");
    assert!(
        f.contains("c => '\\\\u{' + c.charCodeAt(0).toString(16) + '}'"),
        "{f}"
    );
    // the character class of the regex: `\uXXXX` and `\uXXXX-\uXXXX`, matched by UTF-16 unit
    let class = &f[f.find("/[").unwrap() + 2..f.find("]/g").unwrap()];
    let unit = |s: &str| -> u32 {
        let h = s.strip_prefix("\\u").unwrap_or_else(|| panic!("{s}"));
        u32::from_str_radix(&h[..4], 16).unwrap()
    };
    let mut ranges = vec![];
    let mut rest = class;
    while !rest.is_empty() {
        let lo = unit(rest);
        rest = &rest[6..];
        let hi = match rest.strip_prefix('-') {
            Some(r) => {
                rest = &r[6..];
                unit(r)
            }
            None => lo,
        };
        ranges.push(lo..=hi);
    }
    for c in (0..=0xffff).filter_map(char::from_u32) {
        let shown = ranges.iter().any(|r| r.contains(&u32::from(c)));
        assert_eq!(
            shown,
            c.is_control() || BIDI.contains(&c),
            "{:?} (U+{:04X})",
            c,
            u32::from(c)
        );
    }
    // the page's own text is not written out: only a log entry's fields go through escapeLog
    assert_eq!(html.matches("escapeLog(").count(), 7);
}
