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
        // #793: the project's config.yml, which dev writes; its secret-named values are never
        // served (config_diff::hidden)
        request_path,
        db_path,
        squid_config_path,
        iptables,
        // a boolean: whether a variable is set, not its value
        env_proxy_username_set,
        // a receiver of a value with nothing secret in it
        credential,
        // #827: counts of the audit log's entries and where they were read up to; no entry's
        // text is kept
        audit_counts,
    } = view;
    let _: PathBuf = config_path;
    let _: PathBuf = request_path;
    let _: PathBuf = db_path;
    let _: PathBuf = squid_config_path;
    let _: PathBuf = iptables;
    let _: bool = env_proxy_username_set;
    let _: watch::Receiver<CredentialState> = credential;
    let _: relay_view::AuditCounts = audit_counts;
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
    // #741: the hash sgw keys an approval by, a pure function of the settings, so the page can say
    // which recorded rows sgw did not write
    "gateway::approvals::hash_of",
    // #793: the per-key diff of the request against the configuration in effect (two YAML
    // readings, no state), with secret-named values replaced by `hidden`; sha256 of a text; the
    // request's path, a string constant
    "config_diff::diff",
    "config_diff::hidden",
    "config_diff::sha256",
    "config_diff::REQUEST_CONFIG_PATH",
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
            // #742: no sgw-agent beside a unit test's binary, so its routes answer 404 here
            // (relay/tests/webui.rs has them answer 200)
            let missing = agent_bin::AGENT_ROUTES.contains(&route) && r.status == 404;
            assert!(
                [200, 422, 500].contains(&r.status) || missing,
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
            let missing = agent_bin::AGENT_ROUTES.contains(&route) && r.status == 404;
            assert!(
                [200, 500].contains(&r.status) || missing,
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
        "data-tab=\"relay\"",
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
    let body = String::from_utf8(r.body.to_vec()).unwrap();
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

    // the page: every value from data in its markup, a log entry's fields among them, is escaped
    // (#607: controls written out too), or only tested
    let problems = markup_problems(DASHBOARD);
    assert!(problems.is_empty(), "{problems:#?}");
    let html = DASHBOARD;
    let start = html.find("function buildLogEntry(log)").unwrap();
    let body = &html[start..start + html[start..].find("return entry;").unwrap()];
    assert!(body.matches("escapeLog(").count() >= 8, "{body}");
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
    // escapeLog is the page's one way of putting text from data into markup; escapeHtml is left
    // only under the multi-line `<pre>` blocks, where a line break is the text's own
    assert!(html.matches("escapeLog(").count() > 50);
    assert_eq!(html.matches("${escapeHtml(").count(), 3);
}

// ---- the page's markup: every value from data escaped where it enters ------------------------

/// `${…}` values that stand inside a tag (an attribute) without being escaped: each is a value
/// the code chose from a fixed set, never one from data. `escapeLog` is no use there (it leaves
/// quotes as they are), so a value from data never goes in an attribute at all.
const ATTRIBUTE_CONSTANTS: &[&str] = &[
    // a row's and an action's class: set from literals a few lines above, by `action`
    "logClass",
    "actionClass",
    // a badge's class: one of two literals, by `block_type` / one of four, by `current_rule`
    "badgeClass",
    "currentBadgeClass",
    // the Config tab's rows: `items` sets `badge` from two literals
    "item.badge",
    // relayBadge keeps only a class in BADGE_CLASSES
    "cls",
    // a relay row's colour: compColor's own value for the component, or a literal
    "color",
    // a literal
    "preStyle",
];

/// `${…}` values in text that are not escaped: markup the page itself built, never data.
const MARKUP_CONSTANTS: &[&str] = &[
    // one of three literal spans (DNS / FIREWALL / PROXY)
    "componentBadge",
    // the resolved addresses' markup, built by a template this walk checks
    "resolvedIpsHtml",
    // relayKV's third argument: a relayBadge, or nothing
    "badge || ''",
];

/// The JavaScript of the page as characters, scanned just far enough to find its template
/// literals: strings, comments and `${…}` nesting are followed. The page's one regex literal holds
/// no quote, backtick or brace, so it needs no handling of its own.
struct Js(Vec<char>);

/// A template literal: its literal pieces, and the expression of each `${…}` between them.
#[derive(Debug)]
struct Template {
    pieces: Vec<String>,
    exprs: Vec<String>,
}

impl Js {
    fn new(s: &str) -> Js {
        Js(s.chars().collect())
    }
    fn text(&self, a: usize, b: usize) -> String {
        self.0[a..b].iter().collect()
    }
    /// The index just past the string literal opening at `i`.
    fn skip_string(&self, mut i: usize) -> usize {
        let q = self.0[i];
        i += 1;
        while self.0[i] != q {
            if self.0[i] == '\\' {
                i += 1;
            }
            i += 1;
        }
        i + 1
    }
    /// The template literal opening at `i`, and the index just past it.
    fn template(&self, mut i: usize) -> (Template, usize) {
        let mut t = Template {
            pieces: vec![String::new()],
            exprs: vec![],
        };
        i += 1;
        loop {
            match self.0[i] {
                '\\' => {
                    t.pieces.last_mut().unwrap().extend(&self.0[i..i + 2]);
                    i += 2;
                }
                '`' => return (t, i + 1),
                '$' if self.0.get(i + 1) == Some(&'{') => {
                    let (end, _) = self.code(i + 2, true);
                    t.exprs.push(self.text(i + 2, end));
                    t.pieces.push(String::new());
                    i = end + 1;
                }
                c => {
                    t.pieces.last_mut().unwrap().push(c);
                    i += 1;
                }
            }
        }
    }
    /// Code from `i` to the `}` closing the `${` it is in (`in_expr`) or to the end: where it ends,
    /// and the template literals in it (not those nested in them).
    fn code(&self, mut i: usize, in_expr: bool) -> (usize, Vec<Template>) {
        let (mut depth, mut found) = (0usize, vec![]);
        while i < self.0.len() {
            match (self.0[i], self.0.get(i + 1)) {
                ('\'' | '"', _) => i = self.skip_string(i),
                ('`', _) => {
                    let (t, end) = self.template(i);
                    found.push(t);
                    i = end;
                }
                ('/', Some('/')) => {
                    while i < self.0.len() && self.0[i] != '\n' {
                        i += 1;
                    }
                }
                ('/', Some('*')) => {
                    i += 2;
                    while !(self.0[i] == '*' && self.0[i + 1] == '/') {
                        i += 1;
                    }
                    i += 2;
                }
                ('{' | '(' | '[', _) => {
                    depth += 1;
                    i += 1;
                }
                ('}', _) if depth == 0 && in_expr => return (i, found),
                ('}' | ')' | ']', _) => {
                    depth = depth.saturating_sub(1);
                    i += 1;
                }
                _ => i += 1,
            }
        }
        (i, found)
    }
    /// The index of the bracket closing the one at `i`.
    fn closing(&self, i: usize) -> usize {
        let mut j = i + 1;
        let mut depth = 0usize;
        loop {
            match self.0[j] {
                '\'' | '"' => j = self.skip_string(j),
                '`' => j = self.template(j).1,
                '(' | '[' | '{' => {
                    depth += 1;
                    j += 1;
                }
                ')' | ']' | '}' if depth == 0 => return j,
                ')' | ']' | '}' => {
                    depth -= 1;
                    j += 1;
                }
                _ => j += 1,
            }
        }
    }
    /// The index of the `;` that ends the statement this starts.
    fn statement_end(&self) -> usize {
        let mut i = 0;
        loop {
            match self.0[i] {
                '\'' | '"' => i = self.skip_string(i),
                '`' => i = self.template(i).1,
                '(' | '[' | '{' => i = self.closing(i) + 1,
                ';' => return i,
                _ => i += 1,
            }
        }
    }
    /// `cond ? a : b` at the top level: `a` and `b`.
    fn ternary(&self) -> Option<(String, String)> {
        let s = &self.0;
        let (mut i, mut question) = (0, None);
        let mut nested = 0;
        while i < s.len() {
            match s[i] {
                '\'' | '"' => {
                    i = self.skip_string(i);
                    continue;
                }
                '`' => {
                    i = self.template(i).1;
                    continue;
                }
                '(' | '[' | '{' => {
                    i = self.closing(i) + 1;
                    continue;
                }
                // `??` and `?.` are not the conditional operator
                '?' if s.get(i + 1) == Some(&'?') => i += 1,
                '?' if s.get(i + 1) == Some(&'.') => {}
                '?' if question.is_none() => question = Some(i),
                '?' => nested += 1,
                ':' if question.is_some() && nested > 0 => nested -= 1,
                ':' if question.is_some() => {
                    let q = question.unwrap();
                    return Some((self.text(q + 1, i), self.text(i + 1, s.len())));
                }
                _ => {}
            }
            i += 1;
        }
        None
    }
    /// The parts of this between each `sep` at the top level (the operands of `a + b`, the
    /// arguments of a call), or this alone.
    fn split_top(&self, sep: char) -> Vec<String> {
        let (mut parts, mut from, mut i) = (vec![], 0, 0);
        while i < self.0.len() {
            match self.0[i] {
                '\'' | '"' => i = self.skip_string(i),
                '`' => i = self.template(i).1,
                '(' | '[' | '{' => i = self.closing(i) + 1,
                c if c == sep => {
                    parts.push(self.text(from, i));
                    from = i + 1;
                    i += 1;
                }
                _ => i += 1,
            }
        }
        parts.push(self.text(from, self.0.len()));
        parts
    }
    /// Whether the whole of this is one call of `f`.
    fn is_call_of(&self, f: &str) -> bool {
        let open: Vec<char> = format!("{f}(").chars().collect();
        self.0.starts_with(&open) && self.closing(open.len() - 1) == self.0.len() - 1
    }
}

/// Every `${…}` of the page's markup that is neither escaped nor on a list above, every inline
/// event handler, and every `innerHTML` given something other than markup the page builds.
fn markup_problems(page: &str) -> Vec<String> {
    let mut problems = vec![];
    let script = &page[page.find("<script>").unwrap() + 8..page.find("</script>").unwrap()];
    let js = Js::new(script);
    let (end, templates) = js.code(0, false);
    assert_eq!(end, js.0.len());
    assert!(templates.len() > 40, "{}", templates.len());
    let mut walked = 0;
    let mut stack = templates;
    while let Some(t) = stack.pop() {
        if t.pieces.iter().any(|p| p.contains('<')) {
            walked += 1;
            walk(&t, false, "", &mut problems);
        } else {
            // text, not markup; but a template of markup might be inside one of its values
            for e in &t.exprs {
                stack.extend(Js::new(e).code(0, false).1);
            }
        }
    }
    assert!(walked > 30, "{walked}");

    // no `on…=` attribute anywhere: the page binds its controls in its script
    let lower = page.to_ascii_lowercase();
    for (i, _) in lower.match_indices("on") {
        let before = lower[..i].chars().next_back();
        let name: String = lower[i..]
            .chars()
            .take_while(char::is_ascii_lowercase)
            .collect();
        let after = lower[i + name.len()..].trim_start();
        if before.is_some_and(|c| c.is_whitespace() || c == '"' || c == '\'' || c == '/')
            && name.len() > 2
            && after.starts_with('=')
            && after[1..].trim_start().starts_with(['"', '\''])
        {
            problems.push(format!("an inline handler: {name}"));
        }
    }
    // relayKV puts its third argument in as it is: a relayBadge, always
    for (i, _) in script.match_indices("relayKV(") {
        if script[..i].ends_with("function ") {
            continue;
        }
        let call = Js::new(&script[i + "relayKV".len()..]);
        let args = Js::new(&call.text(1, call.closing(0))).split_top(',');
        if let Some(badge) = args.get(2).map(|b| b.trim()) {
            if !Js::new(badge).is_call_of("relayBadge") {
                problems.push(format!("relayKV given {badge}"));
            }
        }
    }
    for sink in [
        "javascript:",
        "insertAdjacentHTML",
        "outerHTML",
        "document.write",
    ] {
        if page.contains(sink) {
            problems.push(format!("{sink} in the page"));
        }
    }
    // what is put into innerHTML: markup (checked above), a literal, or the dictionary's own HTML
    for (i, _) in script.match_indices(".innerHTML =") {
        let rhs = Js::new(&script[i + ".innerHTML =".len()..]);
        let rhs = rhs.text(0, rhs.statement_end());
        if !sink_value_is_markup(rhs.trim()) {
            problems.push(format!("innerHTML = {}", rhs.trim()));
        }
    }
    problems
}

/// A value given to `innerHTML`: a template, a literal, the dictionary's HTML (`applyI18n`), a
/// choice between those, or a list of rows each a template or a relay row joined.
fn sink_value_is_markup(v: &str) -> bool {
    let js = Js::new(v);
    if let Some((a, b)) = js.ternary() {
        return sink_value_is_markup(a.trim()) && sink_value_is_markup(b.trim());
    }
    let row = |body: &str| {
        let body = body.trim_start();
        body.starts_with('`') || body.starts_with('{') || body.starts_with("relayKV(")
    };
    match v.chars().next() {
        Some('`') => js.template(0).1 == js.0.len(),
        Some('\'') => js.skip_string(0) == js.0.len(),
        _ if v == "html" => true,
        _ if v.ends_with(".join('')") => {
            let rows: Vec<&str> = v.split("=>").skip(1).collect();
            rows.iter().all(|b| {
                row(b)
                    || Js::new(b.trim())
                        .ternary()
                        .is_some_and(|(x, y)| row(&x) && row(&y))
            }) && (!rows.is_empty() || v.starts_with('['))
        }
        _ => false,
    }
}

/// One template of markup: each value checked where it stands, in a tag or in text.
fn walk(t: &Template, mut in_tag: bool, last_tag: &str, problems: &mut Vec<String>) {
    let mut tag = last_tag.to_string();
    for (k, piece) in t.pieces.iter().enumerate() {
        let chars: Vec<char> = piece.chars().collect();
        for (i, &c) in chars.iter().enumerate() {
            if c == '<' && chars.get(i + 1).is_some_and(|n| n.is_ascii_alphabetic()) {
                in_tag = true;
                tag = chars[i + 1..]
                    .iter()
                    .take_while(|c| c.is_ascii_alphanumeric())
                    .collect();
            } else if c == '<' && chars.get(i + 1) == Some(&'/') {
                in_tag = true;
                tag.clear();
            } else if c == '>' {
                in_tag = false;
            }
        }
        if let Some(e) = t.exprs.get(k) {
            check_value(e.trim(), in_tag, &tag, problems);
        }
    }
}

fn check_value(e: &str, in_tag: bool, tag: &str, problems: &mut Vec<String>) {
    let js = Js::new(e);
    if let Some((a, b)) = js.ternary() {
        check_value(a.trim(), in_tag, tag, problems);
        check_value(b.trim(), in_tag, tag, problems);
        return;
    }
    if e.starts_with('`') && js.template(0).1 == js.0.len() {
        return walk(&js.template(0).0, in_tag, tag, problems);
    }
    if e.starts_with(['\'', '"']) && js.skip_string(0) == js.0.len() {
        return;
    }
    let operands = js.split_top('+');
    if operands.len() > 1 {
        for o in operands {
            check_value(o.trim(), in_tag, tag, problems);
        }
        return;
    }
    let ok = if in_tag {
        ATTRIBUTE_CONSTANTS.contains(&e)
    } else {
        js.is_call_of("escapeLog")
            // the multi-line text of `<pre>`: escaped, its line breaks kept
            || (js.is_call_of("escapeHtml") && tag == "pre")
            // the relay rows' helpers, which escape what they are given (their templates walked)
            || js.is_call_of("relayKV")
            || js.is_call_of("relayBadge")
            // #741: the approval rows' helpers, likewise (their templates walked)
            || js.is_call_of("approvalLines")
            || js.is_call_of("approvalRows")
            // #793: the configuration's helpers, likewise (their templates walked)
            || js.is_call_of("configLines")
            || js.is_call_of("configRunning")
            || js.is_call_of("configPending")
            || js.is_call_of("configVersions")
            // a string of the dictionary, nothing substituted into it
            || (e.starts_with("tr('") && e.ends_with("')") && !e.contains(','))
            || MARKUP_CONSTANTS.contains(&e)
    };
    if !ok {
        problems.push(format!(
            "{} ${{{e}}}",
            if in_tag { "in a tag:" } else { "in text:" }
        ));
    }
}

/// The walk finds what it is there to find: a value from data put in raw, escaped but in an
/// attribute, an inline handler, and data given straight to innerHTML; and each list above names
/// values the page has.
#[test]
fn the_markup_walk_catches_what_it_guards() {
    let seeded = DASHBOARD
        .replacen("${escapeLog(domain)}", "${domain}", 1)
        .replacen(
            "<div class=\"domain-name\">${escapeLog(domain.domain)}</div>",
            "<div class=\"domain-name\" title=\"${escapeLog(domain.domain)}\">x</div>",
            1,
        )
        .replacen(
            "${escapeLog(ipInfo.ip_address)}",
            "${ok ? `<b>${ipInfo.ip_address}</b>` : ''}",
            1,
        )
        .replacen(
            "<button data-i18n=\"btn.clear_logs\" data-action=\"clearLogs\">",
            "<button data-i18n=\"btn.clear_logs\" onclick=\"clearLogs()\">",
            1,
        )
        .replacen(
            "document.getElementById('logs').innerHTML = '';",
            "document.getElementById('logs').innerHTML = log.domain;",
            1,
        )
        .replacen(
            "relayKV(tr('relay.kv.status'), tr('common.enabled'), relayBadge('ON', 'badge-allowed'))",
            "relayKV(tr('relay.kv.status'), tr('common.enabled'), cfg.domain)",
            1,
        );
    let problems = markup_problems(&seeded);
    assert_eq!(
        problems,
        [
            "in text: ${ipInfo.ip_address}",
            "in a tag: ${escapeLog(domain.domain)}",
            "in text: ${domain}",
            "an inline handler: onclick",
            "relayKV given cfg.domain",
            "innerHTML = log.domain",
        ],
        "{problems:#?}"
    );
    for v in ATTRIBUTE_CONSTANTS.iter().chain(MARKUP_CONSTANTS) {
        assert!(
            DASHBOARD.contains(&format!("${{{v}}}")),
            "{v} is not in the page"
        );
    }
}

/// `escapeLog(tr(…))` escapes the dictionary's text as well: none that the page puts through
/// `tr()` has markup in it, in either language.
#[test]
fn no_string_the_page_translates_has_markup() {
    for lang in ["en", "ja"] {
        let strings = super::i18n::strings(lang);
        let mut rest = DASHBOARD;
        while let Some(i) = rest.find("tr('") {
            let after = &rest[i + 4..];
            let key = &after[..after.find('\'').unwrap()];
            let text = strings.iter().find(|(k, _)| k == key).unwrap().1.as_str();
            assert!(!text.contains(['<', '>', '&']), "{lang}: {key}: {text}");
            rest = after;
        }
    }
}

// ---- the page's response headers ---------------------------------------------------------------

/// The page is served with a policy that runs its one inline script by hash and nothing else
/// inline, loads nothing from elsewhere, and talks only to its own origin; and every answer with
/// `nosniff` and `no-referrer`.
#[test]
fn the_page_is_served_with_a_content_security_policy() {
    use base64::Engine as _;
    use sha2::{Digest as _, Sha256};
    assert_eq!(DASHBOARD.matches("<script").count(), 1);
    assert_eq!(DASHBOARD.matches("<style").count(), 1);
    assert!(!DASHBOARD.contains('\r'));
    let hash = |open: &str, close: &str| {
        let text = &DASHBOARD[DASHBOARD.find(open).unwrap() + open.len()..];
        let text = &text[..text.find(close).unwrap()];
        base64::engine::general_purpose::STANDARD.encode(Sha256::digest(text.as_bytes()))
    };
    let (script, style) = (hash("<script>", "</script>"), hash("<style>", "</style>"));

    let r = dispatch(
        &view(),
        "GET",
        &Req::new("/", None, Some("127.0.0.1:8080"), None, None),
        0.0,
        "x",
    );
    assert_eq!(r.content_type, Some("text/html; charset=utf-8"));
    let csp = &r
        .headers
        .iter()
        .find(|(k, _)| *k == "content-security-policy")
        .unwrap()
        .1;
    let directives: Vec<&str> = csp.split("; ").collect();
    assert_eq!(
        directives,
        [
            "default-src 'none'",
            &format!("script-src 'sha256-{script}'"),
            "style-src 'unsafe-inline'",
            &format!("style-src-elem 'sha256-{style}'"),
            "connect-src 'self' ws://127.0.0.1:8080 wss://127.0.0.1:8080",
            "base-uri 'none'",
            "form-action 'none'",
            "frame-ancestors 'none'",
            "object-src 'none'",
        ]
    );
    // a Host no browser sends is not written into the policy
    for host in ["x; script-src *", "a b", "", "x\"y"] {
        let p = dashboard_policy(Some(host));
        assert!(p.contains("connect-src 'self'; "), "{host}: {p}");
        assert_eq!(p.matches(';').count(), 8, "{host}: {p}");
    }
    assert!(dashboard_policy(None).contains("connect-src 'self'; "));

    // the two headers on every answer, the page's and the API's
    for path in ["/", "/api/stats", "/nothing"] {
        let r = to_hyper(dispatch(
            &view(),
            "GET",
            &Req::new(path, None, None, None, None),
            0.0,
            "x",
        ));
        let h = r.headers();
        assert_eq!(h["x-content-type-options"], "nosniff", "{path}");
        assert_eq!(h["referrer-policy"], "no-referrer", "{path}");
        assert_eq!(
            h.contains_key("content-security-policy"),
            path == "/",
            "{path}"
        );
    }
}

// ---- a hostile DNS name, from the query to the page --------------------------------------------

/// Answers nothing: every name here is refused before it would be resolved, or ignored.
struct NoUpstream;

#[async_trait::async_trait]
impl crate::gateway::dns::Resolve for NoUpstream {
    async fn lookup(&self, _: &str, _: crate::gateway::dns::Family) -> Result<Vec<String>, String> {
        Err("no upstream in this test".into())
    }
}

/// A name with markup in it, asked by a client in dev through the DNS server's own path, is
/// stored with its markup (the name keeps printable ASCII), and comes back from every list the
/// page shows as the same JSON string. The page puts each of these fields through `escapeLog`
/// (the walk above), and `escapeLog`'s HTML step turns it into text with no tag in it.
#[test]
fn a_hostile_dns_name_comes_back_as_text() {
    use crate::gateway::dns::{DnsServer, DnsSetup, Gateway, ManualClock, RecordingFirewall};
    const BLOCKED: &[u8] = b"<img/src=x/onerror=alert(1)>";
    const QUOTES: &[u8] = b"x'\"><b>\x1b";
    const IGNORED: &[u8] = b"<svg/onload=alert(1)>";
    let query = |labels: &[&[u8]]| {
        let mut v = vec![1, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in labels {
            v.push(l.len() as u8);
            v.extend_from_slice(l);
        }
        v.extend_from_slice(&[0, 0, 1, 0, 1]);
        v
    };
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("gw.db");
    let config = dir.path().join("config.yml");
    let yaml = "allow_domains: [example.com]\nignore_domains: [.ignored.test]\n";
    std::fs::write(&config, yaml).unwrap();
    let s = crate::settings::parse(yaml, &|_| None).unwrap();
    let server = DnsServer::new(
        DnsSetup {
            rules: crate::settings::rules::Rules::build(&s, None),
            lan_subnets: vec!["10.100.0.0/16".into()],
            db_path: db.clone(),
            cache_enabled: false,
            refresh_interval: Duration::from_secs(30),
            record_events: false,
        },
        Arc::new(NoUpstream),
        Arc::new(RecordingFirewall::default()),
        Arc::new(ManualClock::new(1000.0)),
    );
    server.init_db().unwrap();
    server.set_gateway(Gateway {
        hostname: Some("gw".into()),
        ip: Some("10.100.0.2".parse().unwrap()),
    });
    let rt = tokio::runtime::Runtime::new().unwrap();
    for labels in [
        &[BLOCKED, b"test"][..],
        &[QUOTES, b"test"][..],
        &[IGNORED, b"ignored", b"test"][..],
    ] {
        rt.block_on(server.handle_query(&query(labels), "10.100.0.5".parse().unwrap()))
            .unwrap();
    }
    let blocked = "<img/src=x/onerror=alert(1)>.test";
    // the escape byte is written as `\027` by the server; the quotes and markup are kept
    let quotes = "x'\"><b>\\027.test";
    let ignored = "<svg/onload=alert(1)>.ignored.test";

    let (_tx, rx) = watch::channel(CredentialState::Unreachable);
    let mut v = UiView::from_env(config, rx);
    v.db_path = db.clone();
    let get = |path: &str| -> serde_json::Value {
        let r = dispatch(&v, "GET", &Req::new(path, None, None, None, None), 0.0, "x");
        assert_eq!(r.status, 200, "{path}");
        assert_eq!(r.content_type, Some("application/json"));
        serde_json::from_slice(&r.body).unwrap()
    };
    let names = |v: &serde_json::Value, field: &str| -> Vec<String> {
        let mut n: Vec<String> = v
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e[field].as_str().unwrap().to_string())
            .collect();
        n.sort();
        n
    };
    assert_eq!(
        names(&get("/api/domains/blocked-actual"), "domain"),
        [blocked, quotes]
    );
    assert_eq!(
        names(&get("/api/domains/unique"), "domain"),
        [blocked, quotes]
    );
    assert_eq!(names(&get("/api/domains/ignored"), "domain"), [ignored]);
    // the log and the live log leave ignored names out
    assert_eq!(names(&get("/api/logs"), "domain"), [blocked, quotes]);
    let snap: serde_json::Value =
        serde_json::from_str(&stream::snapshot(&db, 50).unwrap()).unwrap();
    assert_eq!(names(&snap["entries"], "domain"), [blocked, quotes]);

    // escapeLog as the browser runs it: escapeHtml (a text node's HTML: `&`, `<`, `>`, U+00A0),
    // then the controls written out
    let escape_log = |s: &str| -> String {
        s.chars()
            .map(|c| match c {
                '&' => "&amp;".into(),
                '<' => "&lt;".into(),
                '>' => "&gt;".into(),
                '\u{a0}' => "&nbsp;".into(),
                c if c.is_control() => format!("\\u{{{:x}}}", u32::from(c)),
                c => c.to_string(),
            })
            .collect()
    };
    for name in [blocked, quotes, ignored] {
        let text = escape_log(name);
        assert!(!text.contains(['<', '>']), "{text}");
    }
    let html = DASHBOARD;
    let f = &html[html.find("function escapeHtml(str)").unwrap()..];
    assert!(f[..200].contains("div.textContent = str;\n            return div.innerHTML;"));
}

// ---- #741: the compose settings' recorded approvals, read only --------------------------------

/// A gateway database with the two tables of #741, filled with plain SQL as dev could fill them,
/// not through `gateway::approvals::add`.
fn approvals_db(dir: &Path, sql: &str) -> UiView {
    let db = dir.join("security_gateway.db");
    let conn = rusqlite::Connection::open(&db).unwrap();
    crate::gateway::approvals::init(&conn).unwrap();
    conn.execute_batch(sql).unwrap();
    let mut v = view();
    v.db_path = db;
    v
}

fn get_approvals(v: &UiView) -> serde_json::Value {
    let r = dispatch(
        v,
        "GET",
        &Req::new("/api/compose-approvals", None, None, None, None),
        0.0,
        "x",
    );
    assert_eq!(r.status, 200, "{:?}", r.body);
    assert_eq!(r.content_type, Some("application/json"));
    serde_json::from_slice(&r.body).unwrap()
}

/// `hash_of` of the lines, and the lines as the JSON text `sgw` stores.
fn hashed(lines: &[&str]) -> (String, String) {
    let v: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
    (
        crate::gateway::approvals::hash_of(&v),
        serde_json::to_string(&v).unwrap(),
    )
}

/// An SQL string literal.
fn q(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// A stand-in for the host's signature: one per project, as the host signs for a project's root
/// (the table keys a row by hash and signature).
fn mac_of(project: &str) -> String {
    crate::gateway::approvals::hash_of(&[project.to_string()])
}

fn approval_sql(project: &str, lines: &[&str], at: &str, by: &str) -> String {
    let (h, s) = hashed(lines);
    format!(
        "INSERT INTO compose_approvals VALUES ({}, {}, {}, {}, {}, {});",
        q(&h),
        q(&mac_of(project)),
        q(&s),
        q(at),
        q(by),
        q(project)
    )
}

fn observed_sql(project: &str, lines: &[&str]) -> String {
    let (h, s) = hashed(lines);
    format!(
        "INSERT INTO compose_observed VALUES ({}, {}, {}, '2026-12-03T10:00:00Z');",
        q(project),
        q(&h),
        q(&s)
    )
}

const PORTS: [&str; 2] = [
    "- sekimore-gw ports 127.0.0.1:8080->8080/tcp",
    "+ sekimore-gw ports 0.0.0.0:8080->8080/tcp",
];
const PRIVILEGED: [&str; 1] = ["+ dev privileged true"];

/// The section of the page's script that renders the tab.
fn approvals_script() -> &'static str {
    let start = DASHBOARD.find("// ---- Approvals tab (#741) ----").unwrap();
    let end = start + DASHBOARD[start..].find("// Load the gateway info").unwrap();
    &DASHBOARD[start..end]
}

/// No database, a database without the tables, and the tables with no row: an empty list, not an
/// error, and nothing created.
#[test]
fn compose_approvals_with_nothing_recorded_is_an_empty_list() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = view();
    v.db_path = dir.path().join("absent.db");
    assert_eq!(get_approvals(&v), serde_json::json!([]));
    assert!(!v.db_path.exists(), "the read-only UI created the database");
    let other = dir.path().join("other.db");
    rusqlite::Connection::open(&other)
        .unwrap()
        .execute_batch("CREATE TABLE dns_queries (a)")
        .unwrap();
    v.db_path = other.clone();
    assert_eq!(get_approvals(&v), serde_json::json!([]));
    let conn = rusqlite::Connection::open(&other).unwrap();
    let tables: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'compose_%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(tables, 0, "the read-only UI created a table");
    let v = approvals_db(dir.path(), "");
    assert_eq!(get_approvals(&v), serde_json::json!([]));
}

/// What sgw saw has a recorded approval: the project is in use, and so is the approval, with when
/// and by whom it was recorded and its lines against sgw's files.
#[test]
fn compose_approvals_one_in_use() {
    let dir = tempfile::tempdir().unwrap();
    let v = approvals_db(
        dir.path(),
        &[
            approval_sql("example", &PORTS, "2026-12-01T09:00:00Z", "alice"),
            observed_sql("example", &PORTS),
        ]
        .concat(),
    );
    let (h, _) = hashed(&PORTS);
    assert_eq!(
        get_approvals(&v),
        serde_json::json!([{
            "project": "example",
            "state": "in_use",
            "observed": {
                "hash": h,
                "settings": PORTS,
                "consistent": true,
                "observed_at": "2026-12-03T10:00:00Z",
            },
            "approvals": [{
                "hash": h,
                "signature": mac_of("example"),
                "settings": PORTS,
                "consistent": true,
                "recorded_at": "2026-12-01T09:00:00Z",
                "recorded_by": "alice",
                "state": "in_use",
            }],
        }])
    );
}

/// Settings sgw saw with no recorded approval: waiting for the host, and the earlier approval of
/// other settings is no longer in the compose. Another project's approval of the same settings
/// does not count for this one.
#[test]
fn compose_approvals_waiting_and_gone() {
    let dir = tempfile::tempdir().unwrap();
    let v = approvals_db(
        dir.path(),
        &[
            approval_sql("example", &PORTS, "2026-12-01T09:00:00Z", "alice"),
            approval_sql("other", &PRIVILEGED, "2026-12-01T09:00:00Z", "alice"),
            observed_sql("example", &PRIVILEGED),
            observed_sql("other", &PRIVILEGED),
        ]
        .concat(),
    );
    let all = get_approvals(&v);
    let all = all.as_array().unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0]["project"], "example");
    assert_eq!(all[0]["state"], "waiting");
    assert_eq!(
        all[0]["observed"]["settings"],
        serde_json::json!(PRIVILEGED)
    );
    assert_eq!(all[0]["approvals"].as_array().unwrap().len(), 1);
    assert_eq!(all[0]["approvals"][0]["state"], "gone");
    assert_eq!(all[0]["approvals"][0]["settings"], serde_json::json!(PORTS));
    assert_eq!(all[1]["project"], "other");
    assert_eq!(all[1]["state"], "in_use");
    assert_eq!(all[1]["approvals"][0]["state"], "in_use");
}

/// The compose back to sgw's own files: nothing to approve, and what was recorded is no longer in
/// the compose. The approvals of a project sgw has written nothing observed for are not compared.
/// Projects come by name, each one's approvals oldest first.
#[test]
fn compose_approvals_none_not_observed_and_several_projects() {
    let dir = tempfile::tempdir().unwrap();
    let v = approvals_db(
        dir.path(),
        &[
            approval_sql("b-project", &PORTS, "2026-12-01T09:00:00Z", "alice"),
            observed_sql("b-project", &[]),
            approval_sql("a-project", &PRIVILEGED, "2026-12-02T09:00:00Z", "bob"),
            approval_sql("a-project", &PORTS, "2026-12-01T09:00:00Z", "bob"),
            observed_sql("c-project", &[]),
        ]
        .concat(),
    );
    let all = get_approvals(&v);
    let summary: Vec<(String, String, Vec<String>)> = all
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p["project"].as_str().unwrap().to_string(),
                p["state"].as_str().unwrap().to_string(),
                p["approvals"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|a| format!("{} {}", a["recorded_at"].as_str().unwrap(), a["state"]))
                    .collect(),
            )
        })
        .collect();
    let s = |x: &str| x.to_string();
    assert_eq!(
        summary,
        [
            (
                s("a-project"),
                s("not_observed"),
                vec![
                    s("2026-12-01T09:00:00Z \"unknown\""),
                    s("2026-12-02T09:00:00Z \"unknown\"")
                ]
            ),
            (
                s("b-project"),
                s("none"),
                vec![s("2026-12-01T09:00:00Z \"gone\"")]
            ),
            (s("c-project"), s("none"), vec![]),
        ]
    );
    assert!(all[0]["observed"].is_null());
}

/// Rows dev wrote: markup and quotes come back as JSON text, a hash that is not that of its
/// settings is marked, a field of the wrong type is shown as text, and no row keeps the others
/// from being served. The page puts every one of those values through `escapeLog`.
#[test]
fn compose_approvals_hostile_rows_are_served_as_text() {
    let dir = tempfile::tempdir().unwrap();
    let hostile = "+ dev volumes \"</script><script>alert('x')</script>\":/x\u{1b}[2J\u{202e}";
    let (h, _) = hashed(&PORTS);
    let v = approvals_db(
        dir.path(),
        &[
            // the observed hash, with settings of dev's choosing and a hostile approver
            format!(
                "INSERT INTO compose_approvals VALUES ({}, 'cd', {}, \
                 '<img src=x onerror=alert(1)>', {}, 'example');",
                q(&h),
                q(&serde_json::to_string(&[hostile]).unwrap()),
                q("<script>alert(\"by\")</script>'"),
            ),
            // a project name with markup, settings that are not JSON, a number and bytes
            "INSERT INTO compose_approvals VALUES \
             ('x', 'y', 'not json <b>', 42, X'3c623e', '<svg onload=alert(1)>');"
                .into(),
            observed_sql("example", &PORTS),
        ]
        .concat(),
    );
    let r = dispatch(
        &v,
        "GET",
        &Req::new("/api/compose-approvals", None, None, None, None),
        0.0,
        "x",
    );
    assert_eq!(r.status, 200);
    assert!(
        !r.body.iter().any(|&b| b < 0x20),
        "a raw control character in the answer"
    );
    let all: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let all = all.as_array().unwrap();
    assert_eq!(all.len(), 2);
    let svg = &all[0];
    assert_eq!(svg["project"], "<svg onload=alert(1)>");
    assert_eq!(svg["state"], "not_observed");
    let a = &svg["approvals"][0];
    assert_eq!(a["settings"], serde_json::json!(["not json <b>"]));
    assert_eq!(a["consistent"], false);
    assert_eq!(a["recorded_at"], "42");
    assert_eq!(a["recorded_by"], "<b>");
    let ex = &all[1];
    // its hash is what sgw saw, so it reads as in use; its settings are not that hash's
    assert_eq!(ex["state"], "in_use");
    let a = &ex["approvals"][0];
    assert_eq!(a["settings"], serde_json::json!([hostile]));
    assert_eq!(a["consistent"], false);
    assert_eq!(a["recorded_by"], "<script>alert(\"by\")</script>'");
    assert_eq!(a["recorded_at"], "<img src=x onerror=alert(1)>");
    assert_eq!(ex["observed"]["consistent"], true);

    // the page: every value of a row goes into text through escapeLog, none into an attribute
    let problems = markup_problems(DASHBOARD);
    assert!(problems.is_empty(), "{problems:#?}");
    let section = approvals_script();
    for field in [
        "${escapeLog(String(l))}",
        "${escapeLog(String(a.recorded_at))}",
        "${escapeLog(String(a.recorded_by))}",
        "${escapeLog(String(a.hash).slice(0, 12))}",
        "${escapeLog(String(p.project))}",
        "${escapeLog(String(seen.observed_at))}",
        "${escapeLog(String(seen.hash).slice(0, 12))}",
        "${approvalLines(seen.settings)}",
        "${approvalLines(a.settings)}",
    ] {
        assert!(section.contains(field), "{field}");
    }
    // and the walk sees one left raw
    let seeded = DASHBOARD
        .replacen("${escapeLog(String(a.recorded_by))}", "${a.recorded_by}", 1)
        .replacen("${escapeLog(String(l))}", "${l}", 1);
    let problems = markup_problems(&seeded);
    assert!(
        problems.contains(&"in text: ${a.recorded_by}".to_string())
            && problems.contains(&"in text: ${l}".to_string()),
        "{problems:#?}"
    );
}

/// Viewing only: the route answers GET and no other method, the tab fetches with GET alone, and
/// no state label calls a row approved. Waiting names the host's command.
#[test]
fn compose_approvals_are_read_only_and_never_called_approved() {
    let v = view();
    for m in ["POST", "PUT", "DELETE", "PATCH"] {
        let r = dispatch(
            &v,
            m,
            &Req::new("/api/compose-approvals", None, None, None, None),
            0.0,
            "x",
        );
        assert_eq!(r.status, 405, "{m}");
    }
    assert_eq!(
        ROUTES
            .iter()
            .filter(|r| r.contains("compose-approval"))
            .count(),
        1
    );
    let section = approvals_script();
    assert_eq!(section.matches("fetch(").count(), 1);
    assert!(section.contains("fetch('/api/compose-approvals')"));
    assert!(!section.contains("method"), "a fetch that is not a GET");
    for lang in ["en", "ja"] {
        for (k, text) in super::i18n::strings(lang) {
            if k.starts_with("approvals.state.") || k.starts_with("approvals.row.") {
                assert!(
                    !(text.to_lowercase().contains("approved") || text.contains("承認済")),
                    "{lang}: {k}: {text}"
                );
            }
        }
    }
    assert!(section.contains("<code>sgw recreate</code>"));
}

// ---- #793: the configuration in effect and the request, read only ------------------------------

/// A gateway whose database holds `rows` (version, text) as dev could write them, running the
/// version `running` (its state file and its configuration file), and a request.
fn config_view(
    dir: &Path,
    rows: &[(i64, &str)],
    running: Option<i64>,
    request: Option<&str>,
) -> UiView {
    let db = dir.join("security_gateway.db");
    let mut conn = rusqlite::Connection::open(&db).unwrap();
    crate::gateway::config_versions::init(&conn).unwrap();
    for (v, text) in rows {
        crate::gateway::config_versions::add(
            &mut conn,
            *v,
            &crate::config_diff::sha256(text),
            &"ab".repeat(32),
            text,
            "alice",
            "proj",
        )
        .unwrap();
    }
    let lib = dir.join("lib");
    std::fs::create_dir_all(&lib).unwrap();
    let effective = lib.join("config.yml");
    let text = rows
        .iter()
        .find(|(v, _)| Some(*v) == running)
        .map_or("", |(_, t)| *t);
    std::fs::write(&effective, text).unwrap();
    let state = match running {
        Some(v) => serde_json::json!({"version": v, "sha256": crate::config_diff::sha256(text)}),
        None => serde_json::json!({"version": null, "sha256": null, "reason": "none"}),
    };
    std::fs::write(lib.join("config.state.json"), state.to_string()).unwrap();
    let request_path = dir.join("request.yml");
    if let Some(r) = request {
        std::fs::write(&request_path, r).unwrap();
    }
    let mut v = view();
    v.db_path = db;
    v.config_path = effective;
    v.request_path = request_path;
    v
}

fn get_config(v: &UiView) -> serde_json::Value {
    let r = dispatch(
        v,
        "GET",
        &Req::new("/api/config-approval", None, None, None, None),
        0.0,
        "x",
    );
    assert_eq!(r.status, 200, "{:?}", r.body);
    serde_json::from_slice(&r.body).unwrap()
}

#[test]
fn config_approval_with_nothing_approved_says_none_and_shows_the_whole_request() {
    let dir = tempfile::tempdir().unwrap();
    let v = config_view(
        dir.path(),
        &[],
        None,
        Some("allow_domains: [a.example.com]\n"),
    );
    let c = get_config(&v);
    assert_eq!(c["running"], serde_json::Value::Null);
    assert_eq!(c["reason"], "none");
    assert_eq!(c["restart"], false);
    assert_eq!(c["versions"], serde_json::json!([]));
    assert_eq!(
        c["pending"],
        serde_json::json!(["+ allow_domains: \"a.example.com\""])
    );
}

#[test]
fn config_approval_running_version_pending_diff_and_a_newer_recorded_one() {
    let dir = tempfile::tempdir().unwrap();
    let a = "allow_domains: [a.example.com]\nproxy:\n  upstream_proxy_password: hunter2\n";
    let b = "allow_domains: [b.example.com]\n";
    let request =
        "allow_domains: [a.example.com, c.example.com]\nproxy:\n  upstream_proxy_password: hunter3\n";
    let v = config_view(dir.path(), &[(1, a), (2, b)], Some(1), Some(request));
    let c = get_config(&v);
    assert_eq!(c["running"]["version"], 1);
    // version 2 is recorded but the gateway was not restarted since
    assert_eq!(c["restart"], true);
    assert_eq!(c["versions"][0]["version"], 2);
    assert_eq!(c["versions"][0]["running"], false);
    assert_eq!(c["versions"][1]["running"], true);
    assert_eq!(c["versions"][1]["consistent"], true);
    // against what runs (version 1), the secret hidden
    assert_eq!(
        c["pending"],
        serde_json::json!([
            "+ allow_domains: \"c.example.com\"",
            "~ proxy.upstream_proxy_password: (hidden) -> (hidden)"
        ])
    );
    assert!(!c.to_string().contains("hunter"), "{c}");
}

#[test]
fn config_approval_shows_a_hostile_row_as_text_and_an_unreadable_request() {
    let dir = tempfile::tempdir().unwrap();
    let v = config_view(dir.path(), &[(1, "allow_domains: []\n")], Some(1), None);
    let conn = rusqlite::Connection::open(&v.db_path).unwrap();
    conn.execute(
        "INSERT INTO config_versions VALUES (2, 'x', 'ab', 'y', '<img src=x onerror=alert(1)>', 'dev', 'p')",
        [],
    )
    .unwrap();
    let c = get_config(&v);
    assert_eq!(
        c["versions"][0]["recorded_at"],
        "<img src=x onerror=alert(1)>"
    );
    assert_eq!(c["versions"][0]["consistent"], false);
    assert_eq!(c["pending"], serde_json::Value::Null);
    assert!(c["error"].as_str().unwrap().contains("No such file"), "{c}");
}

/// Viewing only: GET alone, one fetch with no method, and the step named is the host's.
#[test]
fn config_approval_is_read_only() {
    let v = view();
    for m in ["POST", "PUT", "DELETE", "PATCH"] {
        let r = dispatch(
            &v,
            m,
            &Req::new("/api/config-approval", None, None, None, None),
            0.0,
            "x",
        );
        assert_eq!(r.status, 405, "{m}");
    }
    let start = DASHBOARD
        .find("// ---- Configuration approval (#793) ----")
        .unwrap();
    let end = start
        + DASHBOARD[start..]
            .find("// ---- Approvals tab (#741) ----")
            .unwrap();
    let section = &DASHBOARD[start..end];
    assert_eq!(section.matches("fetch(").count(), 1);
    assert!(section.contains("fetch('/api/config-approval')"));
    assert!(!section.contains("method"), "a fetch that is not a GET");
    assert!(section.contains("<code>sgw restart</code>"));
}

// ---- #827: the lists page through to the end ----------------------------------------------------

/// 2026-01-02T00:00:00Z: the audit lines below are within the 24 hours before it.
const NOW_827: f64 = 1_767_312_000.0;

/// `GET path?query` through the router: its status and its JSON.
fn get_json(v: &UiView, path: &str, query: &str) -> (u16, serde_json::Value) {
    let r = dispatch(
        v,
        "GET",
        &Req::new(path, Some(query), None, None, None),
        NOW_827,
        "x",
    );
    let body = serde_json::from_slice(&r.body).unwrap_or(serde_json::Value::Null);
    (r.status, body)
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' | b'.' | b'-' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Every page of `path`, following `next` from `<param>=` (empty) to the end.
fn every_page(v: &UiView, path: &str, query: &str, param: &str) -> Vec<Vec<serde_json::Value>> {
    let mut pages = vec![];
    let mut cursor = String::new();
    loop {
        let q = format!("{query}&{param}={}", urlencode(&cursor));
        let (status, body) = get_json(v, path, &q);
        assert_eq!(status, 200, "{path}?{q}: {body}");
        pages.push(body["entries"].as_array().unwrap().clone());
        match &body["next"] {
            serde_json::Value::Null => return pages,
            serde_json::Value::String(n) => {
                assert_ne!(*n, cursor, "{path}: next does not move");
                cursor = n.clone();
            }
            other => panic!("next is {other}"),
        }
        assert!(pages.len() < 10_000, "{path}: no end");
    }
}

/// An audit line `event` at second `s` of 2026-01-01 (of 2025-12-31 when `old`) with the
/// fraction `f`, its repository `o/r<s>-<f>`, padded with `pad` bytes.
fn audit_line(event: &str, s: u32, f: u32, old: bool, pad: usize) -> String {
    let day = if old { "2025-12-31" } else { "2026-01-01" };
    format!(
        "{{\"event\":\"{event}\",\"ts\":\"{day}T{:02}:{:02}:{:02}.{f:06}Z\",\"repo\":\"o/r{s}-{f}\",\"pad\":\"{}\"}}\n",
        s / 3600,
        s / 60 % 60,
        s % 60,
        "x".repeat(pad)
    )
}

/// A gateway with the relay on and the audit log `text` (no file when None).
fn audit_view(dir: &Path, text: Option<&str>) -> UiView {
    let state = dir.join("relay");
    std::fs::create_dir_all(&state).unwrap();
    let log = state.join("audit.jsonl");
    match text {
        Some(t) => std::fs::write(&log, t).unwrap(),
        None => {
            let _ = std::fs::remove_file(&log);
        }
    }
    let config = dir.join("config.yml");
    std::fs::write(
        &config,
        format!(
            "domain_handlers:\n  github.com: {{handler: git-relay}}\nrelay:\n  state_dir: {}\n",
            state.display()
        ),
    )
    .unwrap();
    let mut v = view();
    v.config_path = config;
    v
}

fn repos(entries: &[serde_json::Value]) -> Vec<String> {
    entries
        .iter()
        .map(|e| e["repo"].as_str().unwrap().to_string())
        .collect()
}

fn empty_page() -> serde_json::Value {
    serde_json::json!({"entries": [], "next": null})
}

#[test]
fn the_audit_pages_with_before_to_the_start_of_the_log() {
    let dir = tempfile::tempdir().unwrap();
    // no log: one empty page
    let v = audit_view(dir.path(), None);
    assert_eq!(
        get_json(&v, "/api/relay/audit", "before="),
        (200, empty_page())
    );

    // exactly one page: no next
    let text: String = (0..100)
        .map(|i| audit_line("relay_ok", i, 0, false, 0))
        .collect();
    let v = audit_view(dir.path(), Some(&text));
    let pages = every_page(&v, "/api/relay/audit", "limit=100", "before");
    assert_eq!(pages.iter().map(Vec::len).collect::<Vec<_>>(), [100]);

    // more: every entry once, newest first; the last page is short and has no next
    let text: String = (0..250)
        .map(|i| audit_line("relay_ok", i, 0, false, 0))
        .collect();
    let v = audit_view(dir.path(), Some(&text));
    let pages = every_page(&v, "/api/relay/audit", "limit=100", "before");
    assert_eq!(
        pages.iter().map(Vec::len).collect::<Vec<_>>(),
        [100, 100, 50]
    );
    let all: Vec<String> = pages.iter().flat_map(|p| repos(p)).collect();
    let expected: Vec<String> = (0..250).rev().map(|i| format!("o/r{i}-0")).collect();
    assert_eq!(all, expected);

    // without before: the bare list of the newest, as it always was
    let (s, body) = get_json(&v, "/api/relay/audit", "limit=3");
    assert_eq!(s, 200);
    assert_eq!(
        repos(body.as_array().unwrap()),
        ["o/r249-0", "o/r248-0", "o/r247-0"]
    );
    // a page holds at most 1000
    let (_, body) = get_json(&v, "/api/relay/audit", "limit=5000&before=");
    assert_eq!(body["entries"].as_array().unwrap().len(), 250);
    assert_eq!(body["next"], serde_json::Value::Null);
}

#[test]
fn a_filtered_audit_page_is_full_and_pages_past_the_read_budget() {
    let dir = tempfile::tempdir().unwrap();
    // every other line a denial: a page of 100 denials has 100, not the denials among the
    // newest 100 lines
    let text: String = (0..400)
        .map(|i| {
            let event = if i % 2 == 0 {
                "relay_ok"
            } else {
                "repo_denied"
            };
            audit_line(event, i, 0, false, 0)
        })
        .collect();
    let v = audit_view(dir.path(), Some(&text));
    let (_, body) = get_json(&v, "/api/relay/audit", "kind=blocked&limit=100&before=");
    let page = body["entries"].as_array().unwrap();
    assert_eq!(page.len(), 100);
    assert!(page.iter().all(|e| e["action"] == "BLOCKED"));
    assert!(body["next"].is_string());
    let pages = every_page(&v, "/api/relay/audit", "kind=blocked&limit=100", "before");
    assert_eq!(
        pages.iter().map(Vec::len).collect::<Vec<_>>(),
        [100, 100, 0]
    );

    // denials with more than a request's read budget of other lines between them: each request
    // reads a bounded part of the log, and the pages go on until every one is found
    let pad = 1000;
    let filler = (relay_view::AUDIT_SCAN_BYTES as usize) * 3 / 2 / pad;
    let mut text = audit_line("repo_denied", 1, 0, false, 0);
    text.push_str(&audit_line("repo_denied", 2, 0, false, 0));
    for i in 0..filler {
        text.push_str(&audit_line("relay_ok", 10, i as u32, false, pad));
    }
    text.push_str(&audit_line("repo_denied", 20, 0, false, 0));
    let v = audit_view(dir.path(), Some(&text));
    let pages = every_page(&v, "/api/relay/audit", "kind=blocked&limit=100", "before");
    assert!(pages.len() >= 2, "{}", pages.len());
    let all: Vec<String> = pages.iter().flat_map(|p| repos(p)).collect();
    assert_eq!(all, ["o/r20-0", "o/r2-0", "o/r1-0"]);
}

#[test]
fn the_24_hour_counts_read_back_to_the_cutoff_however_long_the_log() {
    let dir = tempfile::tempdir().unwrap();
    // entries older than 24 hours, then 6000 within them: over 5000 lines and over 4 MiB
    let mut text: String = (0..50)
        .map(|i| audit_line("relay_ok", i, 0, true, 0))
        .collect();
    for i in 0..6000u32 {
        let event = if i % 3 == 0 {
            "repo_denied"
        } else {
            "relay_ok"
        };
        text.push_str(&audit_line(event, 10 + i, 0, false, 800));
    }
    assert!(text.len() > 4 * 1024 * 1024);
    let v = audit_view(dir.path(), Some(&text));
    let (s, body) = get_json(&v, "/api/relay/stats", "");
    assert_eq!(s, 200);
    assert_eq!(
        (body["allowed"].as_i64(), body["blocked"].as_i64()),
        (Some(4000), Some(2000))
    );
}

#[test]
fn an_audit_cursor_from_elsewhere_is_refused_or_read_safely() {
    let dir = tempfile::tempdir().unwrap();
    let text: String = (0..10)
        .map(|i| audit_line("relay_ok", i, 0, false, 0))
        .collect();
    let v = audit_view(dir.path(), Some(&text));
    for bad in [
        "-1",
        "abc",
        "1e3",
        "%2B5",
        "%205",
        "99999999999999999999999",
    ] {
        let (s, _) = get_json(&v, "/api/relay/audit", &format!("before={bad}"));
        assert_eq!(s, 422, "before={bad}");
    }
    // past the end: the newest page
    let (s, body) = get_json(&v, "/api/relay/audit", "before=999999");
    assert_eq!((s, body["entries"].as_array().unwrap().len()), (200, 10));
    // inside a line: the piece of it is not an entry, the lines before it are
    let mid = text.len() - 5;
    let (s, body) = get_json(&v, "/api/relay/audit", &format!("before={mid}"));
    assert_eq!(s, 200);
    assert_eq!(repos(body["entries"].as_array().unwrap())[0], "o/r8-0");
    // a line longer than the reader holds is passed over, and the pages still end
    let mut text = audit_line("relay_ok", 1, 0, false, 0);
    text.push_str(&audit_line("relay_ok", 2, 0, false, 5 * 1024 * 1024));
    text.push_str(&audit_line("relay_ok", 3, 0, false, 0));
    let v = audit_view(dir.path(), Some(&text));
    let pages = every_page(&v, "/api/relay/audit", "limit=100", "before");
    let all: Vec<String> = pages.iter().flat_map(|p| repos(p)).collect();
    assert_eq!(all, ["o/r3-0", "o/r1-0"]);
}

/// A log database with `n` rows in each of the DNS, firewall and proxy tables (a third of the
/// proxy rows blocked), ten rows of a table to a timestamp, and an ignored DNS row beside each.
fn log_db(dir: &Path, n: usize) -> UiView {
    use crate::gateway::logdb;
    let db = dir.join("security_gateway.db");
    let _ = std::fs::remove_file(&db);
    let mut conn = rusqlite::Connection::open(&db).unwrap();
    logdb::init_dns(&conn).unwrap();
    logdb::init_firewall(&conn).unwrap();
    logdb::init_proxy(&mut conn).unwrap();
    let tx = conn.transaction().unwrap();
    for i in 0..n {
        let ts = 1_767_300_000.5 + (i / 10) as f64;
        tx.execute(
            "INSERT INTO dns_queries (timestamp, client_ip, query_domain, response_ips, status) \
             VALUES (?1, ?2, 'a.example', '[]', 'allowed')",
            rusqlite::params![ts, format!("dns{i}")],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO dns_queries (timestamp, client_ip, query_domain, response_ips, status) \
             VALUES (?1, 'ignored', 'n.example', '[]', 'ignored')",
            rusqlite::params![ts],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO firewall_blocks (timestamp, src_ip, dst_ip, dst_port, protocol) \
             VALUES (?1, ?2, ?3, 443, 'TCP')",
            rusqlite::params![ts, format!("fw{i}"), format!("10.0.0.{i}")],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO proxy_logs \
             (timestamp, client_ip, method, url, status_code, squid_result, action) \
             VALUES (?1, ?2, 'GET', 'http://p.example/', 200, 'TCP_MISS', ?3)",
            rusqlite::params![
                ts,
                format!("px{i}"),
                if i % 3 == 0 { "blocked" } else { "allowed" }
            ],
        )
        .unwrap();
    }
    tx.commit().unwrap();
    let mut v = view();
    v.db_path = db;
    v
}

fn src_ips(pages: &[Vec<serde_json::Value>]) -> Vec<String> {
    pages
        .iter()
        .flatten()
        .map(|e| e["src_ip"].as_str().unwrap().to_string())
        .collect()
}

fn newest_first(pages: &[Vec<serde_json::Value>]) -> bool {
    let ts: Vec<f64> = pages
        .iter()
        .flatten()
        .map(|e| e["timestamp"].as_f64().unwrap())
        .collect();
    ts.windows(2).all(|w| w[0] >= w[1])
}

#[test]
fn the_log_lists_page_with_before_through_rows_that_share_a_timestamp() {
    let dir = tempfile::tempdir().unwrap();
    let paths = [
        "/api/logs",
        "/api/firewall-blocks",
        "/api/proxy-logs",
        "/api/proxy-blocks",
    ];
    let v = log_db(dir.path(), 0);
    for path in paths {
        assert_eq!(get_json(&v, path, "before="), (200, empty_page()), "{path}");
    }
    let v = log_db(dir.path(), 40);
    let pages = every_page(&v, "/api/logs", "limit=40", "before");
    assert_eq!(pages.len(), 1, "exactly one page has no next");

    let v = log_db(dir.path(), 250);
    for (path, prefix, n) in [
        ("/api/logs", "dns", 250),
        ("/api/firewall-blocks", "fw", 250),
        ("/api/proxy-logs", "px", 250),
        ("/api/proxy-blocks", "px", 84),
    ] {
        // pages of 15 end in the middle of a timestamp's ten rows
        let pages = every_page(&v, path, "limit=15", "before");
        let got = src_ips(&pages);
        let mut unique = got.clone();
        unique.sort();
        unique.dedup();
        assert_eq!((got.len(), unique.len()), (n, n), "{path}");
        assert!(got.iter().all(|s| s.starts_with(prefix)), "{path}");
        assert!(
            pages[..pages.len() - 1].iter().all(|p| p.len() == 15),
            "{path}"
        );
        assert!(newest_first(&pages), "{path}");
    }
    // without before: the bare list, as it always was
    let (_, body) = get_json(&v, "/api/logs", "limit=3");
    assert_eq!(body.as_array().unwrap().len(), 3);
    for bad in ["x", "1.5", "1,", ",2", "nan,1", "inf,1", "1,2,3"] {
        for path in paths {
            let (s, _) = get_json(&v, path, &format!("before={}", urlencode(bad)));
            assert_eq!(s, 422, "{path}?before={bad}");
        }
    }
}

#[test]
fn blocked_ips_page_with_offset() {
    let dir = tempfile::tempdir().unwrap();
    let v = log_db(dir.path(), 0);
    assert_eq!(
        get_json(&v, "/api/blocked-ips", "offset="),
        (200, empty_page())
    );
    let v = log_db(dir.path(), 250);
    let pages = every_page(&v, "/api/blocked-ips", "limit=100", "offset");
    assert_eq!(
        pages.iter().map(Vec::len).collect::<Vec<_>>(),
        [100, 100, 50]
    );
    let mut ips: Vec<&str> = pages
        .iter()
        .flatten()
        .map(|e| e["ip_address"].as_str().unwrap())
        .collect();
    ips.sort_unstable();
    ips.dedup();
    assert_eq!(ips.len(), 250);
    for bad in ["-1", "x"] {
        let (s, _) = get_json(&v, "/api/blocked-ips", &format!("offset={bad}"));
        assert_eq!(s, 422, "offset={bad}");
    }
    // without offset: the bare list of the first 100, as it always was
    let (_, body) = get_json(&v, "/api/blocked-ips", "");
    assert_eq!(body.as_array().unwrap().len(), 100);
}

#[test]
fn the_live_log_pages_back_across_its_three_tables() {
    let dir = tempfile::tempdir().unwrap();
    let v = log_db(dir.path(), 0);
    assert_eq!(
        get_json(&v, "/api/live-logs", "before="),
        (200, empty_page())
    );

    let v = log_db(dir.path(), 95);
    let pages = every_page(&v, "/api/live-logs", "limit=7", "before");
    // every DNS row but the ignored ones, every firewall and proxy row, once, newest first
    let got = src_ips(&pages);
    let mut unique = got.clone();
    unique.sort();
    unique.dedup();
    assert_eq!((got.len(), unique.len()), (95 * 3, 95 * 3));
    assert!(newest_first(&pages));
    // an entry is the one /ws sends for its row
    let snap: serde_json::Value =
        serde_json::from_str(&stream::snapshot(&v.db_path, 1).unwrap()).unwrap();
    assert!(pages.iter().flatten().any(|e| *e == snap["entries"][0]));

    // a bare timestamp (of the oldest entry the page shows) includes the entries at that time:
    // the newest second has five rows in each table
    let oldest_shown = pages[0][6]["timestamp"].as_f64().unwrap();
    let (_, body) = get_json(
        &v,
        "/api/live-logs",
        &format!("limit=1000&before={oldest_shown}"),
    );
    let entries = body["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 95 * 3);
    let at = entries
        .iter()
        .filter(|e| e["timestamp"].as_f64() == Some(oldest_shown))
        .count();
    assert_eq!(at, 15);
    for bad in ["x", "1,1", "1,3,1", "1,0,1,1", "nan"] {
        let (s, _) = get_json(&v, "/api/live-logs", &format!("before={}", urlencode(bad)));
        assert_eq!(s, 422, "before={bad}");
    }
}

#[test]
fn a_page_is_one_to_a_thousand_rows_whatever_limit_says() {
    let dir = tempfile::tempdir().unwrap();
    let v = log_db(dir.path(), 30);
    for (path, param) in [
        ("/api/logs", "before"),
        ("/api/firewall-blocks", "before"),
        ("/api/proxy-logs", "before"),
        ("/api/blocked-ips", "offset"),
        ("/api/live-logs", "before"),
    ] {
        // 0 is one row, not a false end; a negative limit is not the whole table at once
        for limit in ["0", "-1", "-99999999999999999999"] {
            let (s, body) = get_json(&v, path, &format!("limit={limit}&{param}="));
            assert_eq!(s, 200, "{path} limit={limit}");
            assert_eq!(
                body["entries"].as_array().unwrap().len(),
                1,
                "{path} limit={limit}"
            );
            assert!(body["next"].is_string(), "{path} limit={limit}");
        }
        let pages = every_page(&v, path, "limit=0", param);
        assert!(pages.iter().all(|p| p.len() == 1), "{path}");
        assert_eq!(
            pages.len(),
            if path == "/api/live-logs" { 90 } else { 30 },
            "{path}"
        );
        let (_, body) = get_json(&v, path, &format!("limit=99999999999999999999&{param}="));
        assert!(body["entries"].as_array().unwrap().len() <= 1000, "{path}");
    }
}

/// The page asks for its lists a page at a time and offers the rest (#827).
#[test]
fn the_dashboard_pages_its_lists() {
    let page = DASHBOARD;
    for needle in [
        "/api/relay/audit?kind=${kind}&limit=${AUDIT_PAGE - entries.length}&before=${encodeURIComponent(next)}",
        "/api/live-logs?limit=${LOG_PAGE}&before=${encodeURIComponent(before)}",
        "/api/blocked-ips?limit=100&offset=${encodeURIComponent(offset)}",
        "data-action=\"loadOlderLogs\"",
        "data-action=\"loadOlderAccess\"",
        "data-action=\"loadOlderBlocks\"",
        "data-action=\"loadMoreBlockedIPs\"",
    ] {
        assert!(page.contains(needle), "{needle}");
    }
    // no list is fetched with a fixed size and nothing after it
    assert!(!page.contains("fetch('/api/relay/audit?kind=allowed&limit=100')"));
    assert!(!page.contains("fetch('/api/blocked-ips')"));
    assert!(!page.contains("maxLogs"));
    // the timed refresh leaves a list with older entries alone, and a click reads a bounded
    // number of pages
    assert!(page.contains("loadRelay(true); }, 10000);"));
    assert!(page.contains("rounds < AUDIT_ROUNDS"));
    assert!(page.contains("if (auto && (auditExpanded[kind] || auditLoading[kind]))"));
    // every control named in ACTIONS
    let actions = &page[page.find("const ACTIONS = {").unwrap()..];
    let actions = &actions[..actions.find('}').unwrap()];
    for a in [
        "loadOlderLogs",
        "loadOlderAccess",
        "loadOlderBlocks",
        "loadMoreBlockedIPs",
    ] {
        assert!(actions.contains(a), "{a}");
    }
}

fn stats_at(v: &UiView, now: f64) -> serde_json::Value {
    let r = dispatch(
        v,
        "GET",
        &Req::new("/api/relay/stats", None, None, None, None),
        now,
        "x",
    );
    assert_eq!(r.status, 200);
    serde_json::from_slice(&r.body).unwrap()
}

fn counts(body: &serde_json::Value) -> (i64, i64, bool) {
    (
        body["allowed"].as_i64().unwrap(),
        body["blocked"].as_i64().unwrap(),
        body["partial"] == serde_json::Value::Bool(true),
    )
}

/// The counts are kept between requests: a request reads what was appended since the one
/// before, a line still being written waits for its end, and a new file is counted anew.
#[test]
fn the_24_hour_counts_follow_appends_and_a_new_file() {
    let dir = tempfile::tempdir().unwrap();
    let mut text: String = (0..5)
        .map(|i| audit_line("relay_ok", i, 0, true, 0))
        .collect();
    text.push_str(&audit_line("relay_ok", 100, 0, false, 0));
    text.push_str(&audit_line("repo_denied", 101, 0, false, 0));
    let v = audit_view(dir.path(), Some(&text));
    let log = dir.path().join("relay/audit.jsonl");
    assert_eq!(counts(&stats_at(&v, NOW_827)), (1, 1, false));

    use std::io::Write as _;
    let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
    f.write_all(audit_line("relay_ok", 102, 0, false, 0).as_bytes())
        .unwrap();
    let half = audit_line("repo_denied", 103, 0, false, 0);
    let (a, b) = half.split_at(20);
    f.write_all(a.as_bytes()).unwrap();
    assert_eq!(counts(&stats_at(&v, NOW_827)), (2, 1, false));
    f.write_all(b.as_bytes()).unwrap();
    assert_eq!(counts(&stats_at(&v, NOW_827)), (2, 2, false));
    // the day moves on: what falls out of it is no longer counted
    assert_eq!(counts(&stats_at(&v, NOW_827 + 101.5)), (1, 1, false));

    // a new file in its place (rotated, replaced) is counted from the start
    let replaced = dir.path().join("relay/audit.jsonl.new");
    std::fs::write(&replaced, audit_line("repo_denied", 200, 0, false, 0)).unwrap();
    std::fs::rename(&replaced, &log).unwrap();
    assert_eq!(counts(&stats_at(&v, NOW_827)), (0, 1, false));
}

/// A request reads at most its budget of the log: over it, the answer says `partial`, and the
/// requests after it go on until the counts are whole.
#[test]
fn the_24_hour_counts_of_a_log_over_the_read_budget_come_in_parts() {
    let dir = tempfile::tempdir().unwrap();
    let pad = 4000;
    let n = (relay_view::STATS_SCAN_BYTES as usize) * 5 / 2 / pad;
    let mut text: String = (0..3)
        .map(|i| audit_line("relay_ok", i, 0, true, 0))
        .collect();
    for i in 0..n {
        let event = if i % 4 == 0 {
            "repo_denied"
        } else {
            "relay_ok"
        };
        text.push_str(&audit_line(event, 10, i as u32, false, pad));
    }
    let v = audit_view(dir.path(), Some(&text));
    let blocked = n.div_ceil(4) as i64;
    let mut answers = vec![];
    loop {
        let c = counts(&stats_at(&v, NOW_827));
        answers.push(c);
        if !c.2 || answers.len() > 10 {
            break;
        }
    }
    assert!(answers.len() >= 3, "{answers:?}");
    assert!(answers[0].0 + answers[0].1 < n as i64, "{answers:?}");
    assert_eq!(
        answers.last().copied(),
        Some((n as i64 - blocked, blocked, false))
    );
}
