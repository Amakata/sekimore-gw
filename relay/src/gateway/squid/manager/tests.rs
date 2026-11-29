//! The orchestrator's proxy part, against a socket answering as the relay's control socket does:
//! `tests/unit/test_proxy_credential_hold.py` (PR #536's truth table) and the credential watcher's
//! cases of `tests/unit/test_orchestrator.py`. The comparison with Python, step by step, is the
//! harness's (`relay/tests/equivalence/squid.rs`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use super::*;
use crate::gateway::runner::testing::Recording;
use crate::gateway::runner::Output;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Literal,
    Reference,
    Empty,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum StoreKind {
    WithKeys,
    WithoutKeys,
    Locked,
    Unavailable,
}

type Values = Arc<Mutex<Option<HashMap<String, String>>>>;

/// A control socket: `None` answers "locked" to everything.
struct Store {
    dir: tempfile::TempDir,
    values: Values,
}

impl Store {
    fn start(values: Option<HashMap<String, String>>) -> Store {
        let dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(dir.path().join("control.sock")).unwrap();
        let values: Values = Arc::new(Mutex::new(values));
        let v = values.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut conn) = conn else { return };
                let mut buf = Vec::new();
                let mut b = [0u8; 1];
                while conn.read(&mut b).unwrap_or(0) == 1 && b[0] != b'\n' {
                    buf.push(b[0]);
                }
                let req: serde_json::Value = serde_json::from_slice(&buf).unwrap();
                let reply = match &*v.lock().unwrap() {
                    None => serde_json::json!({"ok": false, "message": "locked", "code": "locked"}),
                    Some(values) => {
                        let key = format!(
                            "{}/{}",
                            req["namespace"].as_str().unwrap(),
                            req["name"].as_str().unwrap()
                        );
                        match values.get(&key) {
                            Some(val) => {
                                serde_json::json!({"ok": true, "message": key, "data": val})
                            }
                            None => {
                                serde_json::json!({"ok": false, "message": "no", "code": "not_found"})
                            }
                        }
                    }
                };
                let _ = conn.write_all(format!("{reply}\n").as_bytes());
            }
        });
        Store { dir, values }
    }

    /// Nothing listens there, as before the relay binds its socket.
    fn absent() -> Store {
        Store {
            dir: tempfile::tempdir().unwrap(),
            values: Arc::default(),
        }
    }

    fn client(&self) -> StoreClient {
        StoreClient::new(self.dir.path().join("control.sock"))
    }

    fn set(&self, values: Option<HashMap<String, String>>) {
        *self.values.lock().unwrap() = values;
    }
}

fn config(user: Kind, password: Kind) -> Settings {
    let mut proxy =
        "proxy:\n  enabled: true\n  upstream_proxy: proxy.example.com:8080\n".to_string();
    match user {
        Kind::Literal => proxy.push_str("  upstream_proxy_username: alice\n"),
        Kind::Reference => proxy.push_str("  upstream_proxy_username: '{corp_user}'\n"),
        Kind::Empty => {}
    }
    match password {
        Kind::Literal => proxy.push_str("  upstream_proxy_password: config-pw\n"),
        Kind::Reference => proxy.push_str("  upstream_proxy_password: '{corp_pass}'\n"),
        Kind::Empty => {}
    }
    let text = format!(
        "allow_domains: [github.com]\ndomain_handlers:\n  github.com: {{handler: git-relay}}\n{proxy}relay:\n  project:\n    name: t\n    repos:\n      - {{name: Org/Repo, mode: read-write}}\n"
    );
    crate::settings::parse(&text, &|_| None).unwrap()
}

fn stored(user: Kind, password: Kind) -> HashMap<String, String> {
    let u = if user == Kind::Reference {
        "var/corp_user"
    } else {
        "var/proxy_user"
    };
    let p = if password == Kind::Reference {
        "var/corp_pass"
    } else {
        "var/proxy_password"
    };
    [
        (u.to_string(), "stored-user".to_string()),
        (p.to_string(), "stored-pw".to_string()),
    ]
    .into()
}

struct Started {
    manager: SquidManager,
    journal: Journal,
    store: Store,
    _dir: tempfile::TempDir,
}

fn start(settings: Settings, store: Store) -> Started {
    let dir = tempfile::tempdir().unwrap();
    let paths = SquidPaths {
        template: PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../config/squid/squid.conf.template"),
        template_fallback: None,
        output: dir.path().join("squid.conf"),
        error_templates: dir.path().join("errors"),
    };
    let journal = Journal::recording();
    let manager = SquidManager::new(
        settings,
        &[],
        paths,
        store.client(),
        Box::new(Recording::new(|_| Ok(Output::default()))),
        journal.clone(),
    );
    Started {
        manager,
        journal,
        store,
        _dir: dir,
    }
}

/// The pair Squid presents and whether it holds.
fn presented(m: &mut SquidManager) -> (Option<(String, String)>, bool) {
    let q = m.squid().unwrap();
    let pair = match (&q.username, &q.password) {
        (Some(u), Some(p)) if !u.expose().is_empty() && !p.expose().is_empty() => {
            Some((u.expose().to_string(), p.expose().to_string()))
        }
        _ => None,
    };
    (pair, q.hold_for_store)
}

/// PR #536's table: (what Squid presents, the hold), the same at start and after a check.
fn expected(user: Kind, password: Kind, store: StoreKind) -> (Option<(String, String)>, bool) {
    let both_literal = user == Kind::Literal && password == Kind::Literal;
    let config = Some(("alice".to_string(), "config-pw".to_string()));
    match store {
        StoreKind::WithKeys => (Some(("stored-user".into(), "stored-pw".into())), false),
        StoreKind::WithoutKeys => (if both_literal { config } else { None }, false),
        StoreKind::Locked | StoreKind::Unavailable => {
            if both_literal {
                (config, false)
            } else {
                (None, true)
            }
        }
    }
}

#[test]
fn the_hold_follows_where_the_credential_lives() {
    use Kind::*;
    for user in [Literal, Reference, Empty] {
        for password in [Literal, Reference, Empty] {
            for kind in [
                StoreKind::WithKeys,
                StoreKind::WithoutKeys,
                StoreKind::Locked,
                StoreKind::Unavailable,
            ] {
                let store = match kind {
                    StoreKind::WithKeys => Store::start(Some(stored(user, password))),
                    StoreKind::WithoutKeys => Store::start(Some(HashMap::new())),
                    StoreKind::Locked => Store::start(None),
                    StoreKind::Unavailable => Store::absent(),
                };
                let mut s = start(config(user, password), store);
                let want = expected(user, password, kind);
                let at = format!("{user:?} {password:?} {kind:?}");
                assert_eq!(presented(&mut s.manager), want, "{at} at start");
                s.manager.credential_tick();
                assert_eq!(presented(&mut s.manager), want, "{at} after a check");
            }
        }
    }
}

#[test]
fn an_unusable_stored_credential_holds_from_the_start_and_is_said_once() {
    let store = Store::start(Some(
        [("var/proxy_user".to_string(), "al ice".to_string())].into(),
    ));
    let mut s = start(config(Kind::Empty, Kind::Empty), store);
    assert_eq!(presented(&mut s.manager), (None, true));
    let said: Vec<_> = s
        .journal
        .take()
        .into_iter()
        .filter(|e| e.level == log::Level::Error)
        .collect();
    assert_eq!(said.len(), 1);
    assert!(said[0].message.contains("not printable ASCII"));
    s.manager.credential_tick();
    assert_eq!(presented(&mut s.manager), (None, true));
    assert!(s
        .journal
        .take()
        .iter()
        .all(|e| e.level != log::Level::Error));
}

// test_orchestrator.py describe_the_proxy_credential_watcher / describe_the_store_hold
#[test]
fn the_watcher_applies_once_keeps_through_a_lock_and_reapplies_a_change() {
    let pair = |p: &str| -> HashMap<String, String> {
        [
            ("var/proxy_user".to_string(), "stored".to_string()),
            ("var/proxy_password".to_string(), p.to_string()),
        ]
        .into()
    };
    let mut s = start(config(Kind::Empty, Kind::Empty), Store::start(None));
    assert_eq!(presented(&mut s.manager), (None, true));
    s.manager.credential_tick();
    s.store.set(Some(pair("sekret")));
    for _ in 0..3 {
        s.manager.credential_tick();
    }
    let want = Some(("stored".to_string(), "sekret".to_string()));
    assert_eq!(presented(&mut s.manager), (want.clone(), false));
    let messages: Vec<String> = s.journal.take().into_iter().map(|e| e.message).collect();
    assert_eq!(
        messages
            .iter()
            .filter(|m| m.contains("applied to Squid"))
            .count(),
        1
    );
    assert_eq!(
        messages.iter().filter(|m| m.contains(" -> ")).count(),
        1,
        "{messages:?}"
    );
    // a lock never takes the credential away
    s.store.set(None);
    s.manager.credential_tick();
    assert_eq!(presented(&mut s.manager), (want, false));
    assert_eq!(s.manager.credential_state(), CredentialState::Locked);
    // a rotated one is applied
    s.store.set(Some(pair("rotated")));
    s.manager.credential_tick();
    assert_eq!(
        presented(&mut s.manager).0,
        Some(("stored".into(), "rotated".into()))
    );
}

#[test]
fn which_watchers_initialize_starts() {
    let no_relay = crate::settings::parse(
        "proxy:\n  enabled: true\n  upstream_proxy: 10.1.2.3:8080\n",
        &|_| None,
    )
    .unwrap();
    let s = start(no_relay, Store::absent());
    assert!(!s.manager.credential_watch_wanted());
    assert_eq!(s.manager.upstream_host_to_watch(), None);
    let s = start(config(Kind::Empty, Kind::Empty), Store::absent());
    assert!(s.manager.credential_watch_wanted());
    assert_eq!(
        s.manager.upstream_host_to_watch().as_deref(),
        Some("proxy.example.com")
    );
    let disabled = crate::settings::parse(
        "proxy:\n  enabled: false\n  upstream_proxy: proxy.example.com:8080\n",
        &|_| None,
    )
    .unwrap();
    let mut s = start(disabled, Store::absent());
    assert!(s.manager.squid().is_none());
    assert_eq!(s.manager.upstream_host_to_watch(), None);
}
