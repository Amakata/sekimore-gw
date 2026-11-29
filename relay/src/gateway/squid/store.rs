//! `src/secret_store.py`: reading a secret out of the relay's store, over its control socket.
//!
//! Only `serve` holds the store's key (S8), so the gateway's process never opens the database: it
//! asks the socket, one line of JSON each way, as the Python gateway does. The store starts locked,
//! so [`Answer::Locked`] is an ordinary answer; [`StoreError`] is for a socket that cannot be
//! reached or answers something unusable.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

use super::py_oserror;
use crate::settings::Secret;

/// `CODE_NOT_FOUND` / `CODE_LOCKED`: the relay's `code`, read instead of its prose.
pub const CODE_NOT_FOUND: &str = "not_found";
pub const CODE_LOCKED: &str = "locked";

/// The record from before the per-person values (`proxy/upstream`).
pub const PROXY_NAMESPACE: &str = "proxy";
pub const PROXY_NAME: &str = "upstream";

/// #334: the per-person values, and the two the credential lives in by default.
pub const VAR_NAMESPACE: &str = "var";
pub const VAR_PROXY_USER: &str = "proxy_user";
pub const VAR_PROXY_PASSWORD: &str = "proxy_password";

/// `CONTROL_SOCK_PATH`: `SEKIMORE_CONTROL_SOCK`, or the relay's default.
pub fn control_sock_path() -> PathBuf {
    PathBuf::from(
        std::env::var("SEKIMORE_CONTROL_SOCK")
            .unwrap_or_else(|_| "/data/relay/control.sock".into()),
    )
}

/// One reply is one line; this bounds a socket that never ends one (`_MAX_REPLY`).
const MAX_REPLY: usize = 1024 * 1024;
/// `_TIMEOUT_SECONDS`, for each of connecting, sending and every read.
const TIMEOUT: Duration = Duration::from_secs(5);

/// `reference()`: the key a field names when the whole field (stripped) is `{key}`: segments of
/// `[A-Za-z0-9._-]` joined by `/`, none `.` or `..`, at most 128 characters.
pub fn reference(field: Option<&str>) -> Option<String> {
    let f = crate::settings::py::strip(field.filter(|f| !f.is_empty())?);
    let key = f.strip_prefix('{')?.strip_suffix('}')?;
    if key.is_empty() || key.chars().count() > 128 {
        return None;
    }
    let ok = key.split('/').all(|s| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    });
    ok.then(|| key.to_string())
}

/// `literal()`: a field as a literal value; None when it is empty or a `{key}` reference.
pub fn literal(field: Option<&Secret>) -> Option<&Secret> {
    let f = field?;
    if f.expose().is_empty() || reference(Some(f.expose())).is_some() {
        return None;
    }
    Some(f)
}

/// `credential_problem()`: why Squid cannot present this credential (#533). Names the problem,
/// never the value. (A lone surrogate, Python's other answer, cannot be in a Rust string.)
pub fn credential_problem(username: &str, password: &str) -> Option<String> {
    for (what, value) in [("user name", username), ("password", password)] {
        if value.contains('\0') {
            return Some(format!(
                "the {what} contains a NUL character, which Squid's login= cannot carry"
            ));
        }
    }
    None
}

/// `SecretStoreError`: holds `str(e)`, which never carries a secret's value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError(pub String);

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// `get_secret`'s three outcomes.
#[derive(Clone, PartialEq, Eq)]
pub enum Answer {
    Value(Secret),
    Locked,
    NotFound,
}

impl std::fmt::Debug for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Answer::Value(_) => f.write_str("Value(***)"),
            Answer::Locked => f.write_str("Locked"),
            Answer::NotFound => f.write_str("NotFound"),
        }
    }
}

/// `read_proxy_credential`'s answer: `set` with the pair, `locked`, `none`, or `unusable` with why
/// (never the value).
#[derive(Clone, PartialEq, Eq)]
pub enum Reading {
    Set(Secret, Secret),
    Locked,
    None,
    Unusable(String),
}

impl std::fmt::Debug for Reading {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Reading::Set(..) => f.write_str("Set(***)"),
            Reading::Locked => f.write_str("Locked"),
            Reading::None => f.write_str("None"),
            Reading::Unusable(why) => write!(f, "Unusable({why:?})"),
        }
    }
}

/// The relay's control socket.
#[derive(Debug, Clone)]
pub struct StoreClient {
    path: PathBuf,
}

impl StoreClient {
    pub fn new(path: impl Into<PathBuf>) -> StoreClient {
        StoreClient { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `get_secret`: one secret, or why there is not one.
    pub fn get(&self, namespace: &str, name: &str) -> Result<Answer, StoreError> {
        let reply = self.call(
            &[("op", "get"), ("namespace", namespace), ("name", name)],
            &format!("{namespace}/{name}"),
        )?;
        if truthy(reply.get("ok")) {
            return match reply.get("data") {
                Some(Value::String(v)) => Ok(Answer::Value(Secret::new(v.clone()))),
                _ => Err(StoreError(format!(
                    "{namespace}/{name}: the relay answered a get with no value"
                ))),
            };
        }
        match reply.get("code") {
            Some(Value::String(c)) if c == CODE_NOT_FOUND => return Ok(Answer::NotFound),
            Some(Value::String(c)) if c == CODE_LOCKED => return Ok(Answer::Locked),
            _ => {}
        }
        let message = match reply.get("message") {
            None => "no message".to_string(),
            Some(v) => py_str(v),
        };
        Err(StoreError(format!("{namespace}/{name}: {message}")))
    }

    /// `is_unlocked`: whether the store is open; an unreachable one is not.
    pub fn is_unlocked(&self) -> bool {
        match self.call(&[("op", "status")], "status") {
            Ok(reply) => {
                reply.get("ok") == Some(&Value::Bool(true))
                    && reply.get("message") == Some(&Value::String("unlocked".into()))
            }
            Err(_) => false,
        }
    }

    /// `_call`: send one line, read one line.
    fn call(
        &self,
        request: &[(&str, &str)],
        what: &str,
    ) -> Result<serde_json::Map<String, Value>, StoreError> {
        let unreachable = |e: std::io::Error| {
            let e = match e.kind() {
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
                    "timed out".to_string()
                }
                _ => py_oserror(&e),
            };
            StoreError(format!(
                "{what}: cannot reach the relay's control socket at {} ({e})",
                self.path.display()
            ))
        };
        let buf = (|| -> std::io::Result<Vec<u8>> {
            let mut s = UnixStream::connect(&self.path)?;
            s.set_read_timeout(Some(TIMEOUT))?;
            s.set_write_timeout(Some(TIMEOUT))?;
            // `json.dumps` spacing, so the line is the one Python sent
            let mut line = py_json(request);
            line.push('\n');
            s.write_all(line.as_bytes())?;
            // nothing more is coming, so the relay does not wait for a close
            s.shutdown(std::net::Shutdown::Write)?;
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            while !buf.contains(&b'\n') && buf.len() < MAX_REPLY {
                let n = s.read(&mut chunk)?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
            }
            Ok(buf)
        })()
        .map_err(unreachable)?;
        if buf.is_empty() {
            return Err(StoreError(format!(
                "{what}: the relay closed the connection without answering"
            )));
        }
        let first = buf.split(|b| *b == b'\n').next().unwrap_or_default();
        match serde_json::from_slice::<Value>(first) {
            Ok(Value::Object(m)) => Ok(m),
            Ok(_) => Err(StoreError(format!(
                "{what}: the relay's answer is not an object"
            ))),
            Err(e) => Err(StoreError(format!(
                "{what}: the relay's answer is not JSON ({e})"
            ))),
        }
    }

    /// `read_proxy_credential`: the per-person values first (the keys the config names, or
    /// `proxy_user` / `proxy_password`), then the record from before them.
    pub fn read_proxy_credential(
        &self,
        username_field: Option<&str>,
        password_field: Option<&str>,
    ) -> Result<Reading, StoreError> {
        let ku = reference(username_field).unwrap_or_else(|| VAR_PROXY_USER.into());
        let kp = reference(password_field).unwrap_or_else(|| VAR_PROXY_PASSWORD.into());
        match self.get(VAR_NAMESPACE, &ku)? {
            Answer::Locked => return Ok(Reading::Locked),
            Answer::Value(user) if !user.expose().is_empty() => {
                // the rule `proxy-credential set` applies to a typed user name (#271)
                if !user.expose().chars().all(|c| ('!'..='~').contains(&c)) {
                    return Ok(Reading::Unusable(
                        "the user name is not printable ASCII (a space, a tab, or an IME)".into(),
                    ));
                }
                let password = match self.get(VAR_NAMESPACE, &kp)? {
                    Answer::Value(p) => p,
                    _ => Secret::new(String::new()),
                };
                return Ok(usable(user, password));
            }
            _ => {}
        }
        let old = match self.get(PROXY_NAMESPACE, PROXY_NAME)? {
            Answer::Locked => return Ok(Reading::Locked),
            Answer::NotFound => return Ok(Reading::None),
            Answer::Value(v) => v,
        };
        const NOT_A_PAIR: &str = "the stored record is not a user name and a password";
        let parsed: Option<Value> = serde_json::from_str(old.expose()).ok();
        let Some(Value::Object(o)) = parsed else {
            return Ok(Reading::Unusable(NOT_A_PAIR.into()));
        };
        let (Some(username), Some(password)) = (o.get("username"), o.get("password")) else {
            return Ok(Reading::Unusable(NOT_A_PAIR.into()));
        };
        if !truthy(Some(username)) {
            return Ok(Reading::None);
        }
        // `password or ""`
        let password = if truthy(Some(password)) {
            password
        } else {
            &Value::String(String::new())
        };
        match (username, password) {
            (Value::String(u), Value::String(p)) => {
                Ok(usable(Secret::new(u.clone()), Secret::new(p.clone())))
            }
            _ => Ok(Reading::Unusable(NOT_A_PAIR.into())),
        }
    }
}

fn usable(username: Secret, password: Secret) -> Reading {
    match credential_problem(username.expose(), password.expose()) {
        Some(problem) => Reading::Unusable(problem),
        None => Reading::Set(username, password),
    }
}

/// Python's truthiness of a JSON value (`None` for an absent key).
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// `str()` of a JSON value, for the relay's `message` (a string, as the relay always sends).
fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        other => other.to_string(),
    }
}

/// `json.dumps` of a flat dict of strings, in its order: `{"op": "get", "name": "x"}`,
/// ASCII-escaped.
fn py_json(pairs: &[(&str, &str)]) -> String {
    let items: Vec<String> = pairs
        .iter()
        .map(|(k, v)| format!("{}: {}", ascii_json(k), ascii_json(v)))
        .collect();
    format!("{{{}}}", items.join(", "))
}

fn ascii_json(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || !c.is_ascii() => {
                let mut units = [0u16; 2];
                for u in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{u:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
    use super::*;
    use std::collections::HashMap;
    use std::os::unix::net::UnixListener;
    use std::sync::{Arc, Mutex};

    /// A control socket answering from `values`, or "locked", as the relay's does.
    struct Fake {
        _dir: tempfile::TempDir,
        path: PathBuf,
        asked: Arc<Mutex<Vec<String>>>,
    }

    enum Mode {
        Values(HashMap<(String, String), String>),
        Locked,
        Raw(&'static str),
    }

    fn fake(mode: Mode) -> Fake {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let a = asked.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut conn) = conn else { return };
                let mut line = String::new();
                let mut b = [0u8; 1];
                while conn.read(&mut b).unwrap_or(0) == 1 && b[0] != b'\n' {
                    line.push(b[0] as char);
                }
                a.lock().unwrap().push(line.clone());
                let req: Value = serde_json::from_str(&line).unwrap();
                let reply = match &mode {
                    Mode::Raw(r) => r.to_string(),
                    Mode::Locked => {
                        r#"{"ok": false, "message": "locked", "code": "locked"}"#.into()
                    }
                    Mode::Values(v) => {
                        let key = (
                            req["namespace"].as_str().unwrap_or("").to_string(),
                            req["name"].as_str().unwrap_or("").to_string(),
                        );
                        match v.get(&key) {
                            Some(val) => {
                                serde_json::json!({"ok": true, "message": "ok", "data": val})
                                    .to_string()
                            }
                            None => {
                                r#"{"ok": false, "message": "no such secret", "code": "not_found"}"#
                                    .into()
                            }
                        }
                    }
                };
                let _ = conn.write_all(format!("{reply}\n").as_bytes());
            }
        });
        Fake {
            _dir: dir,
            path,
            asked,
        }
    }

    fn values(pairs: &[(&str, &str, &str)]) -> Mode {
        Mode::Values(
            pairs
                .iter()
                .map(|(n, k, v)| ((n.to_string(), k.to_string()), v.to_string()))
                .collect(),
        )
    }

    fn set(r: Reading) -> (String, String) {
        match r {
            Reading::Set(u, p) => (u.expose().into(), p.expose().into()),
            other => panic!("{other:?}"),
        }
    }

    // test_secret_store.py describe_get_secret
    #[test]
    fn get_returns_the_value_and_tells_locked_from_absent() {
        let f = fake(values(&[("var", "x", "v")]));
        let c = StoreClient::new(&f.path);
        assert_eq!(
            c.get("var", "x").unwrap(),
            Answer::Value(Secret::new("v".into()))
        );
        assert_eq!(c.get("var", "y").unwrap(), Answer::NotFound);
        assert_eq!(
            f.asked.lock().unwrap()[0],
            r#"{"op": "get", "namespace": "var", "name": "x"}"#
        );
        let l = fake(Mode::Locked);
        assert_eq!(
            StoreClient::new(&l.path).get("var", "x").unwrap(),
            Answer::Locked
        );
    }

    #[test]
    fn get_reads_the_code_not_the_message() {
        let f = fake(Mode::Raw(
            r#"{"ok": false, "message": "not_found", "code": "other"}"#,
        ));
        assert_eq!(
            StoreClient::new(&f.path).get("a", "b").unwrap_err().0,
            "a/b: not_found"
        );
        let f = fake(Mode::Raw(
            r#"{"ok": false, "code": "locked", "message": "x"}"#,
        ));
        assert_eq!(
            StoreClient::new(&f.path).get("a", "b").unwrap(),
            Answer::Locked
        );
    }

    #[test]
    fn get_raises_on_what_is_neither() {
        for (raw, want) in [
            (r#"{"ok": false}"#, "a/b: no message"),
            (
                r#"{"ok": true}"#,
                "a/b: the relay answered a get with no value",
            ),
            (r#"[1]"#, "a/b: the relay's answer is not an object"),
        ] {
            let f = fake(Mode::Raw(raw));
            assert_eq!(StoreClient::new(&f.path).get("a", "b").unwrap_err().0, want);
        }
        let f = fake(Mode::Raw("not json"));
        assert!(StoreClient::new(&f.path)
            .get("a", "b")
            .unwrap_err()
            .0
            .starts_with("a/b: the relay's answer is not JSON ("));
    }

    #[test]
    fn an_unreachable_socket_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("none.sock");
        let e = StoreClient::new(&path).get("a", "b").unwrap_err().0;
        assert_eq!(
            e,
            format!(
                "a/b: cannot reach the relay's control socket at {} ([Errno 2] No such file or directory)",
                path.display()
            )
        );
        assert!(!StoreClient::new(&path).is_unlocked());
    }

    #[test]
    fn a_relay_that_closes_without_answering_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.sock");
        let listener = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            // reads the request, then closes without a word
            for c in listener.incoming() {
                let mut c = c.unwrap();
                let mut sink = Vec::new();
                let _ = c.read_to_end(&mut sink);
            }
        });
        assert_eq!(
            StoreClient::new(&path).get("a", "b").unwrap_err().0,
            "a/b: the relay closed the connection without answering"
        );
    }

    // describe_is_unlocked
    #[test]
    fn is_unlocked_only_for_unlocked() {
        let f = fake(Mode::Raw(r#"{"ok": true, "message": "unlocked"}"#));
        assert!(StoreClient::new(&f.path).is_unlocked());
        for raw in [
            r#"{"ok": true, "message": "locked"}"#,
            r#"{"ok": true, "message": "not initialised"}"#,
            r#"{"ok": 1, "message": "unlocked"}"#,
        ] {
            let f = fake(Mode::Raw(raw));
            assert!(!StoreClient::new(&f.path).is_unlocked());
        }
    }

    // describe_per_person_values
    #[test]
    fn a_whole_field_is_a_reference_anything_else_a_literal() {
        assert_eq!(reference(Some("{corp/user}")).as_deref(), Some("corp/user"));
        assert_eq!(reference(Some(" {u} ")).as_deref(), Some("u"));
        assert_eq!(reference(Some("\u{1c}{u}")).as_deref(), Some("u"));
        for f in ["x{u}", "{}", "{a/../b}", "{a b}", "{é}", "{a//b}", "u"] {
            assert_eq!(reference(Some(f)), None, "{f}");
        }
        assert_eq!(
            reference(Some(&format!("{{{}}}", "a".repeat(128)))).map(|k| k.len()),
            Some(128)
        );
        assert_eq!(reference(Some(&format!("{{{}}}", "a".repeat(129)))), None);
        let lit = Secret::new("pw".into());
        assert_eq!(literal(Some(&lit)), Some(&lit));
        assert_eq!(literal(Some(&Secret::new("{k}".into()))), None);
        assert_eq!(literal(Some(&Secret::new(String::new()))), None);
        assert_eq!(literal(None), None);
    }

    #[test]
    fn the_per_person_values_come_before_the_old_record() {
        let f = fake(values(&[
            ("var", "proxy_user", "alice"),
            ("var", "proxy_password", "not-a-real-pw"),
            (
                "proxy",
                "upstream",
                r#"{"username": "old", "password": "old-pw"}"#,
            ),
        ]));
        let c = StoreClient::new(&f.path);
        assert_eq!(
            set(c.read_proxy_credential(None, None).unwrap()),
            ("alice".into(), "not-a-real-pw".into())
        );
        let f = fake(values(&[(
            "proxy",
            "upstream",
            r#"{"username": "old", "password": null}"#,
        )]));
        assert_eq!(
            set(StoreClient::new(&f.path)
                .read_proxy_credential(None, None)
                .unwrap()),
            ("old".into(), String::new())
        );
    }

    #[test]
    fn the_keys_the_config_names_are_read() {
        let f = fake(values(&[("var", "corp/u", "bob"), ("var", "corp/p", "x")]));
        let c = StoreClient::new(&f.path);
        assert_eq!(
            set(c
                .read_proxy_credential(Some("{corp/u}"), Some("{corp/p}"))
                .unwrap()),
            ("bob".into(), "x".into())
        );
        // the password key missing: an empty password
        let f = fake(values(&[("var", "proxy_user", "bob")]));
        assert_eq!(
            set(StoreClient::new(&f.path)
                .read_proxy_credential(None, None)
                .unwrap()),
            ("bob".into(), String::new())
        );
    }

    #[test]
    fn locked_none_and_unusable() {
        let l = fake(Mode::Locked);
        assert_eq!(
            StoreClient::new(&l.path)
                .read_proxy_credential(None, None)
                .unwrap(),
            Reading::Locked
        );
        let e = fake(values(&[]));
        assert_eq!(
            StoreClient::new(&e.path)
                .read_proxy_credential(None, None)
                .unwrap(),
            Reading::None
        );
        let not_a_pair =
            Reading::Unusable("the stored record is not a user name and a password".into());
        for old in [
            "not json",
            "[1]",
            r#"{"username": "a"}"#,
            r#"{"username": 5, "password": "p"}"#,
            r#"{"username": "a", "password": 5}"#,
        ] {
            let f = fake(values(&[("proxy", "upstream", old)]));
            assert_eq!(
                StoreClient::new(&f.path)
                    .read_proxy_credential(None, None)
                    .unwrap(),
                not_a_pair,
                "{old}"
            );
        }
        for old in [
            r#"{"username": "", "password": "p"}"#,
            r#"{"username": 0, "password": "p"}"#,
        ] {
            let f = fake(values(&[("proxy", "upstream", old)]));
            assert_eq!(
                StoreClient::new(&f.path)
                    .read_proxy_credential(None, None)
                    .unwrap(),
                Reading::None
            );
        }
        let f = fake(values(&[
            ("var", "proxy_user", "a"),
            ("var", "proxy_password", "p\0q"),
        ]));
        assert_eq!(
            StoreClient::new(&f.path)
                .read_proxy_credential(None, None)
                .unwrap(),
            Reading::Unusable(
                "the password contains a NUL character, which Squid's login= cannot carry".into()
            )
        );
    }

    #[test]
    fn a_user_name_squid_cannot_carry_is_refused() {
        for user in ["al ice", "al\tice", "alïce"] {
            let f = fake(values(&[("var", "proxy_user", user)]));
            assert_eq!(
                StoreClient::new(&f.path)
                    .read_proxy_credential(None, None)
                    .unwrap(),
                Reading::Unusable(
                    "the user name is not printable ASCII (a space, a tab, or an IME)".into()
                )
            );
        }
    }

    // it_accepts_what_an_escape_carries, it_names_a_nul_or_a_lone_surrogate_and_not_the_value
    #[test]
    fn credential_problem_names_only_a_nul() {
        for ok in ["p w", "a\nb", "#", "\\", "${x}", "\u{e9}", "%", "\u{7f}"] {
            assert_eq!(credential_problem("alice", ok), None, "{ok:?}");
        }
        let said = credential_problem("alice", "sec\0ret").unwrap();
        assert_eq!(
            said,
            "the password contains a NUL character, which Squid's login= cannot carry"
        );
        assert!(!said.contains("sec"));
        assert_eq!(
            credential_problem("al\0ice", "x").unwrap(),
            "the user name contains a NUL character, which Squid's login= cannot carry"
        );
    }

    #[test]
    fn debug_never_shows_a_value() {
        let r = Reading::Set(Secret::new("alice".into()), Secret::new("hunter2".into()));
        assert!(!format!("{r:?}").contains("hunter2"));
        assert!(!format!("{:?}", Answer::Value(Secret::new("hunter2".into()))).contains("hunter2"));
    }

    #[test]
    fn the_request_line_is_pythons_json_dumps() {
        assert_eq!(
            py_json(&[("op", "get"), ("namespace", "var"), ("name", "é\"x")]),
            r#"{"op": "get", "namespace": "var", "name": "\u00e9\"x"}"#
        );
    }
}
