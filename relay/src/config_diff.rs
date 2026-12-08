//! #793: `config.yml` is a request. What it would change in the effective configuration (the
//! one the host approved, kept in the gateway's database) is shown per key, the same way on the
//! host (`sgw restart`, `verify`, `check`) and in the Web UI.
//!
//! Two readers read the file in the gateway: the core's (`settings`, YAML 1.1 as PyYAML) and the
//! relay's (`config`, serde_yaml_ng, YAML 1.2). One text can mean different things to them
//! (`on` is a boolean to one and a string to the other), so the diff is taken from what each of
//! them reads, and the union is shown: a change only one of them sees is still shown. A request
//! either of them refuses is not one that can be approved.
//!
//! A line is `+ path: value` (in the request, not in effect), `- path: value` (in effect, not in
//! the request) or `~ path: old -> new`. A list of scalars is a set: each item is its own line.
//! A key that names a secret (password, token, …) shows a tag instead of its value, which moves
//! when the value does and says nothing of it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::Value;

use crate::settings::yaml11::{self, PyValue};

pub use crate::config::REQUEST_CONFIG_PATH;

/// The words that make a key's value one not to show (any part of the key, any case).
const SECRET_WORDS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "credential",
    "key",
    "auth",
];

/// Why a request cannot be approved: a reader refuses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

/// sha256 of the text, hex: what an approval is of.
pub fn sha256(text: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// Whether both readers accept `text` as a configuration: the gateway's core and the relay
/// validate it as they would at start.
pub fn validate(text: &str) -> Result<(), Refused> {
    crate::settings::parse(text, &|_| None)
        .map_err(|e| Refused(format!("the gateway's core refuses it: {e}")))?;
    crate::config::parse(Path::new("config.yml"), text)
        .map_err(|e| Refused(format!("the relay refuses it: {e}")))?;
    Ok(())
}

/// The two readings of `text`, as JSON. An empty text is an empty mapping to both.
fn readings(text: &str) -> Result<[Value; 2], Refused> {
    let core = yaml11::safe_load(text).map_err(|e| Refused(e.to_string()))?;
    let relay: Value = if text.trim().is_empty() {
        Value::Null
    } else {
        serde_yaml_ng::from_str::<serde_yaml_ng::Value>(text)
            .map_err(|e| Refused(e.to_string()))
            .map(|v| yaml_to_json(&v))?
    };
    Ok([py_to_json(&core), relay])
}

fn py_to_json(v: &PyValue) -> Value {
    match v {
        PyValue::None => Value::Null,
        PyValue::Bool(b) => Value::Bool(*b),
        PyValue::Int(i) => i64::try_from(*i)
            .map(Value::from)
            .unwrap_or_else(|_| Value::String(i.to_string())),
        PyValue::Float(f) => serde_json::Number::from_f64(*f)
            .map(Value::Number)
            .unwrap_or_else(|| Value::String(crate::settings::py::float_repr(*f))),
        PyValue::Str(s) => Value::String(s.clone()),
        PyValue::Date(_) | PyValue::DateTime(_) => Value::String(crate::settings::py::str_of(v)),
        PyValue::List(items) => Value::Array(items.iter().map(py_to_json).collect()),
        PyValue::Dict(pairs) => Value::Object(
            pairs
                .iter()
                .map(|(k, v)| (key_text(&py_to_json(k)), py_to_json(v)))
                .collect(),
        ),
    }
}

fn yaml_to_json(v: &serde_yaml_ng::Value) -> Value {
    use serde_yaml_ng::Value as Y;
    match v {
        Y::Null => Value::Null,
        Y::Bool(b) => Value::Bool(*b),
        Y::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::from(i)
            } else if let Some(u) = n.as_u64() {
                Value::from(u)
            } else {
                n.as_f64()
                    .and_then(serde_json::Number::from_f64)
                    .map(Value::Number)
                    .unwrap_or_else(|| Value::String(n.to_string()))
            }
        }
        Y::String(s) => Value::String(s.clone()),
        Y::Sequence(items) => Value::Array(items.iter().map(yaml_to_json).collect()),
        Y::Mapping(m) => Value::Object(
            m.iter()
                .map(|(k, v)| (key_text(&yaml_to_json(k)), yaml_to_json(v)))
                .collect(),
        ),
        Y::Tagged(t) => yaml_to_json(&t.value),
    }
}

/// A mapping's key as the path shows it: a string as it is, anything else as JSON.
fn key_text(k: &Value) -> String {
    match k {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// A path segment: plain when it is a plain word, else quoted (`domain_handlers."github.com"`).
fn segment(k: &str) -> String {
    if !k.is_empty()
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        k.to_string()
    } else {
        serde_json::to_string(k).unwrap_or_else(|_| k.to_string())
    }
}

fn join(path: &str, k: &str) -> String {
    if path.is_empty() {
        segment(k)
    } else {
        format!("{path}.{}", segment(k))
    }
}

fn scalar(v: &Value) -> bool {
    !matches!(v, Value::Array(_) | Value::Object(_))
}

/// Whether a key names a secret. A key that is not a plain word (a domain under
/// `domain_handlers`, say) names none.
fn secret_key(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    segment(&k) == k && SECRET_WORDS.iter().any(|w| k.contains(w))
}

/// Each leaf of `v`, by its path, and whether it is under a key that names a secret. A list of
/// scalars is one leaf (the items as a set); any other list is indexed (`path[0]`).
fn leaves(v: &Value, path: &str, hidden: bool, out: &mut BTreeMap<String, (Leaf, bool)>) {
    match v {
        Value::Object(m) => {
            if m.is_empty() && !path.is_empty() {
                out.insert(
                    path.to_string(),
                    (Leaf::One(Value::Object(m.clone())), hidden),
                );
            }
            for (k, v) in m {
                leaves(v, &join(path, k), hidden || secret_key(k), out);
            }
        }
        Value::Array(items) if items.iter().all(scalar) => {
            out.insert(
                path.to_string(),
                (
                    Leaf::Set(items.iter().map(Value::to_string).collect()),
                    hidden,
                ),
            );
        }
        Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                leaves(v, &format!("{path}[{i}]"), hidden, out);
            }
        }
        Value::Null if path.is_empty() => {}
        other => {
            out.insert(path.to_string(), (Leaf::One(other.clone()), hidden));
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Leaf {
    One(Value),
    /// The items, as JSON
    Set(BTreeSet<String>),
}

/// How a value is shown: JSON, or a tag for a secret.
fn shown(secret: bool, v: &str, hide: &dyn Fn(&str) -> String) -> String {
    if secret {
        hide(v)
    } else {
        v.to_string()
    }
}

fn lines_of(old: &Value, new: &Value, hide: &dyn Fn(&str) -> String) -> BTreeSet<String> {
    let (mut a, mut b) = (BTreeMap::new(), BTreeMap::new());
    leaves(old, "", false, &mut a);
    leaves(new, "", false, &mut b);
    let mut out = BTreeSet::new();
    let paths: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    for p in paths {
        let (x, y) = (a.get(p), b.get(p));
        let s = x.or(y).is_some_and(|l| l.1);
        let hide_ = |v: &str| shown(s, v, hide);
        match (x.map(|l| &l.0), y.map(|l| &l.0)) {
            (Some(x), Some(y)) if x == y => {}
            (Some(Leaf::Set(x)), Some(Leaf::Set(y))) => {
                for i in y.difference(x) {
                    out.insert(format!("+ {p}: {}", hide_(i)));
                }
                for i in x.difference(y) {
                    out.insert(format!("- {p}: {}", hide_(i)));
                }
            }
            (Some(Leaf::One(x)), Some(Leaf::One(y))) => {
                out.insert(format!(
                    "~ {p}: {} -> {}",
                    hide_(&x.to_string()),
                    hide_(&y.to_string())
                ));
            }
            (x, y) => {
                for (sign, leaf) in [("-", x), ("+", y)] {
                    match leaf {
                        Some(Leaf::One(v)) => {
                            out.insert(format!("{sign} {p}: {}", hide_(&v.to_string())));
                        }
                        Some(Leaf::Set(items)) => {
                            for i in items {
                                out.insert(format!("{sign} {p}: {}", hide_(i)));
                            }
                        }
                        None => {}
                    }
                }
            }
        }
    }
    out
}

/// What `request` changes against `effective` (None: no configuration in effect yet, every key
/// is new), per key, as both readers read them. Empty when they read the same values: comments
/// and layout are not changes. `hide` makes a secret's tag.
pub fn diff(
    effective: Option<&str>,
    request: &str,
    hide: &dyn Fn(&str) -> String,
) -> Result<Vec<String>, Refused> {
    let new = readings(request)?;
    let old = match effective {
        Some(t) => readings(t)?,
        None => [Value::Null, Value::Null],
    };
    let mut out = BTreeSet::new();
    for (o, n) in old.iter().zip(new.iter()) {
        out.extend(lines_of(o, n, hide));
    }
    // a line per path first, then its sign: `- x` beside `+ x`
    let mut v: Vec<String> = out.into_iter().collect();
    v.sort_by(|a, b| a.get(2..).cmp(&b.get(2..)).then(a.cmp(b)));
    Ok(v)
}

/// The tag the Web UI shows for a secret: it has no key to make one that moves with the value.
pub fn hidden(_: &str) -> String {
    "(hidden)".to_string()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn d(old: Option<&str>, new: &str) -> Vec<String> {
        diff(old, new, &|v| format!("(hidden {})", &sha256(v)[..4])).unwrap()
    }

    #[test]
    fn a_list_of_domains_is_a_set_and_each_change_is_a_line() {
        let old = "allow_domains:\n  - a.example.com\n  - b.example.com\n";
        let new = "allow_domains:\n  - b.example.com\n  - c.example.com\n";
        assert_eq!(
            d(Some(old), new),
            [
                "- allow_domains: \"a.example.com\"",
                "+ allow_domains: \"c.example.com\""
            ]
        );
        // the same items in another order: no change
        let swapped = "allow_domains: [b.example.com, a.example.com]\n";
        assert!(d(Some(old), swapped).is_empty());
    }

    #[test]
    fn comments_and_layout_are_not_changes() {
        let old = "reload: 30m\nallow_domains: [a.example.com]\n";
        let new = "# a comment\nallow_domains:\n  - a.example.com   # why\nreload: '30m'\n";
        assert!(d(Some(old), new).is_empty());
    }

    #[test]
    fn a_changed_scalar_and_nested_keys_name_their_path() {
        let old = "reload: 30m\ndomain_handlers:\n  github.com:\n    handler: github\n";
        let new = "reload: auto\ndomain_handlers:\n  github.com:\n    handler: github\n    ssh_port: 2222\n";
        assert_eq!(
            d(Some(old), new),
            [
                "+ domain_handlers.\"github.com\".ssh_port: 2222",
                "~ reload: \"30m\" -> \"auto\"",
            ]
        );
    }

    #[test]
    fn no_configuration_in_effect_shows_every_key_as_new() {
        let lines = d(None, "allow_domains: [a.example.com]\nreload: manual\n");
        assert_eq!(
            lines,
            ["+ allow_domains: \"a.example.com\"", "+ reload: \"manual\""]
        );
        assert!(d(None, "").is_empty());
    }

    #[test]
    fn a_secret_is_shown_as_a_tag_that_moves_with_it() {
        let old = "proxy:\n  upstream_proxy_password: hunter2\n";
        let new = "proxy:\n  upstream_proxy_password: hunter3\n";
        let lines = d(Some(old), new);
        assert_eq!(lines.len(), 1);
        assert!(!lines[0].contains("hunter"), "{lines:?}");
        assert!(lines[0].starts_with("~ proxy.upstream_proxy_password: (hidden "));
        // the Web UI's: no key, no tag
        let ui = diff(Some(old), new, &hidden).unwrap();
        assert_eq!(
            ui,
            ["~ proxy.upstream_proxy_password: (hidden) -> (hidden)"]
        );
    }

    #[test]
    fn a_domain_that_reads_like_a_secret_word_is_shown() {
        let lines = d(
            None,
            "domain_handlers:\n  auth.example.com:\n    handler: https-relay\n",
        );
        assert_eq!(
            lines,
            ["+ domain_handlers.\"auth.example.com\".handler: \"https-relay\""]
        );
    }

    #[test]
    fn a_value_the_two_readers_read_apart_is_shown_as_each_reads_it() {
        // YAML 1.1 reads `on` as true, YAML 1.2 as the string: a change to `true` is a change to
        // one of the gateway's readers
        let lines = d(Some("flag: on\n"), "flag: true\n");
        assert_eq!(lines, ["~ flag: \"on\" -> true"]);
    }

    #[test]
    fn a_list_of_mappings_is_indexed() {
        let old = "relay:\n  repos:\n    - {name: o/a}\n";
        let new = "relay:\n  repos:\n    - {name: o/a}\n    - {name: o/b, push: true}\n";
        assert_eq!(
            d(Some(old), new),
            [
                "+ relay.repos[1].name: \"o/b\"",
                "+ relay.repos[1].push: true"
            ]
        );
    }

    #[test]
    fn a_text_a_reader_refuses_is_refused() {
        assert!(diff(None, "a: [unclosed\n", &hidden).is_err());
        assert!(validate("allow_domains: [a.example.com]\n").is_ok());
        assert!(validate("allow_domains: 3\n").is_err());
        assert!(validate("relay:\n  no_such_key: 1\n").is_err());
    }
}
