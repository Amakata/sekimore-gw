//! #743: a plugin's settings, described by the plugin as JSON Schema and checked by the gateway.
//!
//! A plugin publishes in its describe the schema of its instance's settings
//! (`relay.sidecars.<name>`, the gateway's own keys aside) and of a target's settings, so a
//! plugin can add a setting without an update of the gateway or of sgw. The gateway holds the
//! configuration to them when the plugin connects; a desktop UI can render a form from them.
//!
//! Only a published subset of JSON Schema 2020-12 is read, and a schema is held to it: a keyword
//! outside it refuses the schema rather than being ignored, because an ignored constraint would
//! let through what the plugin meant to refuse. For the same reason every object states
//! `additionalProperties`: a misspelt key would otherwise be taken and mean nothing.

use serde_json::{Map, Value};

/// The keywords the gateway reads. Anything else in a schema refuses it.
const KEYWORDS: &[&str] = &[
    "type",
    "properties",
    "required",
    "additionalProperties",
    "enum",
    "const",
    "pattern",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "minLength",
    "maxLength",
    "minItems",
    "maxItems",
    "uniqueItems",
    "items",
    "if",
    "then",
    "else",
    "allOf",
];

/// Keywords that annotate and check nothing.
const ANNOTATIONS: &[&str] = &[
    "$schema",
    "$comment",
    "title",
    "description",
    "default",
    "examples",
    // the title in other languages (`{"ja": …}`)
    "x-sekimore-title",
];

/// A setting whose value is a secret: only a credential, whose value in config.yml is a reference
/// to the secret store (`"{jira/token}"`). Anywhere else it would have the operator write the
/// secret itself into config.yml, which dev can read.
pub const SECRET: &str = "x-sekimore-secret";

/// The longest error the gateway says of a value, in characters, and how many it says.
const ERROR_MAX: usize = 300;
const ERRORS_MAX: usize = 10;

/// A string setting that names a host the plugin reaches: it has to be an `https-relay` domain.
pub const HOST: &str = "x-sekimore-host";

const TYPES: &[&str] = &[
    "object", "array", "string", "integer", "number", "boolean", "null",
];

/// How deep a schema may nest. A settings form is a few levels; this bounds the walk.
const MAX_DEPTH: usize = 32;

/// The largest compiled `pattern`, in bytes (the regex crate's size limit).
const PATTERN_SIZE: usize = 1 << 16;

/// Whether `schema` (an instance's settings) is one the gateway reads: the subset, objects
/// closed, patterns that compile, secrets only among the credentials. The error names where in the
/// schema.
pub fn check(schema: &Value) -> Result<(), String> {
    check_as(schema, true)
}

/// [`check`] for a target's settings, which hold no credential: no setting is a secret.
pub fn check_target(schema: &Value) -> Result<(), String> {
    check_as(schema, false)
}

fn check_as(schema: &Value, credentials: bool) -> Result<(), String> {
    // the settings are a map: one the schema leaves open would take any key
    if schema.get("type") != Some(&Value::String("object".into())) {
        return Err("/: the settings' schema is type: object".into());
    }
    check_at(
        schema,
        "",
        0,
        Ctx {
            credentials,
            in_if: false,
        },
    )
}

#[derive(Clone, Copy)]
struct Ctx {
    /// a secret may be marked under `/properties/credentials/`
    credentials: bool,
    /// inside an `if`: a value there is tested, not taken, so a host mark would check nothing
    in_if: bool,
}

/// Whether the schema at `at` describes a credential: `/properties/credentials/…`, reached from
/// the top through `allOf` / `then` / `else` only.
fn under_credentials(at: &str) -> bool {
    let mut rest = at;
    loop {
        if let Some(r) = rest
            .strip_prefix("/then")
            .or_else(|| rest.strip_prefix("/else"))
        {
            rest = r;
            continue;
        }
        if let Some(r) = rest.strip_prefix("/allOf/") {
            rest = r.trim_start_matches(|c: char| c.is_ascii_digit());
            continue;
        }
        break;
    }
    rest.starts_with("/properties/credentials/")
}

fn check_at(s: &Value, at: &str, depth: usize, ctx: Ctx) -> Result<(), String> {
    let node = at;
    let here = || if at.is_empty() { "/" } else { at };
    if depth > MAX_DEPTH {
        return Err(format!("{}: nested deeper than {MAX_DEPTH}", here()));
    }
    let Some(o) = s.as_object() else {
        return Err(format!("{}: a schema is an object", here()));
    };
    for (k, v) in o {
        let at = format!("{at}/{}", pointer_escape(k));
        if ANNOTATIONS.contains(&k.as_str()) {
            continue;
        }
        if k == SECRET {
            if v != &Value::Bool(true) {
                return Err(format!("{at}: true or absent"));
            }
            if !(ctx.credentials && under_credentials(node)) {
                return Err(format!(
                    "{at}: only a credential (/properties/credentials/…) is a secret: its value in config.yml is a reference to the secret store; any other setting is written there as it is, where dev can read it"
                ));
            }
            continue;
        }
        if k == HOST {
            if v != &Value::Bool(true) {
                return Err(format!("{at}: true or absent"));
            }
            if ctx.in_if {
                return Err(format!(
                    "{at}: not inside if: a value there is tested, not taken"
                ));
            }
            // a host is a string; on anything else the mark would check nothing
            if o.get("type") != Some(&Value::String("string".into())) {
                return Err(format!("{at}: only beside type: string"));
            }
            continue;
        }
        if !KEYWORDS.contains(&k.as_str()) {
            return Err(format!(
                "{at}: {} is not a keyword the gateway reads; it reads {}",
                quoted(k),
                KEYWORDS.join(", ")
            ));
        }
        match k.as_str() {
            "type" => {
                let names: Vec<&Value> = match v {
                    Value::Array(xs) if !xs.is_empty() => xs.iter().collect(),
                    Value::String(_) => vec![v],
                    _ => return Err(format!("{at}: a type name, or a list of them")),
                };
                if let Some(n) = names
                    .iter()
                    .find(|n| !n.as_str().is_some_and(|n| TYPES.contains(&n)))
                {
                    return Err(format!(
                        "{at}: {} is not one of {}",
                        quoted_value(n),
                        TYPES.join(", ")
                    ));
                }
            }
            "properties" => {
                let Some(ps) = v.as_object() else {
                    return Err(format!("{at}: a map of schemas"));
                };
                for (name, p) in ps {
                    check_at(p, &format!("{at}/{}", pointer_escape(name)), depth + 1, ctx)?;
                }
            }
            "required" => {
                if !v
                    .as_array()
                    .is_some_and(|xs| xs.iter().all(Value::is_string))
                {
                    return Err(format!("{at}: a list of names"));
                }
            }
            "additionalProperties" => {
                if !v.is_boolean() {
                    check_at(v, &at, depth + 1, ctx)?;
                }
            }
            "enum" => {
                if v.as_array().is_none_or(|xs| xs.is_empty()) {
                    return Err(format!("{at}: a list of values"));
                }
            }
            "pattern" => {
                let Some(p) = v.as_str() else {
                    return Err(format!("{at}: a regular expression"));
                };
                // the regex crate's message quotes the pattern over several lines: not shown
                compiled(p).ok_or_else(|| {
                    format!(
                        "{at}: {} does not compile as a regular expression (Rust regex syntax)",
                        quoted(p)
                    )
                })?;
            }
            "minimum" | "maximum" | "exclusiveMinimum" | "exclusiveMaximum" => {
                if !v.is_number() {
                    return Err(format!("{at}: a number"));
                }
            }
            "minLength" | "maxLength" | "minItems" | "maxItems" => {
                if v.as_u64().is_none() {
                    return Err(format!("{at}: a count"));
                }
            }
            "uniqueItems" => {
                if !v.is_boolean() {
                    return Err(format!("{at}: true or false"));
                }
            }
            "if" => check_at(v, &at, depth + 1, Ctx { in_if: true, ..ctx })?,
            "items" | "then" | "else" => check_at(v, &at, depth + 1, ctx)?,
            "allOf" => {
                let Some(xs) = v.as_array().filter(|xs| !xs.is_empty()) else {
                    return Err(format!("{at}: a list of schemas"));
                };
                for (i, x) in xs.iter().enumerate() {
                    check_at(x, &format!("{at}/{i}"), depth + 1, ctx)?;
                }
            }
            // "const" takes any value
            _ => {}
        }
    }
    let object = match o.get("type") {
        Some(Value::String(t)) => t == "object",
        Some(Value::Array(ts)) => ts.iter().any(|t| t == "object"),
        _ => false,
    };
    if (object || o.contains_key("properties") || o.contains_key("required"))
        && !o.contains_key("additionalProperties")
    {
        return Err(format!(
            "{}: an object states additionalProperties (false, or a schema): a key the schema does not name would otherwise be taken and mean nothing",
            here()
        ));
    }
    Ok(())
}

/// What a value checked against a schema gives besides its errors.
#[derive(Debug, Default, PartialEq)]
pub struct Checked {
    /// Each value at a place the schema marks [`HOST`]: (where, the host)
    pub hosts: Vec<(String, String)>,
}

/// `value` held to `schema` (one [`check`] took). Every error, each with where in the value.
pub fn validate(schema: &Value, value: &Value) -> Result<Checked, Vec<String>> {
    let mut out = Checked::default();
    let mut errors = Vec::new();
    walk(schema, value, "", &mut out, &mut errors);
    if errors.is_empty() {
        return Ok(out);
    }
    // what reaches the operator's terminal and the agent stays short
    let n = errors.len();
    let mut shown: Vec<String> = errors
        .into_iter()
        .take(ERRORS_MAX)
        .map(|e| {
            if e.chars().count() > ERROR_MAX {
                format!("{}…", e.chars().take(ERROR_MAX).collect::<String>())
            } else {
                e
            }
        })
        .collect();
    if n > ERRORS_MAX {
        shown.push(format!("and {} more", n - ERRORS_MAX));
    }
    Err(shown)
}

/// The most patterns kept compiled.
const PATTERNS_KEPT: usize = 1024;

/// `pattern` compiled, once: [`check`] compiles each, and [`validate`] finds it here.
fn compiled(p: &str) -> Option<std::sync::Arc<regex::Regex>> {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex, OnceLock};
    static KEPT: OnceLock<Mutex<HashMap<String, Arc<regex::Regex>>>> = OnceLock::new();
    let kept = KEPT.get_or_init(Mutex::default);
    if let Some(r) = kept.lock().unwrap_or_else(|e| e.into_inner()).get(p) {
        return Some(r.clone());
    }
    let r = Arc::new(
        regex::RegexBuilder::new(p)
            .size_limit(PATTERN_SIZE)
            .build()
            .ok()?,
    );
    let mut kept = kept.lock().unwrap_or_else(|e| e.into_inner());
    if kept.len() >= PATTERNS_KEPT {
        kept.clear();
    }
    kept.insert(p.to_string(), r.clone());
    Some(r)
}

fn walk(s: &Value, v: &Value, at: &str, out: &mut Checked, errors: &mut Vec<String>) {
    let Some(o) = s.as_object() else {
        // `true` admits anything, `false` nothing (additionalProperties only)
        if s == &Value::Bool(false) {
            errors.push(format!("{}: not allowed here", shown(at)));
        }
        return;
    };
    let fail = |errors: &mut Vec<String>, m: String| errors.push(format!("{}: {m}", shown(at)));
    if let Some(t) = o.get("type") {
        let names: Vec<&str> = match t {
            Value::String(n) => vec![n.as_str()],
            Value::Array(xs) => xs.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        if !names.iter().any(|n| is_type(v, n)) {
            fail(
                errors,
                format!("{} is not {}", kind_of(v), names.join(" or ")),
            );
            // nothing below holds for a value of another type
            return;
        }
    }
    if let Some(xs) = o.get("enum").and_then(Value::as_array) {
        if !xs.contains(v) {
            let named: Vec<String> = xs.iter().map(quoted_value).collect();
            fail(
                errors,
                format!("{} is not one of {}", quoted_value(v), named.join(", ")),
            );
        }
    }
    if let Some(c) = o.get("const") {
        if c != v {
            fail(
                errors,
                format!("{} is not {}", quoted_value(v), quoted_value(c)),
            );
        }
    }
    if let Some(n) = v.as_f64() {
        let bound = |k: &str| o.get(k).and_then(Value::as_f64);
        if let Some(m) = bound("minimum").filter(|m| n < *m) {
            fail(errors, format!("{n} is below {m}"));
        }
        if let Some(m) = bound("maximum").filter(|m| n > *m) {
            fail(errors, format!("{n} is above {m}"));
        }
        if let Some(m) = bound("exclusiveMinimum").filter(|m| n <= *m) {
            fail(errors, format!("{n} is not above {m}"));
        }
        if let Some(m) = bound("exclusiveMaximum").filter(|m| n >= *m) {
            fail(errors, format!("{n} is not below {m}"));
        }
    }
    if let Some(text) = v.as_str() {
        let len = text.chars().count() as u64;
        if let Some(m) = o
            .get("minLength")
            .and_then(Value::as_u64)
            .filter(|m| len < *m)
        {
            fail(errors, format!("shorter than {m} characters"));
        }
        if let Some(m) = o
            .get("maxLength")
            .and_then(Value::as_u64)
            .filter(|m| len > *m)
        {
            fail(errors, format!("longer than {m} characters"));
        }
        if let Some(p) = o.get("pattern").and_then(Value::as_str) {
            // compiled once by `check`; a schema that did not pass it is not walked
            let ok = compiled(p).is_some_and(|r| r.is_match(text));
            if !ok {
                fail(
                    errors,
                    format!("{} does not match {}", quoted_value(v), quoted(p)),
                );
            }
        }
        if o.get(HOST) == Some(&Value::Bool(true)) {
            out.hosts.push((shown(at).to_string(), text.to_string()));
        }
    }
    if let Some(xs) = v.as_array() {
        let n = xs.len() as u64;
        if let Some(m) = o.get("minItems").and_then(Value::as_u64).filter(|m| n < *m) {
            fail(errors, format!("fewer than {m} items"));
        }
        if let Some(m) = o.get("maxItems").and_then(Value::as_u64).filter(|m| n > *m) {
            fail(errors, format!("more than {m} items"));
        }
        if o.get("uniqueItems") == Some(&Value::Bool(true))
            && xs.iter().enumerate().any(|(i, x)| xs[..i].contains(x))
        {
            fail(errors, "an item is listed twice".to_string());
        }
        if let Some(item) = o.get("items") {
            for (i, x) in xs.iter().enumerate() {
                walk(item, x, &format!("{at}/{i}"), out, errors);
            }
        }
    }
    if let Some(m) = v.as_object() {
        object(o, m, at, out, errors);
    }
    if let Some(cond) = o.get("if") {
        let mut probe = Checked::default();
        let mut errs = Vec::new();
        walk(cond, v, at, &mut probe, &mut errs);
        let then = if errs.is_empty() {
            o.get("then")
        } else {
            o.get("else")
        };
        if let Some(t) = then {
            walk(t, v, at, out, errors);
        }
    }
    if let Some(all) = o.get("allOf").and_then(Value::as_array) {
        for x in all {
            walk(x, v, at, out, errors);
        }
    }
}

fn object(
    o: &Map<String, Value>,
    m: &Map<String, Value>,
    at: &str,
    out: &mut Checked,
    errors: &mut Vec<String>,
) {
    let props = o.get("properties").and_then(Value::as_object);
    for name in o
        .get("required")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        if !m.contains_key(name) {
            errors.push(format!("{}: {} is required", shown(at), quoted(name)));
        }
    }
    for (k, x) in m {
        let here = format!("{at}/{}", pointer_escape(k));
        match props.and_then(|p| p.get(k)) {
            Some(p) => walk(p, x, &here, out, errors),
            None => match o.get("additionalProperties") {
                Some(Value::Bool(false)) => {
                    let mut known: Vec<&str> = props
                        .map(|p| p.keys().map(String::as_str).collect())
                        .unwrap_or_default();
                    known.sort_unstable();
                    errors.push(format!(
                        "{here}: {} is not a setting here; the settings are {}",
                        quoted(k),
                        if known.is_empty() {
                            "none".to_string()
                        } else {
                            known.join(", ")
                        }
                    ));
                }
                Some(extra @ Value::Object(_)) => walk(extra, x, &here, out, errors),
                _ => {}
            },
        }
    }
}

fn is_type(v: &Value, name: &str) -> bool {
    match name {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        "number" => v.is_number(),
        "integer" => v.is_i64() || v.is_u64() || v.as_f64().is_some_and(|f| f.fract() == 0.0),
        _ => false,
    }
}

fn kind_of(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "a list",
        Value::Object(_) => "a map",
    }
}

fn shown(at: &str) -> &str {
    if at.is_empty() {
        "/"
    } else {
        at
    }
}

/// RFC 6901: `~` and `/` in a key.
fn pointer_escape(k: &str) -> String {
    clean(&k.replace('~', "~0").replace('/', "~1"))
}

/// A name in an error: as JSON writes a string (control characters escaped), and nothing that
/// reorders what a terminal shows.
fn quoted(s: &str) -> String {
    quoted_value(&Value::String(s.to_string()))
}

fn quoted_value(v: &Value) -> String {
    let text = serde_json::to_string(v).unwrap_or_default();
    let cut: String = text.chars().take(200).collect();
    clean(&cut)
}

fn clean(s: &str) -> String {
    s.chars()
        .map(|c| {
            if crate::forge::command::is_unsafe_char(c) {
                '?'
            } else {
                c
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn settings() -> Value {
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["host", "deployment"],
            "properties": {
                "host": {"type": "string", "x-sekimore-host": true, "title": "Host"},
                "deployment": {"enum": ["cloud", "datacenter"]},
                "rate": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "per_second": {"type": "number", "minimum": 0.1, "maximum": 1000},
                        "burst": {"type": "integer", "minimum": 1}
                    }
                },
                "tags": {"type": "array", "items": {"type": "string", "pattern": "^[a-z]+$"}, "maxItems": 2},
                "credentials": {"type": "object", "additionalProperties": {"type": "string"}}
            },
            "allOf": [{
                "if": {"properties": {"deployment": {"const": "cloud"}}, "additionalProperties": true},
                "then": {"properties": {"credentials": {"required": ["email", "api_token"], "additionalProperties": true}}, "additionalProperties": true},
                "else": {"properties": {"credentials": {"required": ["token"], "additionalProperties": true}}, "additionalProperties": true}
            }]
        })
    }

    #[test]
    fn a_value_is_held_to_the_schema_with_where_it_fails() {
        let s = settings();
        check(&s).unwrap();
        let ok = json!({"host": "j.example", "deployment": "cloud", "credentials": {"email": "{e}", "api_token": "{t}"}, "rate": {"per_second": 5, "burst": 3}});
        assert_eq!(
            validate(&s, &ok).unwrap().hosts,
            [("/host".to_string(), "j.example".to_string())]
        );
        for (value, says) in [
            (
                json!({"host": "j", "deployment": "server", "credentials": {"token": "x"}}),
                "/deployment: \"server\" is not one of \"cloud\", \"datacenter\"",
            ),
            (
                json!({"host": "j", "deployment": "datacenter", "credentials": {}}),
                "/credentials: \"token\" is required",
            ),
            (
                json!({"host": "j", "deployment": "cloud", "credentials": {"token": "x"}}),
                "/credentials: \"email\" is required",
            ),
            (
                json!({"host": "j", "deployment": "datacenter", "credentials": {"token": "x"}, "hots": 1}),
                "/hots: \"hots\" is not a setting here; the settings are credentials, deployment, host, rate, tags",
            ),
            (
                json!({"deployment": "datacenter", "credentials": {"token": "x"}}),
                "/: \"host\" is required",
            ),
            (
                json!({"host": 3, "deployment": "datacenter", "credentials": {"token": "x"}}),
                "/host: a number is not string",
            ),
            (
                json!({"host": "j", "deployment": "datacenter", "credentials": {"token": "x"}, "rate": {"per_second": 0.05, "burst": 1.5}}),
                "/rate/per_second: 0.05 is below 0.1",
            ),
            (
                json!({"host": "j", "deployment": "datacenter", "credentials": {"token": "x"}, "rate": {"burst": 1.5}}),
                "/rate/burst: a number is not integer",
            ),
            (
                json!({"host": "j", "deployment": "datacenter", "credentials": {"token": "x"}, "tags": ["ok", "Not"]}),
                "/tags/1: \"Not\" does not match \"^[a-z]+$\"",
            ),
            (
                json!({"host": "j", "deployment": "datacenter", "credentials": {"token": "x"}, "tags": ["a", "b", "c"]}),
                "/tags: more than 2 items",
            ),
        ] {
            let e = validate(&s, &value).unwrap_err();
            assert!(e.iter().any(|x| x == says), "{says}: {e:?}");
        }
    }

    /// What the gateway does not read refuses the schema: an ignored constraint would let
    /// through what the plugin meant to refuse, and an open object takes any misspelt key.
    #[test]
    fn a_schema_outside_the_subset_is_refused() {
        // one setting `a` of the schema given
        let one = |s: Value| json!({"type": "object", "additionalProperties": false, "properties": {"a": s}});
        for (schema, says) in [
            (
                one(json!({"type": "string", "format": "email"})),
                "/properties/a/format: \"format\" is not a keyword",
            ),
            (
                one(json!({"anyOf": [{"type": "string"}]})),
                "/properties/a/anyOf",
            ),
            (one(json!({"$ref": "#/x"})), "/properties/a/$ref"),
            (
                json!({"type": "object", "properties": {"a": {"type": "string"}}}),
                "/: an object states additionalProperties",
            ),
            (
                one(json!({"type": "object"})),
                "/properties/a: an object states additionalProperties",
            ),
            (
                one(json!({"required": ["x"]})),
                "/properties/a: an object states additionalProperties",
            ),
            (
                one(json!({"type": "text"})),
                "/properties/a/type: \"text\" is not one of",
            ),
            (
                one(json!({"type": ["string", "\u{202e}x"]})),
                "/properties/a/type: \"?x\" is not one of",
            ),
            (
                one(json!({"pattern": "(unclosed\u{1b}[2J"})),
                "/properties/a/pattern: \"(unclosed\\u001b[2J\" does not compile",
            ),
            (
                one(json!({"type": "string", "x-sekimore-host": "yes"})),
                "/properties/a/x-sekimore-host: true or absent",
            ),
            (
                one(json!({"type": "array", "x-sekimore-host": true})),
                "/properties/a/x-sekimore-host: only beside type: string",
            ),
            (one(json!(true)), "/properties/a: a schema is an object"),
            // a secret anywhere but a credential would be written into config.yml as it is
            (
                one(json!({"type": "string", "x-sekimore-secret": true})),
                "/properties/a/x-sekimore-secret: only a credential",
            ),
            (
                json!({"type": "object", "additionalProperties": false, "properties": {"a": {"type": "object", "additionalProperties": false,
                    "properties": {"credentials": {"type": "object", "additionalProperties": {"type": "string", "x-sekimore-secret": true}}}}}}),
                "only a credential",
            ),
            // a host is taken, never only tested
            (
                json!({"type": "object", "additionalProperties": false,
                    "if": {"additionalProperties": true, "properties": {"a": {"type": "string", "x-sekimore-host": true}}},
                    "then": {"additionalProperties": true}}),
                "/if/properties/a/x-sekimore-host: not inside if",
            ),
            (json!(true), "/: the settings' schema is type: object"),
            (json!({}), "/: the settings' schema is type: object"),
            (
                json!({"type": "object", "properties": {"a~/b": {"oneOf": []}}, "additionalProperties": false}),
                "/properties/a~0~1b/oneOf",
            ),
        ] {
            let e = check(&schema).unwrap_err();
            assert!(e.contains(says), "{says}: {e}");
            assert!(!e.contains('\u{1b}') && !e.contains('\n'), "{e:?}");
        }
        let mut deep = json!({"type": "string"});
        for _ in 0..40 {
            deep = json!({"items": deep});
        }
        assert!(check(&one(deep)).unwrap_err().contains("nested deeper"));
        // credentials are secrets, at the top and by deployment; a target has none
        let creds = json!({"type": "object", "additionalProperties": false,
            "properties": {"credentials": {"type": "object", "additionalProperties": false,
                "properties": {"token": {"type": "string", "x-sekimore-secret": true}}}},
            "allOf": [{"if": {"additionalProperties": true}, "then": {"additionalProperties": true,
                "properties": {"credentials": {"type": "object", "additionalProperties": {"type": "string", "x-sekimore-secret": true}}}}}]});
        check(&creds).unwrap();
        assert!(check_target(&creds)
            .unwrap_err()
            .contains("only a credential"));
    }

    /// What the gateway says of a value stays short, however many errors.
    #[test]
    fn errors_are_capped() {
        let s = json!({"type": "object", "additionalProperties": false, "properties": {}});
        let mut v = serde_json::Map::new();
        for i in 0..20 {
            v.insert(format!("{}{i}", "k".repeat(400)), json!(1));
        }
        let e = validate(&s, &Value::Object(v)).unwrap_err();
        assert_eq!(e.len(), ERRORS_MAX + 1);
        assert_eq!(e.last().unwrap(), "and 10 more");
        assert!(
            e.iter().all(|x| x.chars().count() <= ERROR_MAX + 1),
            "{e:?}"
        );
    }

    #[test]
    fn names_reach_the_terminal_escaped() {
        let s = json!({"type": "object", "additionalProperties": false, "properties": {}});
        let e = validate(&s, &json!({"x\u{1b}[2J\u{202e}": 1})).unwrap_err();
        assert!(
            !e[0].contains('\u{1b}') && !e[0].contains('\u{202e}'),
            "{e:?}"
        );
        assert!(e[0].contains("\\u001b[2J"), "{e:?}");
    }
}
