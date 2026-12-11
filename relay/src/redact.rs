//! #715: secrets masked in what a built-in sidecar returns to the agent.
//!
//! Pages and issues often hold passwords, tokens and keys. With `redact` on, the gateway masks
//! them in every text a built-in returns — the items, the message, an error — before the agent
//! reads it. It is done in the gateway, so a sidecar cannot skip it.
//!
//! A masked value becomes [`PLACEHOLDER`], which tells the reader to look in the service itself.
//! The reply says how many were masked; the audit says how many per rule, never a value. An
//! argument that carries the placeholder back is refused (`CommandSidecar::call`), so a masked
//! value is never written over the real one.
//!
//! The rules: the built-in ones below, and the operator's own (`rules`, `keys`, `allow`). Own
//! patterns are compiled with the `regex` crate, which matches in time linear in the text and
//! has no backtracking, so no pattern can make a match run away; a size limit bounds what one
//! compiles to.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use serde_json::Value;

#[path = "redact_json.rs"]
mod json;

/// What a masked value becomes. Free of `< > & |` and of a newline, so it reads the same in
/// text, in a table and in storage XHTML, and cannot pass for markup.
pub const PLACEHOLDER: &str = "[masked secret: see it in the service]";

/// The most own rules, keys or allow patterns a section may list.
pub const MAX_ENTRIES: usize = 64;
/// The longest own pattern, in characters.
pub const MAX_PATTERN: usize = 1000;
/// What one pattern may compile to, in bytes (the `regex` crate's size limit).
pub const MAX_COMPILED: usize = 1 << 20;
/// The longest rule name or key.
const MAX_NAME: usize = 64;
/// A longer name is a sentence, not the name of a field.
const MAX_KEY_CHARS: usize = 48;
/// How far before a `:` / `=` a key is looked for, in bytes.
const KEY_WINDOW: usize = 256;
/// How far after a `:` / `=` a value is looked for, in bytes.
const VALUE_WINDOW: usize = 256;
/// How many lines below a `name:` that ends its line its value is looked for.
const NEXT_LINES: usize = 2;
/// The work one text may take, in bytes looked at by the name rules: this many per byte of the
/// text, plus [`WORK_BASE`]. A text that would take more is masked whole (`unchecked`)
const WORK_PER_BYTE: usize = 64;
const WORK_BASE: usize = 1 << 20;

/// `redact:` — `secrets` or `off`, or a map with the mode and the operator's own rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Secrets,
    Off,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Secrets => "secrets",
            Mode::Off => "off",
        }
    }
}

/// One section: `relay.redact` (every built-in) or `relay.sidecars.<name>.redact`.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(try_from = "serde_yaml_ng::Value")]
pub struct Settings {
    pub mode: Option<Mode>,
    pub rules: Vec<OwnRule>,
    pub keys: Vec<String>,
    pub allow: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnRule {
    pub name: String,
    pub pattern: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsMap {
    #[serde(default)]
    mode: Option<Mode>,
    #[serde(default)]
    rules: Vec<OwnRule>,
    #[serde(default)]
    keys: Vec<String>,
    #[serde(default)]
    allow: Vec<String>,
}

impl TryFrom<serde_yaml_ng::Value> for Settings {
    type Error = String;
    fn try_from(v: serde_yaml_ng::Value) -> Result<Self, String> {
        if let serde_yaml_ng::Value::String(s) = &v {
            let mode = match s.as_str() {
                "secrets" => Mode::Secrets,
                "off" => Mode::Off,
                other => return Err(format!("{other:?} is not a mode: secrets or off")),
            };
            return Ok(Settings {
                mode: Some(mode),
                ..Settings::default()
            });
        }
        let m: SettingsMap = serde_yaml_ng::from_value(v)
            .map_err(|e| format!("secrets, off, or a map of mode, rules, keys and allow: {e}"))?;
        Ok(Settings {
            mode: m.mode,
            rules: m.rules,
            keys: m.keys,
            allow: m.allow,
        })
    }
}

/// The mode a built-in runs with: the sidecar's, else the project-wide one; a section written
/// without one means `secrets`; nothing written means `off` (0.3.x behaviour).
pub fn mode(project: Option<&Settings>, sidecar: Option<&Settings>) -> Mode {
    sidecar
        .and_then(|s| s.mode)
        .or(project.and_then(|p| p.mode))
        .unwrap_or(if project.is_some() || sidecar.is_some() {
            Mode::Secrets
        } else {
            Mode::Off
        })
}

fn compile(what: &str, pattern: &str) -> Result<Regex, String> {
    if pattern.chars().count() > MAX_PATTERN {
        return Err(format!(
            "{what}: the pattern is longer than {MAX_PATTERN} characters"
        ));
    }
    RegexBuilder::new(pattern)
        .size_limit(MAX_COMPILED)
        .dfa_size_limit(MAX_COMPILED)
        .build()
        .map_err(|e| {
            let reason = match e {
                regex::Error::CompiledTooBig(n) => {
                    format!("the pattern compiles to more than {n} bytes; write a narrower one")
                }
                // the crate's own message names the place and the reason (a look-around or a
                // back-reference, which it does not have, among them)
                other => other.to_string(),
            };
            format!("{what}: {reason}")
        })
}

fn check_name(what: &str, s: &str) -> Result<(), String> {
    if s.trim().is_empty() {
        return Err(format!("{what} is empty"));
    }
    if s.chars().count() > MAX_NAME {
        return Err(format!("{what} is longer than {MAX_NAME} characters"));
    }
    if s.chars().any(|c| c.is_control() || c == ',') {
        return Err(format!(
            "{what} {s:?} may not hold a comma or a control character"
        ));
    }
    Ok(())
}

impl Settings {
    /// Checks the section as the configuration is loaded: every pattern compiles, within the
    /// limits; names are unique and none is a built-in rule's.
    pub fn validate(&self) -> Result<(), String> {
        self.compiled().map(|_| ())
    }

    fn compiled(&self) -> Result<Redactor, String> {
        for (what, n) in [
            ("rules", self.rules.len()),
            ("keys", self.keys.len()),
            ("allow", self.allow.len()),
        ] {
            if n > MAX_ENTRIES {
                return Err(format!("{what} lists {n}; at most {MAX_ENTRIES}"));
            }
        }
        let mut own = Vec::new();
        for (i, r) in self.rules.iter().enumerate() {
            let what = format!("rules[{i}]");
            check_name(&format!("{what}.name"), &r.name)?;
            if BUILTIN_RULES.contains(&r.name.as_str()) {
                return Err(format!(
                    "{what}.name {:?} is a built-in rule's; give it another",
                    r.name
                ));
            }
            if own.iter().any(|(n, _): &(String, Regex)| *n == r.name) {
                return Err(format!("{what}.name {:?} is listed twice", r.name));
            }
            let re = compile(&format!("{what}.pattern"), &r.pattern)?;
            if re.is_match("") {
                return Err(format!(
                    "{what}.pattern matches the empty text, so it would mask nothing in particular"
                ));
            }
            own.push((r.name.clone(), re));
        }
        let mut keys = Vec::new();
        for (i, k) in self.keys.iter().enumerate() {
            check_name(&format!("keys[{i}]"), k)?;
            keys.push(normalize_key(k));
        }
        let mut allow = Vec::new();
        for (i, a) in self.allow.iter().enumerate() {
            // alone first, so an error points at the operator's pattern, not at the wrapper
            compile(&format!("allow[{i}]"), a)?;
            allow.push(compile(&format!("allow[{i}]"), &format!("^(?:{a})$"))?);
        }
        Ok(Redactor { own, keys, allow })
    }
}

/// The names of the built-in rules, as the audit and `redact-test` count by.
pub const BUILTIN_RULES: &[&str] = &[
    "private-key",
    "aws-access-key",
    "github-token",
    "slack-token",
    "google-api-key",
    "jwt",
    "url-password",
    "authorization",
    "connection-string",
    "url-parameter",
    "key-value",
    "table",
    "field",
    "unchecked",
];

/// A built-in rule written as a pattern: what it masks is `group` (0: the whole match).
struct PatternRule {
    name: &'static str,
    re: Regex,
    group: usize,
    /// The match must not run on into a letter or digit either side (ASCII; `\b` is Unicode, and
    /// a key followed by Japanese text has no boundary there)
    bounded: bool,
    /// What the masked text must also be, beyond the pattern
    check: fn(&str) -> bool,
}

fn any(_: &str) -> bool {
    true
}

/// A credential, not a word: a digit in it, or long.
fn token_like(v: &str) -> bool {
    !looks_placeholder(v) && (v.chars().any(|c| c.is_ascii_digit()) || v.chars().count() >= 24)
}

static PATTERN_RULES: LazyLock<Vec<PatternRule>> = LazyLock::new(|| {
    let r = |name, pattern: &str, group, bounded, check: fn(&str) -> bool| PatternRule {
        name,
        re: Regex::new(pattern).expect("a built-in redact pattern"),
        group,
        bounded,
        check,
    };
    vec![
        // a block, to its END line, or to the end of the text when the END is in another part
        r(
            "private-key",
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----|\z)",
            0,
            false,
            any,
        ),
        // the END of a block whose BEGIN is in an earlier part: the key lines before it
        r(
            "private-key",
            r"(?m)(?:^[A-Za-z0-9+/=]{16,}\r?\n)+-----END [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----",
            0,
            false,
            any,
        ),
        r("aws-access-key", r"(?:AKIA|ASIA)[A-Z0-9]{16}", 0, true, any),
        r(
            "github-token",
            r"(?:gh[pousr]_[A-Za-z0-9]{36,251}|github_pat_[A-Za-z0-9_]{22,242})",
            0,
            true,
            any,
        ),
        r(
            "slack-token",
            r"xox[abeoprs]-[A-Za-z0-9-]{10,250}",
            0,
            true,
            any,
        ),
        r("google-api-key", r"AIza[0-9A-Za-z_-]{35}", 0, true, any),
        r(
            "jwt",
            r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
            0,
            true,
            any,
        ),
        // scheme://user:password@host — the password
        r(
            "url-password",
            r#"[A-Za-z][A-Za-z0-9+.-]{1,20}://[^\s:/@?#<>"'\[\]]{1,128}:([^\s/@?#<>"'\[\]]{1,256})@"#,
            1,
            false,
            |v| !looks_placeholder(v),
        ),
        // Authorization: Bearer <value>, as a header or a setting
        r(
            "authorization",
            r#"(?i)authorization["']?\s*[:=]\s*["']?(?:(?:bearer|basic|token|digest|negotiate)\s+)?([A-Za-z0-9._~+/=-]{8,})"#,
            1,
            false,
            token_like,
        ),
        r(
            "authorization",
            r"(?i)\b(?:bearer|basic)\s+([A-Za-z0-9._~+/-]{16,}=*)",
            1,
            false,
            token_like,
        ),
        // Server=db;User Id=app;Password=…;
        r(
            "connection-string",
            r#"(?i)(?:^|[;\s"'{,])(?:password|passwd|pwd)\s*=\s*("[^"]*"|'[^']*'|[^;\s"'&<>]+)"#,
            1,
            false,
            |v| {
                let v = v.trim_matches(['"', '\'']);
                !looks_placeholder(v) && !looks_code(v)
            },
        ),
        // ?access_token=…&sig=…
        r(
            "url-parameter",
            r#"(?i)[?&](?:[A-Za-z0-9_.-]*?(?:token|password|passwd|pwd|secret|api[_-]?key|signature|credential)|sig)=([^&#\s"'<>]+)"#,
            1,
            false,
            |v| !looks_placeholder(v),
        ),
    ]
});

fn is_ascii_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Japanese text: kana or a kanji. A value holding it is a sentence about a secret, not one.
fn has_japanese(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(c,
            '\u{3040}'..='\u{30ff}' | '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}' | '\u{ff66}'..='\u{ff9d}')
    })
}

/// A value that stands for one: `<password>`, `${TOKEN}`, `{{ secret }}`, `%PASS%`, `****`, or
/// the placeholder itself.
fn looks_placeholder(v: &str) -> bool {
    let v = v.trim();
    if v.contains(PLACEHOLDER) || v.contains("[masked") {
        return true;
    }
    let wrapped = |a: &str, b: &str| v.starts_with(a) && v.ends_with(b) && v.len() > a.len();
    if wrapped("<", ">")
        || wrapped("${", "}")
        || wrapped("{{", "}}")
        || wrapped("%", "%")
        || wrapped("$(", ")")
    {
        return true;
    }
    let mut cs = v.chars();
    match cs.next() {
        Some(first) if "*xX.•●-_#?".contains(first) => cs.all(|c| c == first),
        _ => false,
    }
}

/// Words that say a value is not one: `password: none`.
const NOT_A_VALUE: &[&str] = &[
    "none",
    "null",
    "nil",
    "n/a",
    "na",
    "tbd",
    "todo",
    "true",
    "false",
    "yes",
    "no",
    "required",
    "optional",
    "empty",
    "unset",
    "hidden",
    "redacted",
    "masked",
    "secret",
    "password",
    "token",
    "string",
    "required.",
    "same",
    "default",
];

/// How surely a name means a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strength {
    Weak,
    Strong,
}

/// Code that reads a secret, not the secret: `getToken()`, `process.env.PASSWORD`,
/// `os.environ['API_KEY']`, `config.password`.
fn looks_code(v: &str) -> bool {
    static CODE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*(?:\(.*\)|\[.*\])+(?:\.[A-Za-z_$][A-Za-z0-9_$.]*)*;?$|^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+;?$",
        )
        .unwrap()
    });
    CODE.is_match(v)
}

/// A number or a date: what a weak name (`max tokens: 4096`, `Pass: 2024-01-01`) holds.
fn numeric_or_date(v: &str) -> bool {
    v.chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '-' | '/' | '.' | ':' | ',' | ' ' | 'T' | 'Z'))
}

/// Whether a table cell under a secret's name is one to mask. A cell of several paragraphs
/// shows them joined by ` / ` (or by spaces), its headings with `#` marks: each part is judged
/// as a value, so `### Prod / Hunter22x` is not taken for a sentence.
fn cell_value_ok(cell: &str, strength: Strength) -> bool {
    let unmark = |p: &str| p.trim().trim_start_matches('#').trim().to_string();
    let whole = unmark(cell);
    value_ok(&whole, strength)
        || cell.split(" / ").map(unmark).any(|p| {
            value_ok(&p, strength)
                || p.split_whitespace()
                    .any(|w| value_ok(w, strength) && token_like(w))
        })
}

/// Whether a value found by a name of `strength` is one to mask.
fn value_ok(raw: &str, strength: Strength) -> bool {
    let v = raw.trim().trim_matches(['"', '\'', '`']).trim();
    if v.chars().count() < 4 || has_japanese(v) || looks_placeholder(v) || looks_code(v) {
        return false;
    }
    if NOT_A_VALUE.contains(&v.to_ascii_lowercase().as_str()) {
        return false;
    }
    if strength == Strength::Weak && (numeric_or_date(v) || !token_like(v)) {
        return false;
    }
    // four words or more is a sentence
    v.split_whitespace().count() < 4
}

/// The secret words: a key whose last word is one names a secret.
const SECRET_WORDS: &[&str] = &[
    "password",
    "passwords",
    "passwd",
    "passphrase",
    "secret",
    "secrets",
    "token",
    "credential",
    "credentials",
    "apikey",
    "pwd",
    "pw",
    "pin",
];
/// Words that name a secret less surely (`max tokens`, `boarding pass`, a client id that is a
/// name): a value under one is masked only when it looks like a credential.
const WEAK_WORDS: &[&str] = &["tokens", "pass"];
/// The same, two words.
const SECRET_PAIRS: &[(&str, &str)] = &[
    ("api", "key"),
    ("api", "keys"),
    ("access", "key"),
    ("access", "keys"),
    ("private", "key"),
    ("secret", "key"),
];
const WEAK_PAIRS: &[(&str, &str)] = &[("client", "id")];
/// Japanese: the key ends with one, or with one and a suffix in [`JA_SUFFIXES`].
const JA_WORDS: &[&str] = &[
    "認証情報",
    "認証キー",
    "パスワード",
    "暗証",
    "鍵",
    "シークレット",
    "トークン",
    "アクセスキー",
    "アカウント情報",
    "ログイン情報",
    "接続情報",
];
const JA_WEAK: &[&str] = &["クライアントID", "クライアントＩＤ"];
const JA_SUFFIXES: &[&str] = &["", "番号", "コード", "文字列", "値"];
/// Ends with 鍵 and is not a secret.
const JA_NOT: &[&str] = &["公開鍵"];

/// A key, lower-case, as words: `DB_PASSWORD`, `dbPassword`, `db-password` → `db password`.
fn normalize_key(k: &str) -> String {
    let mut out = String::new();
    let mut prev: Option<char> = None;
    let chars: Vec<char> = k.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if matches!(c, '_' | '-' | '.' | '/' | ' ' | '\t') {
            out.push(' ');
        } else {
            if let Some(p) = prev {
                let next_lower = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
                if c.is_ascii_uppercase()
                    && (p.is_ascii_lowercase()
                        || p.is_ascii_digit()
                        || (p.is_ascii_uppercase() && next_lower))
                {
                    out.push(' ');
                }
            }
            out.extend(c.to_lowercase());
        }
        prev = Some(c);
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Text with markup taken out: `<strong>Password</strong>` → `Password`.
/// A `<` that no `>` closes (before another `<`) is text: `x < 3, password: …`.
fn strip_tags(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('<') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        match after.find(['<', '>']) {
            Some(j) if after.as_bytes()[j] == b'>' => rest = &after[j + 1..],
            _ => {
                out.push('<');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    if !out.contains('&') {
        return out;
    }
    out.replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
}

/// A key as written, with its decoration taken off: list markers, emphasis, quotes, a
/// parenthesised note, Textile's `_.`.
fn bare_key(k: &str) -> String {
    let mut s = strip_tags(k).trim().to_string();
    for p in ["- ", "* ", "+ ", "> ", "_. ", "_.", "export "] {
        if let Some(rest) = s.strip_prefix(p) {
            s = rest.trim().to_string();
        }
    }
    let s = s.trim_matches(|c: char| {
        matches!(
            c,
            '*' | '`' | '"' | '\'' | '#' | '>' | '[' | ']' | '{' | '}' | ' ' | '\u{3000}'
        )
    });
    // a note in brackets at the end: `Password (admin)`, `パスワード（管理者）`
    let s = match s.rfind(['(', '（']) {
        Some(i) if s.ends_with([')', '）']) && i > 0 => s[..i].trim_end(),
        _ => s,
    };
    s.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.' || c == ' ')
        .to_string()
}

/// The first non-blank char index of `s` after `from`, and the last before `to`: `s[a..b]` trimmed.
fn trimmed_range(s: &str, from: usize, to: usize) -> (usize, usize) {
    let sub = &s[from..to];
    let lead = sub.len() - sub.trim_start().len();
    let trail = sub.len() - sub.trim_end().len();
    if lead + trail >= sub.len() {
        return (from, from);
    }
    (from + lead, to - trail)
}

/// How many were masked, by rule.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Counts(pub BTreeMap<String, usize>);

impl Counts {
    pub fn total(&self) -> usize {
        self.0.values().sum()
    }
    fn add(&mut self, rule: &str) {
        *self.0.entry(rule.to_string()).or_default() += 1;
    }
    /// `github-token 1, key-value 2`: names and counts, never a value.
    pub fn summary(&self) -> String {
        self.0
            .iter()
            .map(|(k, v)| format!("{k} {v}"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// The one line the agent reads with a reply that had something masked.
pub fn notice(n: usize) -> String {
    format!(
        "{n} value(s) that look like secrets are shown as {PLACEHOLDER}; read them in the service itself, and do not write the placeholder back"
    )
}

/// A span to mask: byte offsets, and the rule that found it.
#[derive(Debug, Clone)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub rule: String,
    /// Masked with quotes around the placeholder: a JSON number or literal, which must stay a
    /// value
    pub quote: bool,
}

/// #727: a text masked, and each span of the original that became one [`PLACEHOLDER`], in order
/// and apart (byte offsets into the original).
#[derive(Debug, Clone)]
pub struct Masked {
    pub text: String,
    pub spans: Vec<Span>,
}

/// The rules of one built-in, compiled.
#[derive(Debug)]
pub struct Redactor {
    own: Vec<(String, Regex)>,
    keys: Vec<String>,
    allow: Vec<Regex>,
}

impl Redactor {
    /// The rules for a built-in: the built-in ones, and the own rules of both sections. `None`
    /// when the mode is `off`.
    pub fn build(
        project: Option<&Settings>,
        sidecar: Option<&Settings>,
    ) -> Result<Option<Redactor>, String> {
        let r = Self::always(project, sidecar)?;
        Ok((mode(project, sidecar) == Mode::Secrets).then_some(r))
    }

    /// The rules whatever the mode: what `redact-test` shows.
    pub fn always(
        project: Option<&Settings>,
        sidecar: Option<&Settings>,
    ) -> Result<Redactor, String> {
        let mut r = Redactor {
            own: Vec::new(),
            keys: Vec::new(),
            allow: Vec::new(),
        };
        for s in [project, sidecar].into_iter().flatten() {
            let Redactor { own, keys, allow } = s.compiled()?;
            for (n, re) in own {
                if r.own.iter().any(|(m, _)| *m == n) {
                    return Err(format!(
                        "rule {n:?} is named in relay.redact and in the sidecar's redact; give one another name"
                    ));
                }
                r.own.push((n, re));
            }
            r.keys.extend(keys);
            r.allow.extend(allow);
        }
        Ok(r)
    }

    /// For `sgw check`: the own rules by name, the keys, how many allow patterns.
    pub fn describe(&self) -> String {
        let mut parts = vec![format!("{} built-in rules", BUILTIN_RULES.len())];
        if !self.own.is_empty() {
            parts.push(format!(
                "own rules: {}",
                self.own
                    .iter()
                    .map(|(n, _)| n.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !self.keys.is_empty() {
            parts.push(format!("keys: {}", self.keys.join(", ")));
        }
        if !self.allow.is_empty() {
            parts.push(format!("allow: {}", self.allow.len()));
        }
        parts.join("; ")
    }

    /// Whether `key` names a secret.
    pub fn is_secret_name(&self, key: &str) -> bool {
        self.secret_name(key).is_some()
    }

    /// Whether `key` names a secret, and how surely.
    pub fn secret_name(&self, key: &str) -> Option<Strength> {
        let bare = bare_key(key);
        if bare.is_empty() || bare.chars().count() > MAX_KEY_CHARS {
            return None;
        }
        if JA_NOT.iter().any(|w| bare.ends_with(w)) {
            return None;
        }
        let ja = |words: &[&str]| {
            words.iter().any(|w| {
                JA_SUFFIXES
                    .iter()
                    .any(|s| bare.strip_suffix(s).is_some_and(|rest| rest.ends_with(w)))
            })
        };
        if ja(JA_WORDS) {
            return Some(Strength::Strong);
        }
        if ja(JA_WEAK) {
            return Some(Strength::Weak);
        }
        let norm = normalize_key(&bare);
        let words: Vec<&str> = norm.split(' ').collect();
        let last = words.last().copied().unwrap_or_default();
        let pair = (words.len() >= 2).then(|| (words[words.len() - 2], last));
        if SECRET_WORDS.contains(&last) || pair.is_some_and(|p| SECRET_PAIRS.contains(&p)) {
            return Some(Strength::Strong);
        }
        // the operator's own: the key ends with one, as words
        if self.keys.iter().any(|k| {
            if k.is_ascii() {
                norm == *k || norm.ends_with(&format!(" {k}"))
            } else {
                bare.to_lowercase().ends_with(k.as_str()) || norm.ends_with(k.as_str())
            }
        }) {
            return Some(Strength::Strong);
        }
        if WEAK_WORDS.contains(&last) || pair.is_some_and(|p| WEAK_PAIRS.contains(&p)) {
            return Some(Strength::Weak);
        }
        None
    }

    fn allowed(&self, v: &str) -> bool {
        let v = v.trim();
        self.allow.iter().any(|re| re.is_match(v))
    }

    /// `text` with what looks like a secret masked; each masked span counted by its rule.
    pub fn mask(&self, text: &str, counts: &mut Counts) -> String {
        self.mask_within(
            text,
            text.len().saturating_mul(WORK_PER_BYTE) + WORK_BASE,
            counts,
        )
    }

    /// [`Self::mask`] with the work the name rules may take.
    fn mask_within(&self, text: &str, budget: usize, counts: &mut Counts) -> String {
        let m = self.mask_mapped_within(text, budget);
        for s in &m.spans {
            counts.add(&s.rule);
        }
        m.text
    }

    /// #727: [`Self::mask`], with where each mask is: what a text cut into parts after masking
    /// needs, to place the parts and the headings in the masked text.
    pub fn mask_mapped(&self, text: &str) -> Masked {
        self.mask_mapped_within(text, text.len().saturating_mul(WORK_PER_BYTE) + WORK_BASE)
    }

    fn mask_mapped_within(&self, text: &str, mut budget: usize) -> Masked {
        match self.spans_within(text, &mut budget) {
            Ok(spans) => self.apply(text, spans),
            // more work than a text of this size should take: shown as nothing rather than
            // shown unchecked
            Err(()) if text.trim() == PLACEHOLDER => Masked {
                text: text.to_string(),
                spans: Vec::new(),
            },
            Err(()) => Masked {
                text: PLACEHOLDER.to_string(),
                spans: vec![Span {
                    start: 0,
                    end: text.len(),
                    rule: "unchecked".into(),
                    quote: false,
                }],
            },
        }
    }

    /// Every span to mask in `text`. A JSON document in it (Jira Cloud's raw ADF) is masked by
    /// its structure: see [`json`].
    fn spans_within(&self, text: &str, budget: &mut usize) -> Result<Vec<Span>, ()> {
        json::spans(self, text, budget)
    }

    /// The text rules on `text[a..b]`, as spans of `text`.
    fn text_spans(
        &self,
        text: &str,
        a: usize,
        b: usize,
        out: &mut Vec<Span>,
        budget: &mut usize,
    ) -> Result<(), ()> {
        let sub = &text[a..b];
        let mut spans = Vec::new();
        self.pattern_spans(sub, &mut spans);
        self.key_value_spans(sub, &mut spans, budget)?;
        self.macro_parameter_spans(sub, &mut spans);
        self.pipe_table_spans(sub, &mut spans);
        self.bare_pipe_cell_spans(sub, &mut spans);
        self.xhtml_table_spans(sub, &mut spans);
        out.extend(spans.into_iter().map(|s| Span {
            start: s.start + a,
            end: s.end + a,
            rule: s.rule,
            quote: false,
        }));
        Ok(())
    }

    /// Every string in `v` masked; a string under a key that names a secret masked whole, and so
    /// is the `value` of an object whose `name` names one (Redmine's custom fields), with the
    /// `old_value` / `new_value` of a journal's change to such a field (`property: cf`, by id).
    pub fn mask_json(&self, v: &mut Value, counts: &mut Counts) {
        let mut ids = std::collections::BTreeSet::new();
        self.secret_field_ids(v, &mut ids);
        self.mask_value(v, &ids, counts);
    }

    /// The ids of the custom fields whose name names a secret, wherever they are listed.
    fn secret_field_ids(&self, v: &Value, ids: &mut std::collections::BTreeSet<String>) {
        match v {
            Value::Array(xs) => xs.iter().for_each(|x| self.secret_field_ids(x, ids)),
            Value::Object(m) => {
                if let (Some(id), Some(Value::String(n))) = (m.get("id"), m.get("name")) {
                    if m.contains_key("value") && self.is_secret_name(n) {
                        ids.insert(scalar_text(id));
                    }
                }
                m.values().for_each(|x| self.secret_field_ids(x, ids));
            }
            _ => {}
        }
    }

    /// `v` (a string, or an array of them) masked whole when it is a value to mask.
    fn mask_whole(&self, v: &mut Value, strength: Strength, counts: &mut Counts) -> bool {
        match v {
            Value::String(s) if value_ok(s, strength) && !self.allowed(s) => {
                *s = PLACEHOLDER.to_string();
                counts.add("field");
                true
            }
            Value::Array(xs) => {
                let mut any = false;
                for x in xs {
                    any |= self.mask_whole(x, strength, counts);
                }
                any
            }
            _ => false,
        }
    }

    fn mask_value(
        &self,
        v: &mut Value,
        ids: &std::collections::BTreeSet<String>,
        counts: &mut Counts,
    ) {
        match v {
            Value::String(s) => {
                let m = self.mask(s, counts);
                if m != *s {
                    *s = m;
                }
            }
            Value::Array(xs) => xs.iter_mut().for_each(|x| self.mask_value(x, ids, counts)),
            Value::Object(m) => {
                // `{name: "DB password", value: "…"}`, and a journal's change to that field
                let named = m
                    .get("name")
                    .and_then(Value::as_str)
                    .and_then(|n| self.secret_name(n));
                let cf = m.get("property").and_then(Value::as_str) == Some("cf")
                    && m.get("name").is_some_and(|n| ids.contains(&scalar_text(n)));
                for (k, x) in m.iter_mut() {
                    // #685: a fetched file's bytes, as base64: text matched in it is no text, and
                    // a change would corrupt the file
                    if k == "content_base64" {
                        continue;
                    }
                    let by_pair = match k.as_str() {
                        "value" => named,
                        "old_value" | "new_value" if cf => Some(Strength::Strong),
                        _ => None,
                    };
                    if let Some(st) = by_pair.or_else(|| self.secret_name(k)) {
                        if self.mask_whole(x, st, counts) {
                            continue;
                        }
                    }
                    self.mask_value(x, ids, counts);
                }
            }
            _ => {}
        }
    }

    fn pattern_spans(&self, text: &str, out: &mut Vec<Span>) {
        for r in PATTERN_RULES.iter() {
            for c in r.re.captures_iter(text) {
                let Some(m) = c.get(r.group) else { continue };
                if r.bounded {
                    let before = text[..m.start()].chars().next_back();
                    let after = text[m.end()..].chars().next();
                    if before.is_some_and(is_ascii_word)
                        || after.is_some_and(|a| is_ascii_word(a) || a == '-')
                    {
                        continue;
                    }
                }
                if (r.check)(m.as_str()) {
                    out.push(Span {
                        start: m.start(),
                        end: m.end(),
                        rule: r.name.to_string(),
                        quote: false,
                    });
                }
            }
        }
        for (name, re) in &self.own {
            let group = usize::from(re.captures_len() > 1);
            for c in re.captures_iter(text) {
                if let Some(m) = c.get(group) {
                    out.push(Span {
                        start: m.start(),
                        end: m.end(),
                        rule: name.clone(),
                        quote: false,
                    });
                }
            }
        }
    }

    /// `name: value` / `name = value` where the name means a secret: the value's first word (or
    /// what is quoted), past any markup (`<strong>Password:</strong> X`, `Password: <code>X`)
    /// and, when the line ends at the separator, on one of the next lines. Every look is
    /// bounded ([`KEY_WINDOW`], [`VALUE_WINDOW`]) and counted against `budget`, so a line of a
    /// megabyte with a separator every few bytes is linear; `Err` when the budget runs out.
    fn key_value_spans(
        &self,
        text: &str,
        out: &mut Vec<Span>,
        budget: &mut usize,
    ) -> Result<(), ()> {
        let lines: Vec<(usize, usize)> = {
            let mut v = Vec::new();
            let mut at = 0;
            for line in text.split_inclusive('\n') {
                let body = line.trim_end_matches(['\n', '\r']);
                v.push((at, at + body.len()));
                at += line.len();
            }
            v
        };
        let mut spend = |n: usize| -> Result<(), ()> {
            *budget = budget.checked_sub(n).ok_or(())?;
            Ok(())
        };
        for (li, &(ls, le)) in lines.iter().enumerate() {
            let body = &text[ls..le];
            for (i, c) in body.char_indices() {
                if !matches!(c, ':' | '=' | '：') {
                    continue;
                }
                let after = &body[i + c.len_utf8()..];
                // `://`, `::`, `==`, `!=`, `<=`, `>=`, `:=`'s `=`
                if after.starts_with("//") || after.starts_with(':') || after.starts_with('=') {
                    continue;
                }
                let prev = body[..i].chars().next_back();
                if c == '=' && matches!(prev, Some('=' | '!' | '<' | '>' | ':')) {
                    continue;
                }
                if c == ':' && prev == Some(':') {
                    continue;
                }
                let (key_text, looked) = key_before(body, i);
                spend(looked + 1)?;
                let key = key_text.as_str();
                // a URL's `scheme://user:` or `…/path:` is not a key
                if key.contains("//") {
                    continue;
                }
                let Some(strength) = self.secret_name(key) else {
                    continue;
                };
                let vstart = ls + i + c.len_utf8();
                let mut found = value_at(text, vstart, le, &mut spend)?;
                // `Password:` alone on its line: the value is on one of the next
                if found.is_none() && found_nothing_after(text, vstart, le) {
                    for &(ns, ne) in lines.iter().skip(li + 1).take(NEXT_LINES + 2) {
                        if text[ns..ne].trim().is_empty() {
                            continue;
                        }
                        found = value_at(text, ns, ne, &mut spend)?;
                        break;
                    }
                }
                let Some((a, b, prose)) = found else { continue };
                if !prose && value_ok(&text[a..b], strength) {
                    out.push(Span {
                        start: a,
                        end: b,
                        rule: "key-value".into(),
                        quote: false,
                    });
                }
            }
        }
        Ok(())
    }

    /// `<ac:parameter ac:name="password">…</ac:parameter>`: a macro's setting named like a secret.
    fn macro_parameter_spans(&self, text: &str, out: &mut Vec<Span>) {
        static PARAM: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"<ac:parameter\b[^>]{0,256}?\bac:name="([^"]{1,48})"[^>]{0,256}>([^<]{1,1024})</ac:parameter>"#)
                .unwrap()
        });
        for c in PARAM.captures_iter(text) {
            let (Some(n), Some(v)) = (c.get(1), c.get(2)) else {
                continue;
            };
            if let Some(st) = self.secret_name(n.as_str()) {
                let (a, b) = trimmed_range(text, v.start(), v.end());
                if a < b && value_ok(&text[a..b], st) {
                    out.push(Span {
                        start: a,
                        end: b,
                        rule: "key-value".into(),
                        quote: false,
                    });
                }
            }
        }
    }

    /// Lines of `| a | b |` (Markdown, Textile, a page's text): a row whose first cell names a
    /// secret has its other cells masked; a first row's cell that names one has its column masked
    /// in the rows below. Which the first row is cannot be told from the text, so it is read both
    /// ways: more is masked, never less.
    fn pipe_table_spans(&self, text: &str, out: &mut Vec<Span>) {
        let mut block: Vec<Vec<(usize, usize)>> = Vec::new();
        let mut offset = 0;
        let flush = |block: &mut Vec<Vec<(usize, usize)>>, out: &mut Vec<Span>| {
            self.table_cells(text, block, out);
            block.clear();
        };
        for line in text.split_inclusive('\n') {
            let body = line.trim_end_matches(['\n', '\r']);
            let cells = pipe_cells(body, offset);
            if cells.len() >= 2 {
                if !is_separator_row(body) {
                    block.push(cells);
                }
            } else {
                flush(&mut block, out);
            }
            offset += line.len();
        }
        flush(&mut block, out);
    }

    /// Confluence's text of a table whose cells hold paragraphs: each cell is a line ` |` and
    /// then its text, and where a row ends is lost. A cell that names a secret has the next
    /// cell masked (a key/value table); a column of secrets cannot be told here.
    fn bare_pipe_cell_spans(&self, text: &str, out: &mut Vec<Span>) {
        let mut cells: Vec<(usize, usize)> = Vec::new();
        // pairs of a cell and the next, where a row's line ends at a pipe and the next cell's
        // text (a heading, a paragraph) is on the line below: ` | Password |` / `### X`
        let mut pairs: Vec<((usize, usize), (usize, usize))> = Vec::new();
        let mut offset = 0;
        let mut in_cell = false;
        let mut pending: Option<(usize, usize)> = None;
        for line in text.split_inclusive('\n') {
            let body = line.trim_end_matches(['\n', '\r']);
            let t = body.trim();
            if let Some(last) = pending.take() {
                // the cell below is the line's text up to its next `|`: more cells may follow
                if !t.is_empty() && !t.starts_with('|') {
                    let end = body.find('|').unwrap_or(body.len());
                    pairs.push((last, (offset, offset + end)));
                }
            }
            if t == "|" {
                in_cell = true;
            } else if in_cell && !t.is_empty() {
                cells.push((offset, offset + body.len()));
                in_cell = false;
            } else {
                in_cell = false;
                if t.len() > 1 && t.starts_with('|') && t.ends_with('|') {
                    pending = pipe_cells(body, offset).last().copied();
                }
            }
            offset += line.len();
        }
        pairs.extend(cells.windows(2).map(|w| (w[0], w[1])));
        for w in pairs.iter().map(|(a, b)| [*a, *b]) {
            let (a, b) = w[0];
            if let Some(st) = self.secret_name(&text[a..b]) {
                let (c, d) = trimmed_range(text, w[1].0, w[1].1);
                if c < d && cell_value_ok(&text[c..d], st) {
                    out.push(Span {
                        start: c,
                        end: d,
                        rule: "table".into(),
                        quote: false,
                    });
                }
            }
        }
    }

    /// `<table>` in storage XHTML: the same, by `<th>` / `<td>`. Found by plain searches, each
    /// resuming where the last ended, so the whole is linear in the text.
    fn xhtml_table_spans(&self, text: &str, out: &mut Vec<Span>) {
        for (ts, te) in elements(text, 0, text.len(), &["table"]) {
            let rows: Vec<Vec<(usize, usize)>> = elements(text, ts, te, &["tr"])
                .into_iter()
                .map(|(rs, re)| elements(text, rs, re, &["th", "td"]))
                .filter(|cells| cells.len() >= 2)
                .collect();
            self.table_cells(text, &rows, out);
        }
    }

    fn table_cells(&self, text: &str, rows: &[Vec<(usize, usize)>], out: &mut Vec<Span>) {
        let cell_text = |&(a, b): &(usize, usize)| strip_tags(&text[a..b]);
        let mask_cell = |cell: &(usize, usize), st: Strength, out: &mut Vec<Span>| {
            let (a, b) = trimmed_range(text, cell.0, cell.1);
            if a < b && cell_value_ok(&strip_tags(&text[a..b]), st) {
                out.push(Span {
                    start: a,
                    end: b,
                    rule: "table".into(),
                    quote: false,
                });
            }
        };
        // row form: the first cell names it
        for row in rows {
            if let Some(st) = self.secret_name(&cell_text(&row[0])) {
                for c in &row[1..] {
                    mask_cell(c, st, out);
                }
            }
        }
        // column form: the first row names it. Not the first column: a first cell that names a
        // secret is a row of a key/value table far more often than a column of secrets, and
        // the row form has it
        let Some(head) = rows.first() else { return };
        let secret_columns: Vec<(usize, Strength)> = head
            .iter()
            .enumerate()
            .skip(1)
            .filter_map(|(i, c)| self.secret_name(&cell_text(c)).map(|st| (i, st)))
            .collect();
        for row in &rows[1..] {
            for &(i, st) in &secret_columns {
                if let Some(c) = row.get(i) {
                    mask_cell(c, st, out);
                }
            }
        }
    }

    /// The spans kept (not allowed, not already the placeholder), overlaps joined, and the text
    /// with each replaced by the placeholder.
    fn apply(&self, text: &str, mut spans: Vec<Span>) -> Masked {
        let held: Vec<(usize, usize)> = text
            .match_indices(PLACEHOLDER)
            .map(|(i, p)| (i, i + p.len()))
            .collect();
        // held is in order and does not overlap: the one that could overlap a span is the last
        // that starts before its end
        let overlaps_held = |s: &Span| {
            let k = held.partition_point(|&(a, _)| a < s.end);
            k > 0 && held[k - 1].1 > s.start
        };
        spans.retain(|s| {
            s.start < s.end && !overlaps_held(s) && !self.allowed(&text[s.start..s.end])
        });
        if spans.is_empty() {
            return Masked {
                text: text.to_string(),
                spans,
            };
        }
        spans.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
        let mut merged: Vec<Span> = Vec::new();
        for s in spans {
            match merged.last_mut() {
                Some(m) if s.start < m.end => {
                    m.end = m.end.max(s.end);
                    m.quote |= s.quote;
                }
                _ => merged.push(s),
            }
        }
        let mut out = String::with_capacity(text.len());
        let mut at = 0;
        for s in &merged {
            out.push_str(&text[at..s.start]);
            if s.quote {
                out.push('"');
                out.push_str(PLACEHOLDER);
                out.push('"');
            } else {
                out.push_str(PLACEHOLDER);
            }
            at = s.end;
        }
        out.push_str(&text[at..]);
        Masked {
            text: out,
            spans: merged,
        }
    }
}

/// An id as text, whether the JSON has it as a number or a string.
fn scalar_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// The key that ends at the separator at `i`: back past closing tags
/// (`<strong>Password</strong>:`), to a delimiter, a tag or another separator, within
/// [`KEY_WINDOW`] bytes. With how many bytes were looked at: never more than back to the last
/// separator, so the keys of a line cost the line's length in all.
fn key_before(body: &str, i: usize) -> (String, usize) {
    let lo = floor_boundary(body, i.saturating_sub(KEY_WINDOW));
    let mut end = i;
    loop {
        let t = body[lo..end].trim_end();
        end = lo + t.len();
        match t
            .strip_suffix('>')
            .and_then(|u| u.rfind(['<', '>', ':', '=', '：']))
        {
            Some(lt) if t.as_bytes()[lt] == b'<' => end = lo + lt,
            _ => break,
        }
    }
    let t = &body[lo..end];
    // a note in brackets at the end of the key is the key's: `Password (admin):`
    let before_note = match t.chars().next_back() {
        Some(')' | '）') => t.rfind(['(', '（']).unwrap_or(t.len()),
        _ => t.len(),
    };
    let from = t[..before_note]
        .rfind([
            ',', ';', '{', '(', '（', '、', '。', '|', '\t', '&', '?', '>', '<', ':', '=', '：',
        ])
        .map(|j| j + t[j..].chars().next().map_or(1, char::len_utf8))
        .unwrap_or(0);
    (strip_tags(&t[from..]), i - (lo + from))
}

/// The largest char boundary of `s` at or below `at`.
fn floor_boundary(s: &str, mut at: usize) -> usize {
    at = at.min(s.len());
    while !s.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// Whether only markup and blanks follow `from` on its line (up to `line_end`).
fn found_nothing_after(text: &str, from: usize, line_end: usize) -> bool {
    let end = floor_boundary(text, (from + VALUE_WINDOW).min(line_end));
    strip_tags(&text[from..end]).trim().is_empty()
}

static TAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^</?[A-Za-z][A-Za-z0-9:-]*(?:\s[^<>]{0,512})?/?>").unwrap());

/// The value that starts at `from` on a line ending at `line_end`: past blanks, markup
/// (`</strong>`, `<code>`) and emphasis (`**`), the quoted text or the first word, to a blank,
/// a tag, a `|`, a Japanese stop or `&name=`. With whether the line reads as a sentence from
/// there (a word of letters and three more), which is not a value. Looks at [`VALUE_WINDOW`]
/// bytes at most.
fn value_at(
    text: &str,
    from: usize,
    line_end: usize,
    spend: &mut impl FnMut(usize) -> Result<(), ()>,
) -> Result<Option<(usize, usize, bool)>, ()> {
    let lim = floor_boundary(text, (from + VALUE_WINDOW).min(line_end));
    let mut p = from;
    loop {
        let r = &text[p..lim];
        let t = r.trim_start();
        p += r.len() - t.len();
        if let Some(m) = TAG.find(t) {
            p += m.end();
            continue;
        }
        let marks = t.len() - t.trim_start_matches(['*', '_']).len();
        if marks > 0 && t[marks..].starts_with(char::is_whitespace) {
            p += marks;
            continue;
        }
        break;
    }
    let r = &text[p..lim];
    spend(p - from + 1)?;
    if r.is_empty() {
        return Ok(None);
    }
    if let Some(q) = r.chars().next().filter(|c| matches!(c, '"' | '\'' | '`')) {
        if let Some(j) = r[1..].find(q) {
            return Ok(Some((p + 1, p + 1 + j, false)));
        }
    }
    let mut end = r.len();
    for (j, ch) in r.char_indices() {
        let stop = ch.is_whitespace()
            || matches!(ch, '|' | '、' | '。')
            || (ch == '<' && TAG.is_match(&r[j..]))
            || (ch == '&' && {
                let next = &r[j + 1..];
                let n = next
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                    .unwrap_or(next.len());
                n > 0 && next[n..].starts_with('=')
            });
        if stop {
            end = j;
            break;
        }
    }
    spend(end)?;
    let word = &r[..end];
    // `getToken();` is code, its `;` included; a value's own trailing `,` / `;` / `.` is
    // punctuation
    let trimmed = if looks_code(word) {
        word
    } else {
        word.trim_end_matches([',', ';', '.'])
    };
    // (only a word of letters is read on: what follows it is bounded by the window)
    let prose = trimmed.chars().all(char::is_alphabetic) && {
        spend(r.len())?;
        strip_tags(r).split_whitespace().take(4).count() >= 4
    };
    Ok(Some((p, p + trimmed.len(), prose)))
}

/// The contents of each `<name …>…</name>` (any of `names`) in `text[from..to]`, as offsets; the
/// first closing tag of any of the names ends one. Each search starts where the last ended.
fn elements(text: &str, from: usize, to: usize, names: &[&str]) -> Vec<(usize, usize)> {
    let hay = &text[from..to];
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(i) = hay[at..].find('<') {
        let open = at + i;
        at = open + 1;
        let rest = &hay[open + 1..];
        if !names.iter().any(|n| {
            rest.starts_with(n)
                && rest[n.len()..]
                    .chars()
                    .next()
                    .is_some_and(|c| c == '>' || c == '/' || c.is_whitespace())
        }) {
            continue;
        }
        let Some(gt) = rest.find('>') else { break };
        let start = open + 1 + gt + 1;
        let mut end = None;
        for n in names {
            if let Some(c) = hay[start..].find(&format!("</{n}>")) {
                end = Some(end.map_or(c, |e: usize| e.min(c)));
            }
        }
        let Some(e) = end else { break };
        out.push((from + start, from + start + e));
        at = start + e;
    }
    out
}

/// The cells of a `|`-separated line, as offsets into the text; a leading or trailing empty
/// segment (the outer pipes) is not a cell. Fewer than two: not a row.
fn pipe_cells(body: &str, offset: usize) -> Vec<(usize, usize)> {
    if !body.contains('|') {
        return Vec::new();
    }
    let mut cells = Vec::new();
    let mut from = 0;
    for (i, _) in body
        .match_indices('|')
        .chain(std::iter::once((body.len(), "")))
    {
        // `||` (Jira's header cells) is one separator: nothing between two pipes is no cell
        if i > from || i == body.len() {
            cells.push((offset + from, offset + i));
        }
        from = i + 1;
    }
    let blank = |&(a, b): &(usize, usize)| body[a - offset..b - offset].trim().is_empty();
    if cells.first().is_some_and(blank) {
        cells.remove(0);
    }
    if cells.last().is_some_and(blank) {
        cells.pop();
    }
    cells
}

/// `|---|:---:|`: a Markdown table's rule line.
fn is_separator_row(body: &str) -> bool {
    body.contains('-')
        && body
            .chars()
            .all(|c| matches!(c, '|' | '-' | ':' | ' ' | '=' | '+'))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a megabyte may take: generous for an unoptimised build on a busy runner, and still
    /// far under what a look back to the line's start at each separator took (47 s optimised).
    fn time_bound() -> std::time::Duration {
        std::time::Duration::from_secs(if cfg!(debug_assertions) { 30 } else { 3 })
    }

    /// The CPU time this thread has used, for [`time_bound`]: masking runs on the calling
    /// thread, and its CPU time is the work it did whatever else the machine runs. Wall time was
    /// not: with the test binaries side by side on a 4-CPU runner, linear masking took more than
    /// the bound.
    struct CpuClock(std::time::Duration);

    impl CpuClock {
        fn now() -> Self {
            Self(Self::used())
        }

        fn elapsed(&self) -> std::time::Duration {
            Self::used().saturating_sub(self.0)
        }

        fn used() -> std::time::Duration {
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: `ts` is a valid timespec for the call to write into
            let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
            assert_eq!(rc, 0, "clock_gettime(CLOCK_THREAD_CPUTIME_ID)");
            std::time::Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
        }
    }

    fn on() -> Redactor {
        Redactor::always(None, None).unwrap()
    }

    fn masked(text: &str) -> (String, Counts) {
        let mut c = Counts::default();
        let out = on().mask(text, &mut c);
        (out, c)
    }

    /// `text` masked by `rule` exactly once, and `secret` gone.
    fn hides(text: &str, secret: &str, rule: &str) {
        let (out, c) = masked(text);
        assert!(!out.contains(secret), "{rule}: {secret:?} left in {out:?}");
        assert!(out.contains(PLACEHOLDER), "{out}");
        assert_eq!(
            c.0.get(rule),
            Some(&1),
            "{rule} in {text:?}: {c:?} → {out:?}"
        );
        assert_eq!(c.total(), 1, "{text:?}: {c:?}");
    }

    fn keeps(text: &str) {
        let (out, c) = masked(text);
        assert_eq!(out, text, "{text:?} was masked: {c:?}");
        assert_eq!(c.total(), 0);
    }

    #[test]
    fn private_key_blocks_whole_cut_at_the_start_and_cut_at_the_end() {
        let block = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ\nAAAAAAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIAAA\n-----END OPENSSH PRIVATE KEY-----";
        let (out, c) = masked(&format!("key:\n{block}\nafter"));
        assert_eq!(out, format!("key:\n{PLACEHOLDER}\nafter"));
        assert_eq!(c.total(), 1);
        hides(
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAx\nMIIEowIBAAKCAQEAy",
            "MIIEowIBAAKCAQEAy",
            "private-key",
        );
        hides(
            "QUFBQUFBQUFBQUFBQUFBQQ==\nQkJCQkJCQkJCQkJCQkJCQg==\n-----END PRIVATE KEY-----\nrest",
            "QkJCQkJCQkJCQkJCQkJCQg",
            "private-key",
        );
        // a public key is not a secret
        keeps("-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n-----END PUBLIC KEY-----");
    }

    #[test]
    fn service_tokens_by_their_shape() {
        hides(
            "id AKIAIOSFODNN7EXAMPLE here",
            "AKIAIOSFODNN7EXAMPLE",
            "aws-access-key",
        );
        hides(
            "ASIAY34FZKBOKMUTVV7A。",
            "ASIAY34FZKBOKMUTVV7A",
            "aws-access-key",
        );
        // followed by Japanese: still a token (\b is Unicode there)
        hides(
            "キーはAKIAIOSFODNN7EXAMPLEです",
            "AKIAIOSFODNN7EXAMPLE",
            "aws-access-key",
        );
        let gh = format!("ghp_{}", "a1B2".repeat(9));
        hides(&format!("token {gh}"), &gh, "github-token");
        let pat = format!("github_pat_{}", "11ABCDEFG0".repeat(4));
        hides(&pat, &pat, "github-token");
        hides(
            "xoxb-1234567890-abcdefghij",
            "xoxb-1234567890-abcdefghij",
            "slack-token",
        );
        hides(
            "AIzaSyA1234567890abcdefghijklmnopqrstuv",
            "AIzaSyA1234567890abcdefghijklmnopqrstuv",
            "google-api-key",
        );
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        hides(&format!("cookie {jwt}"), jwt, "jwt");

        // near misses: one short, inside a longer word, a prefix alone
        keeps("AKIAIOSFODNN7EXAMPL is short");
        keeps("XAKIAIOSFODNN7EXAMPLE");
        keeps(&format!("ghp_{}", "a".repeat(20)));
        keeps("the ghp_ prefix and xoxb- prefix");
        keeps("eyJhbGciOiJIUzI1NiJ9 alone");
        keeps("AIza alone");
    }

    #[test]
    fn passwords_in_urls_headers_and_connection_strings() {
        hides(
            "postgres://app:s3cr3tPass@db:5432/x",
            "s3cr3tPass",
            "url-password",
        );
        keeps("https://user@example.com/path");
        keeps("ssh://git@example.com:22/repo.git");
        keeps("https://example.com:8443/a?b=c");
        // a placeholder in the URL is one already
        keeps("postgres://app:<password>@db/x");
        keeps("postgres://app:${DB_PASS}@db/x");

        hides(
            "Authorization: Bearer abcDEF123456ghiJKL",
            "abcDEF123456ghiJKL",
            "authorization",
        );
        hides(
            "curl -H 'Authorization: Basic dXNlcjpwYXNzd29yZA=='",
            "dXNlcjpwYXNzd29yZA==",
            "authorization",
        );
        hides(
            "use bearer 9f8e7d6c5b4a39281706",
            "9f8e7d6c5b4a39281706",
            "authorization",
        );
        // prose about authorization
        keeps("Basic authentication is turned off.");
        keeps("The bearer authentication scheme");
        keeps("Authorization: required");

        // found by its name too (key-value): one mask either way
        let (out, c) = masked("Server=db1;Database=app;User Id=svc;Password=Hunter22x;");
        assert!(
            !out.contains("Hunter22x") && out.contains("User Id=svc"),
            "{out}"
        );
        assert_eq!(c.total(), 1);
        // by its shape alone, where the name rule reads the rest as a sentence
        hides(
            "Password=Hunter22x is set by ops today",
            "Hunter22x",
            "connection-string",
        );
        keeps("Password=;");
        hides(
            "https://example.com/cb?state=1&access_token=abc123def456&x=1",
            "abc123def456",
            "url-parameter",
        );
        hides("GET /a?sig=Zm9vYmFy0", "Zm9vYmFy0", "url-parameter");
        // a parameter that only contains a word
        keeps("https://example.com/?tokenize=yes&page=2");
        keeps("https://example.com/viewpage.action?spaceKey=OPS&title=Passwords");
    }

    #[test]
    fn key_value_lines_by_name() {
        hides("password: hunter22", "hunter22", "key-value");
        hides("  DB_PASSWORD=Sup3rS3cret", "Sup3rS3cret", "key-value");
        hides("- **API Key**: k-1234-5678", "k-1234-5678", "key-value");
        hides("clientId = 0oa1b2c3d4", "0oa1b2c3d4", "key-value");
        hides("PIN: 4321", "4321", "key-value");
        hides("pw: abc123", "abc123", "key-value");
        hides("パスワード：hunter22", "hunter22", "key-value");
        hides("管理者パスワード: hunter22", "hunter22", "key-value");
        hides("暗証番号: 4321", "4321", "key-value");
        hides("秘密鍵: QUJDREVGR0g=", "QUJDREVGR0g=", "key-value");
        hides("クライアントID: 0oa1b2c3d4", "0oa1b2c3d4", "key-value");
        hides("接続情報: db01/app", "db01/app", "key-value");
        hides("Password (admin): hunter22", "hunter22", "key-value");
        // a JSON line is masked by its structure
        hides(
            r#"{"user":"svc","token":"t0k3n-abc"}"#,
            "t0k3n-abc",
            "field",
        );
        hides(
            "user: svc, password: hunter22, host: db1",
            "hunter22",
            "key-value",
        );
        hides(
            "<p><strong>Password</strong>: hunter22</p>",
            "hunter22",
            "key-value",
        );
        // a value holding a separator is masked whole; one before a tag stops at it
        hides("password: ab;cdefgh12", "cdefgh12", "key-value");
        let (out, _) = masked("password: Tr0ub;dor9");
        assert_eq!(out, format!("password: {PLACEHOLDER}"));
        let (out, _) = masked("password: Tr0ub,dor9 <b>x</b>");
        assert_eq!(out, format!("password: {PLACEHOLDER} <b>x</b>"));
        hides("password: a<bcdefgh12", "bcdefgh12", "key-value");
        // a stray `<` is text, not the start of a tag that hides the key
        hides("if x < 3, password: hunter22x", "hunter22x", "key-value");
        let (out, _) = masked("user: svc, password: hunter22, host: db1");
        assert_eq!(
            out,
            format!("user: svc, password: {PLACEHOLDER}, host: db1")
        );

        // the value is a sentence about it, in Japanese or English
        keeps("パスワード: 管理者に聞いてください");
        keeps("password: ask the on-call admin for it");
        keeps("Password: 別紙参照");
        // short, empty, a word that is not a value, a placeholder
        keeps("password: x");
        keeps("password:");
        keeps("token: none");
        keeps("password: ********");
        keeps("password: <your password>");
        keeps("api_key: ${API_KEY}");
        keeps(&format!("password: {PLACEHOLDER}"));
        // a name that is not a secret, though it holds a secret word
        keeps("Password policy: at least 12 characters");
        keeps("token expiry: 2026-12-31");
        keeps("公開鍵: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5");
        keeps("パスワード変更手順: 3 steps");
        keeps("passport: AB1234567");
        keeps("compass: north-east");
        keeps("spinner: dots12");
        // a URL, a comparison
        keeps("see https://example.com/password:reset");
        keeps("if token == expected");
    }

    /// Storage XHTML puts markup between the name and its value.
    #[test]
    fn storage_forms_past_the_markup() {
        for (x, rule) in [
            ("<p><strong>Password:</strong> Hunter22x</p>", "key-value"),
            ("<p><strong>パスワード：</strong>Hunter22x</p>", "key-value"),
            ("<p>Password: <code>Hunter22x</code></p>", "key-value"),
            (
                "<p>Password: <span style=\"color: red\">Hunter22x</span></p>",
                "key-value",
            ),
            ("**Password:** Hunter22x", "key-value"),
            ("<p>Password:</p><p>Hunter22x</p>", "key-value"),
            // the value on a line below (the page's text of the same)
            ("Password:\n\nHunter22x\nnext", "key-value"),
            (
                r#"<ac:structured-macro ac:name="x"><ac:parameter ac:name="password">Hunter22x</ac:parameter></ac:structured-macro>"#,
                "key-value",
            ),
        ] {
            hides(x, "Hunter22x", rule);
        }
        let (out, _) = masked("<p><strong>Password:</strong> Hunter22x</p>");
        assert_eq!(
            out,
            format!("<p><strong>Password:</strong> {PLACEHOLDER}</p>")
        );
        // a heading with prose below it, and one with nothing below
        keeps("Password:\n\nAsk the team lead for it today\n");
        keeps("Password:\n\n\n\n\nHunter22x");
        keeps(r#"<ac:parameter ac:name="language">Hunter22x</ac:parameter>"#);
    }

    /// Code that reads a secret, a number or a date under a weak name, a name that is a name:
    /// not secrets.
    #[test]
    fn code_numbers_and_names_are_not_values() {
        for t in [
            "max tokens: 4096",
            "Pass: 2024-01-01",
            "client_id: my-app-client",
            "let token = getToken();",
            "const password = process.env.PASSWORD;",
            "api_key = os.environ['API_KEY']",
            "password = config.password",
            "secret: self.secret()",
            "token = env[\"TOKEN\"]",
        ] {
            keeps(t);
        }
        // the same names with values that are credentials
        hides("client_id: 0oa1b2c3d4e5", "0oa1b2c3d4e5", "key-value");
        hides("pass: hunter22", "hunter22", "key-value");
        let (out, c) = masked("const password = \"Hunter22x\";");
        assert!(!out.contains("Hunter22x") && c.total() == 1, "{out}");
        hides("PIN: 4321", "4321", "key-value");
    }

    /// Many pairs on one line: linear in the line, and a text that would take more than its
    /// share is shown as nothing, never unchecked.
    #[test]
    fn many_pairs_on_one_line_take_linear_time() {
        for (unit, n) in [("?token=abcd1234 ", 20_000), ("password=abcd1234&", 55_000)] {
            let text = unit.repeat(n);
            let started = CpuClock::now();
            let (out, c) = masked(&text);
            let took = started.elapsed();
            assert!(took < time_bound(), "{unit}: {took:?}");
            assert!(!out.contains("abcd1234"), "{unit}");
            assert_eq!(c.total(), n, "{unit}: {c:?}");
        }
        let text = "p:".repeat(600_000);
        let started = CpuClock::now();
        let (out, c) = masked(&text);
        assert!(started.elapsed() < time_bound());
        assert_eq!((out.len(), c.total()), (text.len(), 0));
        // every separator a secret's, each value read to the window's end
        let text = format!("password:{}", "password:".repeat(120_000));
        let started = CpuClock::now();
        masked(&text);
        assert!(started.elapsed() < time_bound());
        // a text that takes more than the work it is given is shown as nothing, not unchecked
        let mut c = Counts::default();
        let out = on().mask_within("password: Hunter22x", 3, &mut c);
        assert_eq!(out, PLACEHOLDER);
        assert_eq!(c.0.get("unchecked"), Some(&1), "{c:?}");
    }

    #[test]
    fn tables_by_row_and_by_column() {
        // Confluence's text when each cell holds a <p>: a ` |` line, then the cell's text
        // (storage::to_text). The row is not in the text; the cell after a name is masked
        let text = " |\nUser\n |\nsvc\n |\nPassword\n |\nHunter22x\n |\nHost\n |\ndb1";
        let (out, c) = masked(text);
        assert!(
            !out.contains("Hunter22x") && out.contains("db1") && out.contains("svc"),
            "{out}"
        );
        assert_eq!(c.total(), 1, "{c:?}");
        // Jira's ADF tables (adf::to_text): `| a | b ` rows
        let (out, _) = masked("| User | Password \n| svc | Hunter22x ");
        assert!(!out.contains("Hunter22x") && out.contains("svc"), "{out}");

        // a page's text: ` | ` before each cell, a row a line
        let text = " | Host | User | Password\n | db1 | svc | Hunter22x\n | db2 | ops | Tr0ub4dor";
        let (out, c) = masked(text);
        assert!(
            !out.contains("Hunter22x") && !out.contains("Tr0ub4dor"),
            "{out}"
        );
        assert!(
            out.contains("db1") && out.contains("svc") && out.contains("Password"),
            "{out}"
        );
        assert_eq!(c.0.get("table"), Some(&2), "{c:?}");

        // Markdown, by row
        let md = "| Item | Value |\n|---|---|\n| Host | db1 |\n| Token | t0k3n-9876 |\n";
        let (out, c) = masked(md);
        assert!(!out.contains("t0k3n-9876") && out.contains("db1"), "{out}");
        assert_eq!(c.total(), 1);

        // three columns: the cell below is the text up to its `|`
        let (out, c) = masked(" | Password |\n### Hunter22x | x");
        assert!(!out.contains("Hunter22x") && out.ends_with("| x"), "{out}");
        assert_eq!(c.total(), 1, "{c:?}");
        // cells of several paragraphs, a heading among them
        for t in [
            " | Password |\n### Prod / Hunter22x",
            " | Password | Prod db / Hunter22x",
            "| Password | ### Prod Hunter22x |\n| --- | --- |",
        ] {
            let (out, _) = masked(t);
            assert!(!out.contains("Hunter22x"), "{t:?} → {out}");
        }
        // still a sentence: words with no credential among them
        keeps(" | Password | ask the team lead for it");
        // a row's line that ends at a pipe, the next cell's heading on the line below
        let (out, c) = masked("# Access\n | Password |\n### Hunter22x\n## End");
        assert!(
            !out.contains("Hunter22x") && out.contains("## End"),
            "{out}"
        );
        assert_eq!(c.total(), 1, "{c:?}");
        keeps("| Host | Port |\nsome text below");
        // Jira's wiki markup: `||` header cells
        let (out, _) = masked("|| User || Token ||\n| svc | tk-9a8b7c6d5e |");
        assert!(
            !out.contains("tk-9a8b7c6d5e") && out.contains("svc"),
            "{out}"
        );
        // Textile header, Japanese header
        let (out, _) = masked("|_. 名前 |_. パスワード |\n| svc | Hunter22x |");
        assert!(!out.contains("Hunter22x"), "{out}");
        // a cell of prose is not masked
        keeps("| Password | 管理者に聞く |\n| other | x |");
        // a table without a secret name
        keeps("| Host | Port |\n| db1 | 5432 |");
        // a listing whose lines are rows
        keeps("12 | OPS | Deploy notes\n13 | OPS | Runbook");

        // storage XHTML
        let x = "<table><tbody><tr><th>User</th><th>Password</th></tr><tr><td>svc</td><td><p>Hunter22x</p></td></tr></tbody></table><table><tr><td><strong>API key</strong></td><td>k-1234-5678</td></tr></table>";
        let (out, c) = masked(x);
        assert!(
            !out.contains("Hunter22x") && !out.contains("k-1234-5678"),
            "{out}"
        );
        assert!(
            out.contains("<td>svc</td>") && out.contains("<th>Password</th>"),
            "{out}"
        );
        assert_eq!(c.0.get("table"), Some(&2), "{c:?}");
    }

    #[test]
    fn json_fields_by_name_and_text_inside() {
        let mut v = serde_json::json!({
            "key": "OPS-1",
            "summary": "Rotate the key",
            "password": "Hunter22x",
            "fields": {"apiToken": "abc-123-def"},
            "text": "password: hunter22",
            "lines": ["ok", "AKIAIOSFODNN7EXAMPLE"],
            "next": "c0123456789abcdef01234567"
        });
        let mut c = Counts::default();
        on().mask_json(&mut v, &mut c);
        assert_eq!(v["key"], "OPS-1");
        assert_eq!(v["summary"], "Rotate the key");
        assert_eq!(v["password"], PLACEHOLDER);
        assert_eq!(v["fields"]["apiToken"], PLACEHOLDER);
        assert_eq!(v["text"], format!("password: {PLACEHOLDER}"));
        assert_eq!(v["lines"][1], PLACEHOLDER);
        assert_eq!(v["next"], "c0123456789abcdef01234567");
        assert_eq!(c.total(), 4, "{c:?}");
        assert_eq!(c.0.get("field"), Some(&2));
    }

    /// Storage XHTML is often one line with a separator in every attribute: masking it is
    /// linear, not a look back to the line's start at each one.
    #[test]
    fn a_long_line_of_markup_is_masked_in_linear_time() {
        let unit = r#"<ac:parameter ac:name="language">rust</ac:parameter>"#;
        let text = format!(
            "{}<p><strong>Password</strong>: Hunter22x</p>",
            unit.repeat(20_000)
        );
        let started = CpuClock::now();
        let (out, c) = masked(&text);
        assert!(!out.contains("Hunter22x"));
        assert_eq!(c.total(), 1, "{c:?}");
        assert!(started.elapsed() < time_bound(), "{:?}", started.elapsed());
    }

    /// Redmine's custom fields are `{id, name, value}`; a journal records a change to one as
    /// `{property: cf, name: <id>, old_value, new_value}`.
    #[test]
    fn named_values_and_their_changes() {
        let mut v = serde_json::json!({"issue": {
            "custom_fields": [
                {"id": 7, "name": "DB password", "value": "Hunter22x"},
                {"id": 8, "name": "Owner", "value": "ops-team"},
                {"id": 9, "name": "API tokens", "value": ["tk-1234-abcd", "tk-5678-efgh"]}
            ],
            "journals": [{"details": [
                {"property": "cf", "name": "7", "old_value": "OldPass99", "new_value": "Hunter22x"},
                {"property": "cf", "name": "8", "old_value": "a-team", "new_value": "ops-team"},
                {"property": "attr", "name": "7", "old_value": "x1y2z3w4", "new_value": "x1y2z3w5"}
            ]}]
        }});
        let mut c = Counts::default();
        on().mask_json(&mut v, &mut c);
        let i = &v["issue"];
        assert_eq!(i["custom_fields"][0]["value"], PLACEHOLDER);
        assert_eq!(i["custom_fields"][1]["value"], "ops-team");
        assert_eq!(
            i["custom_fields"][2]["value"],
            serde_json::json!([PLACEHOLDER, PLACEHOLDER])
        );
        let d = &i["journals"][0]["details"];
        assert_eq!(d[0]["old_value"], PLACEHOLDER);
        assert_eq!(d[0]["new_value"], PLACEHOLDER);
        assert_eq!(d[1]["new_value"], "ops-team");
        // not a custom field: an attribute that has the same id
        assert_eq!(d[2]["old_value"], "x1y2z3w4");
        assert_eq!(c.total(), 5, "{c:?}");
    }

    /// Jira Cloud's raw body: ADF as JSON in the text. Masked by its structure, it stays JSON;
    /// a `Password` column's cells and a key/value line in a paragraph are masked.
    #[test]
    fn raw_adf_in_a_text_stays_json_and_its_table_is_paired() {
        let cell = |t: &str, kind: &str| serde_json::json!({"type": kind, "content": [{"type": "paragraph", "content": [{"type": "text", "text": t}]}]});
        let adf = serde_json::json!({"type": "doc", "version": 1, "content": [
            {"type": "paragraph", "content": [{"type": "text", "text": "db password: Hunter22x"}]},
            {"type": "paragraph", "content": [{"type": "text", "text": "quote \" and token: \"Sw0rdf1sh9\" end"}]},
            {"type": "table", "content": [
                {"type": "tableRow", "content": [cell("User", "tableHeader"), cell("Password", "tableHeader")]},
                {"type": "tableRow", "content": [cell("svc", "tableCell"), cell("Tr0ub4dor9", "tableCell")]},
                {"type": "tableRow", "content": [cell("API key", "tableCell"), cell("k-1234-5678", "tableCell")]}
            ]},
            {"type": "codeBlock", "attrs": {"password": "attrS3cret9"}, "content": [{"type": "text", "text": "x"}]}
        ]});
        let pretty = serde_json::to_string_pretty(&adf).unwrap();
        let text = format!("OPS-1  [Task] s\ndescription:\n{pretty}\n\nsub-tasks:\n- none\n");
        let (out, c) = masked(&text);
        let body = out
            .split("\ndescription:\n")
            .nth(1)
            .unwrap()
            .split("\n\nsub-tasks:")
            .next()
            .unwrap();
        let v: serde_json::Value =
            serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body}"));
        let all = v.to_string();
        for s in [
            "Hunter22x",
            "Sw0rdf1sh9",
            "Tr0ub4dor9",
            "k-1234-5678",
            "attrS3cret9",
        ] {
            assert!(!all.contains(s), "{s} in {all}");
        }
        for s in ["db password: ", "svc", "User", "Password", "API key"] {
            assert!(all.contains(s), "{s} gone: {all}");
        }
        assert_eq!(
            v["content"][2]["content"][1]["content"][1]["content"][0]["content"][0]["text"],
            PLACEHOLDER
        );
        assert!(
            c.0.contains_key("table") && c.0.contains_key("field"),
            "{c:?}"
        );
        // the text around the document as before
        assert!(
            out.starts_with("OPS-1  [Task] s\ndescription:\n{")
                && out.ends_with("sub-tasks:\n- none\n")
        );
        // masking it again changes nothing
        let mut again = Counts::default();
        assert_eq!(on().mask(&out, &mut again), out);
        // not JSON after all: a line that starts like it is text
        keeps("[1] see the note\n{not json: here}");
        hides("[x] password: Hunter22x", "Hunter22x", "key-value");
    }

    /// JSON in a text: values under a secret's key whatever their type, a token as a key, a
    /// name before a JSON line, strings decoded (escaped line breaks, surrogate pairs), and
    /// what is not JSON taken as text. Each result that is JSON still parses.
    #[test]
    fn json_in_a_text_is_masked_by_its_structure() {
        let gh = format!("ghp_{}", "a1B2".repeat(9));
        let cases: Vec<(String, &str)> = vec![
            (r#"{"password": 83749261}"#.into(), "83749261"),
            (r#"{"pin": 482913}"#.into(), "482913"),
            (
                r#"{"password": ["Hunter22x", {"x": "Sw0rdf1sh9"}]}"#.into(),
                "Hunter22x",
            ),
            (format!(r#"{{"{gh}": 1}}"#), "a1B2a1B2"),
            ("password:\n[\"Hunter22x\"]".into(), "Hunter22x"),
            (
                r#"{"text": "user: svc\npassword: Hunter22x"}"#.into(),
                "Hunter22x",
            ),
            (
                r#"{"text": "\ud83d\udd11 password: Hunter22x"}"#.into(),
                "Hunter22x",
            ),
            (
                r#"{"text": "token\tghp_a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2"}"#.into(),
                "a1B2a1B2",
            ),
        ];
        for (text, secret) in cases {
            let (out, c) = masked(&text);
            assert!(!out.contains(secret), "{text} → {out}");
            assert!(c.total() >= 1, "{text}: {c:?}");
            let json_part = out.trim_start_matches("password:\n");
            serde_json::from_str::<serde_json::Value>(json_part)
                .unwrap_or_else(|e| panic!("{text} → {out}: {e}"));
        }
        let (out, _) = masked(r#"{"password": ["Hunter22x", {"x": "Sw0rdf1sh9"}]}"#);
        assert!(!out.contains("Sw0rdf1sh9"), "{out}");
        let (out, _) = masked(r#"{"password": 83749261}"#);
        assert_eq!(out, format!(r#"{{"password": "{PLACEHOLDER}"}}"#));
        // under a weak or no name, a number is a number
        keeps(r#"{"max_tokens": 4096, "count": 83749261}"#);
        // an escape JSON does not have: text, masked as text
        hides(
            r#"{"a": "\q", "password": "Hunter22x"}"#,
            "Hunter22x",
            "key-value",
        );
    }

    /// A JSON document named a secret by what is before it (a table cell under `Password`, a
    /// line `password:`), ADF values in text nodes of their own, fields described by a name,
    /// a name-value pair as an array, a number in any notation under a sure name.
    #[test]
    fn json_named_from_outside_split_across_nodes_or_described_by_a_name() {
        let t = |s: &str| serde_json::json!({"type": "text", "text": s});
        let para = |c: serde_json::Value| {
            serde_json::to_string_pretty(&serde_json::json!({"type": "doc", "version": 1,
                "content": [{"type": "paragraph", "content": c}]}))
            .unwrap()
        };
        let cases: Vec<(String, &str)> = vec![
            ("|\nPassword\n|\n[\"Hunter22x\"]".into(), "Hunter22x"),
            ("|\nPassword\n|\n[83749261]".into(), "83749261"),
            (
                "<table><tr><th>Password</th><td>\n[\"Hunter22x\"]\n</td></tr></table>".into(),
                "Hunter22x",
            ),
            (
                para(
                    serde_json::json!([t("password: "), {"type": "text", "text": "Hunter22x", "marks": [{"type": "code"}]}]),
                ),
                "Hunter22x",
            ),
            (
                para(serde_json::json!([t("password:"), {"type": "hardBreak"}, t("Hunter22x")])),
                "Hunter22x",
            ),
            (
                para(
                    serde_json::json!([t("DB password: "), {"type": "text", "text": "Hunter22x", "marks": [{"type": "strong"}]}]),
                ),
                "Hunter22x",
            ),
            (
                r#"{"key": "DB_PASSWORD", "value": "Hunter22x"}"#.into(),
                "Hunter22x",
            ),
            (
                r#"{"label": "Password", "text": "Hunter22x"}"#.into(),
                "Hunter22x",
            ),
            (r#"["password", "Hunter22x"]"#.into(), "Hunter22x"),
            (r#"{"password": 1e5}"#.into(), "1e5"),
        ];
        for (text, secret) in cases {
            let (out, _) = masked(&text);
            assert!(!out.contains(secret), "{text} → {out}");
            if let Some(i) = out
                .find(['{', '['])
                .filter(|_| text.starts_with(['{', '[']))
            {
                serde_json::from_str::<serde_json::Value>(&out[i..])
                    .unwrap_or_else(|e| panic!("{text} → {out}: {e}"));
            }
        }
        // the text around a split value stays: only the value's node is masked
        let (out, _) = masked(&para(serde_json::json!([t("password: "), t("Hunter22x")])));
        assert!(
            out.contains("\"password: \"") && out.contains(PLACEHOLDER),
            "{out}"
        );
        // a pair whose first is not a secret's name, a short number under a weak name: as is
        keeps(r#"["user", "svc"]"#);
        keeps(r#"{"max_tokens": 4096}"#);
    }

    /// Lines that start like JSON and are not (Markdown links, notes, a cut-off document) cost
    /// what they are long: a long text of them is masked, not shown as nothing.
    #[test]
    fn lines_that_only_start_like_json_are_cheap() {
        let mut text = String::new();
        for n in 0..20_000 {
            text.push_str(&format!("[see the page](page: {n}) and [1] more\n"));
        }
        text.push_str("[\"unterminated\n");
        text.push_str(&"[".repeat(5000));
        text.push_str("\npassword: Hunter22x\n");
        let started = CpuClock::now();
        let (out, c) = masked(&text);
        assert!(started.elapsed() < time_bound());
        assert!(!c.0.contains_key("unchecked"), "{c:?}");
        assert!(!out.contains("Hunter22x") && out.contains("[see the page](page: 19999)"));
        // a document of many short strings is read as one text, not string by string
        let many = format!("[{}]", vec!["\"a\""; 1_000_000].join(","));
        let started = CpuClock::now();
        let (out, c) = masked(&many);
        assert!(started.elapsed() < time_bound());
        assert_eq!((out.len(), c.total()), (many.len(), 0));
    }

    #[test]
    fn cursors_the_built_ins_hand_out_are_left_alone() {
        // Jira's sealed --next (a tag and URL-safe base64), Confluence's opaque id, a number
        keeps("more: --next j1.Xq3vR8pL0mN2bC4dF6gH8jK0lZ1xC3vB5nM7qW9eR1tY3uI5oP7aS9dF1gH3jK5-_x");
        keeps("more: --next c0123456789abcdef01234567");
        keeps("more: --next 50");
    }

    #[test]
    fn overlapping_finds_are_one_mask_and_masking_twice_changes_nothing() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        let (out, c) = masked(&format!("Authorization: Bearer {jwt}"));
        assert_eq!(out, format!("Authorization: Bearer {PLACEHOLDER}"));
        assert_eq!(c.total(), 1, "{c:?}");
        let mut again = Counts::default();
        assert_eq!(on().mask(&out, &mut again), out);
        assert_eq!(again.total(), 0);
    }

    fn settings(yaml: &str) -> Settings {
        serde_yaml_ng::from_str(yaml).unwrap()
    }

    #[test]
    fn own_rules_keys_and_allow() {
        let s = settings(
            r#"
rules:
  - name: internal host
    pattern: "\\b[a-z0-9-]+\\.corp\\.example\\b"
  - name: employee id
    pattern: "EMP-(\\d{6})"
keys: [社員番号, 内線, Room Code]
allow: ["dummy-.*"]
"#,
        );
        let r = Redactor::build(Some(&s), None).unwrap().unwrap();
        let mut c = Counts::default();
        let out = r.mask(
            "host db1.corp.example, by EMP-123456\n社員番号: 00123456\nroom code: 7781\npassword: dummy-pass1\npassword: real-pass1",
            &mut c,
        );
        assert_eq!(
            out,
            format!("host {PLACEHOLDER}, by EMP-{PLACEHOLDER}\n社員番号: {PLACEHOLDER}\nroom code: {PLACEHOLDER}\npassword: dummy-pass1\npassword: {PLACEHOLDER}")
        );
        assert_eq!(c.0.get("internal host"), Some(&1));
        assert_eq!(c.0.get("employee id"), Some(&1));
        assert_eq!(c.0.get("key-value"), Some(&3));
        // allow is the whole value: a value that only contains it is masked
        let mut c = Counts::default();
        let out = r.mask("password: xdummy-1", &mut c);
        assert_eq!(c.total(), 1, "{out}");
        // a key that only ends a word is not the key
        let mut c = Counts::default();
        r.mask("bedroom code: 7781", &mut c);
        assert_eq!(c.total(), 0);
        assert!(
            r.describe().contains("internal host, employee id"),
            "{}",
            r.describe()
        );
    }

    #[test]
    fn mode_is_off_unless_a_section_is_written() {
        assert_eq!(mode(None, None), Mode::Off);
        assert!(Redactor::build(None, None).unwrap().is_none());
        let on = settings("secrets");
        let off = settings("off");
        let rules_only = settings("keys: [x-code]");
        assert_eq!(mode(Some(&rules_only), None), Mode::Secrets);
        assert_eq!(mode(None, Some(&rules_only)), Mode::Secrets);
        assert_eq!(mode(Some(&on), Some(&off)), Mode::Off);
        assert_eq!(mode(Some(&off), Some(&rules_only)), Mode::Off);
        assert_eq!(mode(Some(&off), Some(&on)), Mode::Secrets);
        assert_eq!(settings("{mode: off}").mode, Some(Mode::Off));
        assert!(serde_yaml_ng::from_str::<Settings>("maybe").is_err());
        assert!(serde_yaml_ng::from_str::<Settings>("{mode: secrets, rule: []}").is_err());
    }

    #[test]
    fn invalid_patterns_are_refused_with_the_reason() {
        let refused = |yaml: &str, want: &str| {
            let e = settings(yaml).validate().unwrap_err();
            assert!(e.contains(want), "{yaml}: {e}");
        };
        refused(
            r#"rules: [{name: a, pattern: "(unclosed"}]"#,
            "rules[0].pattern",
        );
        // the regex crate has no look-around and no back-reference: refused, not ignored
        refused(r#"rules: [{name: a, pattern: "x(?=y)"}]"#, "look-around");
        refused(r#"rules: [{name: a, pattern: "(a)\\1"}]"#, "backreference");
        refused(r#"rules: [{name: a, pattern: "a*"}]"#, "empty text");
        refused(
            r#"rules: [{name: a, pattern: "\\w{1000}\\w{1000}\\w{1000}"}]"#,
            "compiles to more than",
        );
        refused(
            &format!(
                r#"rules: [{{name: a, pattern: "{}"}}]"#,
                "a".repeat(MAX_PATTERN + 1)
            ),
            "longer than",
        );
        refused(r#"rules: [{name: jwt, pattern: "x"}]"#, "built-in");
        refused(
            r#"rules: [{name: a, pattern: "x"}, {name: a, pattern: "y"}]"#,
            "twice",
        );
        refused(r#"rules: [{name: "a,b", pattern: "x"}]"#, "comma");
        refused(r#"allow: ["(x"]"#, "allow[0]");
        refused(r#"keys: [""]"#, "keys[0]");
        // nested repetition is fine: matching is linear in the text, whatever the pattern
        let s = settings(r#"rules: [{name: a, pattern: "(x+x+)+y"}]"#);
        let r = Redactor::build(Some(&s), None).unwrap().unwrap();
        let mut c = Counts::default();
        r.mask(&"x".repeat(50_000), &mut c);
        assert_eq!(c.total(), 0);
        // one name in both sections
        let a = settings(r#"rules: [{name: a, pattern: "x"}]"#);
        assert!(Redactor::build(Some(&a), Some(&a))
            .unwrap_err()
            .contains("relay.redact and"));
    }

    #[test]
    fn counts_name_rules_never_values() {
        let (_, c) = masked("password: hunter22\nAKIAIOSFODNN7EXAMPLE");
        assert_eq!(c.summary(), "aws-access-key 1, key-value 1");
        assert!(!c.summary().contains("hunter22"));
        assert!(notice(2).starts_with("2 value(s)") && notice(2).contains(PLACEHOLDER));
    }

    /// #685: a fetched file's text is masked; its bytes as base64 are left as they are, even
    /// where they would read as a secret (corrupting the file otherwise).
    #[test]
    fn a_file_s_base64_is_not_masked() {
        let b64 = "password: Hunter22xAbc";
        let mut v = serde_json::json!({"items": [
            {"name": "a.txt", "text": "password: Hunter22x"},
            {"name": "a.bin", "content_base64": b64},
        ]});
        let mut c = Counts::default();
        on().mask_json(&mut v, &mut c);
        assert_eq!(v["items"][1]["content_base64"], b64);
        assert!(
            !v["items"][0]["text"]
                .as_str()
                .unwrap()
                .contains("Hunter22x"),
            "{v}"
        );
        assert_eq!(c.total(), 1);
    }
}
