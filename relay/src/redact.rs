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
            |v| !looks_placeholder(v.trim_matches(['"', '\''])),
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

/// Whether a value found by its name is one to mask.
fn value_to_mask(raw: &str) -> bool {
    let v = raw.trim().trim_matches(['"', '\'', '`']).trim();
    if v.chars().count() < 4 || has_japanese(v) || looks_placeholder(v) {
        return false;
    }
    if NOT_A_VALUE.contains(&v.to_ascii_lowercase().as_str()) {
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
    "tokens",
    "credential",
    "credentials",
    "apikey",
    "pwd",
    "pw",
    "pass",
    "pin",
];
/// The same, two words.
const SECRET_PAIRS: &[(&str, &str)] = &[
    ("api", "key"),
    ("api", "keys"),
    ("access", "key"),
    ("access", "keys"),
    ("private", "key"),
    ("secret", "key"),
    ("client", "id"),
];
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
    "クライアントID",
    "クライアントＩＤ",
    "アカウント情報",
    "ログイン情報",
    "接続情報",
];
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
struct Span {
    start: usize,
    end: usize,
    rule: String,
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
        let bare = bare_key(key);
        if bare.is_empty() || bare.chars().count() > MAX_KEY_CHARS {
            return false;
        }
        if JA_NOT.iter().any(|w| bare.ends_with(w)) {
            return false;
        }
        if JA_WORDS.iter().any(|w| {
            JA_SUFFIXES
                .iter()
                .any(|s| bare.ends_with(&format!("{w}{s}")))
        }) {
            return true;
        }
        let norm = normalize_key(&bare);
        let words: Vec<&str> = norm.split(' ').collect();
        let last = words.last().copied().unwrap_or_default();
        if SECRET_WORDS.contains(&last) {
            return true;
        }
        if words.len() >= 2 {
            let pair = (words[words.len() - 2], last);
            if SECRET_PAIRS.contains(&pair) {
                return true;
            }
        }
        // the operator's own: the key ends with one, as words
        self.keys.iter().any(|k| {
            if k.is_ascii() {
                norm == *k || norm.ends_with(&format!(" {k}"))
            } else {
                bare.to_lowercase().ends_with(k.as_str()) || norm.ends_with(k.as_str())
            }
        })
    }

    fn allowed(&self, v: &str) -> bool {
        let v = v.trim();
        self.allow.iter().any(|re| re.is_match(v))
    }

    /// `text` with what looks like a secret masked; each masked span counted by its rule.
    pub fn mask(&self, text: &str, counts: &mut Counts) -> String {
        let mut spans = Vec::new();
        self.pattern_spans(text, &mut spans);
        self.key_value_spans(text, &mut spans);
        self.pipe_table_spans(text, &mut spans);
        self.bare_pipe_cell_spans(text, &mut spans);
        self.xhtml_table_spans(text, &mut spans);
        self.apply(text, spans, counts)
    }

    /// Every string in `v` masked; a string under a key that names a secret masked whole.
    pub fn mask_json(&self, v: &mut Value, counts: &mut Counts) {
        match v {
            Value::String(s) => {
                let m = self.mask(s, counts);
                if m != *s {
                    *s = m;
                }
            }
            Value::Array(xs) => xs.iter_mut().for_each(|x| self.mask_json(x, counts)),
            Value::Object(m) => {
                for (k, x) in m.iter_mut() {
                    if let Value::String(s) = x {
                        if self.is_secret_name(k) && value_to_mask(s) && !self.allowed(s) {
                            *s = PLACEHOLDER.to_string();
                            counts.add("field");
                            continue;
                        }
                    }
                    self.mask_json(x, counts);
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
                    });
                }
            }
        }
    }

    /// `name: value` / `name = value` where the name means a secret: the value, to the end of the
    /// line or of the pair (`, ` / `; ` / a tag / a closing quote).
    fn key_value_spans(&self, text: &str, out: &mut Vec<Span>) {
        let mut line_start = 0;
        for line in text.split_inclusive('\n') {
            let body = line.trim_end_matches(['\n', '\r']);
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
                // The key is looked for in the text just before the separator only: storage XHTML
                // is often one long line with a `=` in every attribute, and looking back to the
                // line's start each time would be quadratic in it. Markup is taken out first, so
                // `<strong>Password</strong>:` is the key `Password`; a cut-off tag at the
                // window's start ends at its `>`.
                let mut from = i.saturating_sub(KEY_WINDOW);
                while !body.is_char_boundary(from) {
                    from += 1;
                }
                let text = strip_tags(&body[from..i]);
                // a note in brackets at the end of the key is the key's: `Password (admin):`
                let head = text.trim_end();
                let before_note = match head.chars().next_back() {
                    Some(')' | '）') => head.rfind(['(', '（']).unwrap_or(head.len()),
                    _ => head.len(),
                };
                let key_from = text[..before_note]
                    .rfind([
                        ',', ';', '{', '(', '（', '、', '。', '|', '\t', '&', '?', '>',
                    ])
                    .map(|j| j + text[j..].chars().next().map_or(1, char::len_utf8))
                    .unwrap_or(0);
                let key = &text[key_from..];
                // a URL's `scheme://user:` is not a key
                if key.contains("://") || !self.is_secret_name(key) {
                    continue;
                }
                let vstart = i + c.len_utf8();
                let vend = value_end(body, vstart);
                let (a, b) = trimmed_range(body, vstart, vend);
                if a == b {
                    continue;
                }
                let (a, b) = unquote(body, a, b);
                if value_to_mask(&body[a..b]) {
                    out.push(Span {
                        start: line_start + a,
                        end: line_start + b,
                        rule: "key-value".into(),
                    });
                }
            }
            line_start += line.len();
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
        let mut offset = 0;
        let mut in_cell = false;
        for line in text.split_inclusive('\n') {
            let body = line.trim_end_matches(['\n', '\r']);
            if body.trim() == "|" {
                in_cell = true;
            } else if in_cell && !body.trim().is_empty() {
                cells.push((offset, offset + body.len()));
                in_cell = false;
            } else {
                in_cell = false;
            }
            offset += line.len();
        }
        for w in cells.windows(2) {
            let (a, b) = w[0];
            if self.is_secret_name(&text[a..b]) {
                let (c, d) = trimmed_range(text, w[1].0, w[1].1);
                if c < d && value_to_mask(&text[c..d]) {
                    out.push(Span {
                        start: c,
                        end: d,
                        rule: "table".into(),
                    });
                }
            }
        }
    }

    /// `<table>` in storage XHTML: the same, by `<th>` / `<td>`.
    fn xhtml_table_spans(&self, text: &str, out: &mut Vec<Span>) {
        static TABLE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"(?is)<table\b.*?</table>").unwrap());
        static ROW: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"(?is)<tr\b[^>]*>(.*?)</tr>").unwrap());
        static CELL: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"(?is)<t[hd]\b[^>]*>(.*?)</t[hd]>").unwrap());
        for t in TABLE.find_iter(text) {
            let mut rows: Vec<Vec<(usize, usize)>> = Vec::new();
            for r in ROW.captures_iter(t.as_str()) {
                let inner = r.get(1).unwrap();
                let base = t.start() + inner.start();
                let cells: Vec<(usize, usize)> = CELL
                    .captures_iter(inner.as_str())
                    .map(|c| {
                        let m = c.get(1).unwrap();
                        (base + m.start(), base + m.end())
                    })
                    .collect();
                if cells.len() >= 2 {
                    rows.push(cells);
                }
            }
            self.table_cells(text, &rows, out);
        }
    }

    fn table_cells(&self, text: &str, rows: &[Vec<(usize, usize)>], out: &mut Vec<Span>) {
        let cell_text = |&(a, b): &(usize, usize)| strip_tags(&text[a..b]);
        let mask_cell = |cell: &(usize, usize), out: &mut Vec<Span>| {
            let (a, b) = trimmed_range(text, cell.0, cell.1);
            if a < b && value_to_mask(&strip_tags(&text[a..b])) {
                out.push(Span {
                    start: a,
                    end: b,
                    rule: "table".into(),
                });
            }
        };
        // row form: the first cell names it
        for row in rows {
            if self.is_secret_name(&cell_text(&row[0])) {
                for c in &row[1..] {
                    mask_cell(c, out);
                }
            }
        }
        // column form: the first row names it. Not the first column: a first cell that names a
        // secret is a row of a key/value table far more often than a column of secrets, and
        // the row form has it
        let Some(head) = rows.first() else { return };
        let secret_columns: Vec<usize> = head
            .iter()
            .enumerate()
            .skip(1)
            .filter(|(_, c)| self.is_secret_name(&cell_text(c)))
            .map(|(i, _)| i)
            .collect();
        for row in &rows[1..] {
            for &i in &secret_columns {
                if let Some(c) = row.get(i) {
                    mask_cell(c, out);
                }
            }
        }
    }

    /// The spans kept (not allowed, not already the placeholder), overlaps joined, and the text
    /// with each replaced by the placeholder.
    fn apply(&self, text: &str, mut spans: Vec<Span>, counts: &mut Counts) -> String {
        let held: Vec<(usize, usize)> = text
            .match_indices(PLACEHOLDER)
            .map(|(i, p)| (i, i + p.len()))
            .collect();
        spans.retain(|s| {
            s.start < s.end
                && !held.iter().any(|&(a, b)| s.start < b && a < s.end)
                && !self.allowed(&text[s.start..s.end])
        });
        if spans.is_empty() {
            return text.to_string();
        }
        spans.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
        let mut merged: Vec<Span> = Vec::new();
        for s in spans {
            match merged.last_mut() {
                Some(m) if s.start < m.end => m.end = m.end.max(s.end),
                _ => merged.push(s),
            }
        }
        let mut out = String::with_capacity(text.len());
        let mut at = 0;
        for s in &merged {
            out.push_str(&text[at..s.start]);
            out.push_str(PLACEHOLDER);
            counts.add(&s.rule);
            at = s.end;
        }
        out.push_str(&text[at..]);
        out
    }
}

/// Where a value that starts at `from` ends: the end of the line, or the end of the pair.
fn value_end(body: &str, from: usize) -> usize {
    let rest = &body[from..];
    let lead = rest.len() - rest.trim_start().len();
    let start = from + lead;
    let r = &body[start..];
    if let Some(q) = r.chars().next().filter(|c| matches!(c, '"' | '\'' | '`')) {
        if let Some(j) = r[1..].find(q) {
            return start + 1 + j + 1;
        }
    }
    // A value may hold `;`, `,` or `<` itself: it ends at one only when another pair or a tag
    // follows, so `password: Tr0ub;dor9` is masked whole
    static NEXT_PAIR: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"^\s*["']?[^\s:=,;"'<>]{1,48}["']?\s*[:=：]"#).unwrap());
    static TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^</?[A-Za-z][^<>]*>").unwrap());
    let mut end = body.len();
    for stop in [",", ";", "<"] {
        for (j, _) in r.match_indices(stop) {
            let next = &r[j + stop.len()..];
            let ends = if stop == "<" {
                TAG.is_match(&r[j..])
            } else {
                NEXT_PAIR.is_match(next)
            };
            if ends {
                end = end.min(start + j);
                break;
            }
        }
    }
    for stop in ["、", "。", " |", "\t"] {
        if let Some(j) = r.find(stop) {
            end = end.min(start + j);
        }
    }
    // `&name=` starts the next parameter
    let mut search = 0;
    while let Some(j) = r[search..].find('&') {
        let at = search + j;
        let next = &r[at + 1..];
        let name_len = next
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .unwrap_or(next.len());
        if name_len > 0 && next[name_len..].starts_with('=') {
            end = end.min(start + at);
            break;
        }
        search = at + 1;
    }
    end
}

/// `"value"` → `value`, as offsets.
fn unquote(s: &str, a: usize, b: usize) -> (usize, usize) {
    let v = &s[a..b];
    for q in ['"', '\'', '`'] {
        if v.len() >= 2 && v.starts_with(q) && v.ends_with(q) {
            return (a + 1, b - 1);
        }
    }
    (a, b)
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
        cells.push((offset + from, offset + i));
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
        hides(
            r#"{"user":"svc","token":"t0k3n-abc"}"#,
            "t0k3n-abc",
            "key-value",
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
        hides("password: a<bc defgh12", "defgh12", "key-value");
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
        let started = std::time::Instant::now();
        let (out, c) = masked(&text);
        assert!(!out.contains("Hunter22x"));
        assert_eq!(c.total(), 1, "{c:?}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "{:?}",
            started.elapsed()
        );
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
}
