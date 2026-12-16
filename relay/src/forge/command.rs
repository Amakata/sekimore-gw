//! #366: command sidecars — relays with resources and commands of their own, which a third party
//! can write.
//!
//! A forge relay (`github`) answers the gateway's own operations. A command sidecar instead says in
//! its `GET /describe` which commands it has, the permission each needs and the arguments each
//! takes. The gateway holds that against `relay.sidecars.<name>`, and for each call:
//!
//! 1. finds the command in the describe,
//! 2. checks its permission against the project (`Project::authorize_command`),
//! 3. checks the arguments against the declared ones — no unknown name, every required one, each
//!    of its kind,
//! 4. fills in the credentials from the secret store,
//!
//! and only then sends `POST /command`. The sidecar decides nothing: what reaches it is already
//! allowed, and it returns the result and every upstream call it made, which the gateway audits.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use hyper::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::builtin::{Builtin, ServiceSettings};
use super::sidecar::{exchange_with, protocol_of, read_describe, CallRecord, Describe, WireError};
use super::target::{ScopeRule, ScopedItem, WireTarget, FEATURE, TARGETS_WORD, TARGET_ARG};
use crate::api::types::ApiResponse;
use crate::api::ApiError;
use crate::audit::{Actor, Audit};
use crate::config::valid_word;
use crate::paths;
use crate::policy::{CommandAuthorized, ServiceTarget};
use crate::vars::{State, VarError, Vars};

/// #717
mod resolve;

/// The most words a command name may have (`note tag add`).
pub const MAX_WORDS: usize = 3;

/// #480: the longest one-line text a describe may carry (`about`, a command's `about`, an
/// argument's `help`), in characters. A help line, not a paragraph.
pub const MAX_LINE: usize = 120;

/// #480: a character a sidecar's text may not carry into the agent's terminal: a control
/// character (an escape sequence starts with one; a newline would start a line that reads as the
/// CLI's own) or a bidirectional override, which reorders what is shown.
pub fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// A sidecar's text as the terminal will show it: an unsafe character becomes a space.
pub fn plain(s: &str) -> String {
    s.chars()
        .map(|c| if is_unsafe_char(c) { ' ' } else { c })
        .collect()
}

/// #480: one line of a sidecar's text for `--help`. The text is the sidecar's, shown among the
/// gateway's own lines, so it is held to what cannot pass for them: one line, no control
/// characters, and no brackets — `[not available: …]` and `[not allowed: …]` are the CLI's.
fn check_line(what: &str, text: &str) -> Result<(), String> {
    if text.chars().count() > MAX_LINE {
        return Err(format!("{what} is longer than {MAX_LINE} characters"));
    }
    if text.chars().any(is_unsafe_char) {
        return Err(format!(
            "{what} must be one line without control characters"
        ));
    }
    if text.contains(['[', ']']) {
        return Err(format!(
            "{what} may not contain [ or ]: the CLI marks what the gateway adds in brackets"
        ));
    }
    Ok(())
}

/// One command, as `/describe` declares it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandSpec {
    /// Its words, space-separated: `note add`. The agent runs `sgw-agent <sidecar> note add`
    pub name: String,
    /// One line for `--help`
    pub about: String,
    /// What it needs, `<resource>:<action>`, the resource one the sidecar declares
    pub permission: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<ArgSpec>,
    /// #595: the command acts on one target (`--target <name>`), and `permission` is the name a
    /// target's `allow` grants it by (`read`, or `resource:action`). Read only from a built-in
    /// sidecar that lists the `targets` feature
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub target: bool,
    /// #595: before the call, the gateway asks where the items it will act on are
    /// (`POST /locate`), and refuses it when one is outside the target. For a command with a target
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub locate: bool,
    /// #685: what it returns is a file (an attachment): one item with `name`, `media_type`,
    /// `size` and either `text` or `content_base64` ([`super::builtin::attachment`]). The CLI
    /// then takes `--out <path>` and `--force` of its own, never sent. For a command with a
    /// target
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub file: bool,
}

/// #685: the CLI's own arguments of a command that returns a file ([`CommandSpec::file`]): never
/// sent, so a command may not declare them.
pub const FILE_ARGS: &[&str] = &["out", "force"];

/// One argument: `--<name> <value>` on the command line, `"<name>": value` on the wire.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ArgSpec {
    pub name: String,
    #[serde(default)]
    pub help: String,
    #[serde(default)]
    pub kind: ArgKind,
    #[serde(default)]
    pub required: bool,
    /// #844: other names the command line takes it by (`--next` for `--cursor`); the wire has
    /// `name` only
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
}

impl ArgSpec {
    /// #844: taken on the command line by `aliases` too.
    pub fn with_aliases(mut self, aliases: &[&str]) -> ArgSpec {
        self.aliases = aliases.iter().map(|s| s.to_string()).collect();
        self
    }
}

/// #844: the options the CLI has of its own beside a command's.
const CLI_OWN_ARGS: &[&str] = &["help", "target", "json", "out", "force"];

/// #844: the long options no argument's name or alias may be: the CLI's own and `sgw-agent`'s
/// global ones (`--repo`, `--verbose`, `--show-unavailable`), read from the CLI itself so a new
/// global flag cannot be missed. Clap panics on such a clash in a debug build only; a release
/// build would take the wrong one.
pub fn reserved_options() -> Vec<String> {
    use clap::CommandFactory;
    let mut out: Vec<String> = CLI_OWN_ARGS.iter().map(|s| s.to_string()).collect();
    for a in crate::cli::agent::standalone::AgentCli::command().get_arguments() {
        if a.is_global_set() {
            out.extend(a.get_long().map(String::from));
            out.extend(a.get_all_aliases().into_iter().flatten().map(String::from));
        }
    }
    out
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArgKind {
    /// A JSON string
    #[default]
    String,
    /// A JSON integer
    Int,
    /// A JSON `true` / `false`; a flag on the command line
    Bool,
    /// A JSON array of strings; the option repeated on the command line
    List,
}

/// `POST /command`: a call the gateway has already allowed.
#[derive(Debug, Serialize, Deserialize)]
pub struct CommandRequest {
    pub command: String,
    /// The permission the gateway checked, for the sidecar's log
    pub permission: String,
    pub project: String,
    /// Checked against the command's declared arguments
    pub args: Map<String, Value>,
    /// `relay.sidecars.<name>.credentials`, filled in from the secret store
    pub credentials: BTreeMap<String, String>,
    /// #595: the target the gateway decided the command on, with its settings as written. Only
    /// for a command that declares one
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<WireTarget>,
    /// #595: a built-in's `relay.sidecars.<name>` settings: the host it reaches, the deployment
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<ServiceSettings>,
    /// #675: on `/verify` only, a built-in's targets, for it to check what they name against the
    /// service (a misspelt name that would narrow nothing)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<WireTarget>,
}

/// #330: what `/relays` says about one relay — for agent setup to save, and for the CLI to build
/// its commands and the guide from without asking the gateway each time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelayInfo {
    pub name: String,
    /// `forge` (the gateway's own operations: `github`) or `command`
    pub kind: String,
    /// Whether it answered and was connected. A command sidecar that is down or refused is listed
    /// with the reason, so `--show-unavailable` can say why it is missing
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    /// #480: the describe's one-line `about`, checked
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub about: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub guide: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<GrantedCommand>,
}

/// A command and whether this project may run it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GrantedCommand {
    #[serde(flatten)]
    pub spec: CommandSpec,
    /// For a command with a target: whether some target allows it
    #[serde(default)]
    pub granted: bool,
    /// #595: for a command with a target, the logical names of the targets that allow it
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
}

/// The body of `/relays` and of the file agent setup saves it to.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RelayList {
    pub relays: Vec<RelayInfo>,
}

/// What `POST /command` answers: a result or an error, and every upstream call made.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct CommandReply {
    /// For the agent to read: what happened, in a sentence or a few lines
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// For the agent to parse, shown with `--json`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<WireError>,
    /// #594: in place of a result, what the sidecar does not have for this call
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported: Option<String>,
    /// #595: for a command with a target, everything it returns, each item with where it is. The
    /// gateway leaves out what is outside the target. The answer of `POST /locate` too
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub items: Option<Vec<ScopedItem>>,
    #[serde(default)]
    pub calls: Vec<CallRecord>,
    /// #718: a built-in's warning for the gateway's log (its service limited calls repeatedly)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    /// #743: `POST /rule`'s answer, a [`super::target::WireRule`]; read strictly by the gateway
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<Value>,
}

/// #727: a text file a built-in returns as base64 (its text would have escaped larger) is
/// masked as text is: decoded, masked, and encoded again. A file that is not text, or not UTF-8,
/// is left as it is.
fn mask_text_file(
    r: &crate::redact::Redactor,
    item: &mut Value,
    counts: &mut crate::redact::Counts,
) {
    use base64::Engine;
    let Some(o) = item.as_object_mut() else {
        return;
    };
    let name = o.get("name").and_then(Value::as_str).unwrap_or_default();
    let media = o.get("media_type").and_then(Value::as_str);
    if !super::builtin::attachment::is_text_type(media, name) {
        return;
    }
    let Some(b64) = o.get("content_base64").and_then(Value::as_str) else {
        return;
    };
    let engine = base64::engine::general_purpose::STANDARD;
    let Some(text) = engine
        .decode(b64)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
    else {
        return;
    };
    let masked = r.mask(&text, counts);
    if masked != text {
        o.insert("content_base64".into(), Value::from(engine.encode(masked)));
    }
}

/// Holds a sidecar's `/describe` to the configuration. A failure says what is wrong, for the
/// operator: the sidecar is then not connected.
pub fn check_describe(d: &Describe, name: &str, declared: &[String]) -> Result<(), String> {
    check_describe_for(d, name, declared, None)
}

/// [`check_describe`], for a sidecar that may be a built-in of the kind `builtin`. Only a
/// built-in's commands may declare a target in 0.3.x: the gateway holds a reply's items to a
/// target with rules its kind makes.
pub fn check_describe_for(
    d: &Describe,
    name: &str,
    declared: &[String],
    builtin: Option<&str>,
) -> Result<(), String> {
    check_plain(d, name, declared)?;
    let targeted: Vec<&CommandSpec> = d.commands.iter().filter(|c| c.target).collect();
    if let Some(c) = d.commands.iter().find(|c| c.locate && !c.target) {
        return Err(format!(
            "command {:?} locates its items and declares no target",
            c.name
        ));
    }
    if let Some(c) = d.commands.iter().find(|c| c.file && !c.target) {
        return Err(format!(
            "command {:?} returns a file and declares no target",
            c.name
        ));
    }
    if let Some(c) = d
        .commands
        .iter()
        .find(|c| c.file && c.args.iter().any(|a| FILE_ARGS.contains(&a.name.as_str())))
    {
        return Err(format!(
            "command {:?} returns a file and declares --{}; the CLI names the file with them",
            c.name,
            FILE_ARGS.join(" or --")
        ));
    }
    let Some(first) = targeted.first() else {
        return Ok(());
    };
    if !d.features.iter().any(|f| f == FEATURE) {
        return Err(format!(
            "command {:?} declares a target, and the describe does not list the feature {FEATURE}",
            first.name
        ));
    }
    if builtin.is_none() {
        return Err(format!(
            "command {:?} declares a target; in 0.3.x only a built-in sidecar's commands may (relay.sidecars.{name}.plugin)",
            first.name
        ));
    }
    if let Some(c) = d
        .commands
        .iter()
        .find(|c| c.name.split_whitespace().next() == Some(TARGETS_WORD))
    {
        return Err(format!(
            "command {:?}: `{TARGETS_WORD}` is the CLI's own word for a sidecar with targets",
            c.name
        ));
    }
    for c in targeted {
        let ok = match c.permission.split_once(':') {
            Some((r, a)) => d.resources.iter().any(|x| x == r) && valid_word(a),
            None => valid_word(&c.permission),
        };
        if !ok {
            return Err(format!(
                "command {:?}: permission {:?} must be a word (read) or resource:action with one of its resources",
                c.name, c.permission
            ));
        }
        if c.args.iter().any(|a| a.name == TARGET_ARG) {
            return Err(format!(
                "command {:?} declares a target and an argument --{TARGET_ARG}; the CLI names the target with it",
                c.name
            ));
        }
    }
    Ok(())
}

/// The checks every describe passes, whatever its features.
fn check_plain(d: &Describe, name: &str, declared: &[String]) -> Result<(), String> {
    if d.name != name {
        return Err(format!(
            "it names itself {:?}, and relay.sidecars names it {name:?}",
            d.name
        ));
    }
    let extra: Vec<&String> = d
        .resources
        .iter()
        .filter(|r| !declared.contains(r))
        .collect();
    if !extra.is_empty() {
        return Err(format!(
            "it claims {extra:?}, which relay.sidecars.{name}.resources does not list"
        ));
    }
    if d.guide.trim().is_empty() {
        return Err(
            "it gives no guide, and a relay that cannot say how it is used is not connected".into(),
        );
    }
    // #480: the guide is printed by `sgw-agent guide` and written to the skill file: lines and
    // tabs, and no escape sequences
    if d.guide
        .chars()
        .any(|c| c != '\n' && c != '\t' && is_unsafe_char(c))
    {
        return Err("its guide has a control character other than a newline or a tab".into());
    }
    check_line("its about", &d.about)?;
    // the 0.2.10 rule, kept by every relay: a guide names permissions as `[resource:action]`, and
    // only its own — a sidecar describing how to merge a pull request is claiming what it is not
    for key in bracketed_permissions(&d.guide) {
        let (r, _) = key.split_once(':').unwrap_or_default();
        if !d.resources.iter().any(|x| x == r) {
            return Err(format!(
                "its guide names [{key}], which is not one of its resources ({})",
                d.resources.join(", ")
            ));
        }
    }
    let mut seen: Vec<Vec<&str>> = Vec::new();
    for c in &d.commands {
        let words: Vec<&str> = c.name.split_whitespace().collect();
        if words.is_empty() || words.len() > MAX_WORDS || !words.iter().all(|w| valid_word(w)) {
            return Err(format!(
                "command {:?}: one to {MAX_WORDS} words of lower-case letters, digits, _ and -, each starting with a letter",
                c.name
            ));
        }
        // `note` and `note add` cannot both be commands: on the command line one is the other's group
        if let Some(other) = seen.iter().find(|s| {
            let n = s.len().min(words.len());
            s[..n] == words[..n]
        }) {
            return Err(format!(
                "commands {:?} and {:?} overlap: one is a group of the other",
                other.join(" "),
                c.name
            ));
        }
        seen.push(words);
        check_line(&format!("command {:?}: its about", c.name), &c.about)?;
        // #595: a command with a target is granted by a target's name for it, checked with the
        // targets
        if c.target {
            check_args_declared(c)?;
            continue;
        }
        let (r, a) = c.permission.split_once(':').ok_or_else(|| {
            format!(
                "command {:?}: permission {:?} must be resource:action",
                c.name, c.permission
            )
        })?;
        if !d.resources.iter().any(|x| x == r) || !valid_word(a) {
            return Err(format!(
                "command {:?}: permission {:?} must be one of its resources ({}) and an action word",
                c.name,
                c.permission,
                d.resources.join(", ")
            ));
        }
        check_args_declared(c)?;
    }
    Ok(())
}

/// A command's declared arguments: words, not `help`, each once, no required flag, one-line help.
fn check_args_declared(c: &CommandSpec) -> Result<(), String> {
    let reserved = reserved_options();
    let globals: Vec<String> = reserved
        .iter()
        .filter(|r| !CLI_OWN_ARGS.contains(&r.as_str()))
        .cloned()
        .collect();
    let mut names: Vec<&str> = Vec::new();
    for arg in &c.args {
        // #844: `json`, `target`, `out` and `force` stay open to a name (a sidecar's own `--json`
        // wins); the global options of `sgw-agent` do not
        if !valid_word(&arg.name) || arg.name == "help" || globals.contains(&arg.name) {
            return Err(format!(
                "command {:?}: argument {:?} must be lower-case letters, digits, _ and -, starting with a letter, and not help or one of sgw-agent's own options ({})",
                c.name,
                arg.name,
                globals.join(", ")
            ));
        }
        if names.contains(&arg.name.as_str()) {
            return Err(format!(
                "command {:?}: argument {:?} is declared twice",
                c.name, arg.name
            ));
        }
        if arg.kind == ArgKind::Bool && arg.required {
            return Err(format!(
                "command {:?}: argument {:?} is a flag and cannot be required",
                c.name, arg.name
            ));
        }
        check_line(
            &format!("command {:?}: the help of argument {:?}", c.name, arg.name),
            &arg.help,
        )?;
        names.push(&arg.name);
    }
    // #844: an alias is a word that names no other argument, nor another alias, nor one of the
    // CLI's own options
    let mut aliases: Vec<&str> = Vec::new();
    for arg in &c.args {
        for a in &arg.aliases {
            if !valid_word(a) || reserved.contains(a) {
                return Err(format!(
                    "command {:?}: alias {a:?} of argument {:?} must be lower-case letters, digits, _ and -, starting with a letter, and not {}",
                    c.name,
                    arg.name,
                    reserved.join(", ")
                ));
            }
            if names.contains(&a.as_str()) || aliases.contains(&a.as_str()) {
                return Err(format!(
                    "command {:?}: alias {a:?} of argument {:?} is already an argument's name or alias",
                    c.name, arg.name
                ));
            }
            aliases.push(a);
        }
    }
    Ok(())
}

/// Every `[resource:action]` in a guide.
fn bracketed_permissions(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in text.split('[').skip(1) {
        let Some((inside, _)) = part.split_once(']') else {
            continue;
        };
        if let Some((r, a)) = inside.split_once(':') {
            if valid_word(r) && valid_word(a) {
                out.push(inside.to_string());
            }
        }
    }
    out
}

/// #595 / #685: the one refusal of what is outside a target — or not there at all, which a
/// built-in answers in the same words, so that neither tells the two apart.
pub fn not_in_target(sidecar: &str, command: &str, target: &str) -> String {
    format!(
        "{sidecar} {command} is refused: what it would act on is not in the target {target}; nothing was done"
    )
}

/// The arguments a call may carry: each declared, every required one present, each of its kind.
/// A JSON `null` is the same as leaving it out.
pub fn check_args(
    spec: &CommandSpec,
    args: &Map<String, Value>,
) -> Result<Map<String, Value>, String> {
    let mut out = Map::new();
    for (k, v) in args {
        let Some(a) = spec.args.iter().find(|a| a.name == *k) else {
            let known: Vec<String> = spec.args.iter().map(|a| format!("--{}", a.name)).collect();
            return Err(format!(
                "{} takes no --{k}; it takes {}",
                spec.name,
                if known.is_empty() {
                    "no arguments".to_string()
                } else {
                    known.join(" ")
                }
            ));
        };
        let fits = match (a.kind, v) {
            (_, Value::Null) => continue,
            (ArgKind::String, Value::String(_)) => true,
            (ArgKind::Int, Value::Number(n)) => n.is_i64(),
            (ArgKind::Bool, Value::Bool(_)) => true,
            (ArgKind::List, Value::Array(xs)) => xs.iter().all(Value::is_string),
            _ => false,
        };
        if !fits {
            return Err(format!(
                "{}: --{k} must be {}",
                spec.name,
                match a.kind {
                    ArgKind::String => "a string",
                    ArgKind::Int => "an integer",
                    ArgKind::Bool => "true or false",
                    ArgKind::List => "a list of strings",
                }
            ));
        }
        out.insert(k.clone(), v.clone());
    }
    if let Some(a) = spec
        .args
        .iter()
        .find(|a| a.required && !out.contains_key(&a.name))
    {
        return Err(format!("{} needs --{}", spec.name, a.name));
    }
    Ok(out)
}

/// A command sidecar, reached over its socket.
pub struct CommandSidecar {
    name: String,
    socket: PathBuf,
    /// `relay.sidecars.<name>.resources`
    declared: Vec<String>,
    /// credential name → secret-store key
    credentials: BTreeMap<String, String>,
    /// #894: `relay.sidecars.<name>.optional`: without its credentials it is not set up for this
    /// person, and a call is refused as that before the sidecar is asked anything
    optional: bool,
    vars: Vars,
    audit: Arc<Audit>,
    /// The checked `/describe`. Not kept when reading or checking it fails: the sidecar may simply
    /// not be up yet, and the next call looks again
    describe: tokio::sync::Mutex<Option<Arc<Describe>>>,
    /// #595: a built-in's kind, `relay.sidecars.<name>.builtin`. Only a built-in's commands may
    /// declare a target: its kind makes the rule items are held to
    builtin: Option<&'static dyn Builtin>,
    /// #595: a built-in's host and deployment, sent with each call
    service: Option<ServiceSettings>,
    /// #595: every permission name this sidecar's targets allow or deny. Each must be one a
    /// command of the describe declares a target with: a misspelt deny would deny nothing
    target_names: Vec<String>,
    /// #675: a built-in's targets in this project, sent with `/verify`
    targets: Vec<WireTarget>,
    /// #717: targets' settings with their names resolved, and the ids they named before
    resolved: resolve::Resolving,
    /// #743: a `plugin:` instance's settings (`SidecarConfig::plugin_settings`), held to the
    /// describe's `config_schema`; `None` for `builtin:` and a sidecar of one's own
    plugin_settings: Option<Map<String, Value>>,
    /// #743: the settings it names that this gateway does not know
    unknown_settings: Vec<String>,
    /// #743: (target, key): its targets' settings this gateway's code for the kind does not know
    unknown_target_settings: Vec<(String, String)>,
    /// #743: the `https-relay` domains, for a setting the schema marks as a host
    https_domains: Vec<String>,
    /// #715: a built-in's redact rules; `None` when off. An error (rules that did not compile,
    /// which the configuration check refuses first) refuses every call rather than pass text
    /// through unmasked
    redact: Result<Option<Arc<crate::redact::Redactor>>, String>,
}

impl CommandSidecar {
    pub fn new(
        name: &str,
        socket: &Path,
        declared: Vec<String>,
        credentials: BTreeMap<String, String>,
        vars: Vars,
        audit: Arc<Audit>,
    ) -> Self {
        CommandSidecar {
            name: name.to_string(),
            socket: socket.to_path_buf(),
            declared,
            credentials,
            optional: false,
            vars,
            audit,
            describe: tokio::sync::Mutex::new(None),
            builtin: None,
            service: None,
            target_names: Vec::new(),
            targets: Vec::new(),
            resolved: resolve::Resolving::default(),
            redact: Ok(None),
            plugin_settings: None,
            unknown_settings: Vec::new(),
            unknown_target_settings: Vec::new(),
            https_domains: Vec::new(),
        }
    }

    /// The sidecar `relay.sidecars.<name>` configures, for `project`: its credentials as
    /// secret-store keys and, for a built-in (#595), its kind, host and the names its targets use.
    /// The configuration was checked when it was resolved.
    pub fn configured(
        name: &str,
        s: &crate::config::SidecarConfig,
        project: &crate::policy::Project,
        vars: Vars,
        audit: Arc<Audit>,
    ) -> Self {
        let credentials = s
            .credentials
            .iter()
            .filter_map(|(k, v)| {
                crate::proxy_credential::reference(Some(v)).map(|key| (k.clone(), key))
            })
            .collect();
        let sidecar = CommandSidecar::new(
            name,
            &s.socket,
            s.resources.clone(),
            credentials,
            vars,
            audit,
        )
        .optional(s.optional);
        let Some(kind) = s.kind_name().and_then(super::builtin::kind) else {
            return sidecar;
        };
        let names: std::collections::BTreeSet<String> = project
            .targets
            .iter()
            .filter(|t| t.service == name)
            .flat_map(|t| t.allow.iter().chain(&t.deny).cloned())
            .collect();
        let mut sidecar = sidecar.builtin(kind, s.service_settings(), names.into_iter().collect());
        sidecar.targets = project
            .targets
            .iter()
            .filter(|t| t.service == name)
            .map(|t| WireTarget {
                name: t.name.clone(),
                settings: t.settings.clone(),
                grants: None,
            })
            .collect();
        // #743
        if s.plugin.is_some() {
            sidecar.plugin_settings = Some(s.plugin_settings());
            sidecar.unknown_settings = s.extra.keys().cloned().collect();
            let known = crate::config::known_target_keys(kind);
            sidecar.unknown_target_settings = sidecar
                .targets
                .iter()
                .flat_map(|t| {
                    t.settings
                        .keys()
                        .filter(|k| !known.contains(k))
                        .map(|k| (t.name.clone(), k.clone()))
                })
                .collect();
            sidecar.https_domains = s.https_domains.clone();
        }
        sidecar.redact =
            crate::redact::Redactor::build(s.inherited_redact.as_ref(), s.redact.as_ref())
                .map(|r| r.map(Arc::new))
                .map_err(|e| format!("relay.sidecars.{name}.redact: {e}"));
        sidecar
    }

    /// #894: an optional sidecar (`relay.sidecars.<name>.optional`), which a person without its
    /// credentials does not use.
    pub fn optional(mut self, optional: bool) -> Self {
        self.optional = optional;
        self
    }

    /// #894: an optional sidecar with a credential that has no value is not set up for this
    /// person: a call is refused as that, naming what sets it up, before the sidecar is asked
    /// anything (its plugin may not be running at all). `None` for any other sidecar, whose
    /// missing credential is said where the call needs it.
    pub fn refuse_unset(&self) -> Option<ApiError> {
        if !self.optional {
            return None;
        }
        let unset: Vec<&str> = self
            .credentials
            .values()
            .filter(|k| self.vars.state(k) == State::Missing)
            .map(String::as_str)
            .collect();
        if unset.is_empty() {
            return None;
        }
        Some(ApiError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: format!(
                "the {} sidecar is not set up: it is optional, and {} not set for this person; the operator sets it on the host running docker: {}",
                self.name,
                match unset.as_slice() {
                    [k] => format!("{{{k}}} is"),
                    ks => format!(
                        "{} are",
                        ks.iter()
                            .map(|k| format!("{{{k}}}"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                },
                unset
                    .iter()
                    .map(|k| format!("sgw var set {k}"))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        })
    }

    /// #715: the redact rules this sidecar's replies are masked with, `None` when off.
    pub fn redactor(&self) -> Result<Option<&crate::redact::Redactor>, String> {
        self.redact
            .as_ref()
            .map(|r| r.as_deref())
            .map_err(Clone::clone)
    }

    /// #715: an error's text masked, as a reply's is, counted and audited the same way.
    async fn masked_error(&self, spec: &CommandSpec, mut e: ApiError) -> ApiError {
        // with no data there is nothing to cut, so no error of its own
        if let Ok((Some(m), _)) = self
            .mask_reply(spec, None, Some(e.message.clone()), Vec::new())
            .await
        {
            e.message = m;
        }
        e
    }

    /// #715: an argument that carries the placeholder back would write it over the value it
    /// stands for. Refused, whatever the mode: a reply read while it was on may come back after
    /// it is turned off.
    fn refuse_placeholder(
        &self,
        spec: &CommandSpec,
        args: &Map<String, Value>,
    ) -> Result<(), ApiError> {
        let holds = |v: &Value| match v {
            Value::String(s) => s.contains(crate::redact::PLACEHOLDER),
            Value::Array(xs) => xs.iter().any(|x| {
                x.as_str()
                    .is_some_and(|s| s.contains(crate::redact::PLACEHOLDER))
            }),
            _ => false,
        };
        let Some((arg, _)) = args.iter().find(|(_, v)| holds(v)) else {
            return Ok(());
        };
        self.audit.deny_edge(
            paths::RELAY_SIDECAR,
            "masked_value_refused",
            Actor::System,
            "an argument carries the redact placeholder",
            &[
                ("sidecar", &self.name),
                ("command", &spec.name),
                ("arg", arg),
            ],
        );
        // a comment or a note adds to what is there: the masked part can be left out of it. Any
        // other text (a page's body, a description) replaces what is there, masked values and all
        let appends = spec
            .name
            .split_whitespace()
            .any(|w| matches!(w, "comment" | "note"));
        Err(ApiError::bad_request(if appends {
            format!(
                "--{arg} holds {p}, which stands for a value the gateway masked; nothing was done. Leave the masked part out of the {arg}",
                p = crate::redact::PLACEHOLDER
            )
        } else {
            format!(
                "--{arg} holds {p}, which stands for a value the gateway masked; nothing was done. What it would replace holds masked values, so the agent cannot write it whole: ask a person to make this change in the service itself",
                p = crate::redact::PLACEHOLDER
            )
        }))
    }

    /// #715: what a built-in returns, masked: the message, and each string of `data`. The agent
    /// is told how many; the audit how many by rule. The work is done off the async workers
    /// (`spawn_blocking`): a reply can be megabytes, and the masking of one text is bounded by
    /// its size, not by a time.
    async fn mask_reply(
        &self,
        spec: &CommandSpec,
        target: Option<&str>,
        message: Option<String>,
        data: Vec<Value>,
    ) -> Result<(Option<String>, Vec<Value>), ApiError> {
        // #727: a built-in's long text is cut here, after masking, whether masking is on or not
        let sliced = self.builtin.is_some()
            && data
                .iter()
                .any(|d| d.as_object().is_some_and(|o| o.contains_key("slice")));
        let r = match &self.redact {
            Ok(Some(r)) => Some(r.clone()),
            _ if !sliced => return Ok((message, data)),
            _ => None,
        };
        let (message, data, counts) = match tokio::task::spawn_blocking(move || {
            let mut counts = crate::redact::Counts::default();
            let mut message = message.map(|m| match &r {
                Some(r) => r.mask(&m, &mut counts),
                None => m,
            });
            let mut data = data;
            let mut parts: Vec<String> = Vec::new();
            for d in data.iter_mut() {
                let done = if sliced {
                    crate::forge::slice::apply(d, r.as_deref(), &mut counts)?
                } else {
                    None
                };
                let Some(r) = &r else {
                    parts.extend(done.and_then(|x| x.message));
                    continue;
                };
                // the part is masked already: masked again, a cut piece could read otherwise
                let held = done
                    .as_ref()
                    .and_then(|x| Some((x.key.clone(), d.as_object_mut()?.remove(&x.key)?)));
                mask_text_file(r, d, &mut counts);
                r.mask_json(d, &mut counts);
                if let (Some((k, v)), Some(o)) = (held, d.as_object_mut()) {
                    o.insert(k, v);
                }
                parts.extend(done.and_then(|x| x.message));
            }
            if !parts.is_empty() {
                let mut all: Vec<String> = message
                    .take()
                    .into_iter()
                    .filter(|m| !m.is_empty())
                    .collect();
                all.extend(parts);
                message = Some(all.join("\n"));
            }
            Ok::<_, crate::forge::slice::Error>((message, data, counts))
        })
        .await
        {
            Ok(Ok(done)) => done,
            Ok(Err(crate::forge::slice::Error::Agent(e))) => return Err(ApiError::bad_request(e)),
            Ok(Err(crate::forge::slice::Error::BuiltIn(e))) => {
                return Err(ApiError {
                    status: StatusCode::BAD_GATEWAY,
                    message: format!("the {} sidecar's reply: {e}", self.name),
                })
            }
            // the masking panicked: nothing of the reply is shown
            Err(e) => {
                log::error!("{} sidecar: masking a reply failed: {e}", self.name);
                let mut counts = crate::redact::Counts::default();
                counts.0.insert("unchecked".into(), 1);
                (
                    Some(crate::redact::PLACEHOLDER.to_string()),
                    Vec::new(),
                    counts,
                )
            }
        };
        let n = counts.total();
        if n == 0 {
            return Ok((message, data));
        }
        let n_text = n.to_string();
        let rules = counts.summary();
        let mut fields: Vec<(&str, &str)> = vec![
            ("sidecar", &self.name),
            ("command", &spec.name),
            ("count", &n_text),
            ("rules", &rules),
        ];
        if let Some(t) = target {
            fields.push(("target", t));
        }
        self.audit.log_edge(
            paths::RELAY_SIDECAR,
            "secrets_masked",
            Actor::System,
            &fields,
        );
        let notice = crate::redact::notice(n);
        let message = Some(match message {
            Some(m) if !m.is_empty() => format!("{notice}\n{m}"),
            _ => notice,
        });
        Ok((message, data))
    }

    /// #595: the sidecar is the built-in `kind`, configured with `service`; its targets (from
    /// the project) name `target_names` in their allow and deny.
    pub fn builtin(
        mut self,
        kind: &'static dyn Builtin,
        service: ServiceSettings,
        target_names: Vec<String>,
    ) -> Self {
        self.builtin = Some(kind);
        self.service = Some(service);
        self.target_names = target_names;
        self
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    fn unavailable(&self, why: &str) -> ApiError {
        self.audit.deny_edge(
            paths::RELAY_SIDECAR,
            "sidecar_unavailable",
            Actor::System,
            why,
            &[
                ("sidecar", &self.name),
                ("socket", &self.socket.display().to_string()),
            ],
        );
        ApiError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: format!(
                "the {} sidecar does not answer at {} ({why}); ask a human to check the sekimore-{} service on the host running docker",
                self.name,
                self.socket.display(),
                self.name
            ),
        }
    }

    fn refused(&self, why: String) -> ApiError {
        self.audit.deny_edge(
            paths::RELAY_SIDECAR,
            "sidecar_refused",
            Actor::System,
            &why,
            &[("sidecar", &self.name)],
        );
        ApiError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: format!("the {} sidecar is not connected: {why}", self.name),
        }
    }

    /// The sidecar's `/describe`, read and checked once.
    pub async fn describe(&self) -> Result<Arc<Describe>, ApiError> {
        let mut held = self.describe.lock().await;
        if let Some(d) = held.as_ref() {
            return Ok(d.clone());
        }
        let raw = exchange_with(
            &self.socket,
            Method::GET,
            "/describe",
            Bytes::new(),
            &self.declared,
        )
        .await
        .map_err(|e| self.unavailable(&e))?;
        let mut d = read_describe(&raw, &self.name).map_err(|e| self.refused(e))?;
        // #595: a target is a field a check depends on, read only from a sidecar that announces
        // the feature; without it every command is decided as before
        if !d.features.iter().any(|f| f == FEATURE) {
            for c in &mut d.commands {
                c.target = false;
                c.locate = false;
                c.file = false;
            }
        }
        check_describe_for(
            &d,
            &self.name,
            &self.declared,
            self.builtin.map(|b| b.kind()),
        )
        .map_err(|e| {
            // #743: a plugin built before instances had resources of their own claims its
            // kind's, whatever it is named
            let older = d.resources != self.declared
                && self.builtin.is_some_and(|b| {
                    d.resources
                        .iter()
                        .map(String::as_str)
                        .eq(b.resources().iter().copied())
                });
            self.refused(if older {
                format!("{e}; it serves its kind's resources, as a plugin from before instances did: run this instance from the gateway's image at its version (sgw update, then sgw recreate)")
            } else {
                e
            })
        })?;
        self.check_target_names(&d).map_err(|e| self.refused(e))?;
        self.check_settings(&d).map_err(|e| self.refused(e))?;
        log::info!(
            "{} sidecar {} at {} ({}{}): {} command(s) on {}",
            self.name,
            d.version,
            self.socket.display(),
            protocol_of(&d),
            if d.features.is_empty() {
                String::new()
            } else {
                format!(", features {}", d.features.join(" "))
            },
            d.commands.len(),
            d.resources.join(" ")
        );
        let d = Arc::new(d);
        *held = Some(d.clone());
        Ok(d)
    }

    /// The command named `name` (its words, space-separated).
    pub async fn command(&self, name: &str) -> Result<CommandSpec, ApiError> {
        let find = |d: &Describe| {
            d.commands
                .iter()
                .find(|c| c.name.split_whitespace().eq(name.split_whitespace()))
                .cloned()
        };
        let mut d = self.describe().await?;
        if find(&d).is_none() {
            // a sidecar updated since its describe was read may have the command now
            *self.describe.lock().await = None;
            d = self.describe().await?;
        }
        find(&d).ok_or_else(|| ApiError {
            status: StatusCode::NOT_FOUND,
            message: format!(
                "the {} sidecar has no command {name:?}; it has: {}",
                self.name,
                d.commands
                    .iter()
                    .map(|c| c.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        })
    }

    /// The credentials, from the secret store as last read. One that cannot be had stops the
    /// call with the command that fixes it.
    fn credentials(&self) -> Result<BTreeMap<String, String>, ApiError> {
        let mut out = BTreeMap::new();
        for (name, key) in &self.credentials {
            let err = match self.vars.state(key) {
                State::Set(v) => {
                    out.insert(name.clone(), v);
                    continue;
                }
                State::Missing => VarError::Missing(key.clone()),
                State::Locked => VarError::Locked(key.clone()),
                State::Unavailable(why) => VarError::Unavailable(key.clone(), why),
            };
            return Err(ApiError {
                status: StatusCode::SERVICE_UNAVAILABLE,
                message: format!("the {} sidecar's credential {name}: {err}", self.name),
            });
        }
        Ok(out)
    }

    /// #743: a `plugin:` instance's settings, and its targets' settings, held to the schemas
    /// its describe publishes. Without a `config_schema`, a setting this gateway does not know
    /// cannot be checked, and refuses the sidecar. The configuration's own checks of what the
    /// gateway knows (`SidecarConfig::builtin_kind`, the kind's rule) ran when it was loaded.
    fn check_settings(&self, d: &Describe) -> Result<(), String> {
        let Some(settings) = &self.plugin_settings else {
            return Ok(());
        };
        let name = &self.name;
        let whose = format!("the schema {name} {} publishes", d.version.escape_debug());
        match &d.config_schema {
            Some(s) => {
                super::schema::check(s).map_err(|e| format!("its config_schema {e}"))?;
                let checked = super::schema::validate(s, &Value::Object(settings.clone()))
                    .map_err(|es| format!("relay.sidecars.{name}: {} ({whose})", es.join("; ")))?;
                self.check_hosts(&format!("relay.sidecars.{name}"), &checked)?;
            }
            None => {
                if let Some(k) = self.unknown_settings.first() {
                    return Err(format!(
                        "relay.sidecars.{name}.{}: not a setting this gateway knows, and the sidecar ({}) publishes no config_schema to check it against; remove it, or run a sidecar that has it",
                        k.escape_debug(),
                        d.version.escape_debug()
                    ));
                }
            }
        }
        // a target setting the gateway's code for the kind does not know would be left out of
        // the rule it makes, and the target held to less than it says
        if !d.features.iter().any(|f| f == super::target::RULE_FEATURE) || d.target_schema.is_none()
        {
            if let Some((t, k)) = self.unknown_target_settings.first() {
                return Err(format!(
                    "relay.project.permissions.{name}.{t}.{}: not a setting this gateway knows, and the sidecar ({}) does not make its targets' rules (feature rule) or publish a target_schema to check it; remove it, or run a sidecar that does",
                    k.escape_debug(),
                    d.version.escape_debug()
                ));
            }
        }
        if let Some(s) = &d.target_schema {
            super::schema::check_target(s).map_err(|e| format!("its target_schema {e}"))?;
            for t in &self.targets {
                let at = format!("relay.project.permissions.{name}.{}", t.name);
                let checked = super::schema::validate(s, &Value::Object(t.settings.clone()))
                    .map_err(|es| format!("{at}: {} ({whose})", es.join("; ")))?;
                self.check_hosts(&at, &checked)?;
            }
        }
        Ok(())
    }

    /// #743: each value a schema marks as a host is an `https-relay` domain.
    fn check_hosts(&self, at: &str, checked: &super::schema::Checked) -> Result<(), String> {
        match checked
            .hosts
            .iter()
            .find(|(_, h)| !self.https_domains.iter().any(|d| d.eq_ignore_ascii_case(h)))
        {
            Some((pointer, host)) => Err(format!(
                "{at}: {pointer}: {} is not an https-relay domain; list it under domain_handlers with handler: https-relay (and under allow_domains)",
                host.escape_debug()
            )),
            None => Ok(()),
        }
    }

    /// #595: every name a target of this sidecar allows or denies is one a command of the
    /// describe declares a target with. A built-in only: a third party's targets grant nothing.
    fn check_target_names(&self, d: &Describe) -> Result<(), String> {
        if self.builtin.is_none() {
            return Ok(());
        }
        let known: Vec<&str> = d
            .commands
            .iter()
            .filter(|c| c.target)
            .map(|c| c.permission.as_str())
            .collect();
        match self
            .target_names
            .iter()
            .find(|n| !known.contains(&n.as_str()))
        {
            Some(n) => Err(format!(
                "relay.project.permissions.{} names {n:?}, which no command of this sidecar ({} {}) is granted by; its names are {}",
                self.name,
                self.name,
                d.version.escape_debug(),
                known.join(", ")
            )),
            None => Ok(()),
        }
    }

    /// #595: the rule a target's items are held to for `permission`, from the built-in's kind.
    /// #743: a plugin that lists the feature `rule` makes it (`POST /rule`); the gateway holds
    /// its shape and enforces it, and never falls back to its own code for such a plugin.
    async fn rule(
        &self,
        t: &ServiceTarget,
        settings: &Map<String, Value>,
        permission: &str,
        project: &str,
    ) -> Result<ScopeRule, ApiError> {
        if self.makes_rules().await? {
            return self
                .held_plugin_rule(&t.name, settings, permission, project)
                .await;
        }
        let Some(b) = self.builtin else {
            return Err(ApiError {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                message: format!(
                    "the {} sidecar is not a built-in, and a command on a target needs one",
                    self.name
                ),
            });
        };
        b.scope_rule(settings, permission).map_err(|e| ApiError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: format!("relay.project.permissions.{}.{}: {e}", self.name, t.name),
        })
    }

    /// #743: the rule a target is held to for a plugin that makes its rules: the plugin's,
    /// checked against the gateway's code for the kind on the settings it knows.
    ///
    /// - what that code closes (a name that did not resolve) stays closed;
    /// - settings it cannot make a rule of refuse the command (`rule_refused`);
    /// - operator decision 2026-12-10: a rule wider than the gateway's own refuses the command
    ///   (502, `rule_wider`): narrower or equal passes. (A kind the gateway does not have has no
    ///   own rule; its plugin decides, decision 1 A.)
    async fn held_plugin_rule(
        &self,
        target: &str,
        settings: &Map<String, Value>,
        permission: &str,
        project: &str,
    ) -> Result<ScopeRule, ApiError> {
        let made = self
            .plugin_rule(target, settings, permission, project)
            .await?;
        let own = match self.builtin {
            Some(b) => {
                let known = crate::config::known_target_keys(b);
                let mut own = settings.clone();
                own.retain(|k, _| known.contains(k));
                match b.scope_rule(&own, permission) {
                    Ok(r) if r.closed.is_some() => return Ok(r),
                    Ok(r) => Some(r),
                    Err(e) => {
                        return Err(self.rule_refused(
                            target,
                            permission,
                            format!(
                                "the gateway's own rule for its settings does not hold: {}",
                                e.escape_debug()
                            ),
                        ))
                    }
                }
            }
            None => None,
        };
        let summary = made.summary();
        let own_summary = own.as_ref().map(ScopeRule::summary);
        if let Some(o) = &own {
            if let Err(why) = made.within(o) {
                let own_summary = own_summary.clone().unwrap_or_default();
                self.audit.deny_edge(
                    paths::RELAY_SIDECAR,
                    "rule_wider",
                    Actor::System,
                    &why,
                    &[
                        ("sidecar", &self.name),
                        ("target", target),
                        ("permission", permission),
                        ("rule", &summary),
                        ("own", &own_summary),
                    ],
                );
                return Err(ApiError {
                    status: StatusCode::BAD_GATEWAY,
                    message: format!(
                        "the {} sidecar's rule for the target {target} is wider than the gateway's own ({why}), so the gateway does not hold the target to it (rule_wider); nothing was done",
                        self.name
                    ),
                });
            }
        }
        // what the target was held to, with every command: the plugin's rule, and whether it
        // is the one the gateway's code would have made
        let differs = if own.as_ref() == Some(&made) {
            "no"
        } else {
            "yes"
        };
        let mut fields: Vec<(&str, &str)> = vec![
            ("sidecar", &self.name),
            ("target", target),
            ("permission", permission),
            ("rule", &summary),
            ("differs", differs),
        ];
        if let (Some(o), "yes") = (&own_summary, differs) {
            fields.push(("own", o));
        }
        self.audit
            .log_edge(paths::RELAY_SIDECAR, "plugin_rule", Actor::System, &fields);
        Ok(made)
    }

    /// #743: a command refused for its rule (502), audited `rule_refused` with why.
    fn rule_refused(&self, target: &str, permission: &str, why: String) -> ApiError {
        self.audit.deny_edge(
            paths::RELAY_SIDECAR,
            "rule_refused",
            Actor::System,
            &why,
            &[
                ("sidecar", &self.name),
                ("target", target),
                ("permission", permission),
            ],
        );
        ApiError {
            status: StatusCode::BAD_GATEWAY,
            message: format!(
                "the {} sidecar did not give a rule the gateway can hold the target {target} to ({why}); nothing was done",
                self.name
            ),
        }
    }

    /// #743: whether this sidecar makes its targets' rules: a `plugin:` instance that lists the
    /// feature. A `builtin:` one is held to the gateway's code, as before, whatever it lists.
    async fn makes_rules(&self) -> Result<bool, ApiError> {
        if self.plugin_settings.is_none() {
            return Ok(false);
        }
        let d = self.describe().await?;
        Ok(d.features.iter().any(|f| f == super::target::RULE_FEATURE))
    }

    /// #743: `POST /rule` for one target and permission. Anything but a rule of the shape
    /// [`super::target::WireRule`] reads refuses the call (502, audited `rule_refused`): the
    /// target is closed rather than held to a rule the gateway could not read.
    async fn plugin_rule(
        &self,
        target: &str,
        settings: &Map<String, Value>,
        permission: &str,
        project: &str,
    ) -> Result<ScopeRule, ApiError> {
        let body = CommandRequest {
            command: String::new(),
            permission: permission.to_string(),
            project: project.to_string(),
            args: Map::new(),
            // a rule is made from the settings alone
            credentials: BTreeMap::new(),
            target: Some(WireTarget {
                name: target.to_string(),
                settings: settings.clone(),
                grants: None,
            }),
            service: self.service.clone(),
            targets: Vec::new(),
        };
        let refuse = |why: String| self.rule_refused(target, permission, why);
        let bytes = serde_json::to_vec(&body).map_err(|e| refuse(e.to_string()))?;
        // a describe that cannot be read is said as such (sidecar_unavailable / _refused);
        // anything after it is the rule's
        self.describe().await?;
        let reply = self
            .post("/rule", &bytes, "rule")
            .await
            .map_err(|e| refuse(e.message.escape_debug().to_string()))?;
        let Some(v) = reply.rule else {
            return Err(refuse("its answer has no rule".into()));
        };
        let wire: super::target::WireRule = serde_json::from_value(v).map_err(|e| {
            refuse(format!(
                "the rule is not readable: {}",
                e.to_string().escape_debug()
            ))
        })?;
        wire.into_rule()
            .map_err(|e| refuse(format!("the rule's {e}")))
    }

    /// #743: each target's rule for each permission it names, as the plugin makes them (`None`
    /// when the gateway makes them with its own code): for `sgw check`, the operator's view of
    /// what a plugin decided. Settings resolved as a call has them.
    pub async fn plugin_rules(
        &self,
        project: &crate::policy::Project,
    ) -> Option<Vec<(String, String, Result<ScopeRule, String>)>> {
        if !self.makes_rules().await.ok()? {
            return None;
        }
        let mut out = Vec::new();
        for t in project.targets.iter().filter(|t| t.service == self.name) {
            let settings = self.settings_of(t, &project.name).await;
            // #849: what the target grants, the project-wide deny taken off as a call has it
            for p in t.allow.iter().filter(|p| project.target_grants(t, p)) {
                let r = match &settings {
                    Ok(s) => self
                        .held_plugin_rule(&t.name, s, p, &project.name)
                        .await
                        .map_err(|e| e.message),
                    Err(e) => Err(e.message.clone()),
                };
                out.push((t.name.clone(), p.clone(), r));
            }
        }
        Some(out)
    }

    /// One `POST` to the sidecar, its upstream calls written to the audit. `unsupported` and
    /// `error` come back as the agent's error.
    async fn post(
        &self,
        path: &str,
        bytes: &[u8],
        command: &str,
    ) -> Result<CommandReply, ApiError> {
        // #743: nothing is sent to a sidecar whose describe, and the settings it holds, were not
        // checked (the describe is kept once read)
        self.describe().await?;
        let raw = match exchange_with(
            &self.socket,
            Method::POST,
            path,
            Bytes::from(bytes.to_vec()),
            &self.declared,
        )
        .await
        {
            Ok(raw) => raw,
            Err(e) => {
                // #743: a sidecar that does not answer may come back another build: its describe,
                // and the settings held to it, are read again
                *self.describe.lock().await = None;
                return Err(self.unavailable(&e));
            }
        };
        let reply: CommandReply = serde_json::from_slice(&raw).map_err(|e| ApiError {
            status: StatusCode::BAD_GATEWAY,
            message: format!("the {} sidecar's reply is not readable: {e}", self.name),
        })?;
        for c in &reply.calls {
            let status = c.status.to_string();
            let mut fields: Vec<(&str, &str)> = vec![
                ("sidecar", &self.name),
                ("method", &c.method),
                ("path", &c.path),
                ("status", &status),
            ];
            // #678: what the service said where the agent got a fixed text; a sidecar of one's own
            // may send any, so it is held to what a built-in sends
            let detail: Option<String> = c
                .detail
                .as_ref()
                .map(|d| d.chars().filter(|ch| !ch.is_control()).take(500).collect());
            if let Some(d) = &detail {
                fields.push(("detail", d));
            }
            self.audit
                .log_edge(paths::SIDECAR_API, "api_call", Actor::System, &fields);
        }
        // #718: a built-in's 429 says its wait in a form the audit reads
        if self.builtin.is_some() {
            super::builtin::pace::on_reply(&self.audit, &self.name, command, &reply);
        }
        if let Some(what) = &reply.unsupported {
            // read the describe again next time, in case the sidecar is replaced
            *self.describe.lock().await = None;
            return Err(ApiError {
                status: StatusCode::NOT_IMPLEMENTED,
                message: format!(
                    "the {name} sidecar does not support {}, so {command} is not done; ask a human to update the {name} sidecar and run `sgw recreate`",
                    what.escape_debug(),
                    name = self.name,
                ),
            });
        }
        if let Some(e) = &reply.error {
            return Err(ApiError {
                status: StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_GATEWAY),
                message: e.message.clone(),
            });
        }
        Ok(reply)
    }

    /// Run a command the project allows. The proof is for this command's permission — and, for
    /// a command with a target, for that target; the arguments are checked here, so what the
    /// sidecar gets is a call it can take as given.
    pub async fn call(
        &self,
        auth: &CommandAuthorized<'_>,
        spec: &CommandSpec,
        args: &Map<String, Value>,
    ) -> Result<ApiResponse, ApiError> {
        if auth.permission() != spec.permission {
            return Err(ApiError {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                message: format!(
                    "authorized {} for a command that needs {}",
                    auth.permission(),
                    spec.permission
                ),
            });
        }
        // #595: a command with a target is decided on one target, and one without on the
        // project-wide keys; a proof of the one kind never runs a command of the other
        if spec.target != auth.target().is_some() {
            return Err(ApiError {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                message: format!(
                    "{} {} a target, and was authorized {} one",
                    spec.name,
                    if spec.target { "acts on" } else { "has no" },
                    if auth.target().is_some() {
                        "on"
                    } else {
                        "without"
                    }
                ),
            });
        }
        // #717: the target's settings with what it names by title resolved
        let settings = match auth.target() {
            Some(t) => Some(self.settings_of(t, auth.project()).await?),
            None => None,
        };
        let rule = match auth.target().zip(settings.as_ref()) {
            Some((t, s)) => Some((t, self.rule(t, s, &spec.permission, auth.project()).await?)),
            None => None,
        };
        if let Some((
            t,
            ScopeRule {
                closed: Some(why), ..
            },
        )) = &rule
        {
            return Err(self.refuse_closed(t, spec, why));
        }
        let args = check_args(spec, args).map_err(ApiError::bad_request)?;
        if self.builtin.is_some() {
            if let Err(e) = &self.redact {
                return Err(ApiError {
                    status: StatusCode::INTERNAL_SERVER_ERROR,
                    message: format!("the {} sidecar's redact rules: {e}", self.name),
                });
            }
            self.refuse_placeholder(spec, &args)?;
        }
        let body = CommandRequest {
            command: spec.name.clone(),
            permission: spec.permission.clone(),
            project: auth.project().to_string(),
            args,
            credentials: self.credentials()?,
            target: auth.target().zip(settings).map(|(t, settings)| WireTarget {
                name: t.name.clone(),
                settings,
                grants: Some(auth.grants().to_vec()),
            }),
            service: self.service.clone(),
            targets: Vec::new(),
        };
        let bytes = serde_json::to_vec(&body).map_err(|e| ApiError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: format!("encode a request for the {} sidecar: {e}", self.name),
        })?;
        if let (Some((t, rule)), true) = (&rule, spec.locate) {
            let located = match self.post("/locate", &bytes, &spec.name).await {
                Ok(l) => l,
                Err(e) => return Err(self.masked_error(spec, e).await),
            };
            // a locate that does not answer `items` has not located anything: refused, rather
            // than taken as "nothing to check". An empty list is an answer
            let Some(items) = located.items else {
                return Err(ApiError {
                    status: StatusCode::BAD_GATEWAY,
                    message: format!(
                        "the {} sidecar answered /locate for {} without items, so nothing was done",
                        self.name, spec.name
                    ),
                });
            };
            for it in items {
                let why = match &it.scope {
                    Some(s) => rule.admits(s).err(),
                    None => Some("the sidecar did not say where it is".to_string()),
                };
                if let Some(why) = why {
                    return Err(self.refuse_on_target(t, spec, &why));
                }
            }
        }
        let reply = match self.post("/command", &bytes, &spec.name).await {
            Ok(r) => r,
            Err(e) => return Err(self.masked_error(spec, e).await),
        };
        let Some((t, rule)) = rule else {
            let (message, mut data) = self
                .mask_reply(spec, None, reply.message, reply.data.into_iter().collect())
                .await?;
            return Ok(ApiResponse {
                ok: true,
                message,
                raw: data.pop(),
                ..ApiResponse::default()
            });
        };
        // #595: what comes back from a target is its items, each held to the target
        if reply.data.is_some() {
            return Err(ApiError {
                status: StatusCode::BAD_GATEWAY,
                message: format!(
                    "the {} sidecar answered {} with data outside its items, which cannot be held to the target",
                    self.name, spec.name
                ),
            });
        }
        let mut kept: Vec<Value> = Vec::new();
        let mut left_out: Vec<String> = Vec::new();
        for it in reply.items.unwrap_or_default() {
            match it.scope.as_ref().map(|s| rule.admits(s)) {
                Some(Ok(())) => kept.push(it.data),
                Some(Err(why)) => left_out.push(why),
                None => left_out.push("the sidecar did not say where it is".into()),
            }
        }
        if let Some(first) = left_out.first() {
            self.audit.log_edge(
                paths::RELAY_SIDECAR,
                "item_left_out",
                Actor::System,
                &[
                    ("sidecar", &self.name),
                    ("command", &spec.name),
                    ("target", &t.name),
                    ("count", &left_out.len().to_string()),
                    ("first", first),
                ],
            );
        }
        let (message, kept) = self
            .mask_reply(spec, Some(&t.name), reply.message, kept)
            .await?;
        let mut raw = Map::new();
        raw.insert("target".into(), Value::from(t.name.clone()));
        // what was left out is not counted to the agent: an excluded item is one it does not see
        raw.insert("items".into(), Value::Array(kept));
        Ok(ApiResponse {
            ok: true,
            message,
            raw: Some(Value::Object(raw)),
            ..ApiResponse::default()
        })
    }

    /// #595: the hook for `sgw verify` / `sgw check`: a built-in's `POST /verify`, with its
    /// credentials and host, answers whether the service takes them. What it says is for the
    /// operator. A sidecar of one's own has no such hook.
    pub async fn verify(&self, project: &str) -> Result<String, ApiError> {
        if self.builtin.is_none() {
            return Err(ApiError {
                status: StatusCode::NOT_IMPLEMENTED,
                message: format!("the {} sidecar is not a built-in", self.name),
            });
        }
        self.describe().await?;
        let body = CommandRequest {
            command: String::new(),
            permission: String::new(),
            project: project.to_string(),
            args: Map::new(),
            credentials: self.credentials()?,
            target: None,
            service: self.service.clone(),
            targets: self.targets.clone(),
        };
        let bytes = serde_json::to_vec(&body).map_err(|e| ApiError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: format!("encode a request for the {} sidecar: {e}", self.name),
        })?;
        let reply = self.post("/verify", &bytes, "verify").await?;
        self.verified(reply)
    }

    /// #717: a command refused because its target is closed: an exclusion it names did not
    /// resolve, or a narrowing names nothing resolved. The agent is not told which name: an
    /// excluded title is the operator's; the audit and `sgw check` have it.
    fn refuse_closed(&self, t: &ServiceTarget, spec: &CommandSpec, why: &str) -> ApiError {
        self.audit.deny_edge(
            paths::RELAY_SIDECAR,
            "target_closed",
            Actor::System,
            why,
            &[
                ("sidecar", &self.name),
                ("command", &spec.name),
                ("target", &t.name),
            ],
        );
        ApiError {
            status: StatusCode::FORBIDDEN,
            message: format!(
                "{} {} is refused: the target {} names a page tree that could not be found, so it is closed until a human fixes it (`sgw check` says which); nothing was done",
                self.name, spec.name, t.name
            ),
        }
    }

    /// #595: a command refused because what it would act on is outside its target. Nothing was
    /// done. The audit has why; the agent only that it is outside, since the why can name what
    /// is excluded.
    fn refuse_on_target(&self, t: &ServiceTarget, spec: &CommandSpec, why: &str) -> ApiError {
        self.audit.deny_edge(
            paths::RELAY_SIDECAR,
            "target_refused",
            Actor::System,
            why,
            &[
                ("sidecar", &self.name),
                ("command", &spec.name),
                ("target", &t.name),
            ],
        );
        ApiError {
            status: StatusCode::FORBIDDEN,
            message: not_in_target(&self.name, &spec.name, &t.name),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> CommandSpec {
        CommandSpec {
            name: "note add".into(),
            about: "Add a note".into(),
            permission: "notes:write".into(),
            args: vec![
                ArgSpec {
                    name: "text".into(),
                    help: String::new(),
                    kind: ArgKind::String,
                    required: true,
                    aliases: Vec::new(),
                },
                ArgSpec {
                    name: "pin".into(),
                    help: String::new(),
                    kind: ArgKind::Bool,
                    required: false,
                    aliases: Vec::new(),
                },
                ArgSpec {
                    name: "tag".into(),
                    help: String::new(),
                    kind: ArgKind::List,
                    required: false,
                    aliases: Vec::new(),
                },
            ],
            target: false,
            locate: false,
            file: false,
        }
    }

    fn describe(commands: Vec<CommandSpec>, guide: &str) -> Describe {
        Describe {
            name: "notes".into(),
            version: "1".into(),
            protocol: Some(1),
            features: Vec::new(),
            resources: vec!["notes".into()],
            config_schema: None,
            target_schema: None,
            about: String::new(),
            guide: guide.into(),
            commands,
        }
    }

    fn args(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn arguments_are_held_to_what_the_command_declares() {
        let s = spec();
        let ok = check_args(
            &s,
            &args(serde_json::json!({"text": "hi", "tag": ["a"], "pin": null})),
        )
        .unwrap();
        assert_eq!(ok, args(serde_json::json!({"text": "hi", "tag": ["a"]})));
        for (bad, says) in [
            (serde_json::json!({}), "needs --text"),
            (serde_json::json!({"text": "hi", "x": 1}), "takes no --x"),
            (serde_json::json!({"text": 3}), "--text must be a string"),
            (
                serde_json::json!({"text": "hi", "tag": [1]}),
                "a list of strings",
            ),
            (
                serde_json::json!({"text": "hi", "pin": "yes"}),
                "true or false",
            ),
        ] {
            let e = check_args(&s, &args(bad.clone())).unwrap_err();
            assert!(e.contains(says), "{bad}: {e}");
        }
    }

    /// #844: an alias is a word that clashes with nothing the command line already has: the
    /// CLI would not start with two options of one name.
    #[test]
    fn an_alias_is_a_word_no_other_option_has() {
        let declared = vec!["notes".to_string()];
        let with = |aliases: &[&[&str]]| {
            let mut s = spec();
            for (a, al) in s.args.iter_mut().zip(aliases) {
                a.aliases = al.iter().map(|x| x.to_string()).collect();
            }
            check_describe(&describe(vec![s], "x"), "notes", &declared)
        };
        assert!(with(&[&["body", "t"], &["sticky"]]).is_ok());
        for (aliases, says) in [
            (&[&["pin"][..]][..], "already an argument's name or alias"),
            (&[&["text"]], "already an argument's name or alias"),
            (
                &[&["body"], &["body"]],
                "already an argument's name or alias",
            ),
            (&[&["Body"]], "must be lower-case"),
            (&[&["help"]], "not help, target, json, out, force"),
            (&[&["json"]], "not help, target, json, out, force"),
            (&[&["target"]], "not help, target, json, out, force"),
            // sgw-agent's global options, and the file options
            (&[&["repo"]], "repo"),
            (&[&["verbose"]], "verbose"),
            (&[&["show-unavailable"]], "show-unavailable"),
            (&[&["out"]], "out"),
            (&[&["force"]], "force"),
        ] {
            let e = with(aliases).unwrap_err();
            assert!(e.contains(says), "{aliases:?}: {e}");
        }
        // a global option is no argument's name either
        for name in ["repo", "verbose", "show-unavailable"] {
            let mut s = spec();
            s.args[0].name = name.into();
            let e = check_describe(&describe(vec![s], "x"), "notes", &declared).unwrap_err();
            assert!(e.contains(name), "{name}: {e}");
        }
        let reserved = reserved_options();
        for r in [
            "help",
            "target",
            "json",
            "out",
            "force",
            "repo",
            "verbose",
            "show-unavailable",
        ] {
            assert!(reserved.iter().any(|x| x == r), "{r}: {reserved:?}");
        }
        // what the wire and an older CLI read: no `aliases` when there are none
        let v = serde_json::to_value(spec().args[0].clone()).unwrap();
        assert!(v.get("aliases").is_none(), "{v}");
        let a: ArgSpec =
            serde_json::from_value(serde_json::json!({"name": "cursor", "aliases": ["next"]}))
                .unwrap();
        assert_eq!(a.aliases, ["next"]);
    }

    #[test]
    fn a_describe_is_held_to_the_configuration_and_to_its_own_resources() {
        let declared = vec!["notes".to_string()];
        assert!(check_describe(
            &describe(vec![spec()], "Notes: [notes:write]"),
            "notes",
            &declared
        )
        .is_ok());
        let cases: Vec<(Describe, &str)> = vec![
            (describe(vec![spec()], ""), "no guide"),
            (
                describe(vec![spec()], "merge with [pr:merge]"),
                "[pr:merge]",
            ),
            (
                describe(
                    vec![CommandSpec {
                        permission: "pr:merge".into(),
                        ..spec()
                    }],
                    "x",
                ),
                "must be one of its resources",
            ),
            (
                describe(
                    vec![
                        CommandSpec {
                            name: "note".into(),
                            ..spec()
                        },
                        spec(),
                    ],
                    "x",
                ),
                "overlap",
            ),
            (
                describe(
                    vec![CommandSpec {
                        name: "Note Add".into(),
                        ..spec()
                    }],
                    "x",
                ),
                "lower-case",
            ),
        ];
        for (d, says) in cases {
            let e = check_describe(&d, "notes", &declared).unwrap_err();
            assert!(e.contains(says), "{e}");
        }
        // #480: what the sidecar says is shown in the agent's terminal among the gateway's lines
        let line_cases: Vec<(Describe, &str)> = vec![
            (
                Describe {
                    about: "Notes\nhelp  Print this message".into(),
                    ..describe(vec![], "x")
                },
                "its about must be one line",
            ),
            (
                Describe {
                    about: "Notes \u{1b}[2J".into(),
                    ..describe(vec![], "x")
                },
                "its about must be one line",
            ),
            (
                Describe {
                    about: "Notes [not available: ask a human]".into(),
                    ..describe(vec![], "x")
                },
                "may not contain [",
            ),
            (
                Describe {
                    about: "x".repeat(MAX_LINE + 1),
                    ..describe(vec![], "x")
                },
                "longer than",
            ),
            (
                Describe {
                    about: "Notes \u{202e}".into(),
                    ..describe(vec![], "x")
                },
                "control characters",
            ),
            (
                describe(
                    vec![CommandSpec {
                        about: "Add\r\n  pr  Pull request operations".into(),
                        ..spec()
                    }],
                    "x",
                ),
                "\"note add\": its about",
            ),
            (
                describe(
                    vec![CommandSpec {
                        args: vec![ArgSpec {
                            help: "The note\u{1b}]8;;http://x\u{7}".into(),
                            ..spec().args[0].clone()
                        }],
                        ..spec()
                    }],
                    "x",
                ),
                "the help of argument \"text\"",
            ),
            (
                describe(vec![], "## notes\n\u{1b}[31mred"),
                "control character",
            ),
        ];
        for (d, says) in line_cases {
            let e = check_describe(&d, "notes", &declared).unwrap_err();
            assert!(e.contains(says), "{says}: {e}");
        }
        let fine = Describe {
            about: "Short notes kept for this project".into(),
            ..describe(vec![spec()], "## notes\n\n\t- add [notes:write]\n")
        };
        assert!(check_describe(&fine, "notes", &declared).is_ok());

        let mut wider = describe(vec![], "x");
        wider.resources.push("s3".into());
        assert!(check_describe(&wider, "notes", &declared)
            .unwrap_err()
            .contains("does not list"));
        assert!(check_describe(&describe(vec![], "x"), "other", &declared)
            .unwrap_err()
            .contains("names itself"));
    }

    /// #595: what a describe with targets is held to.
    #[test]
    fn a_command_with_a_target_is_held_to_the_feature_a_built_in_and_its_names() {
        let declared = vec!["notes".to_string()];
        let on_target = |permission: &str| CommandSpec {
            name: "note show".into(),
            permission: permission.into(),
            target: true,
            locate: true,
            file: false,
            args: vec![],
            ..spec()
        };
        let with = |commands: Vec<CommandSpec>| Describe {
            features: vec![FEATURE.into()],
            ..describe(commands, "x")
        };
        let ok = with(vec![spec(), on_target("read")]);
        assert!(check_describe_for(&ok, "notes", &declared, Some("echo")).is_ok());
        // #685: a file of a target's, its own --out left to the CLI
        let file = CommandSpec {
            file: true,
            ..on_target("attachment")
        };
        assert!(check_describe_for(&with(vec![file]), "notes", &declared, Some("echo")).is_ok());
        assert!(check_describe_for(
            &with(vec![on_target("notes:read")]),
            "notes",
            &declared,
            Some("echo")
        )
        .is_ok());
        let cases: Vec<(Describe, Option<&str>, &str)> = vec![
            (ok.clone(), None, "only a built-in"),
            (
                describe(vec![on_target("read")], "x"),
                Some("echo"),
                "feature targets",
            ),
            (
                with(vec![on_target("pr:read")]),
                Some("echo"),
                "a word (read)",
            ),
            (with(vec![on_target("Read")]), Some("echo"), "a word (read)"),
            (
                with(vec![CommandSpec {
                    args: vec![ArgSpec {
                        name: "target".into(),
                        ..spec().args[0].clone()
                    }],
                    ..on_target("read")
                }]),
                Some("echo"),
                "--target",
            ),
            (
                with(vec![
                    on_target("read"),
                    CommandSpec {
                        name: "targets show".into(),
                        ..spec()
                    },
                ]),
                Some("echo"),
                "the CLI's own word",
            ),
            (
                with(vec![CommandSpec {
                    locate: true,
                    file: false,
                    ..spec()
                }]),
                Some("echo"),
                "locates its items and declares no target",
            ),
            // #685: a file is a target's, and --out / --force are the CLI's
            (
                with(vec![CommandSpec {
                    file: true,
                    ..spec()
                }]),
                Some("echo"),
                "returns a file and declares no target",
            ),
            (
                with(vec![CommandSpec {
                    file: true,
                    args: vec![ArgSpec {
                        name: "out".into(),
                        ..spec().args[0].clone()
                    }],
                    ..on_target("read")
                }]),
                Some("echo"),
                "declares --out or --force",
            ),
            (
                with(vec![CommandSpec {
                    file: true,
                    args: vec![ArgSpec {
                        name: "force".into(),
                        kind: ArgKind::Bool,
                        required: false,
                        ..spec().args[0].clone()
                    }],
                    ..on_target("read")
                }]),
                Some("echo"),
                "declares --out or --force",
            ),
            // a command without a target keeps the resource:action rule
            (
                with(vec![CommandSpec {
                    permission: "read".into(),
                    ..spec()
                }]),
                Some("echo"),
                "resource:action",
            ),
        ];
        for (d, b, says) in cases {
            let e = check_describe_for(&d, "notes", &declared, b).unwrap_err();
            assert!(e.contains(says), "{says}: {e}");
        }
    }

    /// #715: an error a built-in answers with reaches the agent masked, counted, as a reply
    /// does; with redact off it is as the sidecar said it.
    #[tokio::test]
    async fn a_built_in_s_error_is_masked() {
        let mut s = CommandSidecar::new(
            "echo",
            Path::new("/x"),
            vec!["echo".into()],
            BTreeMap::new(),
            Vars::new(),
            Arc::new(Audit::disabled()),
        );
        let e = || ApiError::bad_request("the service said: password: Hunter22x");
        let spec = spec();
        assert_eq!(s.masked_error(&spec, e()).await.message, e().message);
        s.redact = crate::redact::Redactor::build(
            Some(&crate::redact::Settings {
                mode: Some(crate::redact::Mode::Secrets),
                ..Default::default()
            }),
            None,
        )
        .map(|r| r.map(Arc::new));
        let m = s.masked_error(&spec, e()).await.message;
        assert_eq!(
            m,
            format!(
                "{}\nthe service said: password: {}",
                crate::redact::notice(1),
                crate::redact::PLACEHOLDER
            )
        );
    }

    /// #595: a built-in whose describe does not have a name its targets use is not connected:
    /// a misspelt or newer deny would otherwise deny nothing.

    #[test]
    fn a_built_in_is_held_to_the_names_its_targets_use() {
        let echo = super::super::builtin::kind("echo").unwrap();
        let d = super::super::builtin::describe(echo, "echo");
        let s = |names: &[&str]| {
            CommandSidecar::new(
                "echo",
                Path::new("/x"),
                vec!["echo".into()],
                BTreeMap::new(),
                Vars::new(),
                Arc::new(Audit::disabled()),
            )
            .builtin(
                echo,
                ServiceSettings::default(),
                names.iter().map(|n| n.to_string()).collect(),
            )
        };
        assert!(s(&["read", "write"]).check_target_names(&d).is_ok());
        let e = s(&["read", "wirte"]).check_target_names(&d).unwrap_err();
        assert!(e.contains("\"wirte\"") && e.contains("read, write"), "{e}");
    }
}
