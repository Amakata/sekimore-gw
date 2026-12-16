//! #330: the command sidecars' commands, built at run time from the relays agent setup saved.
//!
//! `sgw-agent setup` asks the gateway's `/relays` and saves the answer beside the env file. Every
//! run reads that file and grafts each command sidecar onto the clap tree as `sgw-agent <name>
//! <word>… --<arg> …`, so `--help` lists them without the gateway being asked — or up. A command
//! the project may not run, and a sidecar that is not connected, are left out unless
//! `--show-unavailable` asks for them; the gateway refuses them anyway.

use std::io::Write;
use std::path::{Component, Path, PathBuf};

use base64::Engine;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Map, Value};

use super::client::AgentClient;
use super::print::print_response;
use crate::api::types::ApiRequest;
use crate::config::{AGENT_COMMANDS, AGENT_COMMANDS_SINCE_SIDECARS};
use crate::forge::command::{
    is_unsafe_char, plain, ArgKind, GrantedCommand, RelayInfo, RelayList, FILE_ARGS,
};
use crate::forge::target::{TARGETS_WORD, TARGET_ARG};

pub const DEFAULT_RELAYS_FILE: &str = "/etc/sekimore-agent/relays.json";
pub const SHOW_UNAVAILABLE: &str = "show-unavailable";

/// Where setup saved the relays: `SEKIMORE_RELAYS_FILE`, else beside the env file.
pub fn relays_file() -> PathBuf {
    std::env::var("SEKIMORE_RELAYS_FILE")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_RELAYS_FILE))
}

/// The saved relays. None saved yet (setup never reached the gateway) is an empty list: the CLI
/// then has only its own commands, which is the truth of a container never connected.
pub fn load() -> RelayList {
    std::fs::read(relays_file())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// The command sidecars the CLI can show: connected, and not shadowing a command of its own.
fn sidecars(list: &RelayList, show_unavailable: bool) -> impl Iterator<Item = &RelayInfo> {
    list.relays.iter().filter(move |r| {
        r.kind == "command"
            && !AGENT_COMMANDS.contains(&r.name.as_str())
            && (r.available || show_unavailable)
    })
}

/// #652: the CLI's own first words a sidecar shown here has taken. Each stays reachable as
/// `github <word>`.
pub fn shadowed(list: &RelayList, show_unavailable: bool) -> Vec<&str> {
    sidecars(list, show_unavailable)
        .map(|r| r.name.as_str())
        .filter(|n| AGENT_COMMANDS_SINCE_SIDECARS.contains(n))
        .collect()
}

/// The one line that says a sidecar has a word the CLI also has, and where the CLI's went.
pub fn shadow_warning(word: &str) -> String {
    format!(
        "{}: `{word}` is the {word} sidecar's; the built-in {word} commands are `sekimore github {word} …`",
        super::NAME
    )
}

/// `cli` with each command sidecar added as a subcommand.
pub fn graft(mut cli: Command, list: &RelayList, show_unavailable: bool) -> Command {
    for r in sidecars(list, show_unavailable) {
        // #652: a sidecar named before the CLI took its name keeps it. The CLI's own command
        // steps aside under a name nobody types, and stays reachable as `github <name>`
        if cli.find_subcommand(&r.name).is_some() {
            let hidden = format!("--shadowed-{}", r.name);
            cli = cli.mut_subcommand(&r.name, |c| c.name(hidden).hide(true));
        }
        let shown: Vec<&GrantedCommand> = r
            .commands
            .iter()
            .filter(|c| c.granted || show_unavailable)
            .collect();
        let mut top = Command::new(r.name.clone())
            .about(about_sidecar(r, &shown))
            .subcommand_required(true)
            .arg_required_else_help(true);
        for c in shown {
            let words: Vec<&str> = c.spec.name.split_whitespace().collect();
            top = add(top, &words, c);
        }
        // #595: a sidecar with targets lists them, from the saved relays
        if r.commands.iter().any(|c| c.spec.target) {
            top = top.subcommand(Command::new(TARGETS_WORD).about(
                "List the targets this project grants (their logical names) and the commands each allows",
            ));
        }
        cli = cli.subcommand(describe_groups(top));
    }
    cli
}

/// The sidecar's line in `sgw-agent --help`. #480: its own `about` when it gives one, marked as
/// the sidecar's so it does not read as one of the CLI's own commands; else what it offers.
fn about_sidecar(r: &RelayInfo, shown: &[&GrantedCommand]) -> String {
    let first = if !r.about.is_empty() {
        format!("{} (sidecar)", plain(&r.about))
    } else if shown.is_empty() {
        format!("The {} sidecar", r.name)
    } else {
        let names: Vec<&str> = shown.iter().map(|c| c.spec.name.as_str()).collect();
        format!("The {} sidecar: {}", r.name, names.join(", "))
    };
    match (&r.reason, r.available) {
        (Some(why), false) => format!("{first} [not available: {}]", plain(why)),
        _ => first,
    }
}

/// #480: a group (`note` of `note add`) has no text of its own in the protocol; it is described
/// by the words under it (`add, list`).
fn describe_groups(cmd: Command) -> Command {
    let groups: Vec<String> = cmd
        .get_subcommands()
        .filter(|c| c.has_subcommands())
        .map(|c| c.get_name().to_string())
        .collect();
    groups.into_iter().fold(cmd, |cmd, g| {
        cmd.mut_subcommand(g, |group| {
            let words: Vec<&str> = group.get_subcommands().map(|c| c.get_name()).collect();
            let about = words.join(", ");
            describe_groups(group.about(about))
        })
    })
}

/// `words` under `parent`, the last one the command itself.
fn add(parent: Command, words: &[&str], c: &GrantedCommand) -> Command {
    let Some((first, rest)) = words.split_first() else {
        return parent;
    };
    if rest.is_empty() {
        let about = if c.granted {
            plain(&c.spec.about)
        } else {
            format!(
                "{} [not allowed: needs {}]",
                plain(&c.spec.about),
                c.spec.permission
            )
        };
        let mut leaf = Command::new(first.to_string()).about(about);
        // #595: the target, by logical name; the gateway decides on it
        if c.spec.target {
            let help = if c.targets.is_empty() {
                "The target, by its logical name; none of this project's allows this".to_string()
            } else {
                format!(
                    "The target, by its logical name: {}",
                    c.targets
                        .iter()
                        .map(|s| plain(s))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            leaf = leaf.arg(
                Arg::new(TARGET_ARG)
                    .long(TARGET_ARG)
                    .help(help)
                    .required(true)
                    .value_parser(clap::value_parser!(String)),
            );
            // #670: the CLI's own, never sent: the reply as JSON where it would print lines.
            // Not where the sidecar declares a --json of its own
            if !c.spec.args.iter().any(|a| a.name == JSON_ARG) {
                leaf = leaf.arg(
                    Arg::new(JSON_ARG)
                        .long(JSON_ARG)
                        .help("Print the reply as one JSON document: the items as the gateway sent them, with its message (the next-page cursor, the zone dates were read in) as `message`")
                        .action(ArgAction::SetTrue),
                );
            }
        }
        // #685: the CLI's own, never sent: where a file the command returns is written
        if c.spec.file && c.spec.target {
            leaf = leaf
                .arg(
                    Arg::new(OUT_ARG)
                        .long(OUT_ARG)
                        .help("Where under ~/sekimore-files to write it (default: its own name); not over an existing file without --force")
                        .value_parser(clap::value_parser!(PathBuf)),
                )
                .arg(
                    Arg::new(FORCE_ARG)
                        .long(FORCE_ARG)
                        .help("Replace the file --out names if it exists")
                        .requires(OUT_ARG)
                        .action(ArgAction::SetTrue),
                );
        }
        for a in &c.spec.args {
            // #844: an alias names the same argument, sent by its name
            let mut arg = Arg::new(a.name.clone())
                .long(a.name.clone())
                .visible_aliases(a.aliases.clone())
                .help(plain(&a.help));
            arg = match a.kind {
                ArgKind::String => arg.value_parser(clap::value_parser!(String)),
                ArgKind::Int => arg.value_parser(clap::value_parser!(i64)),
                ArgKind::Bool => arg.action(ArgAction::SetTrue),
                ArgKind::List => arg
                    .action(ArgAction::Append)
                    .value_parser(clap::value_parser!(String)),
            };
            leaf = leaf.arg(arg.required(a.required));
        }
        return parent.subcommand(leaf);
    }
    if parent.find_subcommand(first).is_some() {
        parent.mut_subcommand(*first, |g| add(g, rest, c))
    } else {
        let group = Command::new(first.to_string())
            .subcommand_required(true)
            .arg_required_else_help(true);
        parent.subcommand(add(group, rest, c))
    }
}

/// A command sidecar's command, as parsed: which sidecar, its words, its arguments.
#[derive(Debug, PartialEq)]
pub struct Call {
    pub sidecar: String,
    pub words: Vec<String>,
    pub args: Map<String, Value>,
    /// #595: the target the command acts on, by logical name; empty for a command without one
    pub target: String,
    /// #595: an answer the CLI has without the gateway (`<sidecar> targets`)
    pub local: Option<String>,
    /// #670: `--json`: the reply as JSON, never as lines
    pub json: bool,
    /// #685: the command returns a file; where to write it, and whether over one that exists
    pub file: Option<FileOut>,
    /// #709: a command that reads ([`reads`]): an empty reply prints as
    /// `(no results)`. A write whose item the gateway held back answers with no item too, and
    /// that is not an empty listing
    pub listing: bool,
}

/// #709: the permission a target grants reading by, in every built-in kind
const READ: &str = "read";

/// #903: the built-in kinds' other permissions that only read (Redmine's spent time)
const READS: &[&str] = &[READ, "time_read"];

/// #709: whether a command with this permission reads, so that an empty reply prints as
/// `(no results)`: one of [`READS`], named one by one (a plugin's `*_read` may write).
pub fn reads(permission: &str) -> bool {
    READS.contains(&permission)
}

/// #670: the CLI's flag for a reply as JSON
const JSON_ARG: &str = "json";
/// #685: the CLI's flags for where a file goes ([`FILE_ARGS`])
const OUT_ARG: &str = FILE_ARGS[0];
const FORCE_ARG: &str = FILE_ARGS[1];

/// #685: how long the CLI waits for a command that returns a file: longer than the gateway can
/// take, `/locate` and `/command` each up to [`crate::forge::sidecar::CALL_TIMEOUT`], so the
/// gateway's answer, even a timeout, is what the agent gets.
pub const FILE_CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(250);
const _: () =
    assert!(FILE_CALL_TIMEOUT.as_secs() >= 2 * crate::forge::sidecar::CALL_TIMEOUT.as_secs() + 10);

/// #685: what to do with the file a command returns.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FileOut {
    /// `--out`: a path under the files directory
    pub out: Option<PathBuf>,
    /// `--force`
    pub force: bool,
    /// The files directory; `None`: [`files_dir`]. Set by tests only
    pub base: Option<PathBuf>,
}

/// #595: `sgw-agent <sidecar> targets`: each target with the commands it allows, from the saved
/// relays. The gateway decides each call again.
fn targets_text(r: &RelayInfo) -> String {
    let mut by_target: Vec<(String, Vec<String>)> = Vec::new();
    for c in r.commands.iter().filter(|c| c.spec.target) {
        for t in &c.targets {
            match by_target.iter_mut().find(|(n, _)| n == t) {
                Some((_, cmds)) => cmds.push(c.spec.name.clone()),
                None => by_target.push((t.clone(), vec![c.spec.name.clone()])),
            }
        }
    }
    if by_target.is_empty() {
        return format!(
            "no target of this project allows a command of the {} sidecar (relay.project.permissions.{})\n",
            r.name, r.name
        );
    }
    by_target
        .iter()
        .map(|(t, cmds)| format!("{}  {}\n", plain(t), cmds.join(", ")))
        .collect()
}

/// The call `matches` names, when its first word is a command sidecar.
pub fn matched(matches: &ArgMatches, list: &RelayList) -> Option<Call> {
    let (name, mut m) = matches.subcommand()?;
    let r = list
        .relays
        .iter()
        .find(|r| r.kind == "command" && r.name == name)?;
    let mut words = Vec::new();
    while let Some((w, sub)) = m.subcommand() {
        words.push(w.to_string());
        m = sub;
    }
    let joined = words.join(" ");
    if joined == TARGETS_WORD && r.commands.iter().any(|c| c.spec.target) {
        return Some(Call {
            sidecar: name.to_string(),
            words,
            args: Map::new(),
            target: String::new(),
            local: Some(targets_text(r)),
            json: false,
            file: None,
            listing: false,
        });
    }
    let c = r.commands.iter().find(|c| c.spec.name == joined)?;
    let target = if c.spec.target {
        m.get_one::<String>(TARGET_ARG).cloned().unwrap_or_default()
    } else {
        String::new()
    };
    let mut args = Map::new();
    for a in &c.spec.args {
        let v = match a.kind {
            ArgKind::String => m.get_one::<String>(&a.name).map(|s| Value::from(s.clone())),
            ArgKind::Int => m.get_one::<i64>(&a.name).map(|n| Value::from(*n)),
            ArgKind::Bool => m.get_flag(&a.name).then_some(Value::Bool(true)),
            ArgKind::List => m
                .get_many::<String>(&a.name)
                .map(|vs| Value::from(vs.cloned().collect::<Vec<_>>())),
        };
        if let Some(v) = v {
            args.insert(a.name.clone(), v);
        }
    }
    // the CLI's own --json, where it added one (a declared --json is the sidecar's, in `args`)
    let json =
        c.spec.target && !c.spec.args.iter().any(|a| a.name == JSON_ARG) && m.get_flag(JSON_ARG);
    let file = (c.spec.file && c.spec.target).then(|| FileOut {
        out: m.get_one::<PathBuf>(OUT_ARG).cloned(),
        force: m.get_flag(FORCE_ARG),
        base: None,
    });
    Some(Call {
        sidecar: name.to_string(),
        words,
        args,
        target,
        local: None,
        json,
        file,
        listing: reads(&c.spec.permission),
    })
}

/// Post the call to the gateway, which checks it and hands it to the sidecar.
pub async fn run(call: Call) -> anyhow::Result<i32> {
    if let Some(text) = call.local {
        print!("{text}");
        return Ok(0);
    }
    // #685: a place the file cannot go is refused before anything is fetched
    if let Some(out) = call.file.as_ref().and_then(|f| f.out.as_deref()) {
        check_out(
            &files_dir(),
            out,
            call.file.as_ref().is_some_and(|f| f.force),
        )?;
    }
    let mut client = AgentClient::from_env()?;
    // #685: a file can take the gateway's whole wait for the sidecar, and then some
    if call.file.is_some() {
        client = client.with_timeout(FILE_CALL_TIMEOUT);
    }
    let path = format!("/x/{}/{}", call.sidecar, call.words.join("/"));
    let resp = client
        .call(
            &path,
            &ApiRequest {
                args: call.args,
                target: call.target,
                ..Default::default()
            },
        )
        .await?;
    if !resp.ok {
        anyhow::bail!("{}", resp.error.unwrap_or_else(|| "failed".into()));
    }
    if let Some(f) = &call.file {
        println!("{}", deliver_file(&resp, f, call.json)?);
        return Ok(0);
    }
    match render_reply(&resp, call.json, call.listing) {
        Some(text) => println!("{text}"),
        None => print_response(&resp),
    }
    Ok(0)
}

/// #670: a reply whose every item carries a `line` (`page tree`): those lines, one under the
/// other, as the drawn tree. #709: no items at all, [`NOTHING`]: an empty listing reads as a
/// listing, whatever kind of item it would have held. `None`: not such a reply.
fn lines_of(items: &[Value], listing: bool) -> Option<String> {
    // #709: an empty listing: one line saying so, as a listing with results prints lines
    if items.is_empty() {
        return listing.then(|| NOTHING.to_string());
    }
    let lines: Option<Vec<&str>> = items.iter().map(|i| i["line"].as_str()).collect();
    // a line is one line: a newline inside one (a title, say) would draw a page that is not there
    Some(
        lines?
            .iter()
            .map(|l| plain(l))
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

/// #709: what an empty reply prints, without `--json`
pub const NOTHING: &str = "(no results)";

/// #671: a reply held to a target carries its items in `raw` and, when there is more, a message
/// with the cursor. Both are printed: the items first, then the message. `print_response` shows
/// the message alone, which left a listing with a next page empty. `None`: not such a reply —
/// the gateway's `{target, items}` shape only, so what a sidecar of one's own returns as `data`
/// (which may hold an `items` of its own) prints as it did. #670: items that each carry a `line`
/// print as those lines, unless `json`. #693: with `json` the reply is one JSON document, the
/// message in it (`json_reply`).
///
/// #678: otherwise, unless `json`, an item's `text` (an issue or a page as text) is printed as
/// text, not as a JSON string with `\n` in it; control characters other than line breaks and
/// tabs are left out, since it is the service's untrusted text. #745: a built-in's show of one
/// item is one short line naming it and then its text, without the JSON ([`shown_text`]); any
/// other reply, the JSON, then the texts. What the agent sees is this.
pub fn render_target_reply(resp: &crate::api::types::ApiResponse, json: bool) -> Option<String> {
    render_reply(resp, json, true)
}

/// [`render_target_reply`], for a listing or not (#709): an empty reply to a command that is not
/// a listing prints as the JSON it is, `"items": []` with the message.
pub fn render_reply(
    resp: &crate::api::types::ApiResponse,
    json: bool,
    listing: bool,
) -> Option<String> {
    let raw = resp.raw.as_ref()?;
    raw.get("target")?.as_str()?;
    let items = raw.get("items")?.as_array()?;
    // #693: `--json` is one JSON document and nothing after it: the gateway's message (the
    // cursor, the zone the dates were read in) goes in it as `message`
    if json {
        return Some(json_reply(raw, resp.message.as_deref()));
    }
    let mut text = match lines_of(items, listing) {
        Some(lines) => lines,
        // #745: items that each have a text: a short line naming each, then its text, and no
        // JSON (`--json` has the rest)
        None => match shown_text(items) {
            Some(shown) => shown,
            None => {
                let mut raw = raw.clone();
                let mut texts: Vec<String> = Vec::new();
                for it in raw["items"].as_array_mut().into_iter().flatten() {
                    let Some(o) = it.as_object_mut() else {
                        continue;
                    };
                    if let Some(Value::String(t)) = o.remove("text") {
                        texts.push(body_text(&t, o.contains_key("offset")));
                    }
                }
                let mut text = serde_json::to_string_pretty(&raw).unwrap_or_default();
                for t in texts {
                    text.push_str("\n\n");
                    text.push_str(&t);
                }
                text
            }
        },
    };
    if let Some(m) = &resp.message {
        text.push('\n');
        text.push_str(m);
    }
    Some(text)
}

/// #678: the service's text as printed: no control character, bidirectional override or
/// invisible mark (#685, as a line is held to), but line breaks and tabs. #699: a text the
/// gateway may cut (`sliced`: it has an `offset`) is printed as it is, so the parts printed join
/// up to the whole; a part's end may be in the middle of a line. Any other text, without its
/// trailing blank lines.
fn body_text(t: &str, sliced: bool) -> String {
    let t: String = t
        .chars()
        .filter(|c| (!is_unsafe_char(*c) || *c == '\n' || *c == '\t') && !invisible(*c))
        .collect();
    if sliced {
        t
    } else {
        t.trim_end().to_string()
    }
}

/// #745: what reads as nothing, or as a line break, and is not one: zero-width characters, the
/// byte order mark and the Unicode line and paragraph separators (as Jira's Markdown drops them)
fn invisible(c: char) -> bool {
    matches!(
        c,
        '\u{200b}'..='\u{200d}' | '\u{2028}' | '\u{2029}' | '\u{feff}'
    )
}

/// #745: a built-in's show of one item — a text the gateway cuts (it says `complete`) or one in
/// a `format` (`issue show`) — as [`with_body`] prints it. `None`: any other reply, whose JSON is
/// printed and then its texts, as a sidecar of one's own may answer with items of its own shape.
fn shown_text(items: &[Value]) -> Option<String> {
    let [item] = items else { return None };
    let o = item.as_object()?;
    if !(o.contains_key("complete") || o.contains_key("format")) {
        return None;
    }
    with_body(item)
}

/// #699: whether an item's text is a part of a text: `part` (#727), or an `offset` from a
/// gateway that does not say `complete`.
fn is_part(o: &serde_json::Map<String, Value>) -> bool {
    o.get("part").and_then(Value::as_bool) == Some(true)
        || (o.contains_key("offset") && !o.contains_key("complete"))
}

/// #745: an item with a text (`text`; a page's storage form, `storage`), as printed without
/// `--json`: one line naming it — its key or id, its name or title, its size, and which part
/// this is — then the text. `None`: it has no text.
fn with_body(item: &Value) -> Option<String> {
    let o = item.as_object()?;
    let body = ["text", "storage"]
        .iter()
        .find_map(|k| o.get(*k).and_then(Value::as_str))?;
    let word = |k: &str| match o.get(k) {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    };
    let num = |k: &str| o.get(k).and_then(Value::as_u64);
    let mut head: Vec<String> = Vec::new();
    head.extend(word("key").or_else(|| word("id")));
    head.extend(
        word("name")
            .or_else(|| word("title"))
            .or_else(|| word("summary")),
    );
    let mut about: Vec<String> = Vec::new();
    if o.contains_key("media_type") || o.contains_key("drawio") {
        // an attachment: its size is the file's, in bytes
        about.extend(num("size").map(|n| format!("{n} bytes")));
        about.extend(word("media_type"));
        if word("drawio").as_deref() == Some("expanded") {
            about.push("draw.io diagrams expanded".into());
        }
    } else {
        // the version a part is compared by, and `page update --version` takes
        about.extend(word("version").map(|v| format!("v{v}")));
        if let Some(size) = num("size") {
            // a text the gateway may cut into parts: its size in characters, which part this is,
            // and whether it reaches the end, in the words of the JSON's fields
            let offset = num("offset").unwrap_or(0);
            if is_part(o) {
                let end = offset + body.chars().count() as u64;
                about.push(format!("part: characters {offset} to {end} of {size}"));
            } else {
                about.push(format!("{size} characters"));
            }
        }
        if o.get("complete").and_then(Value::as_bool) == Some(true) {
            about.push("complete".into());
        }
    }
    if !about.is_empty() {
        head.push(format!("({})", about.join(", ")));
    }
    // one line: a name that breaks a line, or turns the text around, does not
    let head: String = plain(&head.join("  "))
        .chars()
        .filter(|c| !invisible(*c))
        .collect();
    let body = body_text(body, o.contains_key("offset"));
    Some(if head.trim().is_empty() {
        body
    } else {
        format!("{head}\n{body}")
    })
}

/// #693: the reply as the one JSON document `--json` prints: the gateway's `{target, items}` as
/// it is, with the gateway's message (if any) added as `message`. A target command's reply
/// always has that shape (`forge/command.rs`), and only target commands take `--json`.
fn json_reply(raw: &Value, message: Option<&str>) -> String {
    let mut doc = raw.clone();
    if let (Some(o), Some(m)) = (doc.as_object_mut(), message) {
        o.insert("message".into(), Value::from(m));
    }
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}

/// #685: where files are written, set in the image: `SEKIMORE_FILES_DIR`, else
/// `~/sekimore-files`. Never the workspace, and never what the agent's arguments say.
pub const FILES_DIR_ENV: &str = "SEKIMORE_FILES_DIR";

/// #685: the directory files are written under.
pub fn files_dir() -> PathBuf {
    std::env::var_os(FILES_DIR_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/tmp"))
                .join("sekimore-files")
        })
}

/// #685: a service's file name as a file name here: its last part only (after any `/` or `\`),
/// letters, digits, `.`, `-`, `_` and spaces, the rest `_`; no leading `.` or `-` (`.bashrc` is
/// `bashrc`); at most 200 characters; `attachment` when nothing is left.
pub fn safe_name(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let cleaned: String = last
        .chars()
        .filter(|c| !is_unsafe_char(*c))
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed: String = cleaned
        .trim_start_matches(['.', '-', ' '])
        .trim_end_matches(['.', ' '])
        .chars()
        .take(200)
        .collect();
    if trimmed.is_empty() {
        "attachment".into()
    } else {
        trimmed
    }
}

/// #685: `--out` as written: a path relative to the files directory, of plain names only (no
/// `..`, `.`, root or drive), with a file name at its end.
fn check_rel(rel: &Path) -> anyhow::Result<()> {
    let shown = rel.display();
    if rel.as_os_str().is_empty() {
        anyhow::bail!("--out is empty");
    }
    if rel.is_absolute() || rel.has_root() {
        anyhow::bail!(
            "--out {shown}: a path inside {}, not an absolute one",
            files_dir().display()
        );
    }
    if !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        anyhow::bail!("--out {shown}: plain names only, no `..` or `.`");
    }
    if rel.to_string_lossy().ends_with('/') {
        anyhow::bail!("--out {shown}: a file name, not a directory");
    }
    Ok(())
}

/// #685: where `rel` is under `base`, its directories made (0700) when `create`: each step
/// must be a directory, not a link, and the place it comes to must still be under `base`.
fn place_under(base: &Path, rel: &Path, create: bool) -> anyhow::Result<PathBuf> {
    check_rel(rel)?;
    let shown = rel.display();
    if create {
        make_dir(base)?;
    }
    let mut dir = base.to_path_buf();
    if let Some(parent) = rel.parent() {
        for c in parent.components() {
            dir.push(c);
            match std::fs::symlink_metadata(&dir) {
                Ok(m) if m.file_type().is_symlink() => {
                    anyhow::bail!("--out {shown}: {} is a link", dir.display())
                }
                Ok(m) if m.is_dir() => {}
                Ok(_) => anyhow::bail!("--out {shown}: {} is not a directory", dir.display()),
                Err(_) if create => make_dir(&dir)?,
                // nothing there yet: made when the file is written
                Err(_) => return Ok(dir.join(rel.file_name().unwrap_or_default())),
            }
        }
    }
    if create {
        let real = std::fs::canonicalize(&dir)?;
        let root = std::fs::canonicalize(base)?;
        if !real.starts_with(&root) {
            anyhow::bail!("--out {shown}: it is not under {}", base.display());
        }
    }
    Ok(dir.join(rel.file_name().unwrap_or_default()))
}

/// A directory at `d`, made 0700 when nothing is there. Anything else there — a file, a link
/// (to the workspace, say) — is refused.
fn make_dir(d: &Path) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(d) {
        Ok(m) if m.is_dir() => return Ok(()),
        Ok(_) => anyhow::bail!("{} is not a directory (a link is not taken)", d.display()),
        Err(_) => {}
    }
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(d)
        .map_err(|e| anyhow::anyhow!("cannot make {}: {e}", d.display()))
}

/// #685: whether `--out` names a place under the files directory a file may go — and, without
/// `--force`, where nothing is yet. Checked before the call, and again when writing.
pub fn check_out(base: &Path, rel: &Path, force: bool) -> anyhow::Result<()> {
    let path = place_under(base, rel, false)?;
    if let Ok(m) = std::fs::symlink_metadata(&path) {
        if m.is_dir() {
            anyhow::bail!("{} is a directory; name a file", path.display());
        }
        if !force {
            anyhow::bail!(
                "{} exists; nothing was written (--force replaces it)",
                path.display()
            );
        }
    }
    Ok(())
}

/// #685: `bytes` at `rel` under `base`: a new file, or with `force` one that replaces what is
/// there (written beside it, then renamed over it: a link there is replaced, not followed).
/// The path written.
pub fn write_out(base: &Path, rel: &Path, bytes: &[u8], force: bool) -> anyhow::Result<PathBuf> {
    check_out(base, rel, force)?;
    let path = place_under(base, rel, true)?;
    let shown = path.display().to_string();
    let new = |p: &Path| {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        o.open(p)
    };
    if !force {
        let mut f = new(&path).map_err(|e| anyhow::anyhow!("{shown}: {e}"))?;
        f.write_all(bytes)
            .map_err(|e| anyhow::anyhow!("{shown}: {e}"))?;
        return Ok(path);
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = path.with_file_name(format!(".{name}.sgw-{}", std::process::id()));
    // only a file made here is removed when the write fails
    let mut f = new(&tmp).map_err(|e| anyhow::anyhow!("{}: {e}", tmp.display()))?;
    let written = f
        .write_all(bytes)
        .and_then(|()| std::fs::rename(&tmp, &path));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        anyhow::bail!("{shown}: {e}");
    }
    Ok(path)
}

/// #685: the reply of a command that returns a file ([`crate::forge::command::CommandSpec::file`]),
/// as `sgw-agent` prints it, and the file written. Text without `--out` prints as any item's text
/// does (with `--json`, inside the document). Anything else — and text with `--out` — is written
/// under the files directory, at `--out` or the attachment's name made safe, and the full path
/// printed: bytes never go to the terminal, `--json` or not. No file in the reply is an error.
pub fn deliver_file(
    resp: &crate::api::types::ApiResponse,
    f: &FileOut,
    json: bool,
) -> anyhow::Result<String> {
    let raw = resp
        .raw
        .as_ref()
        .filter(|r| r.get("target").is_some())
        .ok_or_else(|| anyhow::anyhow!("the reply carries no file"))?;
    let items = raw["items"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let [item] = items else {
        anyhow::bail!(
            "{}",
            if items.is_empty() {
                "nothing came back: it is not in the target, or not there".to_string()
            } else {
                format!("{} files came back where one was asked for", items.len())
            }
        );
    };
    let name = item["name"].as_str().unwrap_or("attachment");
    let bytes: Vec<u8> = match (item["text"].as_str(), item["content_base64"].as_str()) {
        (Some(t), _) => t.as_bytes().to_vec(),
        (None, Some(b)) => base64::engine::general_purpose::STANDARD
            .decode(b)
            .map_err(|e| anyhow::anyhow!("{}: its content is not base64: {e}", plain(name)))?,
        (None, None) => anyhow::bail!("{}: the reply carries no content", plain(name)),
    };
    let is_text = item.get("text").is_some();
    if is_text && f.out.is_none() {
        if json {
            return Ok(json_reply(raw, resp.message.as_deref()));
        }
        // #745: the file's one line, then the file
        let mut text = with_body(item).unwrap_or_default();
        if let Some(m) = &resp.message {
            text.push('\n');
            text.push_str(m);
        }
        return Ok(text);
    }
    let base = f.base.clone().unwrap_or_else(files_dir);
    let rel = f
        .out
        .clone()
        .unwrap_or_else(|| PathBuf::from(safe_name(name)));
    let path = write_out(&base, &rel, &bytes, f.force)?;
    let mut doc = item.clone();
    if let Some(o) = doc.as_object_mut() {
        o.remove("text");
        o.remove("content_base64");
        o.insert("out".into(), Value::from(path.display().to_string()));
        o.insert("written".into(), Value::from(bytes.len()));
    }
    if json {
        let mut whole = raw.clone();
        whole["items"] = Value::Array(vec![doc]);
        return Ok(json_reply(&whole, resp.message.as_deref()));
    }
    let mut text = format!(
        "wrote {} ({} bytes, {}){}",
        plain(&path.display().to_string()),
        bytes.len(),
        plain(item["media_type"].as_str().unwrap_or("no media type")),
        match item["drawio"].as_str() {
            Some("expanded") => ": the draw.io XML, its diagrams expanded".to_string(),
            _ => String::new(),
        }
    );
    if let Some(m) = &resp.message {
        text.push('\n');
        text.push_str(m);
    }
    Ok(text)
}

/// The connected command sidecars' guides, for `sgw-agent guide` and the agent's skill file.
/// Empty when there are none.
pub fn guides(list: &RelayList) -> String {
    let mut out = String::new();
    for r in sidecars(list, false) {
        out.push_str(&format!(
            "\n\n<!-- the {} sidecar's guide, from its /describe -->\n\n",
            r.name
        ));
        out.push_str(r.guide.trim_end());
        out.push('\n');
        let allowed: Vec<String> = r
            .commands
            .iter()
            .filter(|c| c.granted)
            .map(|c| {
                if c.spec.target {
                    format!(
                        "`sgw-agent {} {}` on {}",
                        r.name,
                        c.spec.name,
                        c.targets.join(", ")
                    )
                } else {
                    format!("`sgw-agent {} {}`", r.name, c.spec.name)
                }
            })
            .collect();
        if !allowed.is_empty() {
            out.push_str(&format!(
                "\nAllowed here: {}. `sgw-agent {} --help` lists their arguments.\n",
                allowed.join(", "),
                r.name
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forge::command::{ArgSpec, CommandSpec};

    /// #671: a target's listing with a next page shows its items and then the cursor; one
    /// without items is left to `print_response`.
    #[test]
    fn a_listing_with_more_shows_its_items_and_the_cursor() {
        let resp = crate::api::types::ApiResponse {
            ok: true,
            message: Some("more: --next 34".into()),
            raw: Some(serde_json::json!({"target": "ops", "items": [{"key": "OPS-1"}]})),
            ..Default::default()
        };
        let text = render_target_reply(&resp, false).unwrap();
        assert!(text.contains("OPS-1"), "{text}");
        assert!(text.ends_with("more: --next 34"), "{text}");

        let last = crate::api::types::ApiResponse {
            message: None,
            ..resp.clone()
        };
        let text = render_target_reply(&last, false).unwrap();
        assert!(text.contains("OPS-1") && !text.contains("more"), "{text}");

        let plain = crate::api::types::ApiResponse {
            ok: true,
            message: Some("noted".into()),
            ..Default::default()
        };
        assert!(render_target_reply(&plain, false).is_none());

        // every item of the page held back: the cursor still shows, after a line saying so
        // (#709: not the empty list as JSON)
        let none_kept = crate::api::types::ApiResponse {
            raw: Some(serde_json::json!({"target": "ops", "items": []})),
            ..resp.clone()
        };
        let text = render_target_reply(&none_kept, false).unwrap();
        assert_eq!(text, "(no results)\nmore: --next 34");

        // a sidecar of one's own whose data has an `items` of its own prints as before
        let own = crate::api::types::ApiResponse {
            raw: Some(serde_json::json!({"items": [1, 2]})),
            ..resp.clone()
        };
        assert!(render_target_reply(&own, false).is_none());
    }

    /// #693: `--json` is one JSON document: the message is a field of it, `raw` is as it was.
    #[test]
    fn json_is_one_document_with_the_message_inside() {
        let raw = serde_json::json!({"target": "ops", "items": [{"key": "OPS-1", "text": "a\nb"}]});
        for message in [
            None,
            Some("more: --next 34"),
            Some("dates read in Asia/Tokyo"),
        ] {
            let resp = crate::api::types::ApiResponse {
                ok: true,
                message: message.map(Into::into),
                raw: Some(raw.clone()),
                ..Default::default()
            };
            let text = render_target_reply(&resp, true).unwrap();
            let mut doc: Value = serde_json::from_str(&text).expect(&text);
            assert_eq!(doc.get("message").and_then(Value::as_str), message);
            doc.as_object_mut().unwrap().remove("message");
            assert_eq!(doc, raw);
        }
    }

    /// #670: a tree prints as the tree, then its message; --json, or an item without a line, as
    /// JSON; a line is one line.
    #[test]
    fn a_tree_prints_as_its_lines() {
        let tree = crate::api::types::ApiResponse {
            ok: true,
            message: Some("The tree is larger than one call reads (50 reads); show the rest a branch at a time with --under, from 12420".into()),
            raw: Some(serde_json::json!({"target": "hb", "items": [
                {"id": "12345", "title": "Home", "depth": 0, "children": 2, "line": "12345 Home"},
                {"id": "12400", "title": "Design", "depth": 1, "children": 2, "line": "  12400 Design"},
                {"id": "12410", "title": "API spec", "depth": 2, "children": 0, "line": "    12410 API spec"},
                {"id": "12420", "title": "Screens", "depth": 2, "children": 8, "line": "    12420 Screens … (8 children)"},
            ]})),
            ..Default::default()
        };
        assert_eq!(
            render_target_reply(&tree, false).unwrap(),
            "12345 Home\n  12400 Design\n    12410 API spec\n    12420 Screens … (8 children)\nThe tree is larger than one call reads (50 reads); show the rest a branch at a time with --under, from 12420"
        );
        let json = render_target_reply(&tree, true).unwrap();
        assert!(json.contains("\"line\": \"  12400 Design\""), "{json}");
        // a title that would break a line, or turn the text around, stays on its line
        let tricky = crate::api::types::ApiResponse {
            message: None,
            raw: Some(serde_json::json!({"target": "hb", "items": [
                {"id": "1", "line": "1 Home\n  2 Not a page\u{202e}x"},
            ]})),
            ..tree.clone()
        };
        assert_eq!(
            render_target_reply(&tricky, false).unwrap(),
            "1 Home   2 Not a page x"
        );
        // a listing (no line on its items), or one item without, prints as JSON
        let mixed = crate::api::types::ApiResponse {
            raw: Some(serde_json::json!({"target": "hb", "items": [
                {"id": "1", "line": "1 Home"}, {"id": "2", "title": "x"},
            ]})),
            ..tricky.clone()
        };
        assert!(render_target_reply(&mixed, false).unwrap().starts_with('{'));
        // #709: nothing in the tree: one line saying so; --json, the empty list
        let empty = crate::api::types::ApiResponse {
            raw: Some(serde_json::json!({"target": "hb", "items": []})),
            ..tricky
        };
        assert_eq!(render_target_reply(&empty, false).unwrap(), NOTHING);
        // #709: a show or a write whose item was held back is not an empty listing
        let held = render_reply(&empty, false, false).unwrap();
        assert!(held.contains("\"items\": []"), "{held}");
        assert!(render_target_reply(&empty, true)
            .unwrap()
            .contains("\"items\": []"));
    }

    /// #678: an item's text is printed as text, after the JSON, without control characters.
    #[test]
    fn an_item_s_text_is_printed_as_text() {
        let resp = crate::api::types::ApiResponse {
            ok: true,
            raw: Some(serde_json::json!({"target": "ops", "items": [
                {"key": "OPS-1", "text": "OPS-1  [Task] s\nstatus: Open\x1b[2J\tx\n"}
            ]})),
            ..Default::default()
        };
        let text = render_target_reply(&resp, false).unwrap();
        let raw = render_target_reply(&resp, true).unwrap();
        assert!(raw.contains("\"text\": \"OPS-1"), "{raw}");
        // not a built-in's show (#745): the JSON, then the text
        assert!(
            text.ends_with("}\n\nOPS-1  [Task] s\nstatus: Open[2J\tx"),
            "{text}"
        );
        assert!(
            !text.contains("\"text\"") && !text.contains("\\n"),
            "{text}"
        );
    }

    fn reply(items: Value, message: Option<&str>) -> crate::api::types::ApiResponse {
        crate::api::types::ApiResponse {
            ok: true,
            message: message.map(Into::into),
            raw: Some(serde_json::json!({"target": "t", "items": items})),
            ..Default::default()
        }
    }

    /// #745: a show prints one short line naming the item, then its text exactly: no JSON
    /// before it, whatever the format; `--json` is still the one document with everything.
    #[test]
    fn a_show_prints_one_line_then_its_text() {
        let md = "# Home\n\nsome *text* <- here\n";
        let cases = [
            // Jira issue show, markdown / text / raw
            (
                serde_json::json!({"key": "OPS-1", "summary": "Fix it", "format": "markdown",
                    "attachments": {"count": 0}, "subtasks": [], "text": "# OPS-1 Fix it\n\nbody\n"}),
                "OPS-1  Fix it\n# OPS-1 Fix it\n\nbody",
            ),
            (
                serde_json::json!({"key": "OPS-1", "summary": "Fix it", "format": "text", "text": "OPS-1  [Task] Fix it\n"}),
                "OPS-1  Fix it\nOPS-1  [Task] Fix it",
            ),
            (
                serde_json::json!({"key": "OPS-1", "summary": "Fix it", "format": "raw", "text": "{\n  \"a\": 1\n}"}),
                "OPS-1  Fix it\n{\n  \"a\": 1\n}",
            ),
            // Confluence page show, whole: markdown / text (offset 0, complete)
            (
                serde_json::json!({"id": "12", "title": "Home", "version": 3, "format": "markdown",
                    "attachments": {"count": 0, "more": false, "shown": []},
                    "size": md.chars().count(), "offset": 0, "complete": true, "text": md}),
                "12  Home  (v3, 28 characters, complete)\n# Home\n\nsome *text* <- here\n",
            ),
            // a page that holds only a children macro
            (
                serde_json::json!({"id": "13", "title": "Index", "format": "text", "size": 20,
                    "offset": 0, "complete": true, "text": "(child pages listed)"}),
                "13  Index  (20 characters, complete)\n(child pages listed)",
            ),
            // --format raw: the storage form
            (
                serde_json::json!({"id": "12", "title": "Home", "version": 7, "format": "raw", "size": 21,
                    "offset": 0, "complete": true, "storage": "<ac:structured-macro/>"}),
                "12  Home  (v7, 21 characters, complete)\n<ac:structured-macro/>",
            ),
            // a part of a page
            (
                serde_json::json!({"id": "12", "title": "Home", "version": 7, "format": "markdown", "size": 100,
                    "offset": 40, "complete": false, "part": true, "text": "lo wo"}),
                "12  Home  (v7, part: characters 40 to 45 of 100)\nlo wo",
            ),
            // the last part reaches the end
            (
                serde_json::json!({"id": "12", "title": "Home", "version": 7, "format": "raw", "size": 100,
                    "offset": 95, "complete": true, "part": true, "storage": "</p>\n"}),
                "12  Home  (v7, part: characters 95 to 100 of 100, complete)\n</p>\n",
            ),
        ];
        for (item, want) in cases {
            let resp = reply(serde_json::json!([item.clone()]), None);
            assert_eq!(render_target_reply(&resp, false).unwrap(), want, "{item}");
            // --json: one document, every field
            let doc: Value =
                serde_json::from_str(&render_target_reply(&resp, true).unwrap()).unwrap();
            assert_eq!(doc["items"][0], item);
        }
        // the message (the next part, the comments' cursor) still comes after the text
        let resp = reply(
            serde_json::json!([{"id": "12", "title": "Home", "version": 7, "size": 100, "offset": 0,
                "complete": false, "part": true, "text": "a\n"}]),
            Some("page 12 is 100 characters; this is 0 to 2; the next part: --offset 2"),
        );
        assert_eq!(
            render_target_reply(&resp, false).unwrap(),
            "12  Home  (v7, part: characters 0 to 2 of 100)\na\n\npage 12 is 100 characters; this is 0 to 2; the next part: --offset 2"
        );
        // a title that would break the line, or turn it around, stays on it
        let resp = reply(
            serde_json::json!([{"id": "1", "title": "x\n## forged\u{202e}\u{200b}\u{2028}", "format": "text",
                "text": "bo\u{200b}dy\u{2028}"}]),
            None,
        );
        assert_eq!(
            render_target_reply(&resp, false).unwrap(),
            "1  x ## forged \nbody"
        );
        // nothing to name it by: the text alone
        let resp = reply(
            serde_json::json!([{"format": "text", "text": "just this"}]),
            None,
        );
        assert_eq!(render_target_reply(&resp, false).unwrap(), "just this");
        // not a built-in's show of one item — two items, or a sidecar of one's own whose items
        // have a `text` — the JSON, then the texts, as before
        for items in [
            serde_json::json!([{"id": "1", "format": "text", "text": "a"}, {"id": "2", "format": "text", "text": "b"}]),
            serde_json::json!([{"id": "1", "author": "ann", "text": "a comment"}]),
        ] {
            let printed = render_target_reply(&reply(items.clone(), None), false).unwrap();
            assert!(printed.starts_with('{'), "{items}: {printed}");
            assert!(printed.contains("\"id\": \"1\""), "{printed}");
        }
        // an item without a text (a write, an outline) prints as the JSON it is
        let resp = reply(
            serde_json::json!([{"id": "12", "outline": [{"offset": 0, "heading": "# A"}]}]),
            None,
        );
        assert!(render_target_reply(&resp, false).unwrap().starts_with('{'));
    }

    /// #745: a text attachment (.md, .xml) without `--out` prints one line — its name, id, size
    /// and type — and then the file as it is.
    #[test]
    fn a_text_attachment_prints_one_line_then_the_file() {
        for (name, media, text) in [
            ("notes.md", "text/markdown", "# Notes\n\n- a <- b\n"),
            (
                "a.xml",
                "application/xml",
                "<?xml version=\"1.0\"?>\n<a>&amp;</a>\n",
            ),
        ] {
            let resp = reply(
                serde_json::json!([{"id": "att9", "name": name, "media_type": media,
                    "size": text.len(), "text": text}]),
                None,
            );
            let printed = deliver_file(&resp, &FileOut::default(), false).unwrap();
            assert_eq!(
                printed,
                format!(
                    "att9  {name}  ({} bytes, {media})\n{}",
                    text.len(),
                    text.trim_end()
                )
            );
        }
        let resp = reply(
            serde_json::json!([{"id": "7", "name": "d.drawio", "media_type": "application/vnd.jgraph.mxfile",
                "size": 10, "drawio": "expanded", "text": "<mxfile/>"}]),
            None,
        );
        assert_eq!(
            deliver_file(&resp, &FileOut::default(), false).unwrap(),
            "7  d.drawio  (10 bytes, application/vnd.jgraph.mxfile, draw.io diagrams expanded)\n<mxfile/>"
        );
    }

    fn list() -> RelayList {
        let cmd =
            |name: &str, permission: &str, granted: bool, args: Vec<ArgSpec>| GrantedCommand {
                spec: CommandSpec {
                    name: name.into(),
                    about: format!("{name} it"),
                    permission: permission.into(),
                    args,
                    target: false,
                    locate: false,
                    file: false,
                },
                granted,
                targets: Vec::new(),
            };

        let arg = |name: &str, kind: ArgKind, required: bool| ArgSpec {
            name: name.into(),
            help: String::new(),
            kind,
            required,
            aliases: Vec::new(),
        };
        RelayList {
            relays: vec![
                RelayInfo {
                    name: "github".into(),
                    kind: "forge".into(),
                    available: true,
                    reason: None,
                    version: String::new(),
                    about: String::new(),
                    resources: vec![],
                    guide: String::new(),
                    commands: vec![],
                },
                RelayInfo {
                    name: "notes".into(),
                    kind: "command".into(),
                    available: true,
                    reason: None,
                    version: "1".into(),
                    about: String::new(),
                    resources: vec!["notes".into()],
                    guide: "## Notes\n\nKeep notes. [notes:write]\n".into(),
                    commands: vec![
                        cmd(
                            "note add",
                            "notes:write",
                            true,
                            vec![
                                arg("text", ArgKind::String, true),
                                arg("tag", ArgKind::List, false),
                                arg("pin", ArgKind::Bool, false),
                                arg("days", ArgKind::Int, false),
                            ],
                        ),
                        cmd("note drop", "notes:delete", false, vec![]),
                    ],
                },
                RelayInfo {
                    name: "s3".into(),
                    kind: "command".into(),
                    available: false,
                    reason: Some("does not answer".into()),
                    version: String::new(),
                    about: String::new(),
                    resources: vec![],
                    guide: String::new(),
                    commands: vec![],
                },
            ],
        }
    }

    fn cli(show: bool) -> Command {
        graft(Command::new("sgw-agent"), &list(), show)
    }

    #[test]
    fn a_command_parses_into_the_call_the_gateway_takes() {
        let m = cli(false)
            .try_get_matches_from([
                "sgw-agent",
                "notes",
                "note",
                "add",
                "--text",
                "hi",
                "--tag",
                "a",
                "--tag",
                "b",
                "--pin",
                "--days",
                "3",
            ])
            .unwrap();
        assert_eq!(
            matched(&m, &list()),
            Some(Call {
                sidecar: "notes".into(),
                words: vec!["note".into(), "add".into()],
                args: serde_json::json!({"text": "hi", "tag": ["a", "b"], "pin": true, "days": 3})
                    .as_object()
                    .unwrap()
                    .clone(),
                target: String::new(),
                local: None,
                json: false,
                file: None,
                // a write: an empty reply is not an empty listing
                listing: false,
            })
        );
        // a required argument is required on the command line too, and an int is an int
        assert!(cli(false)
            .try_get_matches_from(["sgw-agent", "notes", "note", "add"])
            .is_err());
        assert!(cli(false)
            .try_get_matches_from([
                "sgw-agent",
                "notes",
                "note",
                "add",
                "--text",
                "x",
                "--days",
                "x"
            ])
            .is_err());
    }

    #[test]
    fn what_cannot_be_used_is_hidden_unless_asked_for() {
        let hidden = cli(false);
        let notes = hidden.find_subcommand("notes").unwrap();
        let note = notes.find_subcommand("note").unwrap();
        assert!(note.find_subcommand("add").is_some());
        assert!(note.find_subcommand("drop").is_none(), "not granted");
        assert!(hidden.find_subcommand("s3").is_none(), "not connected");
        let shown = cli(true);
        let drop = shown
            .find_subcommand("notes")
            .and_then(|c| c.find_subcommand("note"))
            .and_then(|c| c.find_subcommand("drop"))
            .unwrap();
        assert!(drop
            .get_about()
            .unwrap()
            .to_string()
            .contains("needs notes:delete"));
        assert!(shown
            .find_subcommand("s3")
            .unwrap()
            .get_about()
            .unwrap()
            .to_string()
            .contains("does not answer"));
    }

    #[test]
    fn the_guide_carries_each_connected_sidecar_s_own_and_what_is_allowed() {
        let g = guides(&list());
        assert!(g.contains("## Notes"), "{g}");
        assert!(g.contains("`sgw-agent notes note add`"), "{g}");
        assert!(!g.contains("note drop"), "{g}");
        assert!(!g.contains("s3"), "{g}");
        assert_eq!(guides(&RelayList::default()), "");
    }

    /// #480: the sidecar's line and its groups say something, and what a sidecar sends cannot
    /// reach the terminal as anything but one plain line marked as its own.
    #[test]
    fn a_sidecar_and_its_groups_are_described() {
        let about = |c: &Command| c.get_about().map(|a| a.to_string()).unwrap_or_default();
        let hidden = cli(false);
        let notes = hidden.find_subcommand("notes").unwrap();
        assert_eq!(about(notes), "The notes sidecar: note add");
        assert_eq!(about(notes.find_subcommand("note").unwrap()), "add");
        let shown = cli(true);
        let notes = shown.find_subcommand("notes").unwrap();
        assert_eq!(about(notes), "The notes sidecar: note add, note drop");
        assert_eq!(about(notes.find_subcommand("note").unwrap()), "add, drop");
        assert!(about(shown.find_subcommand("s3").unwrap())
            .starts_with("The s3 sidecar [not available: does not answer]"));

        let mut l = list();
        l.relays[1].about = "Short notes\u{1b}[2J for this project".into();
        l.relays[1].commands[0].spec.about = "Add\na note".into();
        l.relays[1].commands[0].spec.args[0].help = "The\u{202e} note".into();
        let c = graft(Command::new("sgw-agent"), &l, false);
        let notes = c.find_subcommand("notes").unwrap();
        assert_eq!(about(notes), "Short notes [2J for this project (sidecar)");
        let add = notes
            .find_subcommand("note")
            .and_then(|n| n.find_subcommand("add"))
            .unwrap();
        assert_eq!(about(add), "Add a note");
        let text = add.get_arguments().find(|a| a.get_id() == "text").unwrap();
        assert_eq!(text.get_help().unwrap().to_string(), "The  note");
    }

    /// #652: `milestone` became a CLI word after sidecars could be named; one named so before
    /// keeps it, and the CLI's own command moves aside rather than clashing.
    #[test]
    fn a_sidecar_keeps_a_name_the_cli_took_later() {
        let mut l = list();
        l.relays[1].name = "milestone".into();
        let cli = Command::new("sgw-agent").subcommand(Command::new("milestone").about("own"));
        let c = graft(cli, &l, false);
        let top: Vec<&str> = c.get_subcommands().map(|s| s.get_name()).collect();
        assert_eq!(
            top.iter().filter(|n| **n == "milestone").count(),
            1,
            "{top:?}"
        );
        assert_ne!(
            c.find_subcommand("milestone")
                .unwrap()
                .get_about()
                .map(|a| a.to_string()),
            Some("own".to_string())
        );
        assert_eq!(shadowed(&l, false), ["milestone"]);
        assert!(shadow_warning("milestone").contains("sekimore github milestone"));
    }

    /// #844: `--next` is the argument `cursor`: matched, it is sent under that name; the two
    /// together are refused, as one option given twice is.
    #[test]
    fn an_alias_is_sent_under_the_arguments_own_name() {
        let mut l = list();
        l.relays[1].commands.push(GrantedCommand {
            spec: CommandSpec {
                name: "page list".into(),
                about: "List pages".into(),
                permission: "read".into(),
                args: vec![ArgSpec {
                    name: "cursor".into(),
                    help: String::new(),
                    kind: ArgKind::String,
                    required: false,
                    aliases: vec!["next".into()],
                }],
                target: true,
                locate: false,
                file: false,
            },
            granted: true,
            targets: vec!["ops".into()],
        });
        let parse = |extra: &[&str]| {
            let mut argv = vec!["sgw-agent", "notes", "page", "list", "--target", "ops"];
            argv.extend(extra);
            graft(Command::new("sgw-agent"), &l, false).try_get_matches_from(argv)
        };
        for flag in ["--next", "--cursor"] {
            let m = parse(&[flag, "X"]).unwrap();
            let call = matched(&m, &l).unwrap();
            assert_eq!(
                serde_json::Value::Object(call.args.clone()),
                serde_json::json!({"cursor": "X"}),
                "{flag}"
            );
        }
        assert!(parse(&["--cursor", "a", "--next", "b"]).is_err());
    }

    #[test]
    fn a_sidecar_cannot_take_a_name_the_cli_already_has() {
        let mut l = list();
        l.relays[1].name = "pr".into();
        let c = graft(Command::new("sgw-agent"), &l, false);
        assert!(c.find_subcommand("pr").is_none());
    }

    /// #595: a command with a target takes `--target`, and the sidecar lists its targets.
    #[test]
    fn a_command_with_a_target_names_it_and_the_targets_are_listed() {
        let mut l = list();
        l.relays[1].commands.push(GrantedCommand {
            spec: CommandSpec {
                name: "page show".into(),
                about: "Show a page".into(),
                permission: "read".into(),
                args: vec![],
                target: true,
                locate: false,
                file: false,
            },
            granted: true,
            targets: vec!["ops".into(), "docs".into()],
        });
        let argv = ["sgw-agent", "notes", "page", "show", "--target", "ops"];
        let m = graft(Command::new("sgw-agent"), &l, false)
            .try_get_matches_from(argv)
            .unwrap();
        let call = matched(&m, &l).unwrap();
        assert_eq!(call.target, "ops");
        assert_eq!(call.words, ["page", "show"]);
        assert!(!call.json);
        // #670: --json is the CLI's, not sent to the sidecar
        let m = graft(Command::new("sgw-agent"), &l, false)
            .try_get_matches_from([
                "sgw-agent",
                "notes",
                "page",
                "show",
                "--target",
                "ops",
                "--json",
            ])
            .unwrap();
        let call = matched(&m, &l).unwrap();
        assert!(call.json && call.args.is_empty(), "{call:?}");
        // a sidecar's own --json stays its own
        let mut own = l.clone();
        own.relays[1].commands[0].spec.args.push(ArgSpec {
            name: "json".into(),
            help: String::new(),
            kind: ArgKind::Bool,
            required: false,
            aliases: Vec::new(),
        });
        own.relays[1].commands[0].spec.target = true;
        let words: Vec<String> = own.relays[1].commands[0]
            .spec
            .name
            .split(' ')
            .map(String::from)
            .collect();
        let mut argv = vec!["sgw-agent".to_string(), "notes".to_string()];
        argv.extend(words);
        argv.extend(["--target".into(), "ops".into(), "--json".into()]);
        let required: Vec<String> = own.relays[1].commands[0]
            .spec
            .args
            .iter()
            .filter(|a| a.required)
            .flat_map(|a| [format!("--{}", a.name), "1".into()])
            .collect();
        argv.extend(required);
        let m = graft(Command::new("sgw-agent"), &own, false)
            .try_get_matches_from(&argv)
            .unwrap();
        let call = matched(&m, &own).unwrap();
        assert!(!call.json && call.args["json"] == true, "{call:?}");
        // without it, clap says so before the gateway is asked
        assert!(graft(Command::new("sgw-agent"), &l, false)
            .try_get_matches_from(&argv[..4])
            .is_err());
        let m = graft(Command::new("sgw-agent"), &l, false)
            .try_get_matches_from(["sgw-agent", "notes", "targets"])
            .unwrap();
        let listed = matched(&m, &l).unwrap().local.unwrap();
        assert_eq!(listed, "ops  page show\ndocs  page show\n");
        assert!(guides(&l).contains("`sgw-agent notes page show` on ops, docs"));
        // a sidecar without targets has no such word
        assert!(graft(Command::new("sgw-agent"), &list(), false)
            .try_get_matches_from(["sgw-agent", "notes", "targets"])
            .is_err());
    }
}
