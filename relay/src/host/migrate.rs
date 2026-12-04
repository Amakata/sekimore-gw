//! #741: `sgw update --migrate`: a project's edits to sgw's files, moved into the project's own
//! files once, so that `sgw update` can rewrite sgw's files from then on.
//!
//! The baseline is this version's template, with the pins and the Debian taken off both sides
//! (`update::file_state` reads them the same way). sgw cannot tell a project's deletion from a
//! change of the template the project never took, so every deletion is listed.
//!
//! - docker-compose.yml, docker-compose.relay.yml: the YAML difference goes to
//!   `compose.local.yml`, which Compose merges over sgw's files: a key added or changed is
//!   written; a list the project only added to gets the additions; any other list is replaced
//!   whole (`!override`); a key the project removed is removed again (`!reset`). Changes to the
//!   gateway, to networking and to privileges are marked. `--apply` then checks with
//!   `docker compose config` that the effective settings are the same with the new files as
//!   with the old ones, before it writes anything.
//! - devcontainer.json: the JSON difference goes to `devcontainer.local.json` (merged in by
//!   `local::generate`, which adds to lists and has no removal): additions and changes move,
//!   removals and the protected settings are listed.
//! - Dockerfile: any difference moves the whole file to `Dockerfile.local`, its base `FROM`
//!   becoming `ARG SGW_BASE` / `FROM ${SGW_BASE}`, selected in `compose.local.yml`.
//! - scripts/post-create.sh: lines the project added at the end go to `post-create.local.sh`.
//! - anything else (the samples, the Squid template): listed, with where it belongs.
//!
//! `--apply` writes the project's files, and records in sgw.toml each of sgw's files it moved
//! out of as sgw's (its sha as it is now), so the next `sgw update --apply` rewrites it.

use std::path::Path;

use serde_yaml_ng::value::{Tag, TaggedValue};
use serde_yaml_ng::{Mapping, Value};

use super::local;
use super::update::{repin, without_debian, VERSION};

/// The keys `--migrate` never removes from the merged compose: what #741 added to sgw's
/// docker-compose.yml, which no project from before has. `docker compose config` before and
/// after is compared without them.
pub const NEW_IN_741: &[&[&str]] = &[&["services", "dev", "build", "args", "SGW_BASE"]];

/// A list Compose replaces rather than adds to when a later file sets it.
const REPLACED: &[&str] = &["command", "entrypoint", "test"];

/// The keys whose change is marked (⚠): they decide what reaches out and how far.
const MARKED: &[&str] = &[
    "networks",
    "network_mode",
    "privileged",
    "cap_add",
    "ports",
    "pid",
    "ipc",
    "devices",
    "security_opt",
    "userns_mode",
    "volumes",
    "extra_hosts",
    "dns",
    "image",
    "entrypoint",
    "command",
    "group_add",
    "user",
    "sysctls",
    "dns_search",
    "dns_opt",
    "runtime",
];

/// One line of what `--migrate` found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    /// the dotted path in the file
    pub path: String,
    pub kind: Kind,
    /// it touches the gateway, networking or privileges
    pub marked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// a key or list items the project added: moved
    Added,
    /// a value the project changed: moved
    Changed,
    /// a list the project changed otherwise than by adding: moved whole (`!override`)
    Replaced,
    /// a key the project removed: removed again in compose.local.yml (`!reset`)
    Reset,
    /// a key or list items the project removed, which the local file cannot remove: not moved
    Removed,
    /// a protected setting the project changed: not moved
    Protected,
}

fn tagged(tag: &str, value: Value) -> Value {
    Value::Tagged(Box::new(TaggedValue {
        tag: Tag::new(tag),
        value,
    }))
}

fn key_str(k: &Value) -> String {
    match k {
        Value::String(s) => s.clone(),
        other => serde_yaml_ng::to_string(other)
            .unwrap_or_default()
            .trim()
            .to_string(),
    }
}

fn path_is(path: &[String], want: &[&str]) -> bool {
    path.len() == want.len() && path.iter().zip(want).all(|(a, b)| a == b)
}

/// What removes `value` at `path`, a key the project's file does not have: `!reset`, except for
/// what #741 added (`NEW_IN_741`), which no project from before has and which stays. None when
/// nothing is to go.
fn reset_but_new_in_741(
    path: &mut Vec<String>,
    value: &Value,
    notes: &mut Vec<Note>,
) -> Option<Value> {
    if NEW_IN_741.iter().any(|p| path_is(path, p)) {
        return None;
    }
    let holds_new = NEW_IN_741
        .iter()
        .any(|p| p.len() > path.len() && p.iter().zip(path.iter()).all(|(a, b)| a == b));
    match value {
        Value::Mapping(m) if holds_new => {
            let mut out = Mapping::new();
            for (k, v) in m {
                path.push(key_str(k));
                if let Some(r) = reset_but_new_in_741(path, v, notes) {
                    out.insert(k.clone(), r);
                }
                path.pop();
            }
            (!out.is_empty()).then_some(Value::Mapping(out))
        }
        _ => {
            notes.push(Note {
                path: path.join("."),
                kind: Kind::Reset,
                marked: marked(path),
            });
            Some(tagged("reset", Value::Null))
        }
    }
}

fn marked(path: &[String]) -> bool {
    let gw = path.len() >= 2 && path[0] == "services" && path[1] == super::docker::GATEWAY;
    let new_service = path.len() == 2 && path[0] == "services";
    // a top-level network or volume, at any depth: a driver option can bridge a network out or
    // bind a host path (`type: none, o: bind, device: /`)
    gw || new_service
        || matches!(
            path.first().map(String::as_str),
            Some("networks" | "volumes")
        )
        || path
            .get(2)
            .is_some_and(|k| path[0] == "services" && MARKED.contains(&k.as_str()))
}

/// `KEY=value` (or `KEY`) of an environment list, as (key, whole item).
fn env_key(v: &Value) -> Option<String> {
    let s = v.as_str()?;
    Some(s.split_once('=').map_or(s, |(k, _)| k).to_string())
}

/// The compose fragment that, merged over `base` by Compose, gives `cur`; None when they are
/// the same. Every difference is noted.
fn compose_diff(
    base: &Value,
    cur: &Value,
    path: &mut Vec<String>,
    notes: &mut Vec<Note>,
) -> Option<Value> {
    let note = |path: &[String], kind: Kind, notes: &mut Vec<Note>| {
        notes.push(Note {
            path: path.join("."),
            kind,
            marked: marked(path),
        })
    };
    match (base, cur) {
        (Value::Mapping(b), Value::Mapping(c)) => {
            let mut out = Mapping::new();
            for (k, cv) in c {
                path.push(key_str(k));
                match b.get(k) {
                    Some(bv) => {
                        if let Some(d) = compose_diff(bv, cv, path, notes) {
                            out.insert(k.clone(), d);
                        }
                    }
                    None => {
                        note(path, Kind::Added, notes);
                        out.insert(k.clone(), cv.clone());
                    }
                }
                path.pop();
            }
            for (k, bv) in b {
                if c.contains_key(k) {
                    continue;
                }
                path.push(key_str(k));
                if let Some(r) = reset_but_new_in_741(path, bv, notes) {
                    out.insert(k.clone(), r);
                }
                path.pop();
            }
            (!out.is_empty()).then_some(Value::Mapping(out))
        }
        (Value::Sequence(b), Value::Sequence(c)) => {
            if b == c {
                return None;
            }
            let last = path.last().map(String::as_str).unwrap_or_default();
            if REPLACED.contains(&last) {
                note(path, Kind::Changed, notes);
                return Some(cur.clone());
            }
            if last == "environment" {
                // Compose merges an environment list by key: a value changed is a later entry
                let bk: Vec<(Option<String>, &Value)> = b.iter().map(|v| (env_key(v), v)).collect();
                let all_keys_kept = bk
                    .iter()
                    .all(|(k, _)| k.is_some() && c.iter().any(|v| env_key(v) == *k));
                if all_keys_kept {
                    let extra: Vec<Value> = c.iter().filter(|v| !b.contains(v)).cloned().collect();
                    if extra.is_empty() {
                        return None;
                    }
                    // a key sgw's file has, with another value, is a change
                    let changed = extra
                        .iter()
                        .any(|v| bk.iter().any(|(k, _)| *k == env_key(v)));
                    note(
                        path,
                        if changed { Kind::Changed } else { Kind::Added },
                        notes,
                    );
                    return Some(Value::Sequence(extra));
                }
            } else if b.iter().all(|v| c.contains(v)) {
                let extra: Vec<Value> = c.iter().filter(|v| !b.contains(v)).cloned().collect();
                if extra.is_empty() {
                    // the same items in another order
                    return None;
                }
                note(path, Kind::Added, notes);
                return Some(Value::Sequence(extra));
            }
            note(path, Kind::Replaced, notes);
            Some(tagged("override", cur.clone()))
        }
        (b, c) if b == c => None,
        (Value::Mapping(_) | Value::Sequence(_), _)
        | (_, Value::Mapping(_) | Value::Sequence(_)) => {
            note(path, Kind::Replaced, notes);
            Some(tagged("override", cur.clone()))
        }
        _ => {
            note(path, Kind::Changed, notes);
            Some(cur.clone())
        }
    }
}

/// `fragment` merged into `into`: maps key by key, the fragment winning; a list into a list is
/// added to, unless the fragment's is tagged.
fn merge_yaml(into: &mut Value, fragment: &Value) {
    match (into, fragment) {
        (Value::Mapping(i), Value::Mapping(f)) => {
            for (k, v) in f {
                match i.get_mut(k) {
                    Some(existing) => merge_yaml(existing, v),
                    None => {
                        i.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (Value::Sequence(i), Value::Sequence(f)) => {
            for v in f {
                if !i.contains(v) {
                    i.push(v.clone());
                }
            }
        }
        (i, f) => *i = f.clone(),
    }
}

/// The JSON fragment that `local::generate` merges over `base` to give `cur`, as far as it can:
/// it has no removal, and the protected settings stay sgw's.
fn json_diff(
    base: &Value,
    cur: &Value,
    path: &mut Vec<String>,
    notes: &mut Vec<Note>,
) -> Option<Value> {
    let protected = |path: &[String]| {
        local::PROTECTED
            .iter()
            .any(|p| p.len() == path.len() && p.iter().zip(path).all(|(a, b)| a == b))
    };
    let note = |path: &[String], kind: Kind, notes: &mut Vec<Note>| {
        notes.push(Note {
            path: path.join("."),
            kind,
            marked: false,
        })
    };
    if base == cur {
        return None;
    }
    // every project from before #741 lacks compose.local.yml there: that alone is sgw's layout
    if path_is(path, &["dockerComposeFile"]) {
        let without: Option<Vec<Value>> = base.as_sequence().map(|b| {
            b.iter()
                .filter(|v| v.as_str() != Some(local::COMPOSE_LOCAL_NAME))
                .cloned()
                .collect()
        });
        if without.as_ref() == cur.as_sequence() {
            return None;
        }
        note(path, Kind::Protected, notes);
        return None;
    }
    if protected(path) {
        note(path, Kind::Protected, notes);
        return None;
    }
    match (base, cur) {
        (Value::Mapping(b), Value::Mapping(c)) => {
            let mut out = Mapping::new();
            for (k, cv) in c {
                path.push(key_str(k));
                match b.get(k) {
                    Some(bv) => {
                        if let Some(d) = json_diff(bv, cv, path, notes) {
                            out.insert(k.clone(), d);
                        }
                    }
                    None if protected(path) => note(path, Kind::Protected, notes),
                    None => {
                        note(path, Kind::Added, notes);
                        out.insert(k.clone(), cv.clone());
                    }
                }
                path.pop();
            }
            for (k, _) in b {
                if !c.contains_key(k) {
                    path.push(key_str(k));
                    note(path, Kind::Removed, notes);
                    path.pop();
                }
            }
            (!out.is_empty()).then_some(Value::Mapping(out))
        }
        (Value::Sequence(b), Value::Sequence(c)) => {
            if b.iter().any(|v| !c.contains(v)) {
                note(path, Kind::Removed, notes);
            }
            let extra: Vec<Value> = c.iter().filter(|v| !b.contains(v)).cloned().collect();
            if extra.is_empty() {
                return None;
            }
            note(path, Kind::Added, notes);
            Some(Value::Sequence(extra))
        }
        _ => {
            note(path, Kind::Changed, notes);
            Some(cur.clone())
        }
    }
}

/// `text` as this version's template would read it: the pins at this version, on the plain tag.
fn normalized(text: &str) -> String {
    repin(&without_debian(text), VERSION, VERSION).0
}

/// A Dockerfile with each `FROM` of the base image as `ARG SGW_BASE` / `FROM ${SGW_BASE}`: the
/// base then comes from docker-compose.yml, at the project's version. None when it has no such
/// line.
pub fn dockerfile_on_sgw_base(text: &str) -> Option<String> {
    let needle = format!("{}:", super::update::BASE_IMAGE);
    let mut out = String::with_capacity(text.len() + 32);
    let mut found = false;
    // an ARG a FROM reads has to come before the first FROM: after it, it is a stage's own
    let mut arg_done = false;
    for line in text.split_inclusive('\n') {
        if !arg_done && line.split_whitespace().next() == Some("FROM") {
            out.push_str("ARG SGW_BASE\n");
            arg_done = true;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        let image_at = words
            .iter()
            .skip(1)
            .position(|w| !w.starts_with("--"))
            .map(|i| i + 1);
        match (words.first(), image_at) {
            (Some(&"FROM"), Some(i)) if words[i].starts_with(&needle) => {
                let mut rest: Vec<&str> = words.clone();
                rest[i] = "${SGW_BASE}";
                out.push_str(&rest.join(" "));
                out.push('\n');
                found = true;
            }
            _ => out.push_str(line),
        }
    }
    if !found {
        return None;
    }
    // the template's first lines say sgw writes the file; this one is the project's
    const SGW_LINE: &str = "# Written by sgw: `sgw update` rewrites this file. Do not edit it.\n";
    const OWN_LINE: &str = "# The project's own Dockerfile, moved here by `sgw update --migrate` (#741): sgw never\n# writes it. It builds on SGW_BASE, the base of the project's version (docker-compose.yml).\n";
    Some(if out.contains(SGW_LINE) {
        out.replacen(SGW_LINE, OWN_LINE, 1)
    } else {
        out
    })
}

/// The lines `cur` has after the last line it shares with `template`, when every line it adds
/// is there: the steps a project appended. None when it changed anything else.
fn appended(template: &str, cur: &str) -> Option<String> {
    let t: Vec<&str> = template.lines().collect();
    let c: Vec<&str> = cur.lines().collect();
    let last_shared = c.iter().rposition(|l| t.contains(l))?;
    let (head, tail) = c.split_at(last_shared + 1);
    // the head is the template's lines in the template's order, none left out but what #741
    // added (the header and the call of post-create.local.sh), which an older file lacks
    let mut ti = t.iter().peekable();
    for l in head {
        loop {
            let want = ti.next()?;
            if want == l {
                break;
            }
            if !new_in_741_line(want) {
                return None;
            }
        }
    }
    if ti.any(|l| !new_in_741_line(l) && !l.trim().is_empty()) {
        return None;
    }
    let tail: Vec<&str> = tail.to_vec();
    if tail.iter().all(|l| l.trim().is_empty()) {
        return None;
    }
    Some(tail.join("\n") + "\n")
}

/// A line of post-create.sh that #741 added: an older file may lack it without having been
/// edited.
fn new_in_741_line(line: &str) -> bool {
    let l = line.trim();
    l.is_empty()
        || l.starts_with("# Written by sgw")
        || l.starts_with("# post-create.local.sh beside it")
        || l.starts_with("# The project's own steps (#741)")
        || l.starts_with("# interpreter when it is executable")
        || l.contains("local_steps")
        || l == "fi"
        || l.starts_with("echo \"✅ post-create done")
}

/// What `--migrate` would do: the project's files as they would be, and what it found.
#[derive(Debug, Default)]
pub struct Plan {
    /// (sgw's file, where its change goes, the notes)
    pub moves: Vec<(&'static str, &'static str, Vec<Note>)>,
    /// sgw's files whose change is not moved, with the line that says where it belongs
    pub not_moved: Vec<(&'static str, String)>,
    /// what stops `--apply`
    pub blocked: Vec<String>,
    pub compose_local: Option<String>,
    pub devcontainer_local: Option<String>,
    pub dockerfile_local: Option<String>,
    pub post_create_local: Option<String>,
    /// sgw's files the change moved out of, recorded as sgw's once the project's files are
    /// written
    pub settled: Vec<&'static str>,
}

/// The first lines of a compose.local.yml `--migrate` wrote from a comment-only one.
const COMPOSE_HEADER: &str = "# Moved here from sgw's compose files by `sgw update --migrate` (#741). sgw never writes\n# this file again. docs/template.md: what goes here.\n";

/// The plan for the project at `root`, against this version's template.
pub fn plan(root: &Path, edited: &[&'static str]) -> anyhow::Result<Plan> {
    use super::templates::template_of;
    let read = |p: &str| std::fs::read_to_string(root.join(p)).ok();
    let mut plan = Plan::default();
    let mut fragment = Value::Null;
    for &path in edited {
        let Some(cur) = read(path) else { continue };
        let cur_n = normalized(&cur);
        let tpl = template_of(path);
        match path {
            ".devcontainer/docker-compose.yml" | ".devcontainer/docker-compose.relay.yml" => {
                let (b, c) = match (
                    serde_yaml_ng::from_str::<Value>(tpl),
                    serde_yaml_ng::from_str::<Value>(&cur_n),
                ) {
                    (Ok(b), Ok(c)) => (b, c),
                    (_, Err(e)) | (Err(e), _) => {
                        plan.blocked.push(format!("{path}: {e}"));
                        continue;
                    }
                };
                let mut notes = Vec::new();
                if let Some(d) = compose_diff(&b, &c, &mut Vec::new(), &mut notes) {
                    merge_yaml(&mut fragment, &d);
                }
                plan.moves.push((path, local::COMPOSE_LOCAL, notes));
                plan.settled.push(path);
            }
            local::DEVCONTAINER_JSON => {
                let (b, c) = match (local::parse_jsonc(tpl), local::parse_jsonc(&cur)) {
                    (Ok(b), Ok(c)) => (b, c),
                    (_, Err(e)) | (Err(e), _) => {
                        plan.blocked.push(format!("{path}: {e}"));
                        continue;
                    }
                };
                let mut notes = Vec::new();
                let d = json_diff(&b, &c, &mut Vec::new(), &mut notes);
                let mut merged = match local::read_local(root) {
                    Some(text) => match local::parse_jsonc(&text) {
                        Ok(v) => v,
                        Err(e) => {
                            plan.blocked
                                .push(format!("{}: {e}", local::DEVCONTAINER_LOCAL));
                            continue;
                        }
                    },
                    None => Value::Mapping(Mapping::new()),
                };
                if let Some(d) = d {
                    merge_yaml(&mut merged, &d);
                    plan.devcontainer_local =
                        Some(format!("{}\n", serde_json::to_string_pretty(&merged)?));
                }
                // a change the local file cannot carry stays an edit: the next update stops on
                // it again rather than drop it without --force
                let all_moved = !notes
                    .iter()
                    .any(|n| matches!(n.kind, Kind::Removed | Kind::Protected));
                plan.moves.push((path, local::DEVCONTAINER_LOCAL, notes));
                if all_moved {
                    plan.settled.push(path);
                }
            }
            ".devcontainer/Dockerfile" => {
                if root.join(local::DOCKERFILE_LOCAL).exists() {
                    plan.blocked.push(crate::i18n::tf(
                        "sgw.migrate.dockerfile_local_exists",
                        &[("file", local::DOCKERFILE_LOCAL), ("from", path)],
                    ));
                    continue;
                }
                let Some(text) = dockerfile_on_sgw_base(&cur) else {
                    plan.blocked.push(crate::i18n::tf(
                        "sgw.migrate.dockerfile_no_base",
                        &[("file", path)],
                    ));
                    continue;
                };
                plan.dockerfile_local = Some(text);
                let select: Value = serde_yaml_ng::from_str(
                    "services:\n  dev:\n    build:\n      dockerfile: Dockerfile.local\n",
                )?;
                merge_yaml(&mut fragment, &select);
                plan.moves.push((
                    path,
                    local::DOCKERFILE_LOCAL,
                    vec![Note {
                        path: "services.dev.build.dockerfile".into(),
                        kind: Kind::Changed,
                        marked: false,
                    }],
                ));
                plan.settled.push(path);
            }
            ".devcontainer/scripts/post-create.sh" => match appended(tpl, &cur) {
                Some(steps) if !root.join(local::POST_CREATE_LOCAL).exists() => {
                    plan.post_create_local = Some(format!(
                        "#!/bin/sh\n# Moved here from post-create.sh by `sgw update --migrate` (#741); sgw never\n# writes this file. post-create.sh runs it last.\nset -e\n{steps}"
                    ));
                    plan.moves
                        .push((path, local::POST_CREATE_LOCAL, Vec::new()));
                    plan.settled.push(path);
                }
                _ => plan.not_moved.push((
                    path,
                    crate::i18n::tf(
                        "sgw.migrate.post_create_by_hand",
                        &[("file", path), ("local", local::POST_CREATE_LOCAL)],
                    ),
                )),
            },
            _ => plan.not_moved.push((
                path,
                match super::update::local_for(path) {
                    Some(l) => {
                        crate::i18n::tf("sgw.migrate.by_hand", &[("file", path), ("local", l)])
                    }
                    None => crate::i18n::tf("sgw.migrate.nowhere", &[("file", path)]),
                },
            )),
        }
    }
    if !fragment.is_null() {
        let existing = read(local::COMPOSE_LOCAL).unwrap_or_default();
        let parsed: Value = match serde_yaml_ng::from_str(&existing) {
            Ok(v) => v,
            Err(e) => {
                plan.blocked.push(format!("{}: {e}", local::COMPOSE_LOCAL));
                Value::Null
            }
        };
        let only_comments = parsed.is_null();
        if !only_comments {
            plan.not_moved.push((
                local::COMPOSE_LOCAL,
                crate::i18n::tf(
                    "sgw.migrate.comments_lost",
                    &[("file", local::COMPOSE_LOCAL)],
                ),
            ));
        }
        let mut merged = parsed;
        merge_yaml(&mut merged, &fragment);
        let body = serde_yaml_ng::to_string(&merged)?;
        plan.compose_local = Some(if only_comments {
            format!("{COMPOSE_HEADER}{body}")
        } else {
            body
        });
    }
    Ok(plan)
}

/// `docker compose config --format json` of one stack, as a value, without what #741 added and
/// the Dockerfile dev is built from (a moved Dockerfile is the one difference meant).
pub fn effective(json: &str) -> anyhow::Result<serde_json::Value> {
    let mut v: serde_json::Value = serde_json::from_str(json)?;
    if let Some(build) = v
        .pointer_mut("/services/dev/build")
        .and_then(|b| b.as_object_mut())
    {
        build.remove("dockerfile");
        if let Some(args) = build.get_mut("args").and_then(|a| a.as_object_mut()) {
            args.remove("SGW_BASE");
            if args.is_empty() {
                build.remove("args");
            }
        }
    }
    // lists whose order means nothing to Compose: a project's line in the middle of one comes
    // out of compose.local.yml at its end
    const UNORDERED: &[&str] = &[
        "volumes",
        "ports",
        "cap_add",
        "cap_drop",
        "devices",
        "extra_hosts",
        "security_opt",
        "group_add",
        "expose",
    ];
    if let Some(services) = v.get_mut("services").and_then(|s| s.as_object_mut()) {
        for svc in services.values_mut() {
            let Some(svc) = svc.as_object_mut() else {
                continue;
            };
            for key in UNORDERED {
                if let Some(list) = svc.get_mut(*key).and_then(|l| l.as_array_mut()) {
                    list.sort_by_key(|item| item.to_string());
                }
            }
        }
    }
    Ok(v)
}

/// The dotted paths where two `docker compose config` values differ.
pub fn differences(a: &serde_json::Value, b: &serde_json::Value) -> Vec<String> {
    fn walk(a: &serde_json::Value, b: &serde_json::Value, path: &str, out: &mut Vec<String>) {
        if a == b {
            return;
        }
        match (a, b) {
            (serde_json::Value::Object(x), serde_json::Value::Object(y)) => {
                let mut keys: Vec<&String> = x.keys().chain(y.keys()).collect();
                keys.sort();
                keys.dedup();
                for k in keys {
                    let p = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    walk(
                        x.get(k).unwrap_or(&serde_json::Value::Null),
                        y.get(k).unwrap_or(&serde_json::Value::Null),
                        &p,
                        out,
                    );
                }
            }
            _ => out.push(path.to_string()),
        }
    }
    let mut out = Vec::new();
    walk(a, b, "", &mut out);
    out
}

/// What a note says, in the operator's language.
fn note_line(n: &Note) -> String {
    let word = match n.kind {
        Kind::Added => "sgw.migrate.k_added",
        Kind::Changed => "sgw.migrate.k_changed",
        Kind::Replaced => "sgw.migrate.k_replaced",
        Kind::Reset => "sgw.migrate.k_reset",
        Kind::Removed => "sgw.migrate.k_removed",
        Kind::Protected => "sgw.migrate.k_protected",
    };
    let mark = if n.marked { "⚠ " } else { "" };
    format!("{mark}{}: {}", n.path, crate::i18n::t(word))
}

/// A new directory of this host's own (mode 0700) for the files `--apply` compares.
pub(crate) fn trial_dir() -> anyhow::Result<std::path::PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let base = std::env::temp_dir();
    for n in 0..100u32 {
        let dir = base.join(format!("sgw-migrate-{}-{n}", std::process::id()));
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    anyhow::bail!("no directory for the comparison under {}", base.display())
}

/// `sgw update --migrate [--apply]`.
pub fn run(
    docker: &super::docker::Docker,
    project: &super::project::Project,
    apply: bool,
) -> anyhow::Result<i32> {
    use super::update::{pinned_base_tag, pinned_gateway, render, sgw_files, FileState, SgwToml};
    use crate::i18n::{t, tf};
    let root = &project.root;
    let read = |p: &str| std::fs::read_to_string(root.join(p)).ok();
    let compose = read(".devcontainer/docker-compose.yml").unwrap_or_default();
    let dockerfile = read(".devcontainer/Dockerfile").unwrap_or_default();
    let cur_gw = pinned_gateway(&compose).unwrap_or_else(|| VERSION.to_string());
    let (cur_base, debian) =
        pinned_base_tag(&dockerfile).unwrap_or_else(|| (VERSION.to_string(), None));
    let toml_path = root.join(super::sgwtoml::NAME);
    let recorded = std::fs::read_to_string(&toml_path)
        .ok()
        .map(|s| SgwToml::parse(&s));
    let refuse = |line: String| -> anyhow::Result<i32> {
        eprintln!("{line}");
        eprintln!("{}", t("sgw.update.unchanged"));
        Ok(1)
    };
    let generated = match local::generate(
        super::templates::template_of(local::DEVCONTAINER_JSON),
        local::read_local(root).as_deref(),
    ) {
        Ok(g) => g,
        Err(e) => return refuse(e.line()),
    };
    let files = sgw_files(
        root,
        recorded.as_ref(),
        &generated,
        &cur_gw,
        &cur_base,
        debian,
    );
    let edited: Vec<&'static str> = files
        .iter()
        .filter(|(_, st, ..)| *st == FileState::Edited)
        .map(|(tpl, ..)| tpl.path)
        .collect();
    if edited.is_empty() {
        println!("{}", t("sgw.migrate.none"));
        return Ok(0);
    }
    let plan = plan(root, &edited)?;

    println!("{}", t("sgw.migrate.hdr"));
    for (from, to, notes) in &plan.moves {
        println!("  {from} → {to}");
        for n in notes {
            println!("      {}", note_line(n));
        }
        if !plan.settled.contains(from) {
            println!("      {}", tf("sgw.migrate.kept_edited", &[("file", from)]));
        }
    }
    for (_, line) in &plan.not_moved {
        println!("  {line}");
    }
    if plan.moves.iter().any(|(_, _, n)| {
        n.iter()
            .any(|n| matches!(n.kind, Kind::Reset | Kind::Changed | Kind::Replaced))
    }) {
        println!("{}", t("sgw.migrate.reset_note"));
    }
    if plan
        .moves
        .iter()
        .any(|(_, _, n)| n.iter().any(|n| n.marked))
    {
        println!("{}", t("sgw.migrate.marked_note"));
    }
    let writes: Vec<(&str, &String)> = [
        (local::COMPOSE_LOCAL, plan.compose_local.as_ref()),
        (local::DEVCONTAINER_LOCAL, plan.devcontainer_local.as_ref()),
        (local::DOCKERFILE_LOCAL, plan.dockerfile_local.as_ref()),
        (local::POST_CREATE_LOCAL, plan.post_create_local.as_ref()),
    ]
    .into_iter()
    .filter_map(|(p, c)| c.map(|c| (p, c)))
    .collect();
    println!();
    for (path, content) in &writes {
        println!("--- {path}");
        print!("{content}");
        if !content.ends_with('\n') {
            println!();
        }
    }
    if !plan.blocked.is_empty() {
        println!();
        for b in &plan.blocked {
            eprintln!("{b}");
        }
        if apply {
            eprintln!("{}", t("sgw.update.unchanged"));
            return Ok(1);
        }
    }
    if !apply {
        println!();
        println!("{}", t("sgw.migrate.next_apply"));
        return Ok(0);
    }

    // ---- apply: the effective compose settings first ----
    // The files to compare go to a directory of this host's own, not beside the project's:
    // .devcontainer/ is in the workspace, which dev can write between the write and the read.
    // Compose reads relative paths in them against --project-directory, so the result is the
    // same as beside them. Only the files the change moves out of take this version's template:
    // an unedited one is rewritten by `sgw update` anyway, and its change is sgw's
    if let Some(new_local) = &plan.compose_local {
        let dir = &project.compose_dir;
        let scratch = trial_dir()?;
        let mut trial: Vec<(std::path::PathBuf, String)> =
            vec![(scratch.join(local::COMPOSE_LOCAL_NAME), new_local.clone())];
        let mut after: Vec<String> = Vec::new();
        for name in ["docker-compose.yml", "docker-compose.relay.yml"] {
            let rel = format!(".devcontainer/{name}");
            if plan.settled.contains(&rel.as_str()) {
                let want = super::templates::template_of(&rel);
                let path = scratch.join(name);
                after.push(path.display().to_string());
                trial.push((path, render(want, &cur_gw, &cur_base, debian)));
            } else if dir.join(name).is_file() {
                after.push(dir.join(name).display().to_string());
            }
        }
        after.push(
            scratch
                .join(local::COMPOSE_LOCAL_NAME)
                .display()
                .to_string(),
        );
        let before: Vec<String> = [
            "docker-compose.yml",
            "docker-compose.relay.yml",
            local::COMPOSE_LOCAL_NAME,
        ]
        .into_iter()
        .filter(|f| dir.join(f).is_file())
        .map(str::to_string)
        .collect();
        let compared = (|| -> anyhow::Result<Vec<String>> {
            for (path, content) in &trial {
                std::fs::write(path, content)?;
            }
            let b = docker.compose_config(dir, &before)?;
            let a = docker.compose_config(dir, &after)?;
            Ok(differences(&effective(&b)?, &effective(&a)?))
        })();
        let _ = std::fs::remove_dir_all(&scratch);
        match compared {
            Err(e) => {
                return refuse(tf(
                    "sgw.migrate.compare_failed",
                    &[("error", &format!("{e:#}"))],
                ))
            }
            Ok(diffs) if !diffs.is_empty() => {
                eprintln!("{}", t("sgw.migrate.differs"));
                for d in &diffs {
                    eprintln!("  {d}");
                }
                eprintln!("{}", t("sgw.update.unchanged"));
                return Ok(1);
            }
            Ok(_) => println!("{}", t("sgw.migrate.same")),
        }
    }
    // the project's files, compose.local.yml first (devcontainer.json lists it)
    for (path, content) in &writes {
        let dest = root.join(path);
        if let Some(d) = dest.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(&dest, content)?;
        println!("{}", tf("sgw.update.wrote", &[("file", path)]));
    }
    // each of sgw's files the change moved out of is sgw's as it stands: the next update
    // rewrites it without --force
    let mut toml = recorded.unwrap_or_else(|| SgwToml {
        version: cur_gw.clone(),
        template: VERSION.to_string(),
        pinned: true,
        ..SgwToml::default()
    });
    for path in &plan.settled {
        if let Some(cur) = read(path) {
            toml.files.insert(
                (*path).to_string(),
                super::sgwtoml::sha256_hex(without_debian(&cur).as_bytes()),
            );
        }
    }
    std::fs::write(&toml_path, toml.render())?;
    println!(
        "{}",
        tf("sgw.update.wrote", &[("file", super::sgwtoml::NAME)])
    );
    println!();
    println!("{}", t("sgw.migrate.next"));
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn yaml(s: &str) -> Value {
        serde_yaml_ng::from_str(s).unwrap()
    }

    fn diff(b: &str, c: &str) -> (String, Vec<Note>) {
        let mut notes = Vec::new();
        let d = compose_diff(&yaml(b), &yaml(c), &mut Vec::new(), &mut notes);
        (
            d.map(|d| serde_yaml_ng::to_string(&d).unwrap())
                .unwrap_or_default(),
            notes,
        )
    }

    const BASE: &str = "services:\n  sekimore-gw:\n    ports:\n      - \"127.0.0.1:8080:8080\"\n  dev:\n    command: sleep infinity\n    environment:\n      - A=1\n      - B=2\n    volumes:\n      - x:/x\n      - ..:/workspace:cached\n    dns:\n      - 127.0.0.1\n    build:\n      context: .\n      dockerfile: Dockerfile\n      args:\n        SGW_BASE: b\n";

    #[test]
    fn additions_move_as_additions_and_the_rest_as_compose_merges_it() {
        // an environment variable added and one changed: list entries, merged by key
        let (d, notes) = diff(
            BASE,
            &BASE.replace("      - B=2\n", "      - B=3\n      - C=4\n"),
        );
        assert_eq!(
            d,
            "services:\n  dev:\n    environment:\n    - B=3\n    - C=4\n"
        );
        // B is sgw's, with another value: a change
        assert_eq!(notes[0].kind, Kind::Changed);
        let (_, notes) = diff(
            BASE,
            &BASE.replace("      - B=2\n", "      - B=2\n      - C=4\n"),
        );
        assert_eq!(notes[0].kind, Kind::Added);
        // under a top-level network or volume, at any depth: marked
        let nets = "networks:\n  internet:\n    driver: bridge\n";
        let (_, notes) = diff(nets, &format!("{nets}    driver_opts:\n      x: y\n"));
        assert!(notes[0].marked, "{notes:?}");
        // a volume added: only it
        let (d, _) = diff(
            BASE,
            &BASE.replace(
                "      - ..:/workspace:cached\n",
                "      - ..:/workspace:cached\n      - ../data:/data:ro\n",
            ),
        );
        assert_eq!(
            d,
            "services:\n  dev:\n    volumes:\n    - ../data:/data:ro\n"
        );
        // a volume removed: the list replaced whole
        let (d, notes) = diff(BASE, &BASE.replace("      - x:/x\n", ""));
        assert_eq!(
            d,
            "services:\n  dev:\n    volumes: !override\n    - ..:/workspace:cached\n"
        );
        assert_eq!((notes[0].kind, notes[0].marked), (Kind::Replaced, true));
        // a key removed: reset
        let (d, notes) = diff(BASE, &BASE.replace("    dns:\n      - 127.0.0.1\n", ""));
        assert_eq!(d, "services:\n  dev:\n    dns: !reset null\n");
        assert_eq!(notes[0].path, "services.dev.dns");
        // the gateway's port: marked
        let (d, notes) = diff(BASE, &BASE.replace("127.0.0.1:8080:8080", "8080:8080"));
        assert_eq!(
            d,
            "services:\n  sekimore-gw:\n    ports: !override\n    - 8080:8080\n"
        );
        assert!(notes[0].marked);
        // a command is replaced by Compose: written as it is
        let (d, _) = diff(BASE, &BASE.replace("sleep infinity", "sleep 1"));
        assert_eq!(d, "services:\n  dev:\n    command: sleep 1\n");
        // the same items in another order: nothing
        let (d, notes) = diff(
            BASE,
            &BASE.replace("      - A=1\n      - B=2\n", "      - B=2\n      - A=1\n"),
        );
        assert_eq!((d.as_str(), notes.len()), ("", 0));
        // a service of the project's: added whole, and marked
        let (d, notes) = diff(BASE, &format!("{BASE}  db:\n    image: postgres:17\n"));
        assert_eq!(d, "services:\n  db:\n    image: postgres:17\n");
        assert!(notes[0].marked);
    }

    /// What #741 added to sgw's compose is not removed from a project that never had it.
    #[test]
    fn sgw_base_is_never_reset() {
        let (d, notes) = diff(
            BASE,
            &BASE.replace("      args:\n        SGW_BASE: b\n", ""),
        );
        assert_eq!((d.as_str(), notes.len()), ("", 0));
        // beside an arg of the project's own: that one stays, SGW_BASE is not reset
        let (d, _) = diff(
            BASE,
            &BASE.replace("        SGW_BASE: b\n", "        PYTHON_VERSION: 3.12.8\n"),
        );
        assert_eq!(
            d,
            "services:\n  dev:\n    build:\n      args:\n        PYTHON_VERSION: 3.12.8\n"
        );
        // an arg sgw had besides it, removed: reset
        let two = BASE.replace(
            "        SGW_BASE: b\n",
            "        SGW_BASE: b\n        OTHER: o\n",
        );
        let (d, _) = diff(
            &two,
            &BASE.replace("      args:\n        SGW_BASE: b\n", ""),
        );
        assert_eq!(
            d,
            "services:\n  dev:\n    build:\n      args:\n        OTHER: !reset null\n"
        );
    }

    #[test]
    fn devcontainer_json_moves_what_the_merge_can_carry() {
        let tpl = super::super::templates::template_of(local::DEVCONTAINER_JSON);
        let cur = tpl
            .replace(
                "\"sgw-sample | Secure Dev Environment\"",
                "\"example | Dev\"",
            )
            .replace(", \"compose.local.yml\"]", "]")
            .replace("\"esbenp.prettier-vscode\"", "\"rust-lang.rust-analyzer\"")
            .replace(
                "\"postStartCommand\": \"sgw-post-start\"",
                "\"postStartCommand\": \"sgw-post-start && echo hi\"",
            );
        let mut notes = Vec::new();
        let d = json_diff(
            &local::parse_jsonc(tpl).unwrap(),
            &local::parse_jsonc(&cur).unwrap(),
            &mut Vec::new(),
            &mut notes,
        )
        .unwrap();
        assert_eq!(d["name"], Value::String("example | Dev".into()));
        assert_eq!(
            d["customizations"]["vscode"]["extensions"],
            yaml("[rust-lang.rust-analyzer]")
        );
        let kinds: Vec<(String, Kind)> = notes.iter().map(|n| (n.path.clone(), n.kind)).collect();
        assert!(
            kinds.contains(&("customizations.vscode.extensions".into(), Kind::Removed)),
            "{kinds:?}"
        );
        assert!(
            kinds.contains(&("postStartCommand".into(), Kind::Protected)),
            "{kinds:?}"
        );
        assert!(
            !kinds.iter().any(|(p, _)| p == "dockerComposeFile"),
            "{kinds:?}"
        );
        // a compose file of the project's own in the list: said, not dropped
        let extra = tpl.replace(", \"compose.local.yml\"]", ", \"docker-compose.db.yml\"]");
        let mut notes = Vec::new();
        json_diff(
            &local::parse_jsonc(tpl).unwrap(),
            &local::parse_jsonc(&extra).unwrap(),
            &mut Vec::new(),
            &mut notes,
        );
        assert_eq!(notes[0].path, "dockerComposeFile");
        assert_eq!(notes[0].kind, Kind::Protected);
        // and what it moves generates cleanly
        let local_text = serde_json::to_string(&d).unwrap();
        assert!(local::generate(tpl, Some(&local_text)).is_ok());
    }

    #[test]
    fn a_dockerfile_takes_its_base_from_sgw_base() {
        let df = "# syntax=docker/dockerfile:1.7\nFROM ghcr.io/amakata/sgw-lang-php:8.3.26-1-bookworm AS php\nFROM ghcr.io/amakata/sgw-devcontainer-base:0.3.1-trixie AS dev\nRUN true\n";
        assert_eq!(
            dockerfile_on_sgw_base(df).unwrap(),
            "# syntax=docker/dockerfile:1.7\nARG SGW_BASE\nFROM ghcr.io/amakata/sgw-lang-php:8.3.26-1-bookworm AS php\nFROM ${SGW_BASE} AS dev\nRUN true\n"
        );
        assert_eq!(dockerfile_on_sgw_base("FROM debian\n"), None);
        let flags = "FROM --platform=linux/amd64 ghcr.io/amakata/sgw-devcontainer-base:0.3.1\n";
        assert_eq!(
            dockerfile_on_sgw_base(flags).unwrap(),
            "ARG SGW_BASE\nFROM --platform=linux/amd64 ${SGW_BASE}\n"
        );
    }

    #[test]
    fn steps_appended_to_post_create_move_and_others_do_not() {
        // a line of the template taken out is not an addition at the end
        let tpl0 = "#!/bin/zsh\nset -e\necho start\necho done\n";
        assert_eq!(
            appended(tpl0, "#!/bin/zsh\necho start\necho done\nmake setup\n"),
            None
        );
        // an older file without what #741 added to the template: its steps still move
        let tpl741 = "#!/bin/zsh\n# Written by sgw: `sgw update` rewrites this file. Do not edit it.\nset -e\necho start\nlocal_steps=x\nif [ -x \"$local_steps\" ]; then\nfi\n";
        assert_eq!(
            appended(tpl741, "#!/bin/zsh\nset -e\necho start\nmake setup\n").as_deref(),
            Some("make setup\n")
        );
        let tpl = "#!/bin/zsh\nset -e\necho start\necho done\n";
        assert_eq!(
            appended(
                tpl,
                "#!/bin/zsh\nset -e\necho start\necho done\nmake setup\n"
            )
            .as_deref(),
            Some("make setup\n")
        );
        assert_eq!(
            appended(tpl, "#!/bin/zsh\nset -e\necho mine\necho done\n"),
            None
        );
        assert_eq!(appended(tpl, tpl), None);
    }

    #[test]
    fn the_comparison_leaves_out_the_dockerfile_and_sgw_base_alone() {
        let before = r#"{"services":{"dev":{"build":{"context":"/p/.devcontainer","dockerfile":"Dockerfile"},"environment":{"A":"1"}}}}"#;
        let after = r#"{"services":{"dev":{"build":{"context":"/p/.devcontainer","dockerfile":"Dockerfile.local","args":{"SGW_BASE":"b"}},"environment":{"A":"1"}}}}"#;
        assert_eq!(effective(before).unwrap(), effective(after).unwrap());
        // a volume in the middle comes out of compose.local.yml at the end: the same
        let mid =
            r#"{"services":{"dev":{"volumes":[{"target":"/a"},{"target":"/b"},{"target":"/c"}]}}}"#;
        let end =
            r#"{"services":{"dev":{"volumes":[{"target":"/a"},{"target":"/c"},{"target":"/b"}]}}}"#;
        assert_eq!(effective(mid).unwrap(), effective(end).unwrap());
        // dns keeps its order
        let d1 = r#"{"services":{"dev":{"dns":["1.1.1.1","127.0.0.1"]}}}"#;
        let d2 = r#"{"services":{"dev":{"dns":["127.0.0.1","1.1.1.1"]}}}"#;
        assert_ne!(effective(d1).unwrap(), effective(d2).unwrap());
        let other = after.replace("\"A\":\"1\"", "\"A\":\"2\"");
        assert_eq!(
            differences(&effective(before).unwrap(), &effective(&other).unwrap()),
            ["services.dev.environment.A"]
        );
    }
}
