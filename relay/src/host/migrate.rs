//! #741: `sgw update --migrate`: a project's edits to sgw's files, moved into the project's own
//! files once, so that `sgw update` can rewrite sgw's files from then on.
//!
//! The baseline of a compose file is the template the project was given: the release sgw.toml
//! records (`template`), from `history`, when its sha is the one recorded for the file. A key sgw
//! added or changed since is then not the project's, and a change both made is listed, not moved
//! (`Kind::Conflict`). Without that baseline nothing of the compose file is moved: a removal, a
//! change or an addition could be sgw's (`Kind::Unsure`). The pins and the Debian are taken
//! off every side (`update::file_state` reads them the same way).
//!
//! - docker-compose.yml, docker-compose.relay.yml: the YAML difference goes to
//!   `compose.local.yml`, which Compose merges over sgw's files: a key added or changed is
//!   written; a list the project only added to gets the additions; any other list is replaced
//!   whole (`!override`); a key the project removed is removed again (`!reset`). A service's
//!   `environment`, `labels` and `annotations` are read as maps, variable by variable (#840):
//!   Compose merges them by key, and the relay file adds to dev's, so they are never
//!   `!override` or `!reset`. A variable removed (or the whole key) is listed, not moved
//!   (`!reset` does not remove one entry of sgw's list form), and one of sgw's own that this
//!   version dropped goes with sgw's file. A service's `volumes` go the same way mount by
//!   mount, keyed by target as Compose merges them (#878): a mount added or changed is a plain
//!   entry, one removed (and a volume of sgw's removed) is listed and comes back; a list whose
//!   targets are not read exactly in each file stays a list. What the project changed as sgw
//!   did since is listed as this version's. Changes to the gateway, to networking and to privileges are marked,
//!   but the gateway's port moved within this host's loopback on both sides (#785, #874). A
//!   file with a change listed and not moved (but those) is not moved at all. A conflict is
//!   listed with the lines that keep the project's value over sgw's (`mine_at`), which
//!   `--take-mine <path>` writes (#874). `--apply` then checks with `docker compose config`
//!   that the project's files and the baseline under the new compose.local.yml give the same
//!   settings, but for those listed (`Kind::expected`), that what it writes loads and has each
//!   conflict taken as the project's files do, before it writes anything.
//! - devcontainer.json: the JSON difference from the template the project was given (a 0.2
//!   release's, #888; this version's when sgw.toml does not say) goes to
//!   `devcontainer.local.json` (merged in by `local::generate`, which adds to lists and has no
//!   removal): additions and changes move, removals and what the file may not set
//!   (`local::allowed_part`) are listed.
//! - Dockerfile: any difference moves the whole file to `Dockerfile.local`, its base `FROM`
//!   becoming `ARG SGW_BASE` / `FROM ${SGW_BASE}`, selected in `compose.local.yml`. While
//!   docker-compose.yml, which sets SGW_BASE, is not moved, it waits, and the rest moves (#874).
//! - scripts/post-create.sh: lines the project added at the end go to `post-create.local.sh`.
//! - anything else (the samples, the Squid template): listed, with where it belongs.
//!
//! `--apply` writes the project's files, then each of sgw's files it moved out of as this version
//! has it at the project's pins (a Rebuild before the next update builds what was compared,
//! and `FROM ${SGW_BASE}` has its value), and records those in sgw.toml. What stops it (a file
//! it cannot read, a Dockerfile.local already there, a keyed list compose.local.yml has with a
//! tag) stops every file.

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
    /// the same path, key by key (a key can hold a dot)
    pub keys: Vec<String>,
    pub kind: Kind,
    /// it touches the gateway, networking or privileges
    pub marked: bool,
    /// #874: the gateway's ports, on this host's loopback on both sides (#785): not marked
    pub loopback: bool,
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
    /// a key or list items the project removed, which the local file cannot remove: not moved,
    /// and the file moves all the same (it comes back with sgw's file)
    Removed,
    /// a setting `devcontainer.local.json` may not set: not moved
    Protected,
    /// #741: a key sgw changed too since the template the project was given: not moved
    Conflict,
    /// #741: without the template the project was given, a removal or a change that may be
    /// sgw's: not moved
    Unsure,
    /// #840: a variable of sgw's own (a release shipped it) that this version's file no longer
    /// has: not moved, it goes with sgw's file
    Dropped,
    /// #840: the same, but the project had changed its value: that value goes too
    DroppedChanged,
    /// #840: without the template the project was given, a variable of sgw's file the project's
    /// lacks (removed by the project, or added by sgw since): not moved, it comes with sgw's file
    Absent,
    /// what the project changed as sgw did since (a key both removed, a port both narrowed):
    /// this version's file has it, nothing to move
    Same,
    /// #874: a conflict the operator named with `--take-mine`: the project's value moves, and
    /// replaces sgw's (`!override`, or `!reset` for a key the project removed)
    Taken,
}

impl Kind {
    /// A difference `--apply`'s `docker compose config` comparison is meant to find: the
    /// baseline has it as it was, and sgw's file written has it as this version does.
    fn expected(self) -> bool {
        matches!(
            self,
            Kind::Removed | Kind::Dropped | Kind::DroppedChanged | Kind::Absent | Kind::Same
        )
    }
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
                keys: path.to_vec(),
                kind: Kind::Reset,
                marked: marked(path),
                loopback: false,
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

/// The lists of a service Compose merges entry by entry: by the key before `=` (#840), and
/// `volumes` by mount target (#878). They are read as maps, so that each entry is a key of its
/// own.
const KEYED: &[&str] = &["environment", "labels", "annotations", VOLUMES];

/// The keyed list whose entries are mounts, keyed by their target (#878).
const VOLUMES: &str = "volumes";

/// `path` is a keyed list of a service (`services.<name>.environment`).
fn in_keyed(path: &[String]) -> bool {
    path.len() == 3 && path[0] == "services" && KEYED.contains(&path[2].as_str())
}

/// `path` is a volume of the stack (`volumes.pnpm-store`), which a mount names.
fn top_level_volume(path: &[String]) -> bool {
    path.len() == 2 && path[0] == VOLUMES
}

/// `path` is one entry of a keyed list (`services.<name>.volumes./data`): compared, moved and
/// kept whole, never key by key within it (a long-syntax mount without its `target` is none).
fn keyed_entry(path: &[String]) -> bool {
    path.len() == 4 && in_keyed(&path[..3])
}

/// The mount target of a service's `volumes` entry, as Compose merges by it: the long syntax's
/// `target`, or the short syntax's (`[SOURCE:]TARGET[:MODE]`). A colon inside `${…}`
/// (`${SRC:-/x}:/y`) is the variable's. None for what is not read exactly.
fn volume_target(entry: &Value) -> Option<String> {
    let s = match entry {
        Value::Mapping(m) => return target_key(m.get("target")?.as_str()?),
        Value::String(s) => s,
        _ => return None,
    };
    // a Windows drive (`C:\Users\me:/data`) is the source's, as compose-go reads it
    let drive = s.len() >= 3
        && s.as_bytes()[0].is_ascii_alphabetic()
        && s.as_bytes()[1] == b':'
        && matches!(s.as_bytes()[2], b'\\' | b'/');
    let mut parts = vec![if drive {
        s[..2].to_string()
    } else {
        String::new()
    }];
    let mut depth = 0usize;
    let mut chars = s[if drive { 2 } else { 0 }..].chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '$' if chars.peek() == Some(&'{') => {
                depth += 1;
                parts.last_mut()?.push(c);
                parts.last_mut()?.push(chars.next()?);
                continue;
            }
            '}' if depth > 0 => depth -= 1,
            ':' if depth == 0 => {
                parts.push(String::new());
                continue;
            }
            _ => {}
        }
        parts.last_mut()?.push(c);
    }
    if depth > 0 {
        return None;
    }
    let target = match parts.as_slice() {
        [t] if !drive => t,
        [_, t] | [_, t, _] => t,
        _ => return None,
    };
    target_key(target)
}

/// A mount target as Compose reads it: without a trailing `/` (`/data/` is `/data`). None for
/// one with a variable in it, whose value only Compose knows: that list is left a list.
fn target_key(target: &str) -> Option<String> {
    if target.is_empty() || target.contains('$') {
        return None;
    }
    let t = target.trim_end_matches('/');
    Some(if t.is_empty() { "/" } else { t }.to_string())
}

/// A service's `volumes` as a map by mount target, or None when an entry's target is not read
/// exactly or two entries share one: such a list is left a list.
fn volumes_by_target(items: &[Value]) -> Option<Mapping> {
    let mut m = Mapping::new();
    for item in items {
        let target = Value::String(volume_target(item)?);
        if m.insert(target, item.clone()).is_some() {
            return None;
        }
    }
    Some(m)
}

/// Each keyed list of each service in `v` as a map (`KEY=value` → `KEY: value`, `KEY` →
/// `KEY: null`; a mount → `TARGET: <the entry>`), as Compose reads it. A list with an entry that
/// is not a string (a mount whose target is not read) stays a list, as does one at a path in
/// `skip`.
fn keyed_as_maps_but(v: &mut Value, skip: &[Vec<String>]) {
    for_each_keyed(v, |path, list| {
        if skip.iter().any(|k| path_is(k, &path)) {
            return;
        }
        let Value::Sequence(items) = list else { return };
        if path[2] == VOLUMES {
            if let Some(m) = volumes_by_target(items) {
                *list = Value::Mapping(m);
            }
            return;
        }
        let mut m = Mapping::new();
        for item in items.iter() {
            let Some(s) = item.as_str() else { return };
            let (k, val) = match s.split_once('=') {
                Some((k, val)) => (k, Value::String(val.to_string())),
                None => (s, Value::Null),
            };
            m.insert(Value::String(k.to_string()), val);
        }
        *list = Value::Mapping(m);
    });
}

fn keyed_as_maps(v: &mut Value) {
    keyed_as_maps_but(v, &[]);
}

/// #878: the services' `volumes` that one of `files` has as a list not read by target: in each
/// of them it stays a list, so that the files are compared alike (a map on one side and a list
/// on the other would read as a change of the whole).
fn volumes_not_keyed(files: &[&Value]) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = Vec::new();
    for v in files {
        for (path, list) in keyed_entries(v) {
            if path[2] != VOLUMES || out.contains(&path) {
                continue;
            }
            if list
                .as_sequence()
                .is_some_and(|items| volumes_by_target(items).is_none())
            {
                out.push(path);
            }
        }
    }
    out
}

/// Each keyed map of each service in `v` back as a list of `KEY=value` (a mount as its entry),
/// the form sgw's files write: Compose merges it over theirs key by key (target by target) all
/// the same. One at a path in `keep` (a map in the project's own file) stays a map.
fn keyed_as_lists(v: &mut Value, keep: &[Vec<String>]) {
    for_each_keyed(v, |path, map| {
        if keep.iter().any(|k| path_is(k, &path)) {
            return;
        }
        let Value::Mapping(m) = map else { return };
        if path[2] == VOLUMES {
            *map = Value::Sequence(m.values().cloned().collect());
            return;
        }
        let mut items = Vec::with_capacity(m.len());
        for (k, val) in m.iter() {
            let k = key_str(k);
            items.push(Value::String(match val {
                Value::Null => k,
                Value::String(s) => format!("{k}={s}"),
                Value::Bool(_) | Value::Number(_) => format!("{k}={}", key_str(val)),
                // a tag (`!reset`) or a nested value: left as the project wrote it
                _ => return,
            }));
        }
        *map = Value::Sequence(items);
    });
}

/// `f` on each keyed list of each service in `v`, with its path (`services`, the service, the
/// key).
fn for_each_keyed(v: &mut Value, mut f: impl FnMut([&str; 3], &mut Value)) {
    let Some(services) = v.get_mut("services").and_then(Value::as_mapping_mut) else {
        return;
    };
    for (name, svc) in services.iter_mut() {
        let name = key_str(name);
        let Some(svc) = svc.as_mapping_mut() else {
            continue;
        };
        for key in KEYED {
            if let Some(list) = svc.get_mut(*key) {
                f(["services", &name, key], list);
            }
        }
    }
}

/// Each keyed list of each service in `v`, with its path.
fn keyed_entries(v: &Value) -> Vec<(Vec<String>, &Value)> {
    let mut out = Vec::new();
    let Some(services) = v.get("services").and_then(Value::as_mapping) else {
        return out;
    };
    for (name, svc) in services {
        for key in KEYED {
            if let Some(list) = svc.get(*key) {
                out.push((
                    vec!["services".into(), key_str(name), key.to_string()],
                    list,
                ));
            }
        }
    }
    out
}

/// The path of each variable of each keyed map in `v` (`services.dev.environment.X`).
fn keyed_paths(v: &Value) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    let Some(services) = v.get("services").and_then(Value::as_mapping) else {
        return out;
    };
    for (name, svc) in services {
        for key in KEYED {
            if let Some(m) = svc.get(*key).and_then(Value::as_mapping) {
                for k in m.keys() {
                    out.push(vec![
                        "services".into(),
                        key_str(name),
                        key.to_string(),
                        key_str(k),
                    ]);
                }
            }
        }
    }
    out
}

/// A key of a keyed list (`services.dev.environment.X`) that a release of sgw shipped in its
/// file `path`: sgw's own variable, not the project's (#840). Not a mount (#878): one the
/// project changed at a target sgw has since dropped is the project's mount there, and stays a
/// conflict to take or leave.
fn shipped_by_sgw(path: &str, keys: &[String]) -> bool {
    keyed_entry(keys)
        && keys[2] != VOLUMES
        && super::history::shipped(path).any(|text| {
            serde_yaml_ng::from_str::<Value>(text).is_ok_and(|mut v| {
                keyed_as_maps(&mut v);
                at_keys(&v, keys).is_some()
            })
        })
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
            keys: path.to_vec(),
            kind,
            marked: marked(path),
            loopback: false,
        })
    };
    // #878: one entry of a keyed list goes whole: a mount Compose replaces by its target, and a
    // part of one (`read_only` alone) would be a mount without one
    if keyed_entry(path) {
        if base == cur {
            return None;
        }
        note(path, Kind::Changed, notes);
        return Some(cur.clone());
    }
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
            // #840: one entry of a keyed list (`environment`, `labels`, #878: a mount of
            // `volumes`) is not removed by `!reset` over sgw's list form, and `!override` would
            // drop what sgw's other files add to it: listed, not moved
            let keyed = in_keyed(path);
            for (k, bv) in b {
                if c.contains_key(k) {
                    continue;
                }
                path.push(key_str(k));
                if keyed || top_level_volume(path) {
                    // #878: and a volume of sgw's (`volumes.pnpm-store`) goes with the mount that
                    // comes back: `!reset` would leave the mount on a volume not defined
                    note(path, Kind::Removed, notes);
                } else if in_keyed(path) {
                    // a whole keyed list removed: `!reset` would drop what sgw's other files add
                    // to it too (the relay file's SEKIMORE_*), so each variable is listed instead
                    match bv {
                        Value::Mapping(vars) => {
                            for var in vars.keys() {
                                path.push(key_str(var));
                                note(path, Kind::Removed, notes);
                                path.pop();
                            }
                        }
                        _ => note(path, Kind::Removed, notes),
                    }
                } else if let Some(r) = reset_but_new_in_741(path, bv, notes) {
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
            if b.iter().all(|v| c.contains(v)) {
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
/// it has no removal. What the local file may not set is `local::allowed_part`'s to judge.
fn json_diff(
    base: &Value,
    cur: &Value,
    path: &mut Vec<String>,
    notes: &mut Vec<Note>,
) -> Option<Value> {
    let note = |path: &[String], kind: Kind, notes: &mut Vec<Note>| {
        notes.push(Note {
            path: path.join("."),
            keys: path.to_vec(),
            kind,
            marked: false,
            loopback: false,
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
    /// devcontainer.json generated from the template and the new devcontainer.local.json
    pub devcontainer_json: Option<String>,
    /// sgw's files the change moved out of: written as this version has them once the
    /// project's files are, and recorded
    pub settled: Vec<&'static str>,
    /// the compose files moved out of, each with the text the project's change was read
    /// against (the template it was given, or this version's), at this version's pins:
    /// `--apply` compares the project's files with these under the new compose.local.yml
    pub baselines: Vec<(&'static str, String)>,
    /// #840: what of a compose file moved out of is listed and not moved (`Kind::expected`), as
    /// `differences` names it: the differences meant. Each with whether it is a map, which
    /// covers what Compose reports beneath it (a variable is a leaf: a label `a` does not
    /// cover a label `a.b`)
    pub expected: Vec<(String, bool)>,
    /// #874: each conflict, by file and path, with the lines of compose.local.yml that keep the
    /// project's value
    pub resolutions: Vec<(&'static str, String, String)>,
    /// #874: the conflicts taken as the project's (`--take-mine`): `--apply` checks that what
    /// it writes has them as the project's files do
    pub taken: Vec<String>,
    /// #874: sgw's files whose change waits for another one left edited: not moved this time,
    /// with the line that says so
    pub waiting: Vec<(&'static str, String)>,
    /// #878: the mounts listed and not moved (`Kind::expected`), by service and target: the
    /// baseline has them, and so the volume of the stack each names (`without_volumes_of`)
    pub mounts_back: Vec<(String, String)>,
}

impl Plan {
    /// `d`, a path `differences` gave, is one of the differences meant.
    pub fn meant(&self, d: &str) -> bool {
        self.expected.iter().any(|(e, map)| {
            d == e
                || (*map
                    && d.strip_prefix(e.as_str())
                        .is_some_and(|r| r.starts_with('.')))
        })
    }
}

/// Where compose.local.yml selects Dockerfile.local.
const DOCKERFILE_KEYS: [&str; 4] = ["services", "dev", "build", "dockerfile"];

/// The first lines of a compose.local.yml `--migrate` wrote from a comment-only one.
const COMPOSE_HEADER: &str = "# Moved here from sgw's compose files by `sgw update --migrate` (#741). sgw never writes\n# this file again. docs/template.md: what goes here.\n";

/// The compose file or devcontainer.json at `path` as the template the project was given had it
/// (`history::given_template`), its pins taken off (`normalized`). sgw.toml is in the
/// workspace, and dev can name another release with its sha. That moves what is listed as the
/// project's, which the operator reads before `--apply`; it reaches nothing compose.local.yml
/// and devcontainer.local.json, which dev can write anyway, do not.
fn baseline(path: &str, recorded: Option<&super::sgwtoml::SgwToml>) -> Option<String> {
    super::history::given_template(path, recorded).map(|t| normalized(&t))
}

/// `baseline`, but none while an older sgw's `<path>.sgw-new` is beside the file (said in
/// `plan`): 0.2's `update --apply` left it there for a file it did not overwrite, and recorded the
/// new template's sha all the same, so the file is not that template plus the project's edits,
/// and sgw's old lines would move as the project's (#888).
fn given_baseline(
    root: &Path,
    path: &'static str,
    recorded: Option<&super::sgwtoml::SgwToml>,
    plan: &mut Plan,
) -> Option<String> {
    let beside = format!("{path}.sgw-new");
    if std::fs::symlink_metadata(root.join(&beside)).is_ok() {
        plan.not_moved.push((
            path,
            crate::i18n::tf(
                "sgw.migrate.unmerged_sgw_new",
                &[("file", path), ("new", &beside)],
            ),
        ));
        return None;
    }
    baseline(path, recorded)
}

/// `keys` taken out of a compose fragment, and the maps left empty by it.
fn remove_at(v: &mut Value, keys: &[String]) {
    let Some((first, rest)) = keys.split_first() else {
        return;
    };
    let Value::Mapping(m) = v else { return };
    if rest.is_empty() {
        m.remove(first.as_str());
        return;
    }
    if let Some(child) = m.get_mut(first.as_str()) {
        remove_at(child, rest);
        if child.as_mapping().is_some_and(|c| c.is_empty()) {
            m.remove(first.as_str());
        }
    }
}

fn at_keys<'a>(v: &'a Value, keys: &[String]) -> Option<&'a Value> {
    keys.iter().try_fold(v, |v, k| match v {
        Value::Mapping(m) => m.get(k.as_str()),
        _ => None,
    })
}

/// `value` put at `keys` in `v`, with the maps on the way.
fn insert_at(v: &mut Value, keys: &[String], value: Value) {
    let Some((first, rest)) = keys.split_first() else {
        *v = value;
        return;
    };
    if !v.is_mapping() {
        *v = Value::Mapping(Mapping::new());
    }
    let Value::Mapping(m) = v else { return };
    let key = Value::String(first.clone());
    if rest.is_empty() {
        m.insert(key, value);
        return;
    }
    let child = m
        .entry(key)
        .or_insert_with(|| Value::Mapping(Mapping::new()));
    insert_at(child, rest, value);
}

/// #874: what compose.local.yml says to have the project's value at `keys` over sgw's file,
/// whatever sgw's is: a list or a map replaced whole (`!override`), a key the project removed
/// removed (`!reset`), a value as it is. A variable of a keyed list, or the whole of one, is
/// merged by key all the same: `!override` would drop what sgw's other files add to it. #878: a
/// mount, by its target, is written as it is: Compose replaces sgw's at that target with it.
fn mine_at(c: &Value, keys: &[String]) -> Value {
    match at_keys(c, keys) {
        None => tagged("reset", Value::Null),
        Some(v @ (Value::Mapping(_) | Value::Sequence(_)))
            if !in_keyed(keys) && !keyed_entry(keys) =>
        {
            tagged("override", v.clone())
        }
        Some(v) => v.clone(),
    }
}

/// The gateway's `ports` at `keys`.
fn gateway_ports(keys: &[String]) -> bool {
    keys.len() == 3
        && keys[0] == "services"
        && keys[1] == super::docker::GATEWAY
        && keys[2] == "ports"
}

/// A ports entry as `docker compose config` gives it in the long form, from the short syntax
/// (`[HOST:]PUBLISHED:TARGET[/PROTOCOL]`, `[::1]:8090:8080`) or the long. None for anything not
/// read exactly: a variable, a range, an address without brackets that holds a colon.
fn port_long(v: &Value) -> Option<serde_json::Map<String, serde_json::Value>> {
    use serde_json::Value as J;
    fn port(s: &str) -> Option<&str> {
        (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then_some(s)
    }
    let mut m = serde_json::Map::new();
    m.insert("mode".into(), J::from("ingress"));
    match v {
        Value::String(s) => {
            let (spec, protocol) = match s.rsplit_once('/') {
                Some((spec, p)) => (spec, p),
                None => (s.as_str(), "tcp"),
            };
            let (ip, rest) = match spec.strip_prefix('[') {
                Some(r) => {
                    let (ip, rest) = r.split_once("]:")?;
                    (Some(ip), rest)
                }
                None => match spec.split(':').count() {
                    3 => {
                        let (ip, rest) = spec.split_once(':')?;
                        (Some(ip), rest)
                    }
                    1 | 2 => (None, spec),
                    _ => return None,
                },
            };
            let (published, target) = match rest.split_once(':') {
                Some((p, t)) => (Some(port(p)?), port(t)?),
                None => (None, port(rest)?),
            };
            if let Some(ip) = ip {
                m.insert("host_ip".into(), J::from(ip));
            }
            m.insert("target".into(), J::from(target.parse::<u16>().ok()?));
            if let Some(p) = published {
                m.insert("published".into(), J::from(p));
            }
            m.insert("protocol".into(), J::from(protocol));
        }
        Value::Mapping(long) => {
            m.insert("protocol".into(), J::from("tcp"));
            for (k, v) in long {
                let k = k.as_str()?;
                let v = match v {
                    Value::String(s) if !s.contains('$') => J::from(s.as_str()),
                    Value::Number(n) if k == "published" => J::from(n.to_string()),
                    Value::Number(n) => J::from(n.as_u64()?),
                    _ => return None,
                };
                m.insert(k.to_string(), v);
            }
            m.get("target")?.as_u64()?;
            // a range or no host port at all is not read as one port of sgw's
            port(m.get("published")?.as_str()?)?;
        }
        _ => return None,
    }
    Some(m)
}

/// #874: the gateway's ports, the project's `mine` and sgw's `theirs`, are each on this host's
/// loopback, and each of the project's is one of sgw's in all but its host address and host
/// port: as #785 reads it, no isolation change. Anything not read exactly is one.
fn loopback_ports(mine: Option<&Value>, theirs: Option<&Value>) -> bool {
    type Entry = serde_json::Map<String, serde_json::Value>;
    let entries = |v: Option<&Value>| -> Option<Vec<Entry>> {
        let list = v?.as_sequence()?;
        if list.is_empty() {
            return None;
        }
        list.iter()
            .map(|e| super::approvals::loopback_part(port_long(e)?))
            .collect()
    };
    match (entries(mine), entries(theirs)) {
        (Some(mine), Some(theirs)) => mine.iter().all(|m| theirs.contains(m)),
        _ => false,
    }
}

/// The fragment of a compose file `c` for compose.local.yml, what was found, and for each
/// conflict the fragment that keeps the project's value (`mine_at`): read against `base` (the
/// template the project was given when `given`, else this version's `new`), with `new` telling
/// sgw's changes since. `shipped` says a variable is one a release of sgw shipped
/// (`shipped_by_sgw`). A conflict whose path is in `take` is taken as the project's (#874).
/// Keyed lists are maps here (`keyed_as_maps`).
fn compose_notes(
    base: &Value,
    new: &Value,
    c: &Value,
    given: bool,
    shipped: impl Fn(&[String]) -> bool,
    take: &[String],
) -> (Option<Value>, Vec<Note>, Vec<(String, Value)>) {
    let mut notes = Vec::new();
    let mut d = compose_diff(base, c, &mut Vec::new(), &mut notes);
    // what the project changed as sgw did since (a port it had narrowed already, a key both
    // removed) is neither the project's nor a conflict: this version has it. Listed, and a
    // difference the comparison is meant to find (the baseline has it as it was)
    if given {
        for n in &mut notes {
            if !n.keys.is_empty() && at_keys(c, &n.keys) == at_keys(new, &n.keys) {
                n.kind = Kind::Same;
                if let Some(d) = d.as_mut() {
                    remove_at(d, &n.keys);
                }
            }
        }
    }
    for n in &mut notes {
        match n.kind {
            Kind::Same => continue,
            // a variable removed is not moved either way: sgw's file brings it back; without
            // the template the project was given, it may be one sgw added since
            Kind::Removed => {
                if !given {
                    n.kind = Kind::Absent;
                }
                continue;
            }
            _ => {}
        }
        let changed = n.kind == Kind::Changed;
        if given {
            // sgw changed it too between the project's template and this one
            if at_keys(base, &n.keys) != at_keys(new, &n.keys) {
                n.kind = Kind::Conflict;
            }
        } else {
            // without the template the project was given, nothing tells the project's from
            // sgw's: an addition can be a key sgw has since removed, which compose.local.yml
            // would bring back
            n.kind = Kind::Unsure;
        }
        // #840: a variable of sgw's own that this version no longer has is sgw's to drop, not
        // the project's to keep
        if matches!(n.kind, Kind::Conflict | Kind::Unsure)
            && at_keys(new, &n.keys).is_none()
            && shipped(&n.keys)
        {
            // with the template the project was given, a change of its value is the project's
            n.kind = if given && changed {
                Kind::DroppedChanged
            } else {
                Kind::Dropped
            };
            if let Some(d) = d.as_mut() {
                remove_at(d, &n.keys);
            }
        }
    }
    // #874: a conflict, with what keeps the project's value; taken when the operator said so
    let mut resolutions = Vec::new();
    for n in &mut notes {
        if n.kind != Kind::Conflict {
            continue;
        }
        let mut one = Value::Mapping(Mapping::new());
        insert_at(&mut one, &n.keys, mine_at(c, &n.keys));
        if take.contains(&n.path) {
            n.kind = Kind::Taken;
            let d = d.get_or_insert_with(|| Value::Mapping(Mapping::new()));
            remove_at(d, &n.keys);
            merge_yaml(d, &one);
        }
        resolutions.push((n.path.clone(), one));
    }
    // #874: the gateway's port moved within the loopback, on both sides, is no isolation
    // change (#785)
    for n in &mut notes {
        if gateway_ports(&n.keys) && loopback_ports(at_keys(c, &n.keys), at_keys(new, &n.keys)) {
            n.marked = false;
            n.loopback = true;
        }
    }
    // and the ones the project left as they were, which go with sgw's file: said
    if given {
        for keys in keyed_paths(c) {
            if at_keys(base, &keys) == at_keys(c, &keys) && at_keys(new, &keys).is_none() {
                notes.push(Note {
                    path: keys.join("."),
                    keys,
                    kind: Kind::Dropped,
                    marked: false,
                    loopback: false,
                });
            }
        }
    }
    if d.as_ref()
        .is_some_and(|d| d.as_mapping().is_some_and(|m| m.is_empty()))
    {
        d = None;
    }
    (d, notes, resolutions)
}

/// The plan for the project at `root`, whose files `edited` are, and whose sgw.toml is
/// `recorded`. The conflicts at the paths `take` are taken as the project's (#874).
pub fn plan(
    root: &Path,
    edited: &[&'static str],
    recorded: Option<&super::sgwtoml::SgwToml>,
    local_text: Option<&str>,
    take: &[String],
) -> anyhow::Result<Plan> {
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
                let old = given_baseline(root, path, recorded, &mut plan);
                let parsed = |text: &str| serde_yaml_ng::from_str::<Value>(text);
                let (mut new, mut base, mut c) = match (
                    parsed(tpl),
                    parsed(old.as_deref().unwrap_or(tpl)),
                    parsed(&cur_n),
                ) {
                    (Ok(n), Ok(b), Ok(c)) => (n, b, c),
                    (Err(e), ..) | (_, Err(e), _) | (.., Err(e)) => {
                        plan.blocked.push(format!("{path}: {e}"));
                        continue;
                    }
                };
                // #840: environment and labels variable by variable, as Compose merges them;
                // #878: volumes mount by mount, where each of the three is read by target
                let skip = volumes_not_keyed(&[&new, &base, &c]);
                for v in [&mut new, &mut base, &mut c] {
                    keyed_as_maps_but(v, &skip);
                }
                let (d, mut notes, resolutions) = compose_notes(
                    &base,
                    &new,
                    &c,
                    old.is_some(),
                    |keys| shipped_by_sgw(path, keys),
                    take,
                );
                for (p, mut one) in resolutions {
                    keyed_as_lists(&mut one, &[]);
                    plan.resolutions
                        .push((path, p, serde_yaml_ng::to_string(&one)?));
                }
                // a file is moved whole or not at all: half of it in compose.local.yml and the
                // rest in sgw's file would be merged twice
                let whole = !notes
                    .iter()
                    .any(|n| matches!(n.kind, Kind::Conflict | Kind::Unsure));
                if whole {
                    if let Some(d) = d {
                        // #878: a service's mounts moved from both compose files, read by
                        // target in one and as a list in the other, would not merge: the second
                        // would replace the first
                        for (p, v) in keyed_entries(&d) {
                            if p[2] != VOLUMES {
                                continue;
                            }
                            if let Some(f) = at_keys(&fragment, &p) {
                                if f.is_mapping() != v.is_mapping() {
                                    plan.blocked.push(crate::i18n::tf(
                                        "sgw.migrate.volumes_forms_clash",
                                        &[("key", &shown(&p.join(".")))],
                                    ));
                                }
                            }
                        }
                        merge_yaml(&mut fragment, &d);
                    }
                    plan.settled.push(path);
                    plan.taken.extend(
                        notes
                            .iter()
                            .filter(|n| n.kind == Kind::Taken)
                            .map(|n| n.path.clone()),
                    );
                    plan.mounts_back.extend(
                        notes
                            .iter()
                            .filter(|n| {
                                n.kind.expected() && keyed_entry(&n.keys) && n.keys[2] == VOLUMES
                            })
                            .map(|n| (n.keys[1].clone(), n.keys[3].clone())),
                    );
                    plan.baselines
                        .push((path, old.unwrap_or_else(|| tpl.to_string())));
                    plan.expected
                        .extend(notes.iter().filter(|n| n.kind.expected()).map(|n| {
                            // #878: a mount is one leaf in the comparison (`effective`), even
                            // in the long syntax: `/data` covers nothing at `/data.d`
                            let map = !keyed_entry(&n.keys)
                                && [&base, &new, &c]
                                    .iter()
                                    .any(|v| at_keys(v, &n.keys).is_some_and(Value::is_mapping));
                            (n.path.clone(), map)
                        }));
                }
                // #874: one taken in a file that does not move is not moved either
                if !whole {
                    for n in notes.iter_mut().filter(|n| n.kind == Kind::Taken) {
                        n.kind = Kind::Conflict;
                    }
                }
                plan.moves.push((path, local::COMPOSE_LOCAL, notes));
            }
            local::DEVCONTAINER_JSON => {
                // #888: the project's edit is the difference from the template it was given (a
                // 0.2 release's), or from this version's when sgw.toml does not say
                let old = given_baseline(root, path, recorded, &mut plan);
                let (b, given, c) = match (
                    local::parse_jsonc(tpl),
                    local::parse_jsonc(old.as_deref().unwrap_or(tpl)),
                    local::parse_jsonc(&cur),
                ) {
                    (Ok(b), Ok(g), Ok(c)) => (b, g, c),
                    (Err(e), ..) | (_, Err(e), _) | (.., Err(e)) => {
                        plan.blocked.push(format!("{path}: {e}"));
                        continue;
                    }
                };
                let mut notes = Vec::new();
                let d = json_diff(&given, &c, &mut Vec::new(), &mut notes);
                let mut merged = match local_text {
                    Some(text) => match local::parse_jsonc(text) {
                        Ok(v) => v,
                        Err(e) => {
                            plan.blocked
                                .push(format!("{}: {e}", local::DEVCONTAINER_LOCAL));
                            continue;
                        }
                    },
                    None => Value::Mapping(Mapping::new()),
                };
                if let Some(d) = &d {
                    merge_yaml(&mut merged, d);
                }
                // what the local file may not set stays out of it, and is listed
                let (kept, refused) = local::allowed_part(&b, &merged);
                for r in refused {
                    match notes.iter_mut().find(|n| {
                        r == n.path
                            || r.starts_with(&format!("{}.", n.path))
                            || n.path.starts_with(&format!("{r}."))
                    }) {
                        Some(n) => n.kind = Kind::Protected,
                        None => notes.push(Note {
                            path: r,
                            keys: Vec::new(),
                            kind: Kind::Protected,
                            marked: false,
                            loopback: false,
                        }),
                    }
                }
                let text = format!("{}\n", serde_json::to_string_pretty(&kept)?);
                // what is written has to generate, or the next update stops on it
                match local::generate(tpl, Some(&text)) {
                    Ok(g) => plan.devcontainer_json = Some(g),
                    Err(e) => {
                        plan.blocked.push(e.line());
                        continue;
                    }
                }
                if d.is_some() {
                    plan.devcontainer_local = Some(text);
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
                if std::fs::symlink_metadata(root.join(local::DOCKERFILE_LOCAL)).is_ok() {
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
                        keys: DOCKERFILE_KEYS.map(String::from).to_vec(),
                        kind: Kind::Changed,
                        marked: false,
                        loopback: false,
                    }],
                ));
                plan.settled.push(path);
            }
            ".devcontainer/scripts/post-create.sh" => match appended(tpl, &cur) {
                Some(steps)
                    if std::fs::symlink_metadata(root.join(local::POST_CREATE_LOCAL)).is_err() =>
                {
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
    // Dockerfile.local takes its base from SGW_BASE, which only this version's
    // docker-compose.yml sets: that file is written too, so it cannot be one left edited. #874:
    // when it is, the Dockerfile waits for it, and the rest moves
    const COMPOSE: &str = ".devcontainer/docker-compose.yml";
    if plan.dockerfile_local.is_some()
        && edited.contains(&COMPOSE)
        && !plan.settled.contains(&COMPOSE)
    {
        const DOCKERFILE: &str = ".devcontainer/Dockerfile";
        plan.dockerfile_local = None;
        plan.settled.retain(|p| *p != DOCKERFILE);
        plan.moves.retain(|(p, ..)| *p != DOCKERFILE);
        remove_at(&mut fragment, &DOCKERFILE_KEYS.map(String::from));
        if fragment.as_mapping().is_some_and(Mapping::is_empty) {
            fragment = Value::Null;
        }
        plan.waiting.push((
            DOCKERFILE,
            crate::i18n::tf(
                "sgw.migrate.dockerfile_waits",
                &[("file", DOCKERFILE), ("compose", COMPOSE)],
            ),
        ));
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
        // the variables merge with the file's own by key, and are written back as lists, but
        // where the file has them as a map already
        let mut merged = parsed;
        let maps: Vec<Vec<String>> = keyed_entries(&merged)
            .into_iter()
            .filter(|(_, v)| v.is_mapping())
            .map(|(p, _)| p)
            .collect();
        keyed_as_maps(&mut merged);
        // one the file has tagged (`environment: !override [...]`) or in a form not read as
        // variables would be replaced by the moved ones, not merged with them. #878: mounts
        // merge by target, or as a plain list onto a plain list (their targets not read in one
        // of sgw's files), which adds to it
        for (p, v) in keyed_entries(&merged) {
            let Some(f) = at_keys(&fragment, &p) else {
                continue;
            };
            let merges = if p[2] == VOLUMES {
                (v.is_mapping() || v.is_sequence())
                    && (f.is_mapping() || f.is_sequence())
                    && !(v.is_sequence() && f.is_mapping())
            } else {
                v.is_mapping()
            };
            if !merges && !v.is_null() {
                plan.blocked.push(crate::i18n::tf(
                    if p[2] == VOLUMES {
                        "sgw.migrate.local_volumes_form"
                    } else {
                        "sgw.migrate.local_keyed_form"
                    },
                    &[
                        ("file", local::COMPOSE_LOCAL),
                        ("key", &shown(&p.join("."))),
                    ],
                ));
            }
            // #878: a mount of the file's own at a target a moved one has would be replaced by
            // it
            if let (true, Value::Mapping(own), Value::Mapping(moved)) = (p[2] == VOLUMES, v, f) {
                for target in own.keys().filter(|t| moved.contains_key(*t)) {
                    plan.blocked.push(crate::i18n::tf(
                        "sgw.migrate.local_volume_target",
                        &[
                            ("file", local::COMPOSE_LOCAL),
                            ("key", &shown(&p.join("."))),
                            ("target", &shown(&key_str(target))),
                        ],
                    ));
                }
            }
        }
        // the mounts moved as a list go onto the file's own as a list
        let listed: Vec<Vec<String>> = keyed_entries(&fragment)
            .into_iter()
            .filter(|(p, v)| p[2] == VOLUMES && v.is_sequence())
            .map(|(p, _)| p)
            .collect();
        for_each_keyed(&mut merged, |path, v| {
            if let (true, Value::Mapping(m)) = (listed.iter().any(|k| path_is(k, &path)), &*v) {
                *v = Value::Sequence(m.values().cloned().collect());
            }
        });
        merge_yaml(&mut merged, &fragment);
        keyed_as_lists(&mut merged, &maps);
        let body = serde_yaml_ng::to_string(&merged)?;
        plan.compose_local = Some(if only_comments {
            format!("{COMPOSE_HEADER}{body}")
        } else {
            body
        });
    }
    Ok(plan)
}

/// `docker compose config --format json` of one stack, as a value, without what #741 added and,
/// when the Dockerfile moved (`dockerfile_moved`), the Dockerfile dev is built from: the one
/// difference meant.
pub fn effective(json: &str, dockerfile_moved: bool) -> anyhow::Result<serde_json::Value> {
    let mut v: serde_json::Value = serde_json::from_str(json)?;
    if let Some(build) = v
        .pointer_mut("/services/dev/build")
        .and_then(|b| b.as_object_mut())
    {
        if dockerfile_moved {
            build.remove("dockerfile");
        }
        if let Some(args) = build.get_mut("args").and_then(|a| a.as_object_mut()) {
            args.remove("SGW_BASE");
            if args.is_empty() {
                build.remove("args");
            }
        }
    }
    // lists whose order means nothing to Compose: a project's line in the middle of one comes
    // out of compose.local.yml at its end. #878: `volumes` by target, each mount one leaf, so
    // that a mount listed as NOT moved is the difference at its own path; with a target read
    // twice or not at all, a list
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
            if let Some(list) = svc.get_mut(VOLUMES) {
                let by_target = list.as_array().and_then(|items| {
                    let mut m = serde_json::Map::new();
                    for item in items {
                        let target = item.get("target")?.as_str()?.to_string();
                        if m.insert(target, serde_json::Value::String(item.to_string()))
                            .is_some()
                        {
                            return None;
                        }
                    }
                    Some(m)
                });
                if let Some(m) = by_target {
                    *list = serde_json::Value::Object(m);
                }
            }
        }
    }
    Ok(v)
}

/// #878: `a`, the baseline's `docker compose config`, without the volume of the stack that
/// each of `mounts` (service, target) names, when `b`, the project's, has no such volume:
/// Compose lists a volume only while a mount names it, so the mount listed as NOT moved brings
/// its volume back with it. A volume `b` has stays, and is compared, and so does one that
/// compose.local.yml as written sets anything of (`set_locally`): what it sets there is not the
/// template's, and would reach the mount that comes back (a name of another volume's).
fn without_volumes_of(
    a: &mut serde_json::Value,
    b: &serde_json::Value,
    mounts: &[(String, String)],
    set_locally: &[String],
) {
    let mut names = Vec::new();
    for (service, target) in mounts {
        let mount = a
            .get("services")
            .and_then(|s| s.get(service))
            .and_then(|s| s.get(VOLUMES))
            .and_then(|v| v.as_array())
            .and_then(|list| {
                list.iter()
                    .find(|m| m.get("target").and_then(|t| t.as_str()) == Some(target.as_str()))
            });
        let Some(m) = mount else { continue };
        if m.get("type").and_then(|t| t.as_str()) != Some("volume") {
            continue;
        }
        if let Some(name) = m.get("source").and_then(|s| s.as_str()) {
            if b.get(VOLUMES).and_then(|v| v.get(name)).is_none()
                && !set_locally.iter().any(|n| n == name)
            {
                names.push(name.to_string());
            }
        }
    }
    if let Some(volumes) = a.get_mut(VOLUMES).and_then(|v| v.as_object_mut()) {
        for name in names {
            volumes.remove(&name);
        }
        if volumes.is_empty() && b.get(VOLUMES).is_none() {
            if let Some(a) = a.as_object_mut() {
                a.remove(VOLUMES);
            }
        }
    }
}

/// The dotted paths where two `docker compose config` values differ.
pub fn differences(a: &serde_json::Value, b: &serde_json::Value) -> Vec<String> {
    fn walk(a: &serde_json::Value, b: &serde_json::Value, path: &str, out: &mut Vec<String>) {
        if a == b {
            return;
        }
        let empty = serde_json::Map::new();
        // a map on one side only (no other file sets the service's `labels`, say): its keys,
        // as against an empty one, unless it is empty itself
        let maps = match (a, b) {
            (serde_json::Value::Object(x), serde_json::Value::Object(y)) => Some((x, y)),
            (serde_json::Value::Object(x), serde_json::Value::Null) if !x.is_empty() => {
                Some((x, &empty))
            }
            (serde_json::Value::Null, serde_json::Value::Object(y)) if !y.is_empty() => {
                Some((&empty, y))
            }
            _ => None,
        };
        match maps {
            Some((x, y)) => {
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
            None => out.push(path.to_string()),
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
        Kind::Conflict => "sgw.migrate.k_conflict",
        Kind::Unsure => "sgw.migrate.k_unsure",
        Kind::Dropped => "sgw.migrate.k_dropped",
        Kind::DroppedChanged => "sgw.migrate.k_dropped_changed",
        Kind::Absent => "sgw.migrate.k_absent",
        Kind::Same => "sgw.migrate.k_same",
        Kind::Taken => "sgw.migrate.k_taken",
    };
    let mark = if n.marked { "⚠ " } else { "" };
    let loopback = if n.loopback {
        format!(" {}", crate::i18n::t("sgw.migrate.loopback"))
    } else {
        String::new()
    };
    format!(
        "{mark}{}: {}{loopback}",
        shown(&n.path),
        crate::i18n::t(word)
    )
}

/// Text of the project's as the terminal shows it: a control character (an escape sequence
/// could hide a line the operator reads before `--apply`) as `?`, line breaks kept.
fn shown(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                '?'
            } else {
                c
            }
        })
        .collect()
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

/// The paths of `v`'s leaves, cut at `depth` keys, each once, in order.
fn key_paths(v: &Value, prefix: &mut Vec<String>, depth: usize, out: &mut Vec<String>) {
    match v {
        Value::Mapping(m) if prefix.len() < depth && !m.is_empty() => {
            for (k, v) in m {
                prefix.push(key_str(k));
                key_paths(v, prefix, depth, out);
                prefix.pop();
            }
        }
        _ if !prefix.is_empty() => {
            let p = prefix.join(".");
            if !out.contains(&p) {
                out.push(p);
            }
        }
        _ => {}
    }
}

/// #839: one line for a file `--migrate` writes: its length, and the keys it sets (compose.local.yml,
/// devcontainer.local.json) or the file of sgw's it comes from.
fn summary(path: &str, content: &str, plan: &Plan) -> String {
    use crate::i18n::tf;
    let lines = content.lines().count().to_string();
    let parsed = if path == local::COMPOSE_LOCAL {
        serde_yaml_ng::from_str::<Value>(content).ok()
    } else if path == local::DEVCONTAINER_LOCAL {
        local::parse_jsonc(content).ok()
    } else {
        None
    };
    match parsed {
        Some(v) => {
            let mut keys = Vec::new();
            key_paths(&v, &mut Vec::new(), 3, &mut keys);
            tf(
                "sgw.migrate.sum_keys",
                &[
                    ("file", path),
                    ("lines", &lines),
                    ("keys", &keys.join(", ")),
                ],
            )
        }
        None => {
            let from = plan
                .moves
                .iter()
                .find(|(_, to, _)| *to == path)
                .map_or("", |(from, ..)| from);
            tf(
                "sgw.migrate.sum_from",
                &[("file", path), ("lines", &lines), ("from", from)],
            )
        }
    }
}

/// `text` as one word of a shell command: as it is when it holds nothing a shell reads, else
/// in single quotes.
fn shell_word(text: &str) -> String {
    if !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/:@+=,".contains(c))
    {
        text.to_string()
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

/// `sgw update --migrate [--apply] [--show] [--take-mine <path>…]`.
pub fn run(
    docker: &super::docker::Docker,
    project: &super::project::Project,
    apply: bool,
    show: bool,
    take: &[String],
) -> anyhow::Result<i32> {
    use super::sgwtoml::sha256_hex;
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
    let local_text = match local::read_local(root) {
        Ok(text) => text,
        Err(e) => return refuse(e.line()),
    };
    let generated = match local::generate(
        super::templates::template_of(local::DEVCONTAINER_JSON),
        local_text.as_deref(),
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
        // #874: nothing is a conflict, so nothing --take-mine names is
        if let Some(p) = take.first() {
            return refuse(shown(&tf("sgw.migrate.take_mine_unknown", &[("path", p)])));
        }
        println!("{}", t("sgw.migrate.none"));
        return Ok(0);
    }
    let plan = plan(
        root,
        &edited,
        recorded.as_ref(),
        local_text.as_deref(),
        take,
    )?;
    // #874: what --take-mine names has to be a conflict it found, and one it takes: a file with
    // another conflict left does not move, nor the one named in it
    // (a path both compose files have is taken in each, and each is checked)
    let conflict =
        |n: &Note, p: &str| matches!(n.kind, Kind::Taken | Kind::Conflict) && n.path == p;
    for p in take {
        let found: Vec<_> = plan
            .moves
            .iter()
            .filter(|(_, _, notes)| notes.iter().any(|n| conflict(n, p)))
            .collect();
        if found.is_empty() {
            return refuse(shown(&tf("sgw.migrate.take_mine_unknown", &[("path", p)])));
        }
        for (from, _, notes) in found {
            let left: Vec<String> = notes
                .iter()
                .filter(|n| n.kind == Kind::Conflict && !take.contains(&n.path))
                .map(|n| format!("--take-mine {}", shell_word(&n.path)))
                .collect();
            if !left.is_empty() {
                return refuse(shown(&tf(
                    "sgw.migrate.take_mine_partial",
                    &[("path", p), ("file", from), ("others", &left.join(" "))],
                )));
            }
        }
    }

    println!("{}", t("sgw.migrate.hdr"));
    for (from, to, notes) in &plan.moves {
        println!("  {from} → {to}");
        let mut conflicts = Vec::new();
        for n in notes {
            println!("      {}", note_line(n));
            // #874: the lines that keep the project's value
            if n.kind != Kind::Conflict {
                continue;
            }
            conflicts.push(format!("--take-mine {}", shell_word(&n.path)));
            if let Some((.., lines)) = plan
                .resolutions
                .iter()
                .find(|(f, p, _)| f == from && *p == n.path)
            {
                println!(
                    "        {}",
                    tf(
                        "sgw.migrate.take_mine_lines",
                        &[("file", local::COMPOSE_LOCAL)]
                    )
                );
                for l in lines.lines() {
                    println!("          {}", shown(l));
                }
            }
        }
        // #874: one command that takes every conflict of the file, which moves only with all
        if !conflicts.is_empty() {
            println!(
                "      {}",
                shown(&tf(
                    "sgw.migrate.take_mine_hint",
                    &[
                        ("args", &conflicts.join(" ")),
                        ("file", local::COMPOSE_LOCAL),
                        ("from", from),
                    ],
                ))
            );
        }
        if !plan.settled.contains(from) {
            // #874: --apply --force would also overwrite what waits for this file. #878: the
            // --take-mine line is the one above, of this file; a file without one (the
            // devcontainer.json) is moved by hand
            let key = match (plan.waiting.is_empty(), conflicts.is_empty()) {
                (true, _) => "sgw.migrate.kept_edited",
                (false, false) => "sgw.migrate.kept_edited_waiting",
                (false, true) => "sgw.migrate.kept_edited_waiting_by_hand",
            };
            println!("      {}", tf(key, &[("file", from)]));
        }
    }
    for (_, line) in plan.not_moved.iter().chain(&plan.waiting) {
        println!("  {line}");
    }
    if plan.moves.iter().any(|(_, _, n)| {
        n.iter().any(|n| {
            matches!(
                n.kind,
                Kind::Reset | Kind::Changed | Kind::Replaced | Kind::Taken
            )
        })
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
    // #874: devcontainer.json written lists compose.local.yml, and Dev Containers stops on a
    // listed file that is not there (a project from 0.3.1 has none): the template's, when no
    // other is written
    let local_template: Option<String> = (plan.compose_local.is_none()
        && plan.settled.contains(&local::DEVCONTAINER_JSON)
        && std::fs::symlink_metadata(root.join(local::COMPOSE_LOCAL)).is_err())
    .then(|| {
        super::templates::PROJECT
            .iter()
            .find(|t| t.path == local::COMPOSE_LOCAL)
            .map(|t| t.content.to_string())
    })
    .flatten();
    let writes: Vec<(&str, &String)> = [
        (
            local::COMPOSE_LOCAL,
            plan.compose_local.as_ref().or(local_template.as_ref()),
        ),
        (local::DEVCONTAINER_LOCAL, plan.devcontainer_local.as_ref()),
        (local::DOCKERFILE_LOCAL, plan.dockerfile_local.as_ref()),
        (local::POST_CREATE_LOCAL, plan.post_create_local.as_ref()),
    ]
    .into_iter()
    .filter_map(|(p, c)| c.map(|c| (p, c)))
    .collect();
    println!();
    if show {
        for (path, content) in &writes {
            println!("--- {path}");
            print!("{}", shown(content));
            if !content.ends_with('\n') {
                println!();
            }
        }
    } else if !writes.is_empty() {
        // #839: what each file holds, in a line; --show prints them whole
        println!("{}", t("sgw.migrate.files_hdr"));
        for (path, content) in &writes {
            println!("  {}", shown(&summary(path, content, &plan)));
        }
    }
    if !plan.blocked.is_empty() {
        println!();
        for b in &plan.blocked {
            eprintln!("{b}");
        }
        // #874: one of these stops every file, not only the one it names
        eprintln!("{}", t("sgw.migrate.all_or_nothing"));
        if apply {
            eprintln!("{}", t("sgw.update.unchanged"));
            return Ok(1);
        }
    }
    if !apply {
        println!();
        println!("{}", t("sgw.migrate.next_apply"));
        // #874: --apply without them would not take them
        if !take.is_empty() {
            let args: Vec<String> = take
                .iter()
                .map(|p| format!("--take-mine {}", shell_word(p)))
                .collect();
            println!(
                "{}",
                shown(&tf(
                    "sgw.migrate.next_apply_take",
                    &[("args", &args.join(" "))]
                ))
            );
        }
        return Ok(0);
    }

    // ---- apply: the effective compose settings first ----
    // The files to compare go to a directory of this host's own, not beside the project's:
    // .devcontainer/ is in the workspace, which dev can write between the write and the read.
    // Compose reads relative paths in them against --project-directory, so the result is the
    // same as beside them.
    //
    // 1. the project's files give the same settings as each file moved out of, read as its
    //    baseline (the template the project was given), under the new compose.local.yml: what
    //    moved is the project's change and nothing else. A moved Dockerfile is the one
    //    difference meant.
    // 2. what is written (this version's files at the project's pins, under the same
    //    compose.local.yml) loads.
    let dir = &project.compose_dir;
    let dockerfile_moved = plan.dockerfile_local.is_some();
    // sgw's compose files `--apply` writes: the ones moved out of, and docker-compose.yml
    // under a moved Dockerfile, for SGW_BASE
    let rewritten = |rel: &str| {
        plan.settled.contains(&rel)
            || (dockerfile_moved && rel == ".devcontainer/docker-compose.yml")
    };
    if let Some(new_local) = &plan.compose_local {
        // #878: without .env, Compose warns of DEVCONTAINER_ID unset at each use and then fails
        // on the env_file: that is said in one line, in place of its warnings
        if !dir.join(".env").is_file() {
            return refuse(tf("sgw.migrate.no_env", &[("file", ".devcontainer/.env")]));
        }
        let scratch = trial_dir()?;
        let names = ["docker-compose.yml", "docker-compose.relay.yml"];
        let mut trial: Vec<(std::path::PathBuf, String)> =
            vec![(scratch.join(local::COMPOSE_LOCAL_NAME), new_local.clone())];
        let mut baseline: Vec<String> = Vec::new();
        let mut written: Vec<String> = Vec::new();
        for name in names {
            let rel = format!(".devcontainer/{name}");
            let own = dir.join(name);
            match plan.baselines.iter().find(|(p, _)| *p == rel) {
                Some((_, text)) => {
                    let path = scratch.join(format!("baseline-{name}"));
                    trial.push((path.clone(), render(text, &cur_gw, &cur_base, debian)));
                    baseline.push(path.display().to_string());
                }
                None if own.is_file() => baseline.push(own.display().to_string()),
                None => {}
            }
            if rewritten(&rel) {
                let want = super::templates::template_of(&rel);
                let path = scratch.join(format!("written-{name}"));
                trial.push((path.clone(), render(want, &cur_gw, &cur_base, debian)));
                written.push(path.display().to_string());
            } else if own.is_file() {
                written.push(own.display().to_string());
            }
        }
        let new_local_path = scratch
            .join(local::COMPOSE_LOCAL_NAME)
            .display()
            .to_string();
        baseline.push(new_local_path.clone());
        written.push(new_local_path);
        let before: Vec<String> = [
            "docker-compose.yml",
            "docker-compose.relay.yml",
            local::COMPOSE_LOCAL_NAME,
        ]
        .into_iter()
        .filter(|f| dir.join(f).is_file())
        .map(str::to_string)
        .collect();
        // #878: the volumes of the stack compose.local.yml as written sets anything of; when
        // that is not read, no volume is left out of the comparison
        let local_volumes: Option<Vec<String>> = serde_yaml_ng::from_str::<Value>(new_local)
            .ok()
            .and_then(|v| match v.get(VOLUMES) {
                None => Some(Vec::new()),
                Some(Value::Mapping(m)) => Some(m.keys().map(key_str).collect()),
                Some(_) => None,
            });
        let compared = (|| -> anyhow::Result<(Vec<String>, Vec<String>)> {
            for (path, content) in &trial {
                std::fs::write(path, content)?;
            }
            let b = effective(&docker.compose_config(dir, &before)?, dockerfile_moved)?;
            let mut a: serde_json::Value =
                serde_json::from_str(&docker.compose_config(dir, &baseline)?)?;
            if let Some(set_locally) = &local_volumes {
                without_volumes_of(&mut a, &b, &plan.mounts_back, set_locally);
            }
            let w = effective(&docker.compose_config(dir, &written)?, dockerfile_moved)?;
            // #874: a conflict taken as the project's differs between the baseline and sgw's
            // file written by definition, so the comparison with the baseline cannot vouch for
            // what is written there: that has it as the project's files do, or nothing is
            // written. None of these is a difference meant
            let taken: Vec<String> = differences(&b, &w)
                .into_iter()
                .filter(|d| {
                    let under =
                        |a: &str, b: &str| a.strip_prefix(b).is_some_and(|r| r.starts_with('.'));
                    plan.taken
                        .iter()
                        .any(|p| d == p || under(d, p) || under(p, d))
                })
                .collect();
            Ok((
                differences(&b, &effective(&a.to_string(), dockerfile_moved)?),
                taken,
            ))
        })();
        let _ = std::fs::remove_dir_all(&scratch);
        match compared {
            Err(e) => {
                return refuse(tf(
                    "sgw.migrate.compare_failed",
                    &[("error", &format!("{e:#}"))],
                ))
            }
            Ok((diffs, taken)) => {
                // #840: the variables listed as not moved are the differences meant
                let (meant, mut other): (Vec<String>, Vec<String>) =
                    diffs.into_iter().partition(|d| plan.meant(d));
                for d in taken {
                    if !other.contains(&d) {
                        other.push(d);
                    }
                }
                if !other.is_empty() {
                    eprintln!("{}", t("sgw.migrate.differs"));
                    for d in &other {
                        eprintln!("  {}", shown(d));
                    }
                    eprintln!("{}", t("sgw.update.unchanged"));
                    return Ok(1);
                }
                if meant.is_empty() {
                    println!("{}", t("sgw.migrate.same"));
                } else {
                    println!(
                        "{}",
                        shown(&tf("sgw.migrate.same_but", &[("keys", &meant.join(", "))]))
                    );
                }
            }
        }
    }
    // Every file written is in the workspace, which dev can write: none goes under a directory
    // that is a link (checked before the first write), and each replaces a link at its name
    // rather than writing where it points (`update::write_file`)
    let mut dests: Vec<&str> = writes.iter().map(|(p, _)| *p).collect();
    dests.extend(files.iter().map(|(tpl, ..)| tpl.path));
    if let Some(link) = dests
        .iter()
        .find_map(|p| super::update::linked_dir(root, p))
    {
        return refuse(tf("sgw.linked_dir", &[("dir", &link)]));
    }
    // the project's files, compose.local.yml first (devcontainer.json lists it)
    for (path, content) in &writes {
        super::update::write_file(&root.join(path), content.as_bytes(), false)?;
        println!("{}", tf("sgw.update.wrote", &[("file", path)]));
    }
    // then sgw's files they moved out of, as this version has them at the project's pins, and
    // recorded as such: the next update reads them as sgw's
    let mut toml = recorded.unwrap_or_else(|| SgwToml {
        version: cur_gw.clone(),
        template: VERSION.to_string(),
        pinned: true,
        ..SgwToml::default()
    });
    let mut settled: Vec<(String, String)> = Vec::new();
    let dcj_written =
        plan.devcontainer_json.is_some() && plan.settled.contains(&local::DEVCONTAINER_JSON);
    for (tpl, st, plugins, _) in &files {
        let rel = tpl.path;
        let want = if rel == local::DEVCONTAINER_JSON {
            match (&plan.devcontainer_json, plan.settled.contains(&rel)) {
                (Some(g), true) => g.clone(),
                _ => continue,
            }
        } else if rel == super::plugins::FILE && dcj_written && *st == FileState::Missing {
            // #874: devcontainer.json written lists it, and Dev Containers stops on a listed
            // file that is not there (a project from 0.3.1 has none): as `sgw update` writes it
            plugins.clone()
        } else if rewritten(rel) {
            tpl.content.to_string()
        } else {
            continue;
        };
        let content = render(&want, &cur_gw, &cur_base, debian);
        super::update::write_file(&root.join(rel), content.as_bytes(), tpl.executable)?;
        settled.push((rel.to_string(), content.clone()));
        println!("{}", tf("sgw.update.wrote", &[("file", rel)]));
        // the bytes written, as `update::file_state` reads a record: sgw.toml's `template`
        // stays the project's, so a record at this version's pins would not be recognised by
        // a later sgw
        toml.files.insert(
            rel.to_string(),
            sha256_hex(without_debian(&content).as_bytes()),
        );
    }
    if dcj_written {
        let text = plan.devcontainer_local.as_deref().or(local_text.as_deref());
        toml.local = Some(std::collections::BTreeMap::from([(
            local::DEVCONTAINER_LOCAL.to_string(),
            local::sha_of(text),
        )]));
    }
    super::update::write_file(&toml_path, toml.render().as_bytes(), false)?;
    // #741: the files of sgw's it wrote, in the host's record; what devcontainer.local.json gives
    // is still confirmed by `sgw update`, which shows it
    super::hostkey::update_record(root, |r| {
        r.files.extend(super::hostkey::shas(
            settled.iter().map(|(p, c)| (p.as_str(), c.as_bytes())),
        ));
    })?;
    println!(
        "{}",
        tf("sgw.update.wrote", &[("file", super::sgwtoml::NAME)])
    );
    println!();
    // #874: a file that waits moves on the next run, and `sgw update --apply --force` before it
    // would drop its change
    println!(
        "{}",
        t(if plan.waiting.is_empty() {
            "sgw.migrate.next"
        } else {
            "sgw.migrate.next_waiting"
        })
    );
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn yaml(s: &str) -> Value {
        serde_yaml_ng::from_str(s).unwrap()
    }

    /// `compose_diff` as `plan` runs it: keyed lists as maps, and written back as lists.
    fn diff(b: &str, c: &str) -> (String, Vec<Note>) {
        let mut notes = Vec::new();
        let (mut b, mut c) = (yaml(b), yaml(c));
        keyed_as_maps(&mut b);
        keyed_as_maps(&mut c);
        let d = compose_diff(&b, &c, &mut Vec::new(), &mut notes);
        (
            d.map(|mut d| {
                keyed_as_lists(&mut d, &[]);
                serde_yaml_ng::to_string(&d).unwrap()
            })
            .unwrap_or_default(),
            notes,
        )
    }

    fn env_key(v: &Value) -> Option<String> {
        let s = v.as_str()?;
        Some(s.split_once('=').map_or(s, |(k, _)| k).to_string())
    }

    const BASE: &str = "services:\n  sekimore-gw:\n    ports:\n      - \"127.0.0.1:8080:8080\"\n  dev:\n    command: sleep infinity\n    environment:\n      - A=1\n      - B=2\n    volumes:\n      - xs:/x\n      - ..:/workspace:cached\n    dns:\n      - 127.0.0.1\n    build:\n      context: .\n      dockerfile: Dockerfile\n      args:\n        SGW_BASE: b\n";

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
        // B is sgw's, with another value: a change; C an addition, each variable on its own
        let kinds: Vec<(&str, Kind)> = notes.iter().map(|n| (n.path.as_str(), n.kind)).collect();
        assert_eq!(
            kinds,
            [
                ("services.dev.environment.B", Kind::Changed),
                ("services.dev.environment.C", Kind::Added)
            ]
        );
        let (_, notes) = diff(
            BASE,
            &BASE.replace("      - B=2\n", "      - B=2\n      - C=4\n"),
        );
        assert_eq!(notes[0].kind, Kind::Added);
        // #840: a variable removed beside one added: the addition moves, the removal is listed
        // and never an !override of the list (the relay file adds to it)
        let (d, notes) = diff(
            BASE,
            &BASE.replace("      - A=1\n      - B=2\n", "      - B=2\n      - C=4\n"),
        );
        assert_eq!(d, "services:\n  dev:\n    environment:\n    - C=4\n");
        let kinds: Vec<(&str, Kind)> = notes.iter().map(|n| (n.path.as_str(), n.kind)).collect();
        assert_eq!(
            kinds,
            [
                ("services.dev.environment.C", Kind::Added),
                ("services.dev.environment.A", Kind::Removed)
            ]
        );
        // only removed: nothing written
        let (d, notes) = diff(BASE, &BASE.replace("      - A=1\n", ""));
        assert_eq!((d.as_str(), notes[0].kind), ("", Kind::Removed));
        // labels the same, and a map the project wrote in place of sgw's list: by key
        let labelled = BASE.replace(
            "    dns:\n",
            "    labels:\n      - a=1\n      - b=2\n    dns:\n",
        );
        let (d, notes) = diff(
            &labelled,
            &labelled.replace("      - a=1\n      - b=2\n", "      b: \"3\"\n"),
        );
        assert_eq!(d, "services:\n  dev:\n    labels:\n    - b=3\n");
        let kinds: Vec<(&str, Kind)> = notes.iter().map(|n| (n.path.as_str(), n.kind)).collect();
        assert_eq!(
            kinds,
            [
                ("services.dev.labels.b", Kind::Changed),
                ("services.dev.labels.a", Kind::Removed)
            ]
        );
        assert!(!d.contains("!override"));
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
        // #878: a volume removed: listed, never an !override of the list (the relay file adds
        // to it), and marked
        let (d, notes) = diff(BASE, &BASE.replace("      - xs:/x\n", ""));
        assert_eq!(d, "");
        assert_eq!(
            (notes[0].path.as_str(), notes[0].kind, notes[0].marked),
            ("services.dev.volumes./x", Kind::Removed, true)
        );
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

    /// Compose's merge of a later file over an earlier one, as far as `compose_diff` writes for
    /// it. The rules were seen on Docker Compose 5.8.1 (`docker compose config` over the
    /// template and a compose.local.yml, by hand, for #741): `!reset` removes the key,
    /// `!override` replaces the value, maps merge key by key, `environment` merges by
    /// variable, `volumes` by target, `command` / `entrypoint` / `healthcheck.test` are
    /// replaced, other lists (`ports`, `cap_add`, `dns`) are added to.
    fn compose_merge(base: &mut Value, over: &Value, key: &str) {
        fn untag(v: &Value) -> Value {
            match v {
                Value::Tagged(t) => untag(&t.value),
                Value::Mapping(m) => {
                    Value::Mapping(m.iter().map(|(k, v)| (k.clone(), untag(v))).collect())
                }
                Value::Sequence(s) => Value::Sequence(s.iter().map(untag).collect()),
                v => v.clone(),
            }
        }
        match (base, over) {
            (Value::Mapping(b), Value::Mapping(o)) => {
                for (k, v) in o {
                    let name = key_str(k);
                    match v {
                        Value::Tagged(t) if t.tag == "reset" => {
                            b.remove(k);
                        }
                        Value::Tagged(t) if t.tag == "override" => {
                            b.insert(k.clone(), untag(&t.value));
                        }
                        v => match b.get_mut(k) {
                            Some(existing) => compose_merge(existing, v, &name),
                            None => {
                                b.insert(k.clone(), untag(v));
                            }
                        },
                    }
                }
            }
            (Value::Sequence(b), Value::Sequence(o)) => match key {
                "command" | "entrypoint" | "test" => *b = o.clone(),
                "environment" => {
                    for v in o {
                        match b.iter_mut().find(|e| env_key(e) == env_key(v)) {
                            Some(e) => *e = v.clone(),
                            None => b.push(v.clone()),
                        }
                    }
                }
                "volumes" => {
                    for v in o {
                        match b.iter_mut().find(|e| {
                            volume_target(e).is_some() && volume_target(e) == volume_target(v)
                        }) {
                            Some(e) => *e = v.clone(),
                            None => b.push(v.clone()),
                        }
                    }
                }
                _ => {
                    for v in o {
                        if !b.contains(v) {
                            b.push(v.clone());
                        }
                    }
                }
            },
            (b, o) => *b = untag(o),
        }
    }

    /// A compose file as Compose reads it for the comparison: lists whose order means nothing
    /// sorted, and an environment list as its variables.
    fn as_compose_reads(v: &Value) -> Value {
        match v {
            Value::Mapping(m) => Value::Mapping(
                m.iter()
                    .map(|(k, v)| {
                        let v = match (key_str(k).as_str(), v) {
                            (
                                "environment" | "volumes" | "ports" | "cap_add",
                                Value::Sequence(s),
                            ) => {
                                let mut s = s.clone();
                                s.sort_by_key(|i| serde_yaml_ng::to_string(i).unwrap());
                                Value::Sequence(s)
                            }
                            (_, v) => as_compose_reads(v),
                        };
                        (k.clone(), v)
                    })
                    .collect(),
            ),
            v => v.clone(),
        }
    }

    /// What `compose_diff` writes, merged by Compose over the file it was read against, gives
    /// the project's file back: each kind of edit a project makes to sgw's real template.
    #[test]
    fn compose_merges_the_fragment_back_into_the_project_s_file() {
        let tpl = normalized(super::super::templates::template_of(
            ".devcontainer/docker-compose.yml",
        ));
        let edits: &[(&str, &str)] = &[
            // a variable added, and one of sgw's changed
            (
                "      - NODE_OPTIONS=--max-old-space-size=4096\n",
                "      - NODE_OPTIONS=--max-old-space-size=8192\n      - NEW=1\n",
            ),
            // the gateway's port widened
            (
                "      - \"127.0.0.1:8080:8080\"\n",
                "      - \"8080:8080\"\n",
            ),
            // dns removed
            ("    dns:\n      - 127.0.0.1\n", ""),
            // #878: a volume of sgw's changed (to the long syntax), one added
            (
                "      - pnpm-store:/pnpm-store\n",
                "      - type: bind\n        source: ../pnpm\n        target: /pnpm-store\n      - ../data:/data:ro\n",
            ),
            // the command changed
            (
                "    command: sleep infinity\n",
                "    command: [\"sleep\", \"1d\"]\n",
            ),
        ];
        let mut cur = tpl.clone();
        for (from, to) in edits {
            assert!(cur.contains(from), "{from}");
            cur = cur.replacen(from, to, 1);
        }
        // a service of the project's
        cur = cur.replacen(
            "\nvolumes:\n",
            "\n  db:\n    image: postgres:17\n    networks:\n      internal-net: {}\n\nvolumes:\n",
            1,
        );
        let (mut base, mut project) = (yaml(&tpl), yaml(&cur));
        keyed_as_maps(&mut base);
        keyed_as_maps(&mut project);
        let mut notes = Vec::new();
        let mut d = compose_diff(&base, &project, &mut Vec::new(), &mut notes).unwrap();
        // through the YAML text, lists as compose.local.yml is written, merged over sgw's file as
        // it is written
        keyed_as_lists(&mut d, &[]);
        let text = serde_yaml_ng::to_string(&d).unwrap();
        assert!(!text.contains("!override\n    - claude"), "{text}");
        let d = yaml(&text);
        let mut merged = yaml(&tpl);
        compose_merge(&mut merged, &d, "");
        keyed_as_maps(&mut merged);
        assert_eq!(
            as_compose_reads(&merged),
            as_compose_reads(&project),
            "{text}"
        );
        assert!(notes
            .iter()
            .all(|n| !matches!(n.kind, Kind::Conflict | Kind::Unsure)));
        // #878: the mounts go as plain entries, by target
        let kinds: Vec<(&str, Kind)> = notes
            .iter()
            .filter(|n| n.path.contains(".volumes"))
            .map(|n| (n.path.as_str(), n.kind))
            .collect();
        assert_eq!(
            kinds,
            [
                ("services.dev.volumes./pnpm-store", Kind::Changed),
                ("services.dev.volumes./data", Kind::Added)
            ]
        );
        assert!(!text.contains("volumes: !override"), "{text}");
    }

    /// Read against 0.3.1's template and merged over this version's, a project's edit keeps
    /// what sgw changed since: the Web UI on the loopback only, and SGW_BASE.
    #[test]
    fn an_edit_read_against_the_old_template_keeps_sgw_s_later_changes() {
        let old = normalized(
            super::super::history::compose_template("0.3.1", ".devcontainer/docker-compose.yml")
                .unwrap(),
        );
        let new = normalized(super::super::templates::template_of(
            ".devcontainer/docker-compose.yml",
        ));
        let cur = old
            .replacen(
                "      - NODE_OPTIONS=--max-old-space-size=4096\n",
                "      - NODE_OPTIONS=--max-old-space-size=4096\n      - NEW=1\n",
                1,
            )
            .replacen("    dns:\n      - 127.0.0.1\n", "", 1);
        let (mut old, mut cur, mut new) = (yaml(&old), yaml(&cur), yaml(&new));
        for v in [&mut old, &mut cur, &mut new] {
            keyed_as_maps(v);
        }
        let (d, notes, _) = compose_notes(&old, &new, &cur, true, |_| false, &[]);
        assert!(
            notes
                .iter()
                .all(|n| !matches!(n.kind, Kind::Conflict | Kind::Unsure)),
            "{notes:?}"
        );
        let d = yaml(&serde_yaml_ng::to_string(&d.unwrap()).unwrap());
        let mut merged = new.clone();
        compose_merge(&mut merged, &d, "");
        let gw = &merged["services"]["sekimore-gw"];
        assert_eq!(gw["ports"], yaml("[\"127.0.0.1:8080:8080\"]"));
        let dev = &merged["services"]["dev"];
        assert!(dev.get("dns").is_none());
        assert_eq!(dev["environment"]["NEW"], Value::String("1".into()));
        assert!(dev["build"]["args"].get("SGW_BASE").is_some());
    }

    /// #840: what sgw did to its own variables since the template the project was given is
    /// sgw's: one it dropped goes with sgw's file, and a project's addition beside it is not a
    /// conflict. The releases so far all ship the same variables, so the files are made up.
    #[test]
    fn sgw_s_own_variables_go_with_sgw_s_file() {
        let base = "services:\n  dev:\n    environment:\n      - A=1\n      - SEKIMORE_OLD=${SEKIMORE_OLD:-}\n      - SEKIMORE_X=0\n";
        let new = "services:\n  dev:\n    environment:\n      - A=1\n";
        let read = |s: &str| {
            let mut v = yaml(s);
            keyed_as_maps(&mut v);
            v
        };
        // the project added one, and kept sgw's as they were
        let cur = base.replace("      - A=1\n", "      - A=1\n      - MINE=1\n");
        let (d, notes, _) =
            compose_notes(&read(base), &read(new), &read(&cur), true, |_| false, &[]);
        let d = serde_yaml_ng::to_string(&d.unwrap()).unwrap();
        assert_eq!(d, "services:\n  dev:\n    environment:\n      MINE: '1'\n");
        let kinds: Vec<(&str, Kind)> = notes.iter().map(|n| (n.path.as_str(), n.kind)).collect();
        assert_eq!(
            kinds,
            [
                ("services.dev.environment.MINE", Kind::Added),
                ("services.dev.environment.SEKIMORE_OLD", Kind::Dropped),
                ("services.dev.environment.SEKIMORE_X", Kind::Dropped)
            ]
        );
        // the project set one sgw has dropped since: sgw's, not moved, not a conflict
        let cur = base.replace("SEKIMORE_X=0", "SEKIMORE_X=1");
        let (d, notes, _) = compose_notes(
            &read(base),
            &read(new),
            &read(&cur),
            true,
            |k| k.last().is_some_and(|k| k.starts_with("SEKIMORE_")),
            &[],
        );
        assert!(d.is_none(), "{d:?}");
        assert!(notes
            .iter()
            .any(|n| n.path == "services.dev.environment.SEKIMORE_X"
                && n.kind == Kind::DroppedChanged));
        // without the template the project was given: a variable a release shipped is sgw's,
        // anything else of the project's still unsure
        let cur = format!("{new}      - SEKIMORE_OLD=\n      - MINE=1\n");
        let shipped = |k: &[String]| k.last().is_some_and(|k| k == "SEKIMORE_OLD");
        let (_, notes, _) = compose_notes(&read(new), &read(new), &read(&cur), false, shipped, &[]);
        let kinds: Vec<(&str, Kind)> = notes.iter().map(|n| (n.path.as_str(), n.kind)).collect();
        assert_eq!(
            kinds,
            [
                ("services.dev.environment.SEKIMORE_OLD", Kind::Dropped),
                ("services.dev.environment.MINE", Kind::Unsure)
            ]
        );
        // what the real history ships: sgw's variables of the relay file are sgw's
        let keys = [
            "services",
            "dev",
            "environment",
            "SEKIMORE_SIGNING_KEY_COMMENT",
        ]
        .map(String::from);
        assert!(shipped_by_sgw(
            ".devcontainer/docker-compose.relay.yml",
            &keys
        ));
        let keys = ["services", "dev", "environment", "MINE"].map(String::from);
        assert!(!shipped_by_sgw(
            ".devcontainer/docker-compose.relay.yml",
            &keys
        ));
    }

    /// #840: a whole `environment` removed is each of its variables removed, never a `!reset`
    /// of the key, which would drop the relay file's too.
    #[test]
    fn a_whole_environment_removed_is_its_variables() {
        let (d, notes) = diff(
            BASE,
            &BASE.replace("    environment:\n      - A=1\n      - B=2\n", ""),
        );
        assert_eq!(d, "");
        let kinds: Vec<(&str, Kind)> = notes.iter().map(|n| (n.path.as_str(), n.kind)).collect();
        assert_eq!(
            kinds,
            [
                ("services.dev.environment.A", Kind::Removed),
                ("services.dev.environment.B", Kind::Removed)
            ]
        );
        // without the template the project was given: not said to be removed, it may be sgw's
        let read = |s: &str| {
            let mut v = yaml(s);
            keyed_as_maps(&mut v);
            v
        };
        let cur = BASE.replace("      - A=1\n", "");
        let (_, notes, _) =
            compose_notes(&read(BASE), &read(BASE), &read(&cur), false, |_| false, &[]);
        let kinds: Vec<(&str, Kind)> = notes.iter().map(|n| (n.path.as_str(), n.kind)).collect();
        assert_eq!(kinds, [("services.dev.environment.A", Kind::Absent)]);
        assert!(Kind::Absent.expected());
    }

    /// What the project removed or changed as sgw did since is listed as this version's, and is
    /// a difference the comparison is meant to find: the baseline still has it.
    #[test]
    fn what_both_removed_is_listed_and_expected() {
        let read = |s: &str| {
            let mut v = yaml(s);
            keyed_as_maps(&mut v);
            v
        };
        let new = BASE
            .replace("      - B=2\n", "")
            .replace("    dns:\n      - 127.0.0.1\n", "")
            .replace("command: sleep infinity", "command: sleep 1");
        let cur = new.replace("      - A=1\n", "      - A=1\n      - C=3\n");
        let (d, notes, _) =
            compose_notes(&read(BASE), &read(&new), &read(&cur), true, |_| false, &[]);
        let d = serde_yaml_ng::to_string(&d.unwrap()).unwrap();
        assert_eq!(d, "services:\n  dev:\n    environment:\n      C: '3'\n");
        let mut kinds: Vec<(&str, Kind)> =
            notes.iter().map(|n| (n.path.as_str(), n.kind)).collect();
        kinds.sort_by_key(|(p, _)| p.to_string());
        assert_eq!(
            kinds,
            [
                ("services.dev.command", Kind::Same),
                ("services.dev.dns", Kind::Same),
                ("services.dev.environment.B", Kind::Same),
                ("services.dev.environment.C", Kind::Added),
            ]
        );
        assert!(notes
            .iter()
            .all(|n| n.kind.expected() == (n.kind == Kind::Same)));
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

    /// #888: a 0.2.60 project's devcontainer.json is read against 0.2.60's (sgw.toml records it,
    /// with its sha): what sgw changed since (the comments, `dockerComposeFile`, the settings it
    /// added) is not the project's; what the project added moves, or is refused where the local
    /// file may not set it. With an unmerged `.sgw-new` beside it, this version's is read, and
    /// that is said.
    #[test]
    fn a_0_2_devcontainer_json_is_read_against_its_release() {
        use crate::host::sgwtoml::{sha256_hex, SgwToml};
        const P: &str = local::DEVCONTAINER_JSON;
        let given = include_str!("../../templates/history/0.2/0.2.52/devcontainer.json");
        let rec = SgwToml {
            template: "0.2.60".into(),
            files: [(P.to_string(), sha256_hex(given.as_bytes()))].into(),
            ..SgwToml::default()
        };
        let run = |cur: &str, sgw_new: bool| {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(dir.path().join(".devcontainer")).unwrap();
            std::fs::write(dir.path().join(P), cur).unwrap();
            if sgw_new {
                std::fs::write(dir.path().join(format!("{P}.sgw-new")), "{}").unwrap();
            }
            plan(dir.path(), &[P], Some(&rec), None, &[]).unwrap()
        };
        let kinds = |plan: &Plan| -> Vec<(String, Kind)> {
            let (.., notes) = plan.moves.iter().find(|(p, ..)| *p == P).unwrap();
            notes.iter().map(|n| (n.path.clone(), n.kind)).collect()
        };
        // an extension added: moved, and nothing of sgw's with it
        let ext = given.replace(
            "\"esbenp.prettier-vscode\"]",
            "\"esbenp.prettier-vscode\", \"rust-lang.rust-analyzer\"]",
        );
        let plan = run(&ext, false);
        assert_eq!(
            kinds(&plan),
            [("customizations.vscode.extensions".into(), Kind::Added)]
        );
        assert!(plan.settled.contains(&P));
        assert!(plan.not_moved.is_empty(), "{:?}", plan.not_moved);
        let local = plan.devcontainer_local.unwrap();
        assert!(local.contains("rust-lang.rust-analyzer"), "{local}");
        assert!(!local.contains("dockerComposeFile"), "{local}");
        let json = plan.devcontainer_json.unwrap();
        assert!(json.contains("compose.local.yml"), "{json}");
        assert!(
            json.contains("dev.containers.dockerCredentialHelper"),
            "{json}"
        );
        // a command run in dev on attach: the local file may set it (`local::ALLOWED`), so it
        // moves; sgw's own start-up command may not, so a change to it is listed and stays
        let attach = given.replace(
            "\"waitFor\": \"postStartCommand\"",
            "\"waitFor\": \"postStartCommand\",\n  \"postAttachCommand\": \"echo hi\"",
        );
        let plan = run(&attach, false);
        assert_eq!(kinds(&plan), [("postAttachCommand".into(), Kind::Added)]);
        assert!(plan.settled.contains(&P));
        assert!(plan.devcontainer_local.unwrap().contains("echo hi"));
        let start = given.replace("\"sgw-post-start\"", "\"sgw-post-start && echo hi\"");
        let plan = run(&start, false);
        assert_eq!(kinds(&plan), [("postStartCommand".into(), Kind::Protected)]);
        assert!(!plan.settled.contains(&P));
        // a compose file of the project's own in dockerComposeFile: refused, never moved
        let compose = given.replace(
            "\"docker-compose.relay.yml\"]",
            "\"docker-compose.relay.yml\", \"docker-compose.db.yml\"]",
        );
        let plan = run(&compose, false);
        assert_eq!(
            kinds(&plan),
            [("dockerComposeFile".into(), Kind::Protected)]
        );
        assert!(!plan.settled.contains(&P));
        // the .sgw-new of 0.2's update beside it: this version's template, and why
        let plan = run(&ext, true);
        assert!(kinds(&plan).contains(&("dockerComposeFile".into(), Kind::Protected)));
        assert!(!plan.settled.contains(&P));
        assert_eq!(plan.not_moved.len(), 1, "{:?}", plan.not_moved);
        assert!(
            plan.not_moved[0]
                .1
                .contains(".devcontainer/devcontainer.json.sgw-new"),
            "{:?}",
            plan.not_moved
        );
    }

    #[test]
    fn devcontainer_json_moves_what_the_merge_can_carry() {
        let tpl = super::super::templates::template_of(local::DEVCONTAINER_JSON);
        let cur = tpl
            .replace("\"Secure Dev Environment\"", "\"example | Dev\"")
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
        // what the local file may not set is left out by allowed_part, not by the diff
        let (kept, refused) = local::allowed_part(&local::parse_jsonc(tpl).unwrap(), &d);
        assert_eq!(refused, ["postStartCommand"]);
        assert!(kept.get("postStartCommand").is_none());
        assert_eq!(kept["name"], Value::String("example | Dev".into()));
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
        let local_text = serde_json::to_string(&kept).unwrap();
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
        assert_eq!(
            effective(before, true).unwrap(),
            effective(after, true).unwrap()
        );
        // a volume in the middle comes out of compose.local.yml at the end: the same
        let mid =
            r#"{"services":{"dev":{"volumes":[{"target":"/a"},{"target":"/b"},{"target":"/c"}]}}}"#;
        let end =
            r#"{"services":{"dev":{"volumes":[{"target":"/a"},{"target":"/c"},{"target":"/b"}]}}}"#;
        assert_eq!(effective(mid, true).unwrap(), effective(end, true).unwrap());
        // dns keeps its order
        let d1 = r#"{"services":{"dev":{"dns":["1.1.1.1","127.0.0.1"]}}}"#;
        let d2 = r#"{"services":{"dev":{"dns":["127.0.0.1","1.1.1.1"]}}}"#;
        assert_ne!(effective(d1, true).unwrap(), effective(d2, true).unwrap());
        // the Dockerfile is left out only when it moved
        assert_eq!(
            differences(
                &effective(before, false).unwrap(),
                &effective(after, false).unwrap()
            ),
            ["services.dev.build.dockerfile"]
        );
        // a map one side has and the other has not at all: its keys, as Compose reports them
        let bare = r#"{"services":{"dev":{}}}"#;
        let labelled = r#"{"services":{"dev":{"labels":{"a":"1","b":"2"},"networks":{"n":{}}}}}"#;
        assert_eq!(
            differences(
                &effective(bare, true).unwrap(),
                &effective(labelled, true).unwrap()
            ),
            [
                "services.dev.labels.a",
                "services.dev.labels.b",
                "services.dev.networks.n"
            ]
        );
        // what is listed covers what is beneath a map, and only that
        let plan = Plan {
            expected: vec![
                ("services.dev.labels.a".into(), false),
                ("services.dev.healthcheck".into(), true),
            ],
            ..Plan::default()
        };
        assert!(plan.meant("services.dev.labels.a"));
        assert!(!plan.meant("services.dev.labels.a.b"));
        assert!(plan.meant("services.dev.healthcheck.test"));
        assert!(!plan.meant("services.dev.healthcheck2"));
        assert!(!plan.meant("services.dev"));
        let other = after.replace("\"A\":\"1\"", "\"A\":\"2\"");
        assert_eq!(
            differences(
                &effective(before, true).unwrap(),
                &effective(&other, true).unwrap()
            ),
            ["services.dev.environment.A"]
        );
    }

    /// #874: the gateway's ports read as #785 reads them: on the loopback on both sides, and
    /// one of sgw's but for the host address and port. Anything else, or not read exactly, is
    /// a change that is marked.
    #[test]
    fn a_port_moved_within_the_loopback_is_no_isolation_change() {
        let sgws = yaml("[\"127.0.0.1:8080:8080\"]");
        let mine = |s: &str| loopback_ports(Some(&yaml(s)), Some(&sgws));
        for same in [
            "[\"127.0.0.1:8090:8080\"]",
            "[\"[::1]:8090:8080\"]",
            "[\"127.0.0.1:8090:8080/tcp\"]",
            "[\"127.0.0.1:8080:8080\", \"127.0.0.1:8090:8080\"]",
            "[{target: 8080, published: 8090, host_ip: 127.0.0.1}]",
            "[{target: 8080, published: \"8090\", host_ip: \"::1\", protocol: tcp, mode: ingress}]",
        ] {
            assert!(mine(same), "{same}");
        }
        for wider in [
            "[\"8090:8080\"]",
            "[\"8080\"]",
            "[\"0.0.0.0:8090:8080\"]",
            "[\"192.168.1.10:8090:8080\"]",
            "[\"::1:8090:8080\"]",
            "[\"127.0.0.1:8090:8081\"]",
            "[\"127.0.0.1:8090:8080/udp\"]",
            "[\"127.0.0.1:8090-8091:8080\"]",
            "[\"127.0.0.1:${PORT}:8080\"]",
            "[\"${HOST}:8090:8080\"]",
            "[\"127.0.0.1:8090:8080\", \"8091:8080\"]",
            "[{target: 8080, published: 8090, host_ip: 127.0.0.1, mode: host}]",
            "[{target: 8080, published: 8090}]",
            "[{target: 8080, published: \"8090-8091\", host_ip: 127.0.0.1}]",
            "[{target: 8080, published: \"\", host_ip: 127.0.0.1}]",
            "[{target: 8080, host_ip: 127.0.0.1}]",
            "[\"127.0.0.1::8080\"]",
            "[]",
            "\"127.0.0.1:8090:8080\"",
        ] {
            assert!(!mine(wider), "{wider}");
        }
        // sgw's own published wider: both sides have to be on the loopback
        assert!(!loopback_ports(
            Some(&yaml("[\"127.0.0.1:8090:8080\"]")),
            Some(&yaml("[\"8080:8080\"]"))
        ));
        assert!(!loopback_ports(None, Some(&sgws)));
    }

    /// #878: a mount's target, as Compose merges by it: the short syntax with or without a
    /// source or mode, a colon inside a variable, the long syntax. Anything else is not read.
    #[test]
    fn a_mount_is_read_by_its_target() {
        for (entry, want) in [
            ("..:/workspace:cached", Some("/workspace")),
            ("gateway-data:/data", Some("/data")),
            ("/anon", Some("/anon")),
            (
                "${SEKIMORE_AGENT_SOCK:-/run/host-services/ssh-auth.sock}:/ssh-agent/agent.sock:ro",
                Some("/ssh-agent/agent.sock"),
            ),
            // a variable in the target: only Compose knows it, so not read
            ("${A:-x}:${B:-/y}", None),
            ("./a:$B", None),
            ("{type: bind, source: ., target: /t}", Some("/t")),
            ("{type: bind, source: ., target: \"${T}\"}", None),
            // a trailing slash is the same target, as Compose reads it
            ("./a:/data/", Some("/data")),
            ("{type: bind, source: ., target: /t/}", Some("/t")),
            ("./a:/", Some("/")),
            // a Windows drive is the source's
            ("C:\\Users\\me:/data", Some("/data")),
            ("C:\\Users\\me:/data:ro", Some("/data")),
            ("c:/Users/me:/data:ro", Some("/data")),
            ("C:\\Users\\me", None),
            ("a:b:c:d", None),
            ("a::ro", None),
            ("${A:-x", None),
            ("{type: bind, source: .}", None),
            ("[x]", None),
        ] {
            assert_eq!(volume_target(&yaml(entry)).as_deref(), want, "{entry}");
        }
        // `/data` and `/data/` are one target, twice: the list stays a list; so does one with
        // a target only Compose reads
        let list = |s: &str| yaml(s).as_sequence().unwrap().clone();
        assert!(volumes_by_target(&list("[\"aa:/data\", \"bb:/data/\"]")).is_none());
        assert!(volumes_by_target(&list("[\"aa:/data\", \"bb:${T:-/t}\"]")).is_none());
        let m = volumes_by_target(&list("[\"aa:/data/\", \"C:\\\\x:/win\"]")).unwrap();
        let keys: Vec<String> = m.keys().map(key_str).collect();
        assert_eq!(keys, ["/data", "/win"]);
    }

    /// #878: volumes go mount by mount: a change and an addition as plain entries, a removal
    /// (one, all of them, or the volume it names) listed; a list not read by target in any of
    /// the files stays a list in each.
    #[test]
    fn volumes_go_mount_by_mount() {
        let read = |s: &str| {
            let mut v = yaml(s);
            keyed_as_maps(&mut v);
            v
        };
        let base = "services:\n  sekimore-gw:\n    volumes:\n      - ./config:/etc/sekimore:ro\n      - gateway-data:/data\n  dev:\n    init: true\n    volumes:\n      - x-store:/x\n      - ..:/workspace:cached\nvolumes:\n  x-store:\n    name: x\n  gateway-data:\n    name: g\n";
        // the gateway's mount added, dev's changed to the long syntax, one removed with its volume
        let cur = base
            .replace(
                "      - gateway-data:/data\n",
                "      - gateway-data:/data\n      - ./extra:/extra:ro\n",
            )
            .replace(
                "      - ..:/workspace:cached\n",
                "      - type: bind\n        source: ..\n        target: /workspace\n",
            )
            .replace("      - x-store:/x\n", "")
            .replace("  x-store:\n    name: x\n", "");
        let (d, notes, _) =
            compose_notes(&read(base), &read(base), &read(&cur), true, |_| false, &[]);
        let mut d = d.unwrap();
        keyed_as_lists(&mut d, &[]);
        assert_eq!(
            serde_yaml_ng::to_string(&d).unwrap(),
            "services:\n  sekimore-gw:\n    volumes:\n    - ./extra:/extra:ro\n  dev:\n    volumes:\n    - type: bind\n      source: ..\n      target: /workspace\n"
        );
        let kinds: Vec<(&str, Kind, bool)> = notes
            .iter()
            .map(|n| (n.path.as_str(), n.kind, n.marked))
            .collect();
        assert_eq!(
            kinds,
            [
                ("services.sekimore-gw.volumes./extra", Kind::Added, true),
                ("services.dev.volumes./workspace", Kind::Changed, true),
                ("services.dev.volumes./x", Kind::Removed, true),
                ("volumes.x-store", Kind::Removed, true),
            ]
        );
        // the whole list removed: each mount listed, never !reset (the relay file adds to it)
        let (d, notes) = diff(
            base,
            &base.replace(
                "    volumes:\n      - x-store:/x\n      - ..:/workspace:cached\n",
                "",
            ),
        );
        assert_eq!(d, "");
        let kinds: Vec<(&str, Kind)> = notes.iter().map(|n| (n.path.as_str(), n.kind)).collect();
        assert_eq!(
            kinds,
            [
                ("services.dev.volumes./x", Kind::Removed),
                ("services.dev.volumes./workspace", Kind::Removed)
            ]
        );
        // a target read twice (or not at all) in any file: that service's list stays a list in
        // each, and is compared as before
        let twice = base.replace(
            "      - x-store:/x\n",
            "      - x-store:/x\n      - ./y:/x\n",
        );
        let (mut b, mut c) = (yaml(base), yaml(&twice));
        let skip = volumes_not_keyed(&[&b, &c]);
        assert_eq!(skip, [["services", "dev", "volumes"].map(String::from)]);
        keyed_as_maps_but(&mut b, &skip);
        keyed_as_maps_but(&mut c, &skip);
        assert!(b["services"]["dev"]["volumes"].is_sequence());
        assert!(c["services"]["sekimore-gw"]["volumes"].is_mapping());
        let mut notes = Vec::new();
        compose_diff(&b, &c, &mut Vec::new(), &mut notes);
        assert_eq!(notes[0].path, "services.dev.volumes");
        // a conflict on a mount keeps the project's as a plain entry, which Compose puts at its
        // target in place of sgw's
        let c = read(&cur);
        let keys = ["services", "dev", "volumes", "/workspace"].map(String::from);
        let mut one = Value::Mapping(Mapping::new());
        insert_at(&mut one, &keys, mine_at(&c, &keys));
        keyed_as_lists(&mut one, &[]);
        assert_eq!(
            serde_yaml_ng::to_string(&one).unwrap(),
            "services:\n  dev:\n    volumes:\n    - type: bind\n      source: ..\n      target: /workspace\n"
        );
    }

    /// #878: a mount sgw has dropped since the project's template: left as it was, it goes with
    /// sgw's file; changed by the project, it is a conflict to take (never sgw's own, as a
    /// variable a release shipped is); a conflict on a mount taken is a plain entry.
    #[test]
    fn a_mount_sgw_dropped_or_changed_since_is_a_conflict_to_take() {
        let read = |s: &str| {
            let mut v = yaml(s);
            keyed_as_maps(&mut v);
            v
        };
        let base =
            "services:\n  dev:\n    volumes:\n      - old:/old\n      - ..:/workspace:cached\n";
        let new = "services:\n  dev:\n    volumes:\n      - ..:/workspace\n";
        // left as it was: sgw's, and listed
        let (d, notes, _) =
            compose_notes(&read(base), &read(new), &read(base), true, |_| false, &[]);
        assert!(d.is_none(), "{d:?}");
        let kinds: Vec<(&str, Kind)> = notes.iter().map(|n| (n.path.as_str(), n.kind)).collect();
        assert_eq!(kinds, [("services.dev.volumes./old", Kind::Dropped)]);
        // changed by the project, as sgw changed /workspace: conflicts, never sgw's own
        let cur = base
            .replace("old:/old", "./mine:/old")
            .replace("..:/workspace:cached", "..:/workspace:ro");
        let shipped = |k: &[String]| shipped_by_sgw(".devcontainer/docker-compose.yml", k);
        let (_, notes, resolutions) =
            compose_notes(&read(base), &read(new), &read(&cur), true, shipped, &[]);
        let kinds: Vec<(&str, Kind)> = notes.iter().map(|n| (n.path.as_str(), n.kind)).collect();
        assert_eq!(
            kinds,
            [
                ("services.dev.volumes./old", Kind::Conflict),
                ("services.dev.volumes./workspace", Kind::Conflict)
            ]
        );
        assert_eq!(resolutions.len(), 2);
        // a target real releases ship is not sgw's own variable
        let keys = |p: &[&str]| p.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let compose = ".devcontainer/docker-compose.yml";
        assert!(!shipped_by_sgw(
            compose,
            &keys(&["services", "dev", "volumes", "/pnpm-store"])
        ));
        assert!(shipped_by_sgw(
            compose,
            &keys(&["services", "dev", "environment", "PNPM_HOME"])
        ));
        // taken: the project's mounts as plain entries, by target
        let take = [
            "services.dev.volumes./old".to_string(),
            "services.dev.volumes./workspace".to_string(),
        ];
        let (d, notes, _) =
            compose_notes(&read(base), &read(new), &read(&cur), true, shipped, &take);
        assert!(notes.iter().all(|n| n.kind == Kind::Taken), "{notes:?}");
        let mut d = d.unwrap();
        keyed_as_lists(&mut d, &[]);
        let text = serde_yaml_ng::to_string(&d).unwrap();
        assert_eq!(
            text,
            "services:\n  dev:\n    volumes:\n    - ./mine:/old\n    - ..:/workspace:ro\n"
        );
    }

    /// #878: the volume of the stack a mount listed as NOT moved names is left out of the
    /// baseline only where the project's config has no such volume, and only for a volume
    /// mount at a target listed.
    #[test]
    fn only_the_volume_of_a_mount_listed_is_left_out() {
        let a = serde_json::json!({
            "services": {"dev": {"volumes": [
                {"type": "volume", "source": "docker-store", "target": "/var/lib/docker"},
                {"type": "volume", "source": "kept", "target": "/kept"},
                {"type": "bind", "source": "/host/bound", "target": "/bound"},
                {"type": "volume", "source": "other", "target": "/other"}
            ]}},
            "volumes": {"docker-store": {"name": "d"}, "kept": {"name": "k"}, "bound": {"name": "b"}, "other": {"name": "o"}}
        });
        let b = serde_json::json!({"volumes": {"kept": {"name": "k2"}}});
        let listed = |t: &[&str]| {
            t.iter()
                .map(|t| ("dev".to_string(), t.to_string()))
                .collect::<Vec<_>>()
        };
        let mut out = a.clone();
        without_volumes_of(
            &mut out,
            &b,
            &listed(&["/var/lib/docker", "/kept", "/bound"]),
            &[],
        );
        let names: Vec<&String> = out["volumes"].as_object().unwrap().keys().collect();
        // docker-store goes; kept (the project's has it, and it differs) stays to be compared;
        // a bind names no volume; other is named by a mount not listed
        assert_eq!(names, ["bound", "kept", "other"]);
        assert!(differences(&b, &out).contains(&"volumes.kept.name".to_string()));
        // the last volume gone, and the project's has none: no empty map left to differ
        let mut out = serde_json::json!({
            "services": {"dev": {"volumes": [{"type": "volume", "source": "x", "target": "/x"}]}},
            "volumes": {"x": {}}
        });
        let mut set = out.clone();
        without_volumes_of(&mut out, &serde_json::json!({}), &listed(&["/x"]), &[]);
        assert!(out.get("volumes").is_none(), "{out}");
        // one compose.local.yml sets anything of (another volume's name, say) stays, and is
        // compared
        without_volumes_of(
            &mut set,
            &serde_json::json!({}),
            &listed(&["/x"]),
            &["x".to_string()],
        );
        assert!(set["volumes"].get("x").is_some(), "{set}");
    }

    /// #878: the comparison reads each mount at its target, as one leaf: what is listed as NOT
    /// moved is that mount, and covers no other (a target with a dot in it included).
    #[test]
    fn the_comparison_reads_mounts_by_target() {
        let a = r#"{"services":{"dev":{"volumes":[{"type":"volume","source":"x","target":"/x"},{"type":"bind","source":"/p","target":"/workspace"}]}}}"#;
        let b = r#"{"services":{"dev":{"volumes":[{"type":"bind","source":"/p","target":"/workspace"}]}}}"#;
        let c = r#"{"services":{"dev":{"volumes":[{"type":"bind","source":"/p","target":"/workspace"},{"type":"bind","source":"/q","target":"/x.d"},{"type":"volume","source":"x","target":"/x"}]}}}"#;
        let (a, b, c) = (
            effective(a, true).unwrap(),
            effective(b, true).unwrap(),
            effective(c, true).unwrap(),
        );
        assert_eq!(differences(&a, &b), ["services.dev.volumes./x"]);
        let plan = Plan {
            expected: vec![("services.dev.volumes./x".into(), false)],
            ..Plan::default()
        };
        assert!(plan.meant("services.dev.volumes./x"));
        let d = differences(&a, &c);
        assert_eq!(d, ["services.dev.volumes./x.d"]);
        assert!(!plan.meant(&d[0]));
        // a field of one mount changed: the mount, not the field
        let ro = r#"{"services":{"dev":{"volumes":[{"type":"volume","source":"x","target":"/x","read_only":true},{"type":"bind","source":"/p","target":"/workspace"}]}}}"#;
        assert_eq!(
            differences(&a, &effective(ro, true).unwrap()),
            ["services.dev.volumes./x"]
        );
        // a target twice: a list, the whole of it a difference
        let twice = r#"{"services":{"dev":{"volumes":[{"target":"/x","source":"a"},{"target":"/x","source":"b"}]}}}"#;
        assert_eq!(
            differences(&a, &effective(twice, true).unwrap()),
            ["services.dev.volumes"]
        );
    }

    /// #874: what keeps the project's value over sgw's: a list replaced whole, a key removed
    /// reset, a variable by key, a value as it is.
    #[test]
    fn mine_at_replaces_sgw_s_value_whatever_it_is() {
        let c = yaml("services:\n  sekimore-gw:\n    ports: [\"127.0.0.1:8090:8080\"]\n  dev:\n    environment:\n      A: \"1\"\n    stop_grace_period: 5s\n");
        let keys = |p: &str| p.split('.').map(String::from).collect::<Vec<_>>();
        let one = |p: &str| {
            let mut v = Value::Mapping(Mapping::new());
            insert_at(&mut v, &keys(p), mine_at(&c, &keys(p)));
            keyed_as_lists(&mut v, &[]);
            serde_yaml_ng::to_string(&v).unwrap()
        };
        assert_eq!(
            one("services.sekimore-gw.ports"),
            "services:\n  sekimore-gw:\n    ports: !override\n    - 127.0.0.1:8090:8080\n"
        );
        assert_eq!(
            one("services.dev.dns"),
            "services:\n  dev:\n    dns: !reset null\n"
        );
        assert_eq!(
            one("services.dev.environment.A"),
            "services:\n  dev:\n    environment:\n    - A=1\n"
        );
        assert_eq!(
            one("services.dev.stop_grace_period"),
            "services:\n  dev:\n    stop_grace_period: 5s\n"
        );
    }
}
