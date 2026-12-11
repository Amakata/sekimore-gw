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
//!   version dropped goes with sgw's file. What the project changed as sgw did since is listed
//!   as this version's. Changes to the gateway, to networking and to privileges are marked. A
//!   file with a change listed and not moved (but those) is not moved at all. `--apply` then
//!   checks with `docker compose config` that the project's files and the baseline under the
//!   new compose.local.yml give the same settings, but for those listed (`Kind::expected`),
//!   and that what it writes loads, before it writes anything.
//! - devcontainer.json: the JSON difference goes to `devcontainer.local.json` (merged in by
//!   `local::generate`, which adds to lists and has no removal): additions and changes move,
//!   removals and what the file may not set (`local::allowed_part`) are listed.
//! - Dockerfile: any difference moves the whole file to `Dockerfile.local`, its base `FROM`
//!   becoming `ARG SGW_BASE` / `FROM ${SGW_BASE}`, selected in `compose.local.yml`.
//! - scripts/post-create.sh: lines the project added at the end go to `post-create.local.sh`.
//! - anything else (the samples, the Squid template): listed, with where it belongs.
//!
//! `--apply` writes the project's files, then each of sgw's files it moved out of as this version
//! has it at the project's pins (a Rebuild before the next update builds what was compared,
//! and `FROM ${SGW_BASE}` has its value), and records those in sgw.toml.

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

/// The lists of a service Compose merges entry by entry, by the key before `=` (#840): they are
/// read as maps, so that each entry is a key of its own.
const KEYED: &[&str] = &["environment", "labels", "annotations"];

/// `path` is a keyed list of a service (`services.<name>.environment`).
fn in_keyed(path: &[String]) -> bool {
    path.len() == 3 && path[0] == "services" && KEYED.contains(&path[2].as_str())
}

/// Each keyed list of each service in `v` as a map (`KEY=value` → `KEY: value`, `KEY` →
/// `KEY: null`), as Compose reads it. A list with an entry that is not a string stays a list.
fn keyed_as_maps(v: &mut Value) {
    for_each_keyed(v, |_, list| {
        let Value::Sequence(items) = list else { return };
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

/// Each keyed map of each service in `v` back as a list of `KEY=value`, the form sgw's files
/// write: Compose merges it over theirs key by key all the same. One at a path in `keep` (a map
/// in the project's own file) stays a map.
fn keyed_as_lists(v: &mut Value, keep: &[Vec<String>]) {
    for_each_keyed(v, |path, map| {
        if keep.iter().any(|k| path_is(k, &path)) {
            return;
        }
        let Value::Mapping(m) = map else { return };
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
/// file `path`: sgw's own variable, not the project's (#840).
fn shipped_by_sgw(path: &str, keys: &[String]) -> bool {
    keys.len() == 4
        && in_keyed(&keys[..3])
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
            // #840: one entry of a keyed list (`environment`, `labels`) is not removed by
            // `!reset` over sgw's list form, and `!override` would drop what sgw's other files
            // add to it: listed, not moved
            let keyed = in_keyed(path);
            for (k, bv) in b {
                if c.contains_key(k) {
                    continue;
                }
                path.push(key_str(k));
                if keyed {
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

/// The first lines of a compose.local.yml `--migrate` wrote from a comment-only one.
const COMPOSE_HEADER: &str = "# Moved here from sgw's compose files by `sgw update --migrate` (#741). sgw never writes\n# this file again. docs/template.md: what goes here.\n";

/// The compose file at `path` as the template the project was given had it
/// (`history::given_template`), its pins taken off (`normalized`). sgw.toml is in the
/// workspace, and dev can name another release with its sha. That moves what is listed as the
/// project's, which the operator reads before `--apply`; it reaches nothing compose.local.yml,
/// which dev can write anyway, does not.
fn baseline(path: &str, recorded: Option<&super::sgwtoml::SgwToml>) -> Option<String> {
    super::history::given_template(path, recorded).map(normalized)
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

/// The fragment of a compose file `c` for compose.local.yml, and what was found: read against
/// `base` (the template the project was given when `given`, else this version's `new`), with
/// `new` telling sgw's changes since. `shipped` says a variable is one a release of sgw shipped
/// (`shipped_by_sgw`). Keyed lists are maps here (`keyed_as_maps`).
fn compose_notes(
    base: &Value,
    new: &Value,
    c: &Value,
    given: bool,
    shipped: impl Fn(&[String]) -> bool,
) -> (Option<Value>, Vec<Note>) {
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
    // and the ones the project left as they were, which go with sgw's file: said
    if given {
        for keys in keyed_paths(c) {
            if at_keys(base, &keys) == at_keys(c, &keys) && at_keys(new, &keys).is_none() {
                notes.push(Note {
                    path: keys.join("."),
                    keys,
                    kind: Kind::Dropped,
                    marked: false,
                });
            }
        }
    }
    if d.as_ref()
        .is_some_and(|d| d.as_mapping().is_some_and(|m| m.is_empty()))
    {
        d = None;
    }
    (d, notes)
}

/// The plan for the project at `root`, whose files `edited` are, and whose sgw.toml is
/// `recorded`.
pub fn plan(
    root: &Path,
    edited: &[&'static str],
    recorded: Option<&super::sgwtoml::SgwToml>,
    local_text: Option<&str>,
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
                let old = baseline(path, recorded);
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
                // #840: environment and labels variable by variable, as Compose merges them
                for v in [&mut new, &mut base, &mut c] {
                    keyed_as_maps(v);
                }
                let (d, notes) = compose_notes(&base, &new, &c, old.is_some(), |keys| {
                    shipped_by_sgw(path, keys)
                });
                // a file is moved whole or not at all: half of it in compose.local.yml and the
                // rest in sgw's file would be merged twice
                let whole = !notes
                    .iter()
                    .any(|n| matches!(n.kind, Kind::Conflict | Kind::Unsure));
                if whole {
                    if let Some(d) = d {
                        merge_yaml(&mut fragment, &d);
                    }
                    plan.settled.push(path);
                    plan.baselines
                        .push((path, old.unwrap_or_else(|| tpl.to_string())));
                    plan.expected
                        .extend(notes.iter().filter(|n| n.kind.expected()).map(|n| {
                            let map = [&base, &new, &c]
                                .iter()
                                .any(|v| at_keys(v, &n.keys).is_some_and(Value::is_mapping));
                            (n.path.clone(), map)
                        }));
                }
                plan.moves.push((path, local::COMPOSE_LOCAL, notes));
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
                        keys: ["services", "dev", "build", "dockerfile"]
                            .map(String::from)
                            .to_vec(),
                        kind: Kind::Changed,
                        marked: false,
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
    // docker-compose.yml sets: that file is written too, so it cannot be one left edited
    const COMPOSE: &str = ".devcontainer/docker-compose.yml";
    if plan.dockerfile_local.is_some()
        && edited.contains(&COMPOSE)
        && !plan.settled.contains(&COMPOSE)
    {
        plan.blocked.push(crate::i18n::tf(
            "sgw.migrate.dockerfile_needs_compose",
            &[("file", COMPOSE)],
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
        // variables would be replaced by the moved ones, not merged with them
        for (p, v) in keyed_entries(&merged) {
            if !v.is_mapping() && !v.is_null() && at_keys(&fragment, &p).is_some() {
                plan.blocked.push(crate::i18n::tf(
                    "sgw.migrate.local_keyed_form",
                    &[
                        ("file", local::COMPOSE_LOCAL),
                        ("key", &shown(&p.join("."))),
                    ],
                ));
            }
        }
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
    };
    let mark = if n.marked { "⚠ " } else { "" };
    format!("{mark}{}: {}", shown(&n.path), crate::i18n::t(word))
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

/// `sgw update --migrate [--apply] [--show]`.
pub fn run(
    docker: &super::docker::Docker,
    project: &super::project::Project,
    apply: bool,
    show: bool,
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
        println!("{}", t("sgw.migrate.none"));
        return Ok(0);
    }
    let plan = plan(root, &edited, recorded.as_ref(), local_text.as_deref())?;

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
        let compared = (|| -> anyhow::Result<Vec<String>> {
            for (path, content) in &trial {
                std::fs::write(path, content)?;
            }
            let b = docker.compose_config(dir, &before)?;
            let a = docker.compose_config(dir, &baseline)?;
            docker.compose_config(dir, &written)?;
            Ok(differences(
                &effective(&b, dockerfile_moved)?,
                &effective(&a, dockerfile_moved)?,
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
            Ok(diffs) => {
                // #840: the variables listed as not moved are the differences meant
                let (meant, other): (Vec<String>, Vec<String>) =
                    diffs.into_iter().partition(|d| plan.meant(d));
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
    for (tpl, ..) in &files {
        let rel = tpl.path;
        let want = if rel == local::DEVCONTAINER_JSON {
            match (&plan.devcontainer_json, plan.settled.contains(&rel)) {
                (Some(g), true) => g.clone(),
                _ => continue,
            }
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
    if plan.devcontainer_json.is_some() && plan.settled.contains(&local::DEVCONTAINER_JSON) {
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
    println!("{}", t("sgw.migrate.next"));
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
        fn volume_target(v: &Value) -> Option<String> {
            v.as_str()?.split(':').nth(1).map(str::to_string)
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
            // a volume of sgw's removed, one added
            (
                "      - pnpm-store:/pnpm-store\n",
                "      - ../data:/data:ro\n",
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
        let d = compose_diff(&base, &project, &mut Vec::new(), &mut notes).unwrap();
        // through the YAML text, as compose.local.yml is written and read
        let d = yaml(&serde_yaml_ng::to_string(&d).unwrap());
        let mut merged = base.clone();
        compose_merge(&mut merged, &d, "");
        assert_eq!(
            as_compose_reads(&merged),
            as_compose_reads(&project),
            "{d:?}"
        );
        assert!(notes
            .iter()
            .all(|n| !matches!(n.kind, Kind::Conflict | Kind::Unsure)));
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
        let (d, notes) = compose_notes(&old, &new, &cur, true, |_| false);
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
        let (d, notes) = compose_notes(&read(base), &read(new), &read(&cur), true, |_| false);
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
        let (d, notes) = compose_notes(&read(base), &read(new), &read(&cur), true, |k| {
            k.last().is_some_and(|k| k.starts_with("SEKIMORE_"))
        });
        assert!(d.is_none(), "{d:?}");
        assert!(notes
            .iter()
            .any(|n| n.path == "services.dev.environment.SEKIMORE_X"
                && n.kind == Kind::DroppedChanged));
        // without the template the project was given: a variable a release shipped is sgw's,
        // anything else of the project's still unsure
        let cur = format!("{new}      - SEKIMORE_OLD=\n      - MINE=1\n");
        let shipped = |k: &[String]| k.last().is_some_and(|k| k == "SEKIMORE_OLD");
        let (_, notes) = compose_notes(&read(new), &read(new), &read(&cur), false, shipped);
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
        let (_, notes) = compose_notes(&read(BASE), &read(BASE), &read(&cur), false, |_| false);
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
        let (d, notes) = compose_notes(&read(BASE), &read(&new), &read(&cur), true, |_| false);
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
}
