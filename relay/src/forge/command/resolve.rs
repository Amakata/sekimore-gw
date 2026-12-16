//! #717: a target whose settings name something by other than its id (a Confluence page tree by
//! its title) has it resolved by its built-in before the gateway makes a rule from it.
//!
//! - The sidecar is asked (`POST /resolve`) on the target's first call after the gateway starts,
//!   and again on a call once the answer is [`FRESH`] old — [`RETRY`] while a name did not
//!   resolve. Calls that arrive together wait for one answer. A call that fails is the call's
//!   error: nothing is assumed.
//! - What an exclusion, or where writing may go, resolved to is remembered in the gateway's state
//!   directory ([`MEMORY_FILE`]). When it later resolves to another page — renamed, moved, or a
//!   page made to take its title — the gateway excludes the ids it named before as well, and no
//!   longer writes where it names; `sgw check` fails, and the audit says so, until the operator
//!   changes what `config.yml` writes there.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hyper::StatusCode;
use serde_json::{Map, Value};

use super::{CommandReply, CommandRequest, CommandSidecar};
use crate::api::ApiError;
use crate::audit::Actor;
use crate::forge::builtin::{Named, Resolved, TargetNames};
use crate::forge::target::WireTarget;
use crate::paths;
use crate::policy::ServiceTarget;

/// How long an answer in which every name resolved is used
pub const FRESH: Duration = Duration::from_secs(10 * 60);
/// How long one with a name left unresolved (or changed) is used
pub const RETRY: Duration = Duration::from_secs(60);
/// The file under the gateway's state directory
pub const MEMORY_FILE: &str = "resolved-names.json";

/// The longest `sgw check` line of names
const SAID_MAX: usize = 4000;

struct Entry {
    settings: Map<String, Value>,
    at: Instant,
    ttl: Duration,
}

/// The answers by target, and where the ids named before are kept.
#[derive(Default)]
pub(super) struct Resolving {
    entries: std::sync::Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<Option<Entry>>>>>,
    memory: Option<PathBuf>,
    /// Test builds: how long answers are used, in place of [`FRESH`] / [`RETRY`]
    ttl: Option<Duration>,
    /// The gateway resolves every target when it starts ([`CommandSidecar::keep_resolving`]):
    /// until a target has been, its calls are refused, so what its names named is recorded
    /// before the agent can act
    gated: std::sync::atomic::AtomicBool,
    /// The targets resolved since the gateway started
    ready: std::sync::Mutex<BTreeSet<String>>,
}

/// What the ids named before say of one resolution.
#[derive(Default)]
struct Held {
    /// A name that names another page than before, for the operator
    changed: Vec<String>,
}

/// The ids each name named, by `sidecar\ttarget\tkey\ttext`.
type Memory = BTreeMap<String, BTreeSet<String>>;

fn memory_key(sidecar: &str, target: &str, n: &Named) -> String {
    format!("{sidecar}\t{target}\t{}\t{}", n.key.join("."), n.text)
}

/// The record; none yet is empty. One that cannot be read, or holds anything but page ids, is an
/// error: what it held is not known, so nothing is resolved against it.
fn read_memory(path: &Path) -> Result<Memory, String> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Memory::new()),
        Err(e) => return Err(format!("{} cannot be read: {e}", path.display())),
    };
    let m: Memory = serde_json::from_slice(&bytes)
        .map_err(|e| format!("{} is not a record of resolved names: {e}", path.display()))?;
    match m
        .values()
        .flatten()
        .find(|id| id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()))
    {
        Some(id) => Err(format!(
            "{} holds {id:?}, which is not a page id",
            path.display()
        )),
        None => Ok(m),
    }
}

fn write_memory(path: &Path, m: &Memory) -> Result<(), String> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(m).unwrap_or_default())
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|e| format!("{} cannot be written: {e}", path.display()))
}

/// Hold `r` to the record at `path` and add what it names now.
fn record(path: &Path, sidecar: &str, target: &str, r: &mut Resolved) -> Result<Held, String> {
    let _w = MEMORY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = read_memory(path)?;
    let held = hold(sidecar, target, r, &mut m, true);
    write_memory(path, &m)?;
    Ok(held)
}

/// One process writes the memory at a time.
static MEMORY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// `settings[key…]`.
fn slot<'a>(m: &'a mut Map<String, Value>, key: &[String]) -> Option<&'a mut Value> {
    let (first, rest) = key.split_first()?;
    let mut v = m.get_mut(first)?;
    for k in rest {
        v = v.as_object_mut()?.get_mut(k)?;
    }
    Some(v)
}

/// Hold `r` to the ids its names named before (`memory`), and — with `record` — remember what
/// they name now. A name that names another page now: an exclusion excludes the ids before too,
/// anything else is put back as written (not resolved: narrowed). Its line for the operator.
fn hold(sidecar: &str, target: &str, r: &mut Resolved, memory: &mut Memory, record: bool) -> Held {
    let mut held = Held::default();
    for n in r.names.iter().filter(|n| n.remember) {
        let Some(id) = &n.id else { continue };
        let k = memory_key(sidecar, target, n);
        let before: BTreeSet<String> = memory.get(&k).cloned().unwrap_or_default();
        let others: Vec<String> = before.iter().filter(|b| *b != id).cloned().collect();
        if record {
            memory.entry(k).or_default().insert(id.clone());
        }
        if others.is_empty() {
            continue;
        }
        let key = n.key.join(".");
        held.changed.push(format!(
            "target {target}: {key} {:?} names page {id} now and page {} before: {}",
            n.text,
            others.join(", "),
            if n.excludes {
                "both are excluded until config.yml names one (by id, or by another title)"
            } else {
                "nothing is written there until config.yml names one (by id, or by another title)"
            }
        ));
        let Some(v) = slot(&mut r.settings, &n.key) else {
            continue;
        };
        if n.excludes {
            let extra = others
                .iter()
                .filter_map(|o| o.parse::<u64>().ok())
                .map(Value::from);
            match v {
                Value::Array(xs) => xs.extend(extra),
                one => *one = Value::Array(std::iter::once(one.clone()).chain(extra).collect()),
            }
        } else {
            let written = Value::String(n.text.clone());
            match (v, n.index) {
                (Value::Array(xs), Some(i)) if i < xs.len() => xs[i] = written,
                (one, None) => *one = written,
                _ => {}
            }
        }
    }
    held
}

impl CommandSidecar {
    /// #717: keep the ids names resolved to under `state_dir` (the gateway's `/data`).
    pub fn remember_at(mut self, state_dir: &Path) -> Self {
        self.resolved.memory = Some(state_dir.join(MEMORY_FILE));
        self
    }

    /// #717, test builds: use answers for `ttl` instead of minutes.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn resolve_every(mut self, ttl: Duration) -> Self {
        self.resolved.ttl = Some(ttl);
        self
    }

    /// #717: the gateway resolves every target before its first call: until a target has been
    /// ([`Self::keep_resolving`]), its calls are refused.
    pub fn gate(&self) {
        self.resolved
            .gated
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// #717: resolve each target whose names need it, once; whether all were.
    pub async fn resolve_all(&self, project: &str) -> bool {
        let mut all = true;
        for t in &self.targets {
            let done = self
                .resolved
                .ready
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&t.name);
            if !done
                && self
                    .resolve_named(&t.name, &t.settings, project, true)
                    .await
                    .is_err()
            {
                all = false;
            }
        }
        all
    }

    /// #717: when the gateway starts: [`Self::gate`], then resolve every target, again until
    /// each has been (the sidecar may not be up yet, or the store not unlocked).
    pub fn keep_resolving(self: Arc<Self>, project: String) {
        self.gate();
        tokio::spawn(async move {
            let mut wait = Duration::from_secs(2);
            while !self.resolve_all(&project).await {
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(Duration::from_secs(60));
            }
        });
    }

    /// The settings `t`'s rule and calls are made from: as written, or resolved.
    pub(super) async fn settings_of(
        &self,
        t: &ServiceTarget,
        project: &str,
    ) -> Result<Map<String, Value>, ApiError> {
        self.resolve_named(&t.name, &t.settings, project, false)
            .await
    }

    /// A target's settings resolved, from the answer kept or the sidecar's. `at_start`: the
    /// gateway's own round, which a gated target waits for.
    async fn resolve_named(
        &self,
        name: &str,
        settings: &Map<String, Value>,
        project: &str,
        at_start: bool,
    ) -> Result<Map<String, Value>, ApiError> {
        if !self.builtin.is_some_and(|k| k.resolves(settings)) {
            return Ok(settings.clone());
        }
        let ready = || {
            self.resolved
                .ready
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(name)
        };
        if !at_start
            && self
                .resolved
                .gated
                .load(std::sync::atomic::Ordering::SeqCst)
            && !ready()
        {
            return Err(ApiError {
                status: StatusCode::SERVICE_UNAVAILABLE,
                message: format!(
                    "the target {name} is closed until the gateway has resolved the page trees it names by title, which it does when it starts; try again shortly, and if it stays closed ask a human to run `sgw check`; nothing was done"
                ),
            });
        }
        let cell = {
            let mut entries = self
                .resolved
                .entries
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            entries.entry(name.to_string()).or_default().clone()
        };
        // held while asking: calls that arrive together wait for the one answer
        let mut entry = cell.lock().await;
        if let Some(e) = entry.as_ref().filter(|e| e.at.elapsed() < e.ttl) {
            return Ok(e.settings.clone());
        }
        let mut r = self.ask_resolve(name, settings, project).await?;
        let held = match &self.resolved.memory {
            // a record that cannot be kept closes the target: an exclusion would otherwise be
            // held to nothing it named before
            Some(path) => record(path, &self.name, name, &mut r).map_err(|e| {
                self.audit.deny_edge(
                    paths::RELAY_SIDECAR,
                    "target_unresolved",
                    Actor::System,
                    &e,
                    &[("sidecar", self.name.as_str()), ("target", name)],
                );
                ApiError {
                    status: StatusCode::SERVICE_UNAVAILABLE,
                    message: format!(
                        "the target {name} is closed: the gateway cannot keep what its page trees named by title resolved to; ask a human to run `sgw check`; nothing was done"
                    ),
                }
            })?,
            None => Held::default(),
        };
        let said = r.said.join(", ");
        let wrong = [r.unresolved.clone(), held.changed.clone()]
            .concat()
            .join("; ");
        let mut fields = vec![("sidecar", self.name.as_str()), ("target", name)];
        if !said.is_empty() {
            fields.push(("resolved", &said));
        }
        let whole = wrong.is_empty();
        if whole {
            self.audit.log_edge(
                paths::RELAY_SIDECAR,
                "target_resolved",
                Actor::System,
                &fields,
            );
        } else {
            let event = if held.changed.is_empty() {
                "target_unresolved"
            } else {
                "target_changed"
            };
            self.audit
                .deny_edge(paths::RELAY_SIDECAR, event, Actor::System, &wrong, &fields);
        }
        let ttl = self
            .resolved
            .ttl
            .unwrap_or(if whole { FRESH } else { RETRY });
        *entry = Some(Entry {
            settings: r.settings.clone(),
            at: Instant::now(),
            ttl,
        });
        self.resolved
            .ready
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name.to_string());
        Ok(r.settings)
    }

    async fn ask_resolve(
        &self,
        name: &str,
        settings: &Map<String, Value>,
        project: &str,
    ) -> Result<Resolved, ApiError> {
        let body = CommandRequest {
            command: String::new(),
            permission: String::new(),
            project: project.to_string(),
            args: Map::new(),
            credentials: self.credentials()?,
            target: Some(WireTarget {
                name: name.to_string(),
                settings: settings.clone(),
                grants: None,
            }),
            service: self.service.clone(),
            targets: Vec::new(),
        };
        let bytes = serde_json::to_vec(&body).map_err(|e| ApiError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: format!("encode a request for the {} sidecar: {e}", self.name),
        })?;
        let reply = self.post("/resolve", &bytes, "resolve").await?;
        reply
            .data
            .and_then(|d| serde_json::from_value(d).ok())
            .filter(|r: &Resolved| {
                let keys = self.builtin.map(|k| k.resolved_keys()).unwrap_or_default();
                only_resolved(settings, &r.settings, keys)
            })
            .ok_or_else(|| ApiError {
                status: StatusCode::BAD_GATEWAY,
                message: format!(
                    "the {} sidecar's answer to /resolve for the target {} is not the target's settings with names resolved, so nothing was done",
                    self.name, name
                ),
            })
    }

    /// `sgw check`: the sidecar's `/verify` line, with each target's names resolved. A name that
    /// does not resolve, or names another page than before, fails it — those first, so a long
    /// line is never cut there. What a name named the first time is recorded here too, so a
    /// check before the gateway's first call binds it as the gateway would.
    pub(super) fn verified(&self, reply: CommandReply) -> Result<String, ApiError> {
        let message = reply.message.unwrap_or_default();
        let named: Vec<TargetNames> = reply
            .data
            .as_ref()
            .and_then(|d| d.get("targets"))
            .and_then(|t| serde_json::from_value(t.clone()).ok())
            .unwrap_or_default();
        if named.is_empty() {
            return Ok(message);
        }
        let mut wrong = Vec::new();
        let mut said = Vec::new();
        for mut t in named {
            wrong.extend(
                t.resolved
                    .unresolved
                    .iter()
                    .map(|u| format!("target {}: {u}", t.name)),
            );
            if let Some(path) = &self.resolved.memory {
                match record(path, &self.name, &t.name, &mut t.resolved) {
                    Ok(held) => wrong.extend(held.changed),
                    Err(e) => wrong.push(format!(
                        "target {}: the gateway's record of what its titles resolved to: {e}, so the target is closed (move the file aside to start the record again)",
                        t.name
                    )),
                }
            }
            if !t.resolved.said.is_empty() {
                said.push(format!("target {}: {}", t.name, t.resolved.said.join(", ")));
            }
        }
        let clip = |parts: Vec<String>| -> String {
            parts
                .join("; ")
                .chars()
                .filter(|c| !c.is_control())
                .take(SAID_MAX)
                .collect()
        };
        if wrong.is_empty() {
            return Ok(clip([vec![message], said].concat()));
        }
        Err(ApiError {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            message: format!("{}; fix it in config.yml", clip([wrong, said].concat())),
        })
    }
}

/// Whether `got` is `written` with names replaced by ids, and nothing else changed: a string
/// under one of `keys` (or in a list there) may become a number, nothing else may differ — a
/// label exclusion turned into a number would exclude nothing.
pub(super) fn only_resolved(
    written: &Map<String, Value>,
    got: &Map<String, Value>,
    keys: &[&str],
) -> bool {
    fn same(w: &Value, g: &Value, keys: &[&str], here: bool) -> bool {
        match (w, g) {
            (Value::String(_), Value::Number(_)) => here,
            (Value::Array(a), Value::Array(b)) => {
                a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same(x, y, keys, here))
            }
            (Value::Object(a), Value::Object(b)) => only_resolved(a, b, keys),
            _ => w == g,
        }
    }
    written.len() == got.len()
        && written.iter().all(|(k, x)| {
            got.get(k)
                .is_some_and(|y| same(x, y, keys, keys.contains(&k.as_str())))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn m(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn a_resolution_only_turns_names_into_ids() {
        let w =
            m(json!({"space": "HB", "read": {"trees": [1, "Guide"], "exclude": {"trees": "X"}}}));
        let keys = &["trees"];
        assert!(only_resolved(&w, &w, keys));
        assert!(only_resolved(
            &w,
            &m(json!({"space": "HB", "read": {"trees": [1, 10], "exclude": {"trees": 20}}})),
            keys
        ));
        // a kind that resolves nothing
        assert!(!only_resolved(
            &w,
            &m(json!({"space": "HB", "read": {"trees": [1, 10], "exclude": {"trees": 20}}})),
            &[]
        ));
        let labelled = m(json!({"space": "HB", "read": {"exclude": {"labels": ["secret"]}}}));
        assert!(!only_resolved(
            &labelled,
            &m(json!({"space": "HB", "read": {"exclude": {"labels": [5]}}})),
            keys
        ));
        for bad in [
            // an exclusion dropped, a tree added, a key dropped, an id changed, a key added
            json!({"space": "HB", "read": {"trees": [1, 10], "exclude": {"trees": []}}}),
            json!({"space": "HB", "read": {"trees": [1, 10, 11], "exclude": {"trees": 20}}}),
            json!({"space": "HB", "read": {"trees": [1, 10]}}),
            json!({"space": "HB", "read": {"trees": [2, 10], "exclude": {"trees": 20}}}),
            json!({"space": "HB", "read": {"trees": [1, 10], "exclude": {"trees": 20}}, "x": 1}),
            json!({"space": "XX", "read": {"trees": [1, 10], "exclude": {"trees": 20}}}),
            json!({"space": 5, "read": {"trees": [1, 10], "exclude": {"trees": 20}}}),
        ] {
            assert!(!only_resolved(&w, &m(bad.clone()), keys), "{bad}");
        }
    }

    fn named(key: &[&str], index: Option<usize>, text: &str, id: &str, excludes: bool) -> Named {
        Named {
            key: key.iter().map(|k| k.to_string()).collect(),
            index,
            text: text.into(),
            id: Some(id.into()),
            excludes,
            remember: true,
        }
    }

    /// An exclusion that names another page than before excludes both; a write tree that does
    /// is put back as written (narrowed); a name that names the same page changes nothing.
    #[test]
    fn a_name_that_names_another_page_than_before_is_held_to_both() {
        let mut memory = Memory::new();
        let first = || Resolved {
            settings: m(json!({"space": "HB",
                "read": {"exclude": {"trees": [41]}},
                "write": {"trees": [40, 7], "exclude": {"trees": 50}}})),
            names: vec![
                named(&["read", "exclude", "trees"], Some(0), "W/C", "41", true),
                named(&["write", "trees"], Some(0), "W", "40", false),
                named(&["write", "exclude", "trees"], None, "X", "50", true),
            ],
            ..Resolved::default()
        };
        let mut r = first();
        assert!(hold("c", "t", &mut r, &mut memory, true).changed.is_empty());
        assert_eq!(r.settings, first().settings);
        // the same again: nothing changes
        let mut r = first();
        assert!(hold("c", "t", &mut r, &mut memory, true).changed.is_empty());
        // each names another page now
        let mut r = Resolved {
            settings: m(json!({"space": "HB",
                "read": {"exclude": {"trees": [99]}},
                "write": {"trees": [98, 7], "exclude": {"trees": 97}}})),
            names: vec![
                named(&["read", "exclude", "trees"], Some(0), "W/C", "99", true),
                named(&["write", "trees"], Some(0), "W", "98", false),
                named(&["write", "exclude", "trees"], None, "X", "97", true),
            ],
            ..Resolved::default()
        };
        let held = hold("c", "t", &mut r, &mut memory, true);
        assert_eq!(held.changed.len(), 3, "{:?}", held.changed);
        assert!(held.changed[0].contains("names page 99 now and page 41 before"));
        assert_eq!(
            r.settings,
            m(json!({"space": "HB",
                "read": {"exclude": {"trees": [99, 41]}},
                "write": {"trees": ["W", 7], "exclude": {"trees": [97, 50]}}}))
        );
        // remembered: both, so it stays held after the next start
        assert_eq!(memory["c\tt\tread.exclude.trees\tW/C"].len(), 2);
        // another target, or another sidecar, is not held to it
        let mut other = first();
        assert!(hold("c", "u", &mut other, &mut memory, false)
            .changed
            .is_empty());
        let mut other = first();
        assert!(hold("d", "t", &mut other, &mut memory, false)
            .changed
            .is_empty());
    }
}
