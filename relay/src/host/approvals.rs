//! #741: compose settings that weaken isolation, and the person's approval of them on the host.
//!
//! A project's compose.local.yml may change anything, the gateway included. What it changes that
//! weakens isolation is found by comparing the merged compose configuration (`docker compose
//! config`) with sgw's own files at the project's pins (the baseline; #780: for the stack's
//! files, as the template the project was given had them): per service, a list of
//! settings, each one line (`sekimore-gw ports 0.0.0.0:8080->8080/tcp`), and the unsafe set is
//! the flagged lines of the merged configuration the baseline does not have. `sgw recreate`,
//! `restart` and `update --apply` show it and ask before acting; the approval is keyed by the
//! hash of the set and asked again only when the set changes.
//!
//! Approvals live in the gateway's database, in its data volume, and are read and written only
//! through a one-shot container of sgw's own on the volume the BASELINE gives the gateway's
//! `/data` (`docker run --rm --network none`, the baseline's image, pulled), never through the
//! running gateway: a Dev Containers Rebuild applies compose.local.yml without sgw, so the running
//! gateway may already be one that answers what it likes. Anything that cannot be read is no
//! approval: the person is asked again.

use std::collections::{BTreeMap, BTreeSet};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use serde_json::Value;

use crate::i18n::{t, tf};

use super::docker::{Docker, GATEWAY};
use super::project::Project;

/// The prefix of the baseline's files in the scratch directory.
pub const BASELINE_PREFIX: &str = ".sgw-baseline.";
/// The prefix of the files `update --apply` is about to write, in the same directory.
pub const NEXT_PREFIX: &str = ".sgw-next.";
/// The database the one-shot container is told (`--db`), in the volume mounted at /data.
const DB_IN_VOLUME: &str = "/data/security_gateway.db";
/// The audit log the one-shot container is told (`--audit`): the relay's default state_dir.
const AUDIT_IN_VOLUME: &str = "/data/relay/audit.jsonl";

/// Words in an environment variable's name whose value is not shown or recorded.
const SECRET_WORDS: &[&str] = &[
    "PASSWORD",
    "PASSWD",
    "PASSPHRASE",
    "SECRET",
    "TOKEN",
    "CREDENTIAL",
    "KEY",
    "AUTH",
];
/// dev: the one service of sgw's own whose image, command and environment are the project's to
/// set (its Dockerfile.local, compose.local.yml). Every other service sgw's files have is
/// compared whole, as the gateway is: a sidecar holds the gateway's sockets.
const DEV: &str = "dev";
/// The network sgw's files put dev and the sidecars on, with no way out but the gateway.
pub const INTERNAL_NET: &str = "internal-net";
/// The settings of a service of the project's (dev included) that stay in its container: what
/// runs there and how much of the machine it takes. Every other key counts, compared with sgw's
/// own files (an added one and a removed one each): a list of what is allowed, so a key Compose
/// adds later (`provider:` runs a program on the host, `use_api_socket:` hands the container the
/// Docker socket) counts until it is looked at.
const PLAIN: &[&str] = &[
    "image",
    "command",
    "entrypoint",
    "environment",
    "working_dir",
    "user",
    "hostname",
    "domainname",
    "container_name",
    "labels",
    "restart",
    "healthcheck",
    "depends_on",
    "init",
    "stop_signal",
    "stop_grace_period",
    "tty",
    "stdin_open",
    "expose",
    "profiles",
    "platform",
    "scale",
    "shm_size",
    "ulimits",
    "tmpfs",
    "mem_limit",
    "mem_reservation",
    "memswap_limit",
    "mem_swappiness",
    "cpus",
    "cpu_count",
    "cpu_percent",
    "cpu_shares",
    "cpu_quota",
    "cpu_period",
    "cpu_rt_runtime",
    "cpu_rt_period",
    "cpuset",
    "pids_limit",
    "oom_kill_disable",
    "oom_score_adj",
    "attach",
    "annotations",
];
/// Keys of a service read apart, value by value (`source_facts`, the networks).
const READ_APART: &[&str] = &[
    "networks", "volumes", "env_file", "secrets", "configs", "build",
];
/// The keys of a build that stay in the build; any other (`ssh`, `network`, `entitlements`, a
/// cache to or from a directory of the host's) counts. Its contexts and secrets are read apart.
const BUILD_PLAIN: &[&str] = &[
    "context",
    "dockerfile",
    "dockerfile_inline",
    "args",
    "target",
    "labels",
    "tags",
    "no_cache",
    "pull",
    "platforms",
    "shm_size",
    "ulimits",
    "secrets",
    "additional_contexts",
];

// ---- what is unsafe -----------------------------------------------------------------------

/// One setting of one service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fact {
    pub service: String,
    pub category: String,
    pub value: String,
}

impl Fact {
    /// The one line of it that is shown, hashed, signed and stored: escaped (`escape`), so what
    /// the person reads is what the line holds.
    pub fn line(&self) -> String {
        escape(&format!(
            "{} {} {}",
            self.service, self.category, self.value
        ))
    }
}

/// Control and direction characters as `\u{…}`, and `\` as `\\`: a value can neither move the
/// terminal's cursor, reorder what is shown nor make two lines of one (Compose keeps ESC and
/// newlines in an environment value as they are).
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let hidden = c.is_control()
            || matches!(
                c,
                '\u{ad}'
                    | '\u{61c}'
                    | '\u{180e}'
                    | '\u{200b}'..='\u{200f}'
                    | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{feff}'
                    | '\u{e0000}'..='\u{e007f}'
            );
        match c {
            '\\' => out.push_str("\\\\"),
            c if hidden => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// The host the sources are judged against: what is not under the project's root is the host's.
#[derive(Debug, Clone)]
pub struct Host {
    /// The project's root (the parent of .devcontainer/), links resolved
    pub project_root: PathBuf,
    /// The same, as written (what Compose puts in the paths it makes absolute)
    pub given_root: PathBuf,
}

impl Host {
    pub fn of(project: &Project) -> Self {
        Host {
            project_root: resolved(&project.root),
            given_root: project.root.clone(),
        }
    }

    /// A source that reads as the project's but is the host's: under the project's root as
    /// written, and outside it once its links are resolved (a directory of the project replaced
    /// by a link). sgw's own files see the same link, so this is said apart.
    fn escapes(&self, source: &str) -> Option<PathBuf> {
        let p = Path::new(source);
        let inside = p.starts_with(&self.given_root) || p.starts_with(&self.project_root);
        (inside && self.outside(source)).then(|| resolved(p))
    }

    /// A source outside the project's root: links resolved, so a link in the project to a
    /// directory of the host's is the host's. A path that cannot be told (relative, or `..`
    /// beyond what is there) is outside.
    pub fn outside(&self, source: &str) -> bool {
        let p = Path::new(source);
        if !p.is_absolute() {
            return true;
        }
        let p = resolved(p);
        if p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return true;
        }
        if cfg!(target_os = "macos") {
            // the default file system there does not tell `~/.SSH` from `~/.ssh`
            let lower = |p: &Path| PathBuf::from(p.display().to_string().to_lowercase());
            return !lower(&p).starts_with(lower(&self.project_root));
        }
        !p.starts_with(&self.project_root)
    }
}

/// `p` with its links resolved: the nearest part of it that is there, canonical, and the rest.
fn resolved(p: &Path) -> PathBuf {
    let mut there = p.to_path_buf();
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(c) = there.canonicalize() {
            let mut out = c;
            for r in rest.iter().rev() {
                out.push(r);
            }
            return out;
        }
        match (there.file_name().map(|n| n.to_os_string()), there.parent()) {
            (Some(name), Some(parent)) => {
                rest.push(name);
                there = parent.to_path_buf();
            }
            // `..` at the end, or nothing of it is there: as written
            _ => return p.to_path_buf(),
        }
    }
}

/// What the extraction of one configuration needs from the other side and the host.
#[derive(Default)]
pub struct Ctx<'a> {
    /// The services sgw's own files have
    pub baseline_services: BTreeSet<String>,
    /// The resolved names of the volumes sgw's files mount on the gateway
    pub gateway_volumes: BTreeSet<String>,
    /// Each service's `env_file`s (they are gone from the resolved configuration)
    pub env_files: BTreeMap<String, Vec<String>>,
    /// A value not to show, as a tag that still moves with it (the host key's)
    pub hide: Option<&'a dyn Fn(&str) -> String>,
    /// Variables of the host's environment the project's files put in (`${NAME}`, or a bare
    /// `NAME` in `environment` or a build's `args`): not one of sgw's files' own, and set on the
    /// host or not in the project's `.env`
    pub host_vars: BTreeSet<String>,
    /// Their values on this host, longest first: never shown or recorded, wherever they land
    /// (the lines go to the gateway's database, which dev reads, before anyone answers)
    pub host_values: Vec<String>,
    /// The repository of each service of sgw's own that runs an image (the gateway, a sidecar)
    pub sgw_images: BTreeMap<String, String>,
}

impl Ctx<'_> {
    fn hidden(&self, v: &str) -> String {
        match self.hide {
            Some(h) => format!("(hidden {})", h(v)),
            None => "(hidden)".to_string(),
        }
    }

    /// Every string in `v` with the host's values in it hidden: before the lines are made, so
    /// no form a value takes in them (JSON's escapes, ours) shows it.
    fn mask_tree(&self, v: &mut Value) {
        match v {
            Value::String(s) => {
                for h in &self.host_values {
                    if s.contains(h.as_str()) {
                        *s = s.replace(h.as_str(), &self.hidden(h));
                    }
                }
            }
            Value::Array(a) => {
                a.iter_mut().for_each(|x| self.mask_tree(x));
                // a string command is split into words by Compose: a value with spaces is a run
                // of them (its first word may end one, its last begin one)
                for h in &self.host_values {
                    self.mask_words(a, h);
                }
            }
            Value::Object(m) => {
                let keys: Vec<String> = m.keys().cloned().collect();
                for k in keys {
                    let mut val = m.remove(&k).unwrap_or(Value::Null);
                    self.mask_tree(&mut val);
                    let mut key = Value::String(k);
                    self.mask_tree(&mut key);
                    m.insert(key.as_str().unwrap_or_default().to_string(), val);
                }
            }
            _ => {}
        }
    }

    /// The words of `value` as a run of strings in `a`, made one `(hidden …)` again.
    fn mask_words(&self, a: &mut Vec<Value>, value: &str) {
        let words: Vec<&str> = value.split_whitespace().collect();
        let n = words.len();
        if n < 2 {
            return;
        }
        let mut i = 0;
        while i + n <= a.len() {
            let at = |k: usize| a[i + k].as_str().unwrap_or_default();
            let first = at(0);
            let last = at(n - 1);
            let run = first.ends_with(words[0])
                && (1..n - 1).all(|k| at(k) == words[k])
                && last.starts_with(words[n - 1]);
            if !run {
                i += 1;
                continue;
            }
            let joined = format!(
                "{}{}{}",
                &first[..first.len() - words[0].len()],
                self.hidden(value),
                &last[words[n - 1].len()..]
            );
            a.splice(i..i + n, [Value::String(joined)]);
            i += 1;
        }
    }

    /// Whether `image` is one of sgw's (its services', or any of its publisher's).
    fn names_sgws(&self, image: &str) -> bool {
        let repo = repo_of(image);
        repo.starts_with(SGW_PUBLISHER) || self.sgw_images.values().any(|i| repo_of(i) == repo)
    }

    /// `line` with every value of the host's in it hidden.
    fn masked(&self, line: &str) -> String {
        let mut out = line.to_string();
        for v in &self.host_values {
            let shown = escape(v);
            if out.contains(&shown) {
                out = out.replace(&shown, &self.hidden(v));
            }
        }
        out
    }
}

/// Where sgw's images are published: a project's image under this name stands in for one of them.
const SGW_PUBLISHER: &str = "ghcr.io/amakata/";

/// A value shorter than this is not hidden where it appears: it would cut through other text
/// ("1", "on"), and is no secret.
const HIDE_MIN: usize = 4;

/// The names a service takes from the host's environment with no `${}`: a bare `NAME` in
/// `environment` (kept in `raw`, the configuration read with no variable put in), and a build arg
/// that `raw` does not have at all (Compose leaves a bare one out of it).
fn bare_names(raw: &Value, resolved: &Value) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let services = |cfg: &Value| cfg.get("services").and_then(Value::as_object).cloned();
    for (_, svc) in services(raw).into_iter().flatten() {
        match svc.get("environment") {
            Some(Value::Array(items)) => out.extend(
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|i| !i.contains('='))
                    .map(str::to_string),
            ),
            Some(Value::Object(m)) => out.extend(
                m.iter()
                    .filter(|(_, v)| v.is_null())
                    .map(|(k, _)| k.clone()),
            ),
            _ => {}
        }
    }
    for (name, svc) in services(resolved).into_iter().flatten() {
        let Some(args) = svc.pointer("/build/args").and_then(Value::as_object) else {
            continue;
        };
        let given: BTreeSet<String> =
            match raw.pointer(&format!("/services/{}/build/args", pointer_escape(&name))) {
                Some(Value::Object(m)) => m.keys().cloned().collect(),
                Some(Value::Array(items)) => items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|i| i.split_once('=').map_or(i, |(k, _)| k).to_string())
                    .collect(),
                _ => BTreeSet::new(),
            };
        out.extend(args.keys().filter(|k| !given.contains(*k)).cloned());
    }
    out
}

/// A named volume's name on the host: its `name:`, else `<project>_<key>`.
fn volume_name(cfg: &Value, key: &str) -> String {
    match cfg
        .pointer(&format!("/volumes/{}/name", pointer_escape(key)))
        .and_then(Value::as_str)
    {
        Some(n) => n.to_string(),
        None => {
            let proj = cfg.get("name").and_then(Value::as_str).unwrap_or_default();
            format!("{proj}_{key}")
        }
    }
}

fn pointer_escape(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

/// The JSON of a value, compact (serde_json's maps are sorted).
fn compact(v: &Value) -> String {
    v.to_string()
}

fn secret_name(key: &str) -> bool {
    let k = key.to_ascii_uppercase();
    SECRET_WORDS.iter().any(|w| k.contains(w))
}

/// The resolved names of the volumes the gateway mounts in `cfg`.
fn gateway_volumes(cfg: &Value) -> BTreeSet<String> {
    cfg.pointer(&format!("/services/{GATEWAY}/volumes"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|m| m.get("type").and_then(Value::as_str) == Some("volume"))
        .filter_map(|m| m.get("source").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .map(|s| volume_name(cfg, s))
        .collect()
}

/// An environment value as shown: hidden under a secret's name, and a URL's user and password
/// hidden wherever they are.
fn env_shown(k: &str, v: &Value, ctx: &Ctx) -> String {
    let raw = match v {
        Value::Null => return k.to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    if secret_name(k) {
        return format!("{k}={}", ctx.hidden(&raw));
    }
    // scheme://user:password@host…
    if let Some(at) = raw.find("://").map(|i| i + 3) {
        let tail = raw.get(at..).unwrap_or_default();
        let end = tail.find(['/', '?', '#']).unwrap_or(tail.len());
        if let Some(userinfo) = tail.get(..end).and_then(|h| h.rfind('@')) {
            let host = tail.get(userinfo..).unwrap_or_default();
            return format!(
                "{k}={}{}{host}",
                raw.get(..at).unwrap_or_default(),
                ctx.hidden(&raw)
            );
        }
    }
    format!("{k}={raw}")
}

/// A service of sgw's own (the gateway, a sidecar; not dev), whole: every setting of it, so any
/// difference from sgw's own files counts (but the gateway's port on the loopback,
/// `loopback_as_sgws`). A volume is named as the host names it, with its
/// definition, so a redefinition shows.
fn whole_facts(cfg: &Value, name: &str, svc: &Value, ctx: &Ctx, out: &mut Vec<Fact>) {
    let Some(map) = svc.as_object() else { return };
    let mut push = |category: &str, value: String| {
        out.push(Fact {
            service: name.to_string(),
            category: category.to_string(),
            value,
        })
    };
    for (key, v) in map {
        match (key.as_str(), v) {
            ("environment", Value::Object(env)) => {
                for (k, v) in env {
                    push("environment", env_shown(k, v, ctx));
                }
            }
            ("volumes", Value::Array(mounts)) => {
                for m in mounts {
                    let mut m = m.clone();
                    if m.get("type").and_then(Value::as_str) == Some("volume") {
                        if let Some(src) =
                            m.get("source").and_then(Value::as_str).map(str::to_string)
                        {
                            if !src.is_empty() {
                                let def = cfg
                                    .pointer(&format!("/volumes/{}", pointer_escape(&src)))
                                    .cloned()
                                    .unwrap_or(Value::Null);
                                m["source"] = Value::String(volume_name(cfg, &src));
                                m["definition"] = def;
                            }
                        }
                    }
                    push("volumes", compact(&m));
                }
            }
            (_, Value::Array(items)) => {
                for i in items {
                    push(key, compact(i));
                }
            }
            (_, Value::Null) => {}
            (_, Value::String(s)) => push(key, s.clone()),
            _ => push(key, compact(v)),
        }
    }
}

/// A file of the host's that reaches a service other than the gateway: a bind, a volume on a
/// device, an `env_file`, a secret's or config's file (or the host's environment variable), and
/// a build's context, Dockerfile and extra contexts. The gateway's own volumes in another
/// service count wherever they are.
fn source_facts(cfg: &Value, name: &str, svc: &Value, ctx: &Ctx, host: &Host) -> Vec<Fact> {
    let mut out = Vec::new();
    let mut push = |category: &str, value: String| {
        out.push(Fact {
            service: name.to_string(),
            category: category.to_string(),
            value,
        })
    };
    let mut gateway_vols = ctx.gateway_volumes.clone();
    gateway_vols.extend(gateway_volumes(cfg));
    for m in svc
        .get("volumes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let kind = m.get("type").and_then(Value::as_str).unwrap_or_default();
        let target = m.get("target").and_then(Value::as_str).unwrap_or_default();
        let src = m.get("source").and_then(Value::as_str).unwrap_or_default();
        let mode = if m.get("read_only").and_then(Value::as_bool) == Some(true) {
            "ro"
        } else {
            "rw"
        };
        match kind {
            "bind" if host.outside(src) => push("volumes", format!("{src}:{target}:{mode}")),
            "volume" if !src.is_empty() => {
                let vname = volume_name(cfg, src);
                let def = cfg
                    .pointer(&format!("/volumes/{}", pointer_escape(src)))
                    .and_then(Value::as_object);
                // a volume of the project's own is `<project>_<key>`, made here; one named,
                // external or on a driver may be another project's (its gateway's data, its
                // Claude login) or a directory of the host's
                let elsewhere = def.is_some_and(|d| {
                    ["name", "external", "driver", "driver_opts"]
                        .iter()
                        .any(|k| d.get(*k).is_some_and(|v| !v.is_null()))
                });
                if elsewhere || gateway_vols.contains(&vname) {
                    let how = def
                        .map(|d| compact(&Value::Object(d.clone())))
                        .unwrap_or_default();
                    push("volumes", format!("{vname} {how}:{target}:{mode}"));
                }
            }
            _ => {}
        }
    }
    for f in ctx.env_files.get(name).into_iter().flatten() {
        if host.outside(f) {
            push("env_file", f.clone());
        }
    }
    // a secret or a config the service is given: its file, or the host's environment variable
    let mut given = |category: &str, top: &str, refs: Option<&Value>| {
        for r in refs.and_then(Value::as_array).into_iter().flatten() {
            let src = match r {
                Value::String(s) => s.as_str(),
                _ => r.get("source").and_then(Value::as_str).unwrap_or_default(),
            };
            let def = cfg.pointer(&format!("/{top}/{}", pointer_escape(src)));
            if let Some(f) = def.and_then(|d| d.get("file")).and_then(Value::as_str) {
                if host.outside(f) {
                    push(category, format!("{src} file={f}"));
                }
            }
            if let Some(e) = def
                .and_then(|d| d.get("environment"))
                .and_then(Value::as_str)
            {
                push(category, format!("{src} environment={e}"));
            }
        }
    };
    given("secrets", "secrets", svc.get("secrets"));
    given("configs", "configs", svc.get("configs"));
    if let Some(b) = svc.get("build").filter(|b| b.is_object()) {
        given("build secrets", "secrets", b.get("secrets"));
        let mut paths: Vec<(&str, String)> = Vec::new();
        let context = b.get("context").and_then(Value::as_str).unwrap_or_default();
        // a remote context (git, https) is no file of the host's
        if !context.contains("://") && !context.starts_with("git@") {
            paths.push(("context", context.to_string()));
            if let Some(d) = b.get("dockerfile").and_then(Value::as_str) {
                paths.push((
                    "dockerfile",
                    Path::new(context).join(d).display().to_string(),
                ));
            }
        }
        for (k, v) in b
            .get("additional_contexts")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            if let Some(v) = v.as_str().filter(|v| v.starts_with('/')) {
                paths.push(("additional_contexts", format!("{k}={v}")));
            }
        }
        for (what, p) in paths {
            let path = p.split_once('=').map(|(_, v)| v).unwrap_or(&p);
            if host.outside(path) {
                push("build", format!("{what} {p}"));
            }
        }
        for (what, v) in b.as_object().into_iter().flatten() {
            if BUILD_PLAIN.contains(&what.as_str()) {
                continue;
            }
            match v {
                Value::Null | Value::Bool(false) => {}
                v => push("build", format!("{what} {}", compact(v))),
            }
        }
    }
    out
}

/// Every setting of every service in `cfg` that the person is asked about when it is not as in
/// sgw's own files, and the definitions of the networks.
fn facts(cfg: &Value, ctx: &Ctx, host: &Host) -> Vec<Fact> {
    let mut out = Vec::new();
    let services = cfg.get("services").and_then(Value::as_object);
    for (name, svc) in services.into_iter().flatten() {
        if name == GATEWAY || (name != DEV && ctx.baseline_services.contains(name)) {
            whole_facts(cfg, name, svc, ctx, &mut out);
            continue;
        }
        let mut push = |category: &str, value: String| {
            out.push(Fact {
                service: name.clone(),
                category: category.to_string(),
                value,
            })
        };
        // its networks, and how it is on each (an alias can take another's name there). A
        // service of the project's own only on internal-net, as is, reaches no more than dev
        // an image by the name of one of sgw's: built here (`build` with `pull_policy: build`),
        // it is what the gateway starts from next
        if let Some(i) = svc
            .get("image")
            .and_then(Value::as_str)
            .filter(|i| ctx.names_sgws(i))
        {
            push("image", i.to_string());
        }
        for t in svc
            .pointer("/build/tags")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|t| ctx.names_sgws(t))
        {
            push("build", format!("tags {t}"));
        }
        let nets = svc.get("networks").and_then(Value::as_object);
        let plain_internal = nets.is_some_and(|n| {
            n.len() == 1
                && n.get(INTERNAL_NET)
                    .is_some_and(|a| a.is_null() || a.as_object().is_some_and(|o| o.is_empty()))
        });
        if !plain_internal || ctx.baseline_services.contains(name) {
            for (n, how) in nets.into_iter().flatten() {
                let empty = how.is_null() || how.as_object().is_some_and(|o| o.is_empty());
                push(
                    "networks",
                    if empty {
                        n.clone()
                    } else {
                        format!("{n} {}", compact(how))
                    },
                );
            }
        }
        for (key, v) in svc.as_object().into_iter().flatten() {
            let key = key.as_str();
            if PLAIN.contains(&key) || READ_APART.contains(&key) {
                continue;
            }
            match v {
                Value::Null | Value::Bool(false) => {}
                Value::Array(items) => {
                    for i in items {
                        push(key, i.as_str().map_or_else(|| compact(i), str::to_string));
                    }
                }
                Value::Object(m) => {
                    for (k, v) in m {
                        push(
                            key,
                            format!(
                                "{k}={}",
                                v.as_str().map_or_else(|| compact(v), str::to_string)
                            ),
                        );
                    }
                }
                Value::String(s) => push(key, s.clone()),
                v => push(key, compact(v)),
            }
        }
        out.extend(source_facts(cfg, name, svc, ctx, host));
    }
    // the networks' definitions: a service on one is where its definition says
    for (key, def) in cfg
        .get("networks")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        out.push(Fact {
            service: "(networks)".into(),
            category: "definition".into(),
            value: format!("{key} {}", compact(def)),
        });
    }
    out
}

/// The unsafe settings of a merged configuration against the baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsafe {
    /// The unsafe set, sorted: `+ <line>` for a setting sgw's files do not have, `- <line>` for
    /// one of theirs that is gone
    pub lines: Vec<String>,
    /// The same lines as shown: per service and setting, what went, then what came
    pub diff: Vec<String>,
    /// sha256 over the lines
    pub hash: String,
    /// Said with the lines, not part of them: the baseline is not the template the project was
    /// given, so they may hold sgw's own changes since
    pub note: Option<String>,
}

impl Unsafe {
    pub fn short(&self) -> &str {
        self.hash.get(..12).unwrap_or(&self.hash)
    }
}

/// The host addresses a port of the gateway's may be published on with another host port than
/// sgw's files give it and still not count (#785): this host's loopback, nothing wider.
const LOOPBACK: &[&str] = &["127.0.0.1", "::1"];

/// A ports entry of the gateway's with neither its host address nor its host port: what stays
/// when it is published on the loopback, `None` when it is not (no `host_ip` is every address).
fn loopback_port(value: &str) -> Option<serde_json::Map<String, Value>> {
    let Ok(Value::Object(m)) = serde_json::from_str::<Value>(value) else {
        return None;
    };
    loopback_part(m)
}

/// `loopback_port` of an entry in the long form `docker compose config` gives, as a map: what
/// `update --migrate` reads its entries into too (#874).
pub(super) fn loopback_part(
    mut m: serde_json::Map<String, Value>,
) -> Option<serde_json::Map<String, Value>> {
    let ip = m.remove("host_ip")?;
    if !LOOPBACK.contains(&ip.as_str()?) {
        return None;
    }
    m.remove("published");
    Some(m)
}

/// #785: a ports entry of the gateway's on the loopback that is one of sgw's files' in all but
/// its host address and host port is theirs: it publishes on this host alone what they publish.
/// Its line becomes theirs, so neither shows. Another target, protocol, mode or key, an address
/// beyond the loopback or another spelling of it, or no address at all still counts. A host_ip
/// from a host variable is asked about as the variable, whatever the port's line.
fn loopback_as_sgws(mine: &mut [Fact], base: &[Fact]) {
    let theirs: Vec<(serde_json::Map<String, Value>, &str)> = base
        .iter()
        .filter(|f| f.service == GATEWAY && f.category == "ports")
        .filter_map(|f| {
            let v = serde_json::from_str::<Value>(&f.value).ok()?;
            let mut m = v.as_object()?.clone();
            m.remove("host_ip");
            m.remove("published");
            Some((m, f.value.as_str()))
        })
        .collect();
    for f in mine
        .iter_mut()
        .filter(|f| f.service == GATEWAY && f.category == "ports")
    {
        let Some(m) = loopback_port(&f.value) else {
            continue;
        };
        if let Some((_, line)) = theirs.iter().find(|(t, _)| *t == m) {
            f.value = (*line).to_string();
        }
    }
}

/// The settings of `merged` that are not as in `baseline`, either way.
pub fn unsafe_settings(merged: &Value, baseline: &Value, host: &Host, ctx: &Ctx) -> Unsafe {
    let base_ctx = Ctx {
        baseline_services: ctx.baseline_services.clone(),
        gateway_volumes: ctx.gateway_volumes.clone(),
        env_files: BTreeMap::new(),
        hide: ctx.hide,
        host_vars: BTreeSet::new(),
        host_values: Vec::new(),
        sgw_images: ctx.sgw_images.clone(),
    };
    let (mut merged, mut baseline) = (merged.clone(), baseline.clone());
    ctx.mask_tree(&mut merged);
    ctx.mask_tree(&mut baseline);
    let (merged, baseline) = (&merged, &baseline);
    let base = facts(baseline, &base_ctx, host);
    let mut mine = facts(merged, ctx, host);
    loopback_as_sgws(&mut mine, &base);
    // what only the project's side has: the host's variables, and a bind of the project's
    // that a link takes out of it (sgw's files would follow the same link)
    for v in &ctx.host_vars {
        mine.push(Fact {
            service: "(compose)".into(),
            category: "host variable".into(),
            value: v.clone(),
        });
    }
    for (name, svc) in merged
        .get("services")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        for m in svc
            .get("volumes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|m| m.get("type").and_then(Value::as_str) == Some("bind"))
        {
            let src = m.get("source").and_then(Value::as_str).unwrap_or_default();
            if let Some(to) = host.escapes(src) {
                mine.push(Fact {
                    service: name.clone(),
                    category: "volumes".into(),
                    value: format!("{src} -> {} (a link)", to.display()),
                });
            }
        }
    }
    let base_lines: BTreeSet<String> = base.iter().map(Fact::line).collect();
    let mine_lines: BTreeSet<String> = mine.iter().map(Fact::line).collect();
    // per (service, setting): what went, then what came
    let mut groups: BTreeMap<(String, String), (BTreeSet<String>, BTreeSet<String>)> =
        BTreeMap::new();
    for f in &base {
        if !mine_lines.contains(&f.line()) {
            let g = groups
                .entry((f.service.clone(), f.category.clone()))
                .or_default();
            g.0.insert(format!("- {}", f.line()));
        }
    }
    for f in &mine {
        if !base_lines.contains(&f.line()) {
            let g = groups
                .entry((f.service.clone(), f.category.clone()))
                .or_default();
            g.1.insert(format!("+ {}", f.line()));
        }
    }
    let diff: Vec<String> = groups
        .into_values()
        .flat_map(|(gone, came)| gone.into_iter().chain(came))
        .map(|l| ctx.masked(&l))
        .collect();
    let mut lines = diff.clone();
    lines.sort();
    lines.dedup();
    let hash = crate::gateway::approvals::hash_of(&lines);
    Unsafe {
        lines,
        diff,
        hash,
        note: None,
    }
}

// ---- reading the two configurations ---------------------------------------------------------

/// Which files a check reads.
#[derive(Debug, Clone, Copy)]
pub enum Files<'a> {
    /// The running stack's (`recreate`, `restart`)
    Stack,
    /// The running stack's, its gateway container found already (`verify`)
    Running(&'a str),
    /// What the next start uses after `update --apply` (sgw's files at these pins, and the
    /// project's compose.local.yml)
    Next {
        gw: &'a str,
        base: &'a str,
        debian: Option<&'a str>,
        /// #899: `sgw update` without --apply: read only, nothing recorded on the host (not the
        /// project's name, not a key)
        dry: bool,
        /// #908: the plugins the person just said to install on this host (instance → what the
        /// record will hold), sgw's from this check on as if installed: recorded once the run
        /// goes through, so restart and verify read the same baseline
        install: Option<&'a BTreeMap<String, String>>,
    },
}

/// A check's result: the unsafe set, and where the approvals are.
#[derive(Debug, Clone)]
pub struct Checked {
    pub unsafe_: Unsafe,
    /// The volume the baseline gives the gateway's /data
    pub volume: Option<String>,
    /// The baseline's gateway image
    pub image: Option<String>,
    /// The running gateway's container, when there is one
    pub gateway: Option<String>,
    /// The project's root on the host: what an approval is signed for
    pub root: PathBuf,
    /// The compose project's name
    pub proj: String,
    /// The repository of each service of sgw's own that runs an image
    pub sgw_images: BTreeMap<String, String>,
    /// #899: read for `update --apply` (`Files::Next`): what the next start uses. Only then is
    /// a data volume that is not there made, to record an approval in
    pub next: bool,
    /// #899: the gateway's data volume as the next start's files define it, for making it as
    /// compose would. None when the next start mounts another volume at the gateway's /data
    /// (the project's files renamed it): the approvals' volume is then not made
    pub volume_def: Option<VolumeDef>,
    /// #899: `Files::Next` only: docker said the volume was not there when this was checked. One
    /// there afterwards must be this project's (made by this run, or refused)
    pub volume_missing: bool,
}

/// #899: a named volume as compose defines it: what `docker volume create` is given for it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VolumeDef {
    /// Its key under `volumes:` (compose's `com.docker.compose.volume` label)
    pub key: String,
    pub driver: Option<String>,
    pub driver_opts: BTreeMap<String, String>,
    pub labels: BTreeMap<String, String>,
}

/// #899: the definition of the volume named `name` in `cfg` (`docker compose config --format
/// json`): the entry whose name it is. None when no entry names it.
fn volume_def(cfg: &Value, name: &str) -> Option<VolumeDef> {
    let vols = cfg.get("volumes").and_then(Value::as_object)?;
    let (key, def) = vols.iter().find(|(k, _)| volume_name(cfg, k) == name)?;
    // compose never makes an external volume: neither does sgw
    if def
        .get("external")
        .is_some_and(|e| e.as_bool() == Some(true) || e.is_object())
    {
        return None;
    }
    let strings = |field: &str| -> BTreeMap<String, String> {
        match def.get(field) {
            Some(Value::Object(m)) => m
                .iter()
                .map(|(k, v)| {
                    let v = match v {
                        Value::String(s) => s.clone(),
                        Value::Null => String::new(),
                        other => other.to_string(),
                    };
                    (k.clone(), v)
                })
                .collect(),
            // the list form (`- key=value`): compose's JSON gives a map, read both all the same
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(Value::as_str)
                .map(|kv| match kv.split_once('=') {
                    Some((k, v)) => (k.to_string(), v.to_string()),
                    None => (kv.to_string(), String::new()),
                })
                .collect(),
            _ => BTreeMap::new(),
        }
    };
    Some(VolumeDef {
        key: key.clone(),
        driver: def
            .get("driver")
            .and_then(Value::as_str)
            .filter(|d| !d.is_empty())
            .map(str::to_string),
        driver_opts: strings("driver_opts"),
        labels: strings("labels"),
    })
}

/// The `DEVCONTAINER_ID` in an env file's text (the last one, unquoted).
pub(super) fn devcontainer_id_in(text: &str) -> Option<String> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("DEVCONTAINER_ID="))
        .next_back()
        .map(|v| v.trim().trim_matches(['"', '\'']).to_string())
        .filter(|v| !v.is_empty())
}

/// The `DEVCONTAINER_ID` sgw's own files are read with: the one the host recorded for the
/// project, else the project's `.env`'s, then recorded. `.env` is in reach of dev, and the names
/// of the gateway's volumes follow this value: changed later, they show as the gateway's change.
/// #812: `.env`'s is not recorded when another project on this host holds it, or volumes named
/// after it are here that are not known to be this project's (`cli::refuse_first_start_id`), or
/// the running gateway's data is another volume than the one it names: `.env` read now need not
/// be what compose started the gateway with (dev can change it and put it back).
fn devcontainer_id(
    docker: &Docker,
    project: &Project,
    env_file: Option<&str>,
    gateway: Option<&str>,
    dry: bool,
) -> anyhow::Result<Option<String>> {
    if let Some(id) = super::hostkey::load_record(&project.root).and_then(|r| r.devcontainer_id) {
        return Ok(Some(id));
    }
    let path = env_file
        .map(PathBuf::from)
        .unwrap_or_else(|| project.compose_dir.join(".env"));
    let id = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| devcontainer_id_in(&t));
    // a dry run records nothing: its refusals are the next real run's
    if dry {
        return Ok(id);
    }
    if let Some(id) = &id {
        // from the check to the record, no init on this host gives the name out
        let _lock = super::hostkey::lock_records(&project.root)?;
        let own = match super::hostkey::record_state(&project.root) {
            super::hostkey::RecordState::Good(r) => {
                // recorded by another sgw while this one waited
                if let Some(started) = r.devcontainer_id {
                    return Ok(Some(started));
                }
                r.reserved_id.as_deref() == Some(id.as_str())
            }
            super::hostkey::RecordState::Unread(e) => anyhow::bail!(e),
            // it may have held the id the project was started with: not written over
            super::hostkey::RecordState::Bad => anyhow::bail!(crate::i18n::tf(
                "sgw.start.record_bad",
                &[(
                    "file",
                    &super::hostkey::record_file(&project.root)
                        .unwrap_or_default()
                        .display()
                        .to_string()
                )]
            )),
            super::hostkey::RecordState::None => false,
        };
        super::cli::refuse_first_start_id(docker, &project.root, id, own)?;
        if let Some(cid) = gateway {
            refuse_other_data(docker, cid, id)?;
        }
        // #807: the reservation init made is done with: a started record is of the shape it was
        super::hostkey::update_record(&project.root, |r| {
            r.devcontainer_id = Some(id.clone());
            r.reserved_id = None;
        })?;
    }
    Ok(id)
}

/// #812: the running gateway's `/data` must be the volume `id` names: compose may have started it
/// with another `.env` than the one read now. A `/data` that is no named volume is the
/// approvals' to say (the baseline's volume against the stack's); docker not answering refuses.
fn refuse_other_data(docker: &Docker, gateway: &str, id: &str) -> anyhow::Result<()> {
    let mounts = docker
        .inspect(gateway, "{{json .Mounts}}")
        .with_context(|| crate::i18n::tf("sgw.start.mounts_unread", &[("name", id)]))?;
    let want = format!("gateway-data-{id}");
    let data = super::volumes::volumes_of(&mounts)
        .into_iter()
        .find(|(_, at)| at.trim_end_matches('/') == "/data");
    if let Some((volume, _)) = data.filter(|(v, _)| *v != want) {
        anyhow::bail!(crate::i18n::tf(
            "sgw.start.data_other",
            &[("name", id), ("volume", &volume), ("want", &want)]
        ));
    }
    Ok(())
}

/// Each service's `env_file`s, from `docker compose config --no-env-resolution` (the resolved
/// configuration has the variables, not the files).
fn env_files_of(cfg: &Value) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    for (name, svc) in cfg
        .get("services")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        let files: Vec<String> = match svc.get("env_file") {
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(|f| match f {
                    Value::String(s) => Some(s.clone()),
                    _ => f.get("path").and_then(Value::as_str).map(str::to_string),
                })
                .collect(),
            _ => Vec::new(),
        };
        if !files.is_empty() {
            out.insert(name.clone(), files);
        }
    }
    out
}

/// The baseline's gateway /data volume and image.
fn approvals_home(baseline: &Value) -> (Option<String>, Option<String>) {
    let gw = baseline.pointer("/services/sekimore-gw");
    let image = gw
        .and_then(|g| g.get("image"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let volume = gw
        .and_then(|g| g.get("volumes"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|m| {
            m.get("type").and_then(Value::as_str) == Some("volume")
                && m.get("target").and_then(Value::as_str) == Some("/data")
        })
        .and_then(|m| m.get("source").and_then(Value::as_str))
        .map(|src| volume_name(baseline, src));
    (volume, image)
}

/// The project's pins, as `update --migrate` reads them: this sgw's version where a file pins
/// none.
fn current_pins(project: &Project) -> (String, String, Option<&'static str>) {
    use super::update::{pinned_base_tag, pinned_gateway, VERSION};
    let read = |f: &str| std::fs::read_to_string(project.compose_dir.join(f)).unwrap_or_default();
    let gw = pinned_gateway(&read("docker-compose.yml")).unwrap_or_else(|| VERSION.to_string());
    let (base, debian) =
        pinned_base_tag(&read("Dockerfile")).unwrap_or_else(|| (VERSION.to_string(), None));
    (gw, base, debian)
}

/// A compose file Dev Containers wrote for dev: `docker-compose.devcontainer.build-*.yml` or
/// `…containerFeatures-*.yml` in its `docker-compose` directory, outside the project (links
/// resolved) and outside Docker's own storage. One by that name that dev could write is read as
/// any other.
fn dev_containers_overlay(file: &str, host: &Host) -> bool {
    let p = Path::new(file);
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    let named = [
        "docker-compose.devcontainer.build-",
        "docker-compose.devcontainer.containerFeatures-",
    ]
    .iter()
    .any(|s| name.starts_with(s))
        && name.ends_with(".yml");
    let in_its_dir = p
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|d| d == "docker-compose");
    named
        && in_its_dir
        && p.is_absolute()
        && host.outside(file)
        && !resolved(p).starts_with("/var/lib/docker")
}

/// The gateway's image has no `approvals` (one from before this version): nothing can be read
/// or recorded until the gateway is updated.
#[derive(Debug)]
pub struct TooOld(pub String);

impl std::fmt::Display for TooOld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&tf("sgw.approvals.too_old", &[("version", &self.0)]))
    }
}

impl std::error::Error for TooOld {}

/// `docker compose config` could not read the files (or said something that is not a compose):
/// the settings cannot be checked. Any other error (no stack running) is the command's own.
#[derive(Debug)]
pub struct ComposeUnread(pub String);

impl std::fmt::Display for ComposeUnread {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ComposeUnread {}

/// #899: the gateway's data volume was not there when checked, and the one there at the record
/// is not labelled as this compose project's: something else made it. Nothing is recorded in it.
#[derive(Debug)]
pub struct VolumeNotOurs {
    pub volume: String,
    pub project: String,
}

impl std::fmt::Display for VolumeNotOurs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&tf(
            "sgw.approvals.volume_not_ours",
            &[("volume", &self.volume), ("project", &self.project)],
        ))
    }
}

impl std::error::Error for VolumeNotOurs {}

/// #899: the gateway's data volume is not there (docker said so: not a daemon that does not
/// answer). It holds no approval; `update --apply` makes it before it records one.
#[derive(Debug)]
pub struct NoVolume(pub String);

impl std::fmt::Display for NoVolume {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&tf("sgw.approvals.no_volume", &[("volume", &self.0)]))
    }
}

impl std::error::Error for NoVolume {}

/// The settings that weaken isolation in `files`, against sgw's own files.
pub fn check(docker: &Docker, project: &Project, files: Files) -> anyhow::Result<Checked> {
    let (proj, dir, mut merged, env_file, (gw, base, debian), gateway) = match files {
        Files::Stack | Files::Running(_) => {
            let gateway = match files {
                Files::Running(cid) => Some(cid),
                _ => None,
            };
            let sf = docker.stack_files(gateway)?;
            // every file of the project's a running container was made with: dev, made by a
            // Rebuild with a file added in devcontainer.json, may have more than the gateway was
            // made with. Not the files Dev Containers generates outside the project (its build,
            // a temporary context, that moves every Rebuild): dev writes none of them, and what
            // they come from (devcontainer.json) is checked against the host's record. One gone
            // is said by verify (`drift`)
            let host = Host::of(project);
            // not Dev Containers' own overlays (its build with features, its entrypoint and
            // labels, the `vscode` volume): what they add is made from devcontainer.json, which
            // is checked against the host's record, and their paths move at every Rebuild
            let mut files: Vec<String> = sf
                .files
                .iter()
                .filter(|f| !dev_containers_overlay(f, &host))
                .cloned()
                .collect();
            for r in docker.running_config_hashes(&sf.proj)? {
                for f in r.files.split(',').filter(|f| !f.is_empty()) {
                    if !files.iter().any(|x| x == f) && !host.outside(f) && Path::new(f).is_file() {
                        files.push(f.to_string());
                    }
                }
            }
            (
                sf.proj,
                sf.dir,
                files,
                sf.env_file,
                current_pins(project),
                Some(sf.gateway),
            )
        }
        Files::Next {
            gw, base, debian, ..
        } => (
            project.compose_project_name(),
            project.compose_dir.clone(),
            Vec::new(),
            None,
            (
                gw.to_string(),
                base.to_string(),
                debian.and_then(|d| super::update::DEBIANS.iter().copied().find(|x| *x == d)),
            ),
            // a stack not running has no gateway to compare the volume with
            docker.find_container(GATEWAY).ok(),
        ),
    };
    // sgw's files at the pins, in a directory of this host's own: .devcontainer/ is in the
    // workspace, which dev can write between the write and Compose's read
    let scratch = super::migrate::trial_dir()?;
    let result = (|| -> anyhow::Result<Checked> {
        let next = matches!(files, Files::Next { .. });
        let dry = matches!(files, Files::Next { dry: true, .. });
        let mut baseline_files = Vec::new();
        let mut sgw_texts: Vec<String> = Vec::new();
        // #780: the stack's files are compared with the template sgw wrote here (this host's
        // record), or what sgw changed since reads as the project's. update --apply's next files
        // are this version's, and so is their baseline
        let host_record = super::hostkey::load_record(&project.root);
        let mut note: Option<String> = None;
        for name in ["docker-compose.yml", "docker-compose.relay.yml"] {
            let path = format!(".devcontainer/{name}");
            let given = if next {
                None
            } else {
                super::history::written_template(
                    &path,
                    host_record
                        .as_ref()
                        .and_then(|r| r.files.get(&path))
                        .map(String::as_str),
                    (&gw, &base, debian),
                )
            };
            if !next && given.is_none() {
                note = Some(tf(
                    "sgw.approvals.baseline_unknown",
                    &[("version", super::update::VERSION)],
                ));
            }
            let want = given.unwrap_or_else(|| super::templates::template_of(&path));
            let text = super::update::render(want, &gw, &base, debian);
            sgw_texts.push(text.clone());
            // update --apply: the same files are what the next start uses, under the
            // project's compose.local.yml
            let prefixes: &[&str] = if next {
                &[BASELINE_PREFIX, NEXT_PREFIX]
            } else {
                &[BASELINE_PREFIX]
            };
            for prefix in prefixes {
                let path = scratch.join(format!("{prefix}{name}"));
                std::fs::write(&path, &text)
                    .with_context(|| format!("write {}", path.display()))?;
                if *prefix == BASELINE_PREFIX {
                    baseline_files.push(path.display().to_string());
                } else {
                    merged.push(path.display().to_string());
                }
            }
        }
        // #743: the plugins file as sgw writes it from the plugins installed on this host (its
        // record, out of dev's reach), never from sgw.toml or the file, which dev can write.
        // update --apply writes it from sgw.toml: a plugin there that was not installed here is
        // the project's, and asked about, unless the person said to install it in this run (#908)
        let mut installed = host_record
            .as_ref()
            .map(|r| r.plugins.clone())
            .unwrap_or_default();
        if let Files::Next {
            install: Some(more),
            ..
        } = files
        {
            installed.extend(more.iter().map(|(i, s)| (i.clone(), s.clone())));
        }
        let text = super::plugins::render_at(&installed, &gw, &base, debian);
        sgw_texts.push(text.clone());
        let path = scratch.join(format!("{BASELINE_PREFIX}{}", super::plugins::NAME));
        std::fs::write(&path, &text).with_context(|| format!("write {}", path.display()))?;
        baseline_files.push(path.display().to_string());
        if next {
            let listed = std::fs::read_to_string(project.root.join(super::sgwtoml::NAME))
                .map(|t| super::sgwtoml::SgwToml::parse(&t).plugins)
                .unwrap_or_default();
            let listed = super::plugins::for_update(&project.root, &listed).0;
            let text = super::plugins::render_at(&listed, &gw, &base, debian);
            let path = scratch.join(format!("{NEXT_PREFIX}{}", super::plugins::NAME));
            std::fs::write(&path, &text).with_context(|| format!("write {}", path.display()))?;
            merged.push(path.display().to_string());
            let local = dir.join(super::local::COMPOSE_LOCAL_NAME);
            if local.is_file() {
                merged.push(local.display().to_string());
            }
        }
        let config = |files: &[String], what: &str| -> anyhow::Result<Value> {
            let read = docker
                .compose_config_as(&proj, &dir, files, env_file.as_deref())
                .and_then(|s| {
                    serde_json::from_str(&s)
                        .with_context(|| format!("{what}: not the JSON of a compose"))
                });
            read.map_err(|e| anyhow::Error::new(ComposeUnread(format!("{e:#}"))))
        };
        let m = config(&merged, "the project's files")?;
        // the env files: Compose leaves them out of the resolved configuration. A Compose that
        // cannot say is no answer either
        let unresolved = docker
            .compose_config_unresolved(&proj, &dir, &merged, env_file.as_deref())
            .and_then(|s| {
                serde_json::from_str::<Value>(&s)
                    .context("the project's files, unresolved: not the JSON of a compose")
            })
            .map_err(|e| anyhow::Error::new(ComposeUnread(format!("{e:#}"))))?;
        // the variables the project's files take from the environment, beyond sgw's own: one
        // the host has reaches the stack whatever .env says (the host's value wins)
        let raw = docker
            .compose_config_raw(&proj, &dir, &merged, env_file.as_deref())
            .map_err(|e| anyhow::Error::new(ComposeUnread(format!("{e:#}"))))?;
        let ours: BTreeSet<String> = sgw_texts.iter().flat_map(|t| var_names(t)).collect();
        let env_path = env_file
            .as_deref()
            .map(PathBuf::from)
            .unwrap_or_else(|| dir.join(".env"));
        let in_env: BTreeSet<String> = std::fs::read_to_string(&env_path)
            .unwrap_or_default()
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#'))
            .filter_map(|l| {
                let l = l.strip_prefix("export ").unwrap_or(l);
                l.split_once('=').map(|(k, _)| k.trim().to_string())
            })
            .collect();
        let raw_cfg: Value = serde_json::from_str(&raw)
            .context("the project's files, not interpolated: not the JSON of a compose")
            .map_err(|e| anyhow::Error::new(ComposeUnread(format!("{e:#}"))))?;
        let mut named = var_names(&raw);
        named.extend(bare_names(&raw_cfg, &m));
        let theirs: BTreeSet<String> = named.into_iter().filter(|n| !ours.contains(n)).collect();
        let mut host_values: Vec<String> = theirs
            .iter()
            .filter_map(|n| std::env::var(n).ok())
            .filter(|v| v.len() >= HIDE_MIN)
            .collect();
        host_values.sort_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
        host_values.dedup();
        let host_vars: BTreeSet<String> = theirs
            .into_iter()
            .filter(|n| !in_env.contains(n) || std::env::var_os(n).is_some())
            .collect();
        // sgw's own files with no variable of the project's but the id its volumes are named by
        let id = devcontainer_id(
            docker,
            project,
            env_file.as_deref(),
            gateway.as_deref(),
            dry,
        )?;
        let base_env = scratch.join(".sgw-baseline.env");
        let env_text = id
            .map(|i| format!("DEVCONTAINER_ID={i}\n"))
            .unwrap_or_default();
        std::fs::write(&base_env, env_text)
            .with_context(|| format!("write {}", base_env.display()))?;
        let b = docker
            .compose_config_as(
                &proj,
                &dir,
                &baseline_files,
                Some(&base_env.display().to_string()),
            )
            .and_then(|s| {
                serde_json::from_str::<Value>(&s)
                    .context("sgw's own files: not the JSON of a compose")
            })
            .map_err(|e| anyhow::Error::new(ComposeUnread(format!("{e:#}"))))?;
        let (volume, image) = approvals_home(&b);
        // #899: as the next start makes it: the project's files may define it (approved with
        // the rest of the settings: a gateway volume is one of them). Only when the next start
        // mounts it at the gateway's /data: one it would not mount is not made
        let volume_def = volume
            .as_deref()
            .filter(|v| approvals_home(&m).0.as_deref() == Some(*v))
            .and_then(|v| volume_def(&m, v));
        let volume_missing = next
            && volume
                .as_deref()
                .is_some_and(|v| matches!(volume_there(docker, v), Ok(false)));
        let sgw_images: BTreeMap<String, String> = b
            .get("services")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .filter(|(name, _)| name.as_str() != DEV)
            .filter_map(|(name, svc)| {
                let image = svc.get("image").and_then(Value::as_str)?;
                Some((name.clone(), image.to_string()))
            })
            .collect();
        let key = super::hostkey::key(&project.root, !dry)?;
        let hide = |v: &str| key.as_ref().map(|k| k.tag(v)).unwrap_or_default();
        let ctx = Ctx {
            baseline_services: b
                .get("services")
                .and_then(Value::as_object)
                .map(|s| s.keys().cloned().collect())
                .unwrap_or_default(),
            gateway_volumes: gateway_volumes(&b),
            env_files: env_files_of(&unresolved),
            hide: Some(&hide),
            host_vars,
            host_values,
            sgw_images: sgw_images.clone(),
        };
        let mut unsafe_ = unsafe_settings(&m, &b, &Host::of(project), &ctx);
        unsafe_.note = note;
        Ok(Checked {
            unsafe_,
            volume,
            image,
            gateway: gateway.clone(),
            root: project.root.clone(),
            proj: proj.clone(),
            sgw_images,
            next,
            volume_def,
            volume_missing,
        })
    })();
    let _ = std::fs::remove_dir_all(&scratch);
    result
}

// ---- the approvals, through a one-shot container ---------------------------------------------

/// `sekimore-relay approvals <args…> --db …` in a container of sgw's own: the baseline's image,
/// by the digest its registry gave it (never one built or tagged on this host under its name),
/// no network, no environment from the project, and only the baseline's /data volume. A volume
/// that is not there holds no approval ([`NoVolume`]) and is never made by `docker run` (it
/// would be unlabelled, and Compose would warn about it on every start): #899 `update --apply`
/// makes it first, as compose would ([`ensure_volume`]).
fn oneshot(
    c: &Checked,
    docker: &Docker,
    args: &[&str],
    input: Option<&[u8]>,
) -> anyhow::Result<String> {
    oneshot_sub(c, docker, "approvals", args, input)
}

/// [`oneshot`] for another of the relay's subcommands kept on the data volume (#793:
/// `config-approvals`).
pub(super) fn oneshot_sub(
    c: &Checked,
    docker: &Docker,
    sub: &str,
    args: &[&str],
    input: Option<&[u8]>,
) -> anyhow::Result<String> {
    let (Some(volume), Some(image)) = (&c.volume, &c.image) else {
        bail!("sgw's own compose gives the gateway no /data volume")
    };
    if !volume_there(docker, volume)? {
        return Err(anyhow::Error::new(NoVolume(volume.clone())));
    }
    let pinned = pinned_image(docker, image)?;
    let mut argv: Vec<String> = vec!["run".into(), "--rm".into()];
    if input.is_some() {
        argv.push("-i".into());
    }
    argv.extend(
        [
            "--pull",
            "never",
            "--network",
            "none",
            "--entrypoint",
            "sekimore-relay",
            "-v",
        ]
        .map(String::from),
    );
    argv.push(format!("{volume}:/data"));
    argv.push(pinned);
    argv.push(sub.into());
    argv.extend(args.iter().map(|s| s.to_string()));
    argv.extend(["--db".to_string(), DB_IN_VOLUME.to_string()]);
    let out = docker.run_capture(&argv, input)?;
    // clap's answer to a subcommand it does not have
    if out.code == 2 && out.stderr.contains("unrecognized subcommand") {
        let version = match image.rsplit_once(':') {
            Some((_, tag)) if !tag.contains('/') => tag,
            _ => image.as_str(),
        };
        return Err(anyhow::Error::new(TooOld(version.to_string())));
    }
    if out.code != 0 {
        let why = out
            .stderr
            .lines()
            .last()
            .unwrap_or_default()
            .trim()
            .to_string();
        bail!(
            "docker run {image} {sub} {} exited {}: {why}",
            args.first().unwrap_or(&""),
            out.code
        );
    }
    Ok(out.stdout)
}

/// #899: whether the volume is there: false only when docker says it has none; a daemon that
/// does not answer is its error, not a volume missing.
fn volume_there(docker: &Docker, volume: &str) -> anyhow::Result<bool> {
    let probe = docker.run_capture(
        &[
            "volume".into(),
            "inspect".into(),
            "--format".into(),
            "{{.Name}}".into(),
            volume.to_string(),
        ],
        None,
    )?;
    if probe.code == 0 {
        return Ok(true);
    }
    if said_no_such_volume(&probe.stderr) {
        return Ok(false);
    }
    let why = probe.stderr.lines().last().unwrap_or_default().trim();
    bail!("docker volume inspect {volume}: {why}")
}

/// Docker's answer for a volume it does not have (`Error response from daemon: get v: no such
/// volume`; older: `Error: No such volume: v`).
fn said_no_such_volume(stderr: &str) -> bool {
    stderr.to_ascii_lowercase().contains("no such volume")
}

/// The labels compose gives a volume it makes for project `proj`, over the definition's own:
/// its project and key, and the version of compose (left out when compose does not say).
/// Not the config hash newer composes add: without it compose takes the volume as it is.
fn compose_volume_labels(
    def: &VolumeDef,
    proj: &str,
    compose_version: Option<&str>,
) -> BTreeMap<String, String> {
    let mut labels = def.labels.clone();
    labels.insert(super::volumes::PROJECT_LABEL.to_string(), proj.to_string());
    labels.insert("com.docker.compose.volume".to_string(), def.key.clone());
    if let Some(v) = compose_version.filter(|v| !v.is_empty()) {
        labels.insert("com.docker.compose.version".to_string(), v.to_string());
    }
    labels
}

/// `docker volume create` for `name` as compose would make it for project `proj`.
fn volume_create_args(
    name: &str,
    def: &VolumeDef,
    proj: &str,
    compose_version: Option<&str>,
) -> Vec<String> {
    let mut argv: Vec<String> = vec!["volume".into(), "create".into()];
    if let Some(d) = &def.driver {
        argv.extend(["--driver".to_string(), d.clone()]);
    }
    for (k, v) in &def.driver_opts {
        argv.extend(["--opt".to_string(), format!("{k}={v}")]);
    }
    for (k, v) in compose_volume_labels(def, proj, compose_version) {
        argv.extend(["--label".to_string(), format!("{k}={v}")]);
    }
    argv.push(name.to_string());
    argv
}

/// #899: before `update --apply` records an approval: the gateway's data volume, made when it
/// is not there, with the name, driver and labels compose gives it at the first start, so the
/// approval is in it then. Only for `Files::Next`, after the person said yes, and only the
/// volume the next start mounts at the gateway's /data. A volume that is there is used as
/// before, whoever made it (the first start's checks are #776's and #812's); one made by another
/// between the probe and the create (`docker volume create` takes an existing one silently) is
/// found by its labels and refused, as is one made between the check and the record.
pub(super) fn ensure_volume(c: &Checked, docker: &Docker) -> anyhow::Result<()> {
    if !c.next {
        return Ok(());
    }
    let Some(volume) = &c.volume else {
        return Ok(());
    };
    let not_ours = || {
        anyhow::Error::new(VolumeNotOurs {
            volume: volume.clone(),
            project: c.proj.clone(),
        })
    };
    let ours = || super::volumes::owner(docker, volume).as_deref() == Some(c.proj.as_str());
    if volume_there(docker, volume)? {
        // not there when checked: made since, by this run (labelled as this project's) or by
        // something else, which is refused
        if c.volume_missing && !ours() {
            return Err(not_ours());
        }
        return Ok(());
    }
    let Some(def) = &c.volume_def else {
        return Err(anyhow::Error::new(NoVolume(volume.clone())));
    };
    // the one-shot that records needs the gateway's image: a volume is not made for a record
    // that cannot be written (offline, the image not on this host)
    if let Some(image) = &c.image {
        pinned_image(docker, image)?;
    }
    let version = docker
        .run_capture(
            &["compose".into(), "version".into(), "--short".into()],
            None,
        )
        .ok()
        .filter(|o| o.code == 0)
        .map(|o| o.stdout.trim().to_string());
    let made = docker.run_capture(
        &volume_create_args(volume, def, &c.proj, version.as_deref()),
        None,
    )?;
    if made.code != 0 {
        bail!(
            "docker volume create {volume}: {}",
            made.stderr.lines().last().unwrap_or_default().trim()
        );
    }
    if !ours() {
        return Err(not_ours());
    }
    println!("{}", tf("sgw.approvals.volume_made", &[("volume", volume)]));
    Ok(())
}

/// #899: with sgw's files current, whether `update --apply` still has the first start's
/// approvals to ask for: the data volume the next start mounts would be made (it is sgw's to
/// make, and not there yet), or config.yml asks for a configuration this host approved none of
/// (#820's record). `sgw update` asks the same with `dry`. False when the check cannot be made
/// (docker not answering): the files are said current, as before.
pub(super) fn first_start_pending(docker: &Docker, project: &Project, files: Files) -> bool {
    let Ok(c) = check(docker, project, files) else {
        return false;
    };
    if c.volume_def.is_none() {
        return false;
    }
    c.volume_missing || config_unapproved(project)
}

/// #899: config.yml asks for a configuration (one the gateway would run: not empty, `{}` or
/// comments; one it would refuse counts, the gate says why), and this host's record of the
/// project names none it approved.
fn config_unapproved(project: &Project) -> bool {
    let requested = super::config_gate::read_request(project).map_or(true, |t| {
        crate::config_diff::diff(None, &t, &|_| String::new()).map_or(true, |l| !l.is_empty())
    });
    requested
        && !matches!(
            super::hostkey::record_state(&project.root),
            super::hostkey::RecordState::Good(r) if r.config.is_some()
        )
}

/// `image` (a name or an id) as `<repo>@sha256:…`: the digest the registry of `repo` gave it on
/// this host. None for one built or tagged here.
fn registry_digest(docker: &Docker, image: &str, repo: &str) -> Option<String> {
    let out = docker
        .run_capture(
            &[
                "image".into(),
                "inspect".into(),
                "--format".into(),
                "{{json .RepoDigests}}".into(),
                image.to_string(),
            ],
            None,
        )
        .ok()
        .filter(|o| o.code == 0)?;
    let digests: Vec<String> = serde_json::from_str(out.stdout.trim()).ok()?;
    digests
        .into_iter()
        .find(|d| d.split_once('@').is_some_and(|(r, _)| r == repo))
}

/// The services of sgw's own (not dev) whose running container's image did not come from its
/// registry: one built or tagged on this host under the name sgw's files run.
fn built_here(docker: &Docker, c: &Checked) -> anyhow::Result<Vec<String>> {
    let mut out = BTreeSet::new();
    for (service, cid) in docker.running_containers_of(&c.proj)? {
        let Some(wanted) = c.sgw_images.get(&service) else {
            continue;
        };
        let image = docker.inspect(&cid, "{{.Image}}")?;
        if registry_digest(docker, &image, repo_of(wanted)).is_none() {
            out.insert(format!(
                "{} ({})",
                escape(&service),
                t("sgw.approvals.built_here")
            ));
        }
    }
    Ok(out.into_iter().collect())
}

/// `image`'s repository, without its tag or digest.
fn repo_of(image: &str) -> &str {
    let image = image.split_once('@').map_or(image, |(r, _)| r);
    match image.rsplit_once(':') {
        Some((r, tag)) if !tag.contains('/') => r,
        _ => image,
    }
}

/// `image` as `<repository>@sha256:…`, the digest its own repository gave it on this host: a tag
/// a build or `docker tag` put here has none, and is pulled first. Run with `--pull never`, so no
/// registry is asked at every check (offline, it went on asking).
fn pinned_image(docker: &Docker, image: &str) -> anyhow::Result<String> {
    let find = || registry_digest(docker, image, repo_of(image));
    if let Some(p) = find() {
        return Ok(p);
    }
    let pulled = docker.run_capture(&["pull".into(), "--quiet".into(), image.to_string()], None)?;
    find().ok_or_else(|| {
        anyhow::anyhow!(tf(
            "sgw.approvals.no_digest",
            &[
                ("image", image),
                (
                    "error",
                    pulled.stderr.lines().last().unwrap_or_default().trim()
                )
            ]
        ))
    })
}

/// The hashes approved for this project: the rows in the gateway's data volume whose signature
/// holds for the project's root with the host's key. Any other row is dev's claim, whichever
/// volume it was read from.
fn approved(c: &Checked, docker: &Docker) -> anyhow::Result<BTreeSet<String>> {
    let Some(key) = super::hostkey::key(&c.root, false)? else {
        // no key: nothing was ever approved on this host
        return Ok(BTreeSet::new());
    };
    // the running gateway's /data must be the volume sgw's files name: one the project moved
    // it to holds no approval of sgw's
    if let (Some(cid), Some(volume)) = (&c.gateway, &c.volume) {
        let data = docker
            .inspect(
                cid,
                r#"{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}}{{end}}{{end}}"#,
            )
            .unwrap_or_default();
        if data != *volume {
            bail!(tf(
                "sgw.approvals.other_volume",
                &[("volume", volume), ("data", &data)]
            ));
        }
    }
    let out = oneshot(c, docker, &["list", "--json"], None)?;
    let rows: Vec<Value> =
        serde_json::from_str(out.trim()).context("approvals list: not a JSON list")?;
    Ok(rows
        .iter()
        .filter_map(|r| {
            let hash = r.get("hash").and_then(Value::as_str)?;
            let mac = r.get("mac").and_then(Value::as_str)?;
            super::hostkey::approval_holds(&key, &c.root, hash, mac).then(|| hash.to_string())
        })
        .collect())
}

/// Who approves on this host: `$USER`, else the password database's name for this user (#799:
/// asked of libc, not of an `id` that PATH would find).
pub(super) fn who() -> String {
    if let Some(u) = std::env::var("USER").ok().filter(|u| !u.trim().is_empty()) {
        return u;
    }
    passwd_name()
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

/// This user's name in the password database.
fn passwd_name() -> Option<String> {
    // SAFETY: getpwuid_r writes into `pw` and `buf`, both ours and alive for the call; the name
    // read after points into `buf`
    unsafe {
        let mut pw: libc::passwd = std::mem::zeroed();
        let mut buf = vec![0 as libc::c_char; 16 * 1024];
        let mut res: *mut libc::passwd = std::ptr::null_mut();
        let rc = libc::getpwuid_r(
            libc::geteuid(),
            &mut pw,
            buf.as_mut_ptr(),
            buf.len(),
            &mut res,
        );
        if rc != 0 || res.is_null() || pw.pw_name.is_null() {
            return None;
        }
        Some(
            std::ffi::CStr::from_ptr(pw.pw_name)
                .to_string_lossy()
                .into_owned(),
        )
    }
}

/// Records the approval, signed with the host's key (made now if need be), then reads it back:
/// "recorded" is said only of an approval that will be found.
fn record(c: &Checked, docker: &Docker, project: &str) -> anyhow::Result<()> {
    let key = super::hostkey::key(&c.root, true)?.context("no key")?;
    ensure_volume(c, docker)?;
    let mac = super::hostkey::approval_mac(&key, &c.root, &c.unsafe_.hash);
    let settings = serde_json::to_string(&c.unsafe_.lines)?;
    let by = who();
    oneshot(
        c,
        docker,
        &[
            "add",
            "--hash",
            &c.unsafe_.hash,
            "--mac",
            &mac,
            "--by",
            &by,
            "--project",
            project,
            "--audit",
            AUDIT_IN_VOLUME,
        ],
        Some(settings.as_bytes()),
    )?;
    if !approved(c, docker)?.contains(&c.unsafe_.hash) {
        bail!(t("sgw.approvals.not_found_after"));
    }
    Ok(())
}

/// What sgw saw, for the Web UI: written at every check, failures ignored.
fn observe(c: &Checked, docker: &Docker, project: &str) {
    if let Ok(settings) = serde_json::to_string(&c.unsafe_.lines) {
        let _ = oneshot(
            c,
            docker,
            &["observe", "--project", project, "--hash", &c.unsafe_.hash],
            Some(settings.as_bytes()),
        );
    }
}

// ---- asking -------------------------------------------------------------------------------

/// What to do after the check.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Go on; the hash the settings must still have afterwards
    Go(String),
    /// Stop with this exit status: nothing was done
    Stop(i32),
}

/// The check before `recreate`, `restart` or `update --apply` acts, and the one after.
pub struct Gate<'a> {
    pub docker: &'a Docker,
    pub project: &'a Project,
    pub files: Files<'a>,
    /// `--approve <hash12>`
    pub approve: Option<&'a str>,
    pub no_tty: bool,
    /// The command line to name in "approve them with"
    pub cmd: String,
    /// A hash approved earlier in this run (`update --apply` before its own recreate)
    pub preapproved: Option<&'a str>,
    /// #793: `--approve-config <sha24>`
    pub approve_config: Option<&'a str>,
    /// #793: set when this run recorded a new configuration: the gateway must restart to run it
    pub config_changed: std::cell::Cell<bool>,
    /// #899: the data volume this run would have recorded in was another's (`VolumeNotOurs`):
    /// its name. The command ends in failure, though it went on
    pub refused_volume: std::cell::RefCell<Option<String>>,
}

/// The command line this sgw was run with, as a person would type it again, without an
/// `--approve` of its own.
pub fn command_line() -> String {
    let mut out = vec!["sgw".to_string()];
    let mut skip = false;
    for a in std::env::args().skip(1) {
        if skip {
            skip = false;
            continue;
        }
        if a == "--approve" || a == "--approve-config" {
            skip = true;
            continue;
        }
        if a.starts_with("--approve=") || a.starts_with("--approve-config=") {
            continue;
        }
        out.push(quote(&a));
    }
    out.join(" ")
}

pub(super) fn quote(a: &str) -> String {
    if !a.is_empty()
        && a.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./=:@,+".contains(c))
    {
        a.to_string()
    } else {
        format!("'{}'", a.replace('\'', r"'\''"))
    }
}

/// How much of the hash `--approve` takes: 96 bits, out of reach of a search for other settings
/// that start the same (12 digits, the short form shown, would be 48).
pub const APPROVE_LEN: usize = 24;

/// `--approve`'s value against a hash: its first `APPROVE_LEN` hex digits, or all of it.
pub fn approves(given: &str, hash: &str) -> bool {
    let g = given.trim().to_ascii_lowercase();
    (g.len() == APPROVE_LEN || g.len() == hash.len()) && hash.starts_with(&g)
}

/// The value `--approve` is given for `u`.
fn approve_arg(u: &Unsafe) -> &str {
    u.hash.get(..APPROVE_LEN).unwrap_or(&u.hash)
}

/// The names a compose file takes from the environment: `${NAME…}` and `$NAME` (`$$` is a `$`).
fn var_names(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'$' {
            i += 1;
            continue;
        }
        if b.get(i + 1) == Some(&b'$') {
            i += 2;
            continue;
        }
        let start = if b.get(i + 1) == Some(&b'{') {
            i + 2
        } else {
            i + 1
        };
        let mut end = start;
        while end < b.len() && (b[end].is_ascii_alphanumeric() || b[end] == b'_') {
            end += 1;
        }
        if end > start && !b[start].is_ascii_digit() {
            out.insert(String::from_utf8_lossy(&b[start..end]).into_owned());
        }
        i = end.max(i + 1);
    }
    out
}

impl Gate<'_> {
    fn project_name(&self) -> String {
        self.project.name()
    }

    fn print_diff(&self, u: &Unsafe, err: bool) {
        let mut lines = vec![tf("sgw.approvals.header", &[("hash", u.short())])];
        lines.extend(u.diff.iter().map(|d| format!("  {d}")));
        lines.extend(u.note.clone());
        for l in lines {
            if err {
                eprintln!("{l}");
            } else {
                println!("{l}");
            }
        }
    }

    fn how(&self, u: &Unsafe) -> String {
        tf(
            "sgw.approvals.how",
            &[("cmd", &format!("{} --approve {}", self.cmd, approve_arg(u)))],
        )
    }

    /// Before acting: check, ask, record. Nothing unsafe is silent.
    /// An error is one of the command's own (no stack running), as it would have been without
    /// the check.
    pub fn before(&self) -> anyhow::Result<Verdict> {
        let c = match check(self.docker, self.project, self.files) {
            Ok(c) => c,
            Err(e) if e.downcast_ref::<ComposeUnread>().is_some() => {
                eprintln!(
                    "{}",
                    tf("sgw.approvals.unread", &[("error", &format!("{e:#}"))])
                );
                return Ok(Verdict::Stop(1));
            }
            Err(e) => return Err(e),
        };
        // the tags sgw's services run, as their registry gave them: a Rebuild that did not go
        // through sgw can have left an image built here under the gateway's tag, and `up` would
        // start from it. Pulled when not; never acted on when still not
        let tags: BTreeSet<&String> = c.sgw_images.values().collect();
        for tag in tags {
            if let Err(e) = pinned_image(self.docker, tag) {
                eprintln!("{e:#}");
                return Ok(Verdict::Stop(1));
            }
        }
        let (v, record_later) = self.decide(c.clone());
        if !matches!(v, Verdict::Go(_)) {
            return Ok(v);
        }
        // #793: then the configuration: config.yml against the one the gateway runs
        let v = match super::config_gate::before(self, &c)? {
            super::config_gate::Outcome::Same => v,
            super::config_gate::Outcome::Recorded => {
                self.config_changed.set(true);
                v
            }
            super::config_gate::Outcome::Stop(code) => return Ok(Verdict::Stop(code)),
        };
        // #899: update --apply records the compose approval once config.yml went through too: a
        // run that stops records nothing (and makes no data volume), as it says
        if record_later {
            self.record_and_say(&c);
        }
        Ok(v)
    }

    /// Records the approval of `c`'s settings, and says how that went. The run goes on as
    /// approved either way; one not recorded is asked again next time.
    fn record_and_say(&self, c: &Checked) {
        let u = &c.unsafe_;
        let done = record(c, self.docker, &self.project_name());
        if let Err(e) = &done {
            self.note_refused(e);
        }
        match done {
            Ok(()) => println!("{}", tf("sgw.approvals.recorded", &[("hash", u.short())])),
            Err(e) if e.downcast_ref::<TooOld>().is_some() => {
                eprintln!("{}", tf("sgw.approvals.once", &[("hash", u.short())]))
            }
            Err(e) => eprintln!(
                "{}",
                tf(
                    "sgw.approvals.record_failed",
                    &[("error", &format!("{e:#}"))]
                )
            ),
        }
    }

    /// #899: keeps the volume a record found another's, for the command to fail on.
    pub(super) fn note_refused(&self, e: &anyhow::Error) {
        if let Some(r) = e.downcast_ref::<VolumeNotOurs>() {
            *self.refused_volume.borrow_mut() = Some(r.volume.clone());
        }
    }

    /// The verdict, and whether the approval is still to be recorded (by `before`, once the
    /// configuration went through: `update --apply` only).
    fn decide(&self, c: Checked) -> (Verdict, bool) {
        let project = self.project_name();
        observe(&c, self.docker, &project);
        let u = &c.unsafe_;
        if u.lines.is_empty() || self.preapproved == Some(u.hash.as_str()) {
            return (Verdict::Go(u.hash.clone()), false);
        }
        match approved(&c, self.docker) {
            Ok(set) if set.contains(&u.hash) => {
                println!("{}", tf("sgw.approvals.approved", &[("hash", u.short())]));
                return (Verdict::Go(u.hash.clone()), false);
            }
            Ok(_) => {}
            // #899: no data volume before the first start: nothing approved, nothing to say
            Err(e) if c.next && e.downcast_ref::<NoVolume>().is_some() => {}
            Err(e) => match e.downcast_ref::<TooOld>() {
                Some(old) => eprintln!("{old}"),
                None => eprintln!(
                    "{}",
                    tf("sgw.approvals.list_failed", &[("error", &format!("{e:#}"))])
                ),
            },
        }
        if let Some(given) = self.approve {
            if !approves(given, &u.hash) {
                self.print_diff(u, true);
                eprintln!(
                    "{}",
                    tf(
                        "sgw.approvals.mismatch",
                        &[("given", given), ("hash", u.short())]
                    )
                );
                eprintln!("{}", self.how(u));
                return (Verdict::Stop(1), false);
            }
            self.print_diff(u, false);
        } else if !self.no_tty && std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
        {
            self.print_diff(u, false);
            if !ask(&tf("sgw.approvals.ask", &[("project", &project)])) {
                eprintln!("{}", t("sgw.approvals.declined"));
                return (Verdict::Stop(1), false);
            }
        } else {
            self.print_diff(u, true);
            eprintln!("{}", self.how(u));
            return (Verdict::Stop(1), false);
        }
        // update --apply: once config.yml went through too (`before`)
        if !c.next {
            self.record_and_say(&c);
        }
        // the files could have changed while the person read them
        match check(self.docker, self.project, self.files) {
            Ok(again) if again.unsafe_.hash == u.hash => (Verdict::Go(u.hash.clone()), c.next),
            Ok(again) => {
                eprintln!(
                    "{}",
                    tf(
                        "sgw.approvals.changed_before",
                        &[("hash", again.unsafe_.short())]
                    )
                );
                self.print_diff(&again.unsafe_, true);
                (Verdict::Stop(1), false)
            }
            Err(e) => {
                eprintln!(
                    "{}",
                    tf("sgw.approvals.unread", &[("error", &format!("{e:#}"))])
                );
                (Verdict::Stop(1), false)
            }
        }
    }

    /// After acting: the settings must still be the ones approved. 1, said loudly, when not.
    pub fn after(&self, hash: &str, what: &str) -> i32 {
        let c = match check(self.docker, self.project, Files::Stack) {
            Ok(c) => c,
            Err(e) => {
                eprintln!(
                    "{}",
                    tf(
                        "sgw.approvals.after_unread",
                        &[("cmd", what), ("error", &format!("{e:#}"))]
                    )
                );
                return 1;
            }
        };
        observe(&c, self.docker, &self.project_name());
        if c.unsafe_.hash == hash {
            // the files could have been others while `up` read them, and put back since: what
            // runs must have been made from these. dev is made by Dev Containers, not here
            let moved = match c.gateway.as_deref().map(|g| {
                let mut m = drift(self.docker, g)?;
                m.extend(built_here(self.docker, &c)?);
                anyhow::Ok(m)
            }) {
                None => return 0,
                Some(Ok(m)) => m,
                Some(Err(e)) => {
                    eprintln!(
                        "{}",
                        tf(
                            "sgw.approvals.after_unread",
                            &[("cmd", what), ("error", &format!("{e:#}"))]
                        )
                    );
                    return 1;
                }
            };
            let moved: Vec<String> = moved
                .into_iter()
                .filter(|s| s != DEV && !s.starts_with(&format!("{DEV} (")))
                .collect();
            if moved.is_empty() {
                return 0;
            }
            eprintln!(
                "{}",
                tf(
                    "sgw.approvals.drift_after",
                    &[("cmd", what), ("services", &moved.join(", "))]
                )
            );
            return 1;
        }
        eprintln!(
            "{}",
            tf(
                "sgw.approvals.changed_after",
                &[("cmd", what), ("hash", c.unsafe_.short())]
            )
        );
        self.print_diff(&c.unsafe_, true);
        1
    }
}

pub(super) fn ask(prompt: &str) -> bool {
    use std::io::Write;
    print!("{prompt}");
    std::io::stdout().flush().ok();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

// ---- sgw verify ---------------------------------------------------------------------------

/// What the verify item says.
#[derive(Debug, PartialEq, Eq)]
pub enum Said {
    /// Nothing unsafe
    None,
    /// Unsafe, approved: the lines
    Approved(Vec<String>),
    /// Unsafe, not approved (or the approvals could not be read: why): the diff and the step
    Unapproved {
        diff: Vec<String>,
        how: String,
        unread: Option<String>,
    },
    /// Running containers that were not made from the files checked (their services): what
    /// runs may be anything, whatever the files say now
    Drift(Vec<String>),
}

/// The services whose running container was not made from its compose files as they are now:
/// its `com.docker.compose.config-hash` is not the one Compose gives the service today from the
/// files, directory and env file the container's own labels name (dev, made by Dev Containers,
/// has a file of its own among them), or those files cannot be read any more. A Rebuild
/// Container with a compose.local.yml put back since shows here, not in the files.
fn drift(docker: &Docker, gateway: &str) -> anyhow::Result<Vec<String>> {
    let sf = docker.stack_files(Some(gateway))?;
    let mut said: BTreeMap<(String, String, String), Option<BTreeMap<String, String>>> =
        BTreeMap::new();
    let mut out: BTreeSet<String> = BTreeSet::new();
    for r in docker.running_config_hashes(&sf.proj)? {
        let key = (r.files.clone(), r.dir.clone(), r.env_file.clone());
        let hashes = said.entry(key).or_insert_with(|| {
            let files: Vec<String> = match r.files.as_str() {
                "" => sf.files.clone(),
                f => f.split(',').map(str::to_string).collect(),
            };
            let dir = match r.dir.as_str() {
                "" => sf.dir.clone(),
                d => PathBuf::from(d),
            };
            let env = match r.env_file.as_str() {
                "" => sf.env_file.clone(),
                e => Some(e.to_string()),
            };
            docker
                .compose_config_hashes(&sf.proj, &dir, &files, env.as_deref())
                .ok()
                .map(|s| {
                    s.lines()
                        .filter_map(|l| l.trim().split_once(char::is_whitespace))
                        .map(|(s, h)| (s.trim().to_string(), h.trim().to_string()))
                        .collect()
                })
        });
        match hashes {
            Some(h) if h.get(&r.service) == Some(&r.hash) => {}
            Some(_) => {
                out.insert(escape(&r.service));
            }
            None => {
                out.insert(format!(
                    "{} ({})",
                    escape(&r.service),
                    t("sgw.approvals.files_gone")
                ));
            }
        }
    }
    Ok(out.into_iter().collect())
}

/// #741: the running stack's unsafe settings against the approvals; `gateway` is its container.
pub fn verify(docker: &Docker, project: &Project, gateway: &str) -> anyhow::Result<Said> {
    let c = check(docker, project, Files::Running(gateway))?;
    observe(&c, docker, &project.name());
    let mut moved = drift(docker, gateway)?;
    moved.extend(built_here(docker, &c)?);
    if !moved.is_empty() {
        return Ok(Said::Drift(moved));
    }
    let u = &c.unsafe_;
    if u.lines.is_empty() {
        return Ok(Said::None);
    }
    let unread = match approved(&c, docker) {
        Ok(set) if set.contains(&u.hash) => return Ok(Said::Approved(u.lines.clone())),
        Ok(_) => None,
        Err(e) => Some(format!("{e:#}")),
    };
    Ok(Said::Unapproved {
        diff: u
            .diff
            .iter()
            .cloned()
            .chain(u.note.as_deref().map(|n| n.trim().to_string()))
            .collect(),
        how: format!("sgw recreate --approve {}", approve_arg(u)),
        unread,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Value {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/compose")
            .join(name);
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
    }

    fn host() -> Host {
        Host {
            project_root: PathBuf::from("/home/user/proj"),
            given_root: PathBuf::from("/home/user/proj"),
        }
    }

    fn settings(merged: &Value, baseline: &Value) -> Unsafe {
        let ctx = Ctx {
            baseline_services: baseline["services"]
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect(),
            gateway_volumes: gateway_volumes(baseline),
            ..Ctx::default()
        };
        unsafe_settings(merged, baseline, &host(), &ctx)
    }

    fn has(u: &Unsafe, l: &str) -> bool {
        u.lines.iter().any(|x| x == l)
    }

    #[test]
    fn sgws_own_files_are_never_a_question() {
        let b = fixture("baseline.json");
        let u = settings(&b, &b);
        assert!(u.lines.is_empty(), "{:?}", u.lines);
        assert!(u.diff.is_empty());
    }

    #[test]
    fn any_difference_of_the_gateways_counts_and_is_shown_against_sgws_line() {
        let u = settings(&fixture("unsafe-a.json"), &fixture("baseline.json"));
        let want = [
            r#"- sekimore-gw ports {"host_ip":"127.0.0.1","mode":"ingress","protocol":"tcp","published":"8080","target":8080}"#,
            r#"+ sekimore-gw ports {"mode":"ingress","protocol":"tcp","published":"8090","target":8080}"#,
        ];
        let pos = |l: &str| u.diff.iter().position(|d| d == l);
        assert_eq!(pos(want[0]).map(|p| p + 1), pos(want[1]), "{:#?}", u.diff);
        for l in [
            "+ sekimore-gw cap_add \"SYS_PTRACE\"",
            "+ sekimore-gw environment SEKIMORE_DB_PATH=/elsewhere/db",
            "- sekimore-gw environment INTERNET_NETWORK_NAME=internet",
            "+ sekimore-gw environment INTERNET_NETWORK_NAME=other",
            "+ dev volumes /var/run/docker.sock:/var/run/docker.sock:rw",
            "+ dev volumes /home/user/.aws:/home/vscode/.aws:ro",
            "+ dev networks internet",
            r#"+ dev ports {"mode":"ingress","protocol":"tcp","published":"3000","target":3000}"#,
            "+ tool network_mode host",
            "+ tool pid host",
        ] {
            assert!(has(&u, l), "{l} in {:#?}", u.lines);
        }
        // a bind under the project's root is the project's
        assert!(!u.lines.iter().any(|l| l.contains("/home/user/proj/data")));
        // a service of the project's own only on internal-net, with nothing of the host's: not
        // a question (#741 decision 2)
        assert!(
            !u.lines.iter().any(|l| l.contains(" db ")),
            "{:#?}",
            u.lines
        );
        assert_eq!(u.hash, crate::gateway::approvals::hash_of(&u.lines));
        assert_eq!(u.short().len(), 12);
    }

    /// #785: the gateway's port on the loopback with another host port is sgw's; anything wider,
    /// or another target, protocol or mode, still counts. The entries are in the shapes
    /// `docker compose config` (5.8.1) gives, from the short syntax and the long.
    #[test]
    fn the_gateways_port_on_the_loopback_with_another_host_port_does_not_count() {
        let b = fixture("baseline.json");
        let ports = |entries: Value| {
            let mut m = b.clone();
            m["services"][GATEWAY]["ports"] = entries;
            settings(&m, &b)
        };
        let entry = |ip: Option<&str>, published: &str, target: u16, protocol: &str| {
            let mut e = serde_json::json!({
                "mode": "ingress", "target": target, "published": published, "protocol": protocol,
            });
            if let Some(ip) = ip {
                e["host_ip"] = Value::from(ip);
            }
            e
        };
        // "127.0.0.1:8090:8080", "[::1]:8090:8080", and either beside sgw's own (ports append)
        for e in [
            Value::from(vec![entry(Some("127.0.0.1"), "8090", 8080, "tcp")]),
            Value::from(vec![entry(Some("::1"), "8090", 8080, "tcp")]),
            Value::from(vec![
                entry(Some("127.0.0.1"), "8080", 8080, "tcp"),
                entry(Some("127.0.0.1"), "8090", 8080, "tcp"),
            ]),
        ] {
            let u = ports(e.clone());
            assert!(u.lines.is_empty(), "{e}: {:#?}", u.lines);
        }
        let gone = r#"- sekimore-gw ports {"host_ip":"127.0.0.1","mode":"ingress","protocol":"tcp","published":"8080","target":8080}"#;
        for (e, came) in [
            // wider than the loopback: every address, a LAN address, no address at all
            (
                entry(Some("0.0.0.0"), "8090", 8080, "tcp"),
                r#"+ sekimore-gw ports {"host_ip":"0.0.0.0","mode":"ingress","protocol":"tcp","published":"8090","target":8080}"#,
            ),
            (
                entry(Some("192.168.1.10"), "8090", 8080, "tcp"),
                r#"+ sekimore-gw ports {"host_ip":"192.168.1.10","mode":"ingress","protocol":"tcp","published":"8090","target":8080}"#,
            ),
            (
                entry(None, "8090", 8080, "tcp"),
                r#"+ sekimore-gw ports {"mode":"ingress","protocol":"tcp","published":"8090","target":8080}"#,
            ),
            // only these two spellings: not one that shares a prefix, nor a mapped address
            (
                entry(Some("127.0.0.10"), "8090", 8080, "tcp"),
                r#"+ sekimore-gw ports {"host_ip":"127.0.0.10","mode":"ingress","protocol":"tcp","published":"8090","target":8080}"#,
            ),
            (
                entry(Some("::ffff:127.0.0.1"), "8090", 8080, "tcp"),
                r#"+ sekimore-gw ports {"host_ip":"::ffff:127.0.0.1","mode":"ingress","protocol":"tcp","published":"8090","target":8080}"#,
            ),
            // on the loopback, another target or protocol
            (
                entry(Some("127.0.0.1"), "8090", 8081, "tcp"),
                r#"+ sekimore-gw ports {"host_ip":"127.0.0.1","mode":"ingress","protocol":"tcp","published":"8090","target":8081}"#,
            ),
            (
                entry(Some("127.0.0.1"), "8090", 8080, "udp"),
                r#"+ sekimore-gw ports {"host_ip":"127.0.0.1","mode":"ingress","protocol":"udp","published":"8090","target":8080}"#,
            ),
        ] {
            let u = ports(Value::from(vec![e]));
            assert_eq!(u.diff, [gone, came], "{:#?}", u.diff);
        }
        // still asked, as `docker compose config` gives them: mode host, another spelling of
        // ::1, a key sgw's entry does not have
        for e in [
            serde_json::json!({"mode": "host", "host_ip": "127.0.0.1", "target": 8080, "published": "8090", "protocol": "tcp"}),
            serde_json::json!({"mode": "ingress", "host_ip": "0:0:0:0:0:0:0:1", "target": 8080, "published": "8090", "protocol": "tcp"}),
            serde_json::json!({"name": "web", "mode": "ingress", "host_ip": "127.0.0.1", "target": 8080, "published": "8090", "protocol": "tcp"}),
        ] {
            let u = ports(Value::from(vec![e.clone()]));
            assert_eq!(
                u.diff,
                [
                    gone.to_string(),
                    format!("+ sekimore-gw ports {}", compact(&e))
                ],
                "{:#?}",
                u.diff
            );
        }
        // on the loopback, a range of host ports or none: not asked
        for published in [Some("8090-8091"), None] {
            let mut e = entry(Some("127.0.0.1"), "8090", 8080, "tcp");
            match published {
                Some(p) => e["published"] = Value::from(p),
                None => {
                    e.as_object_mut().unwrap().remove("published");
                }
            }
            let u = ports(Value::from(vec![e.clone()]));
            assert!(u.lines.is_empty(), "{e}: {:#?}", u.lines);
        }
        // host_ip from a host variable: the variable is asked about. A value long enough to hide
        // is hidden, so no loopback; "::1" is too short to hide (HIDE_MIN) and stays as it is,
        // so the port is sgw's, but the variable still asks
        let ctx = |values: Vec<String>| Ctx {
            baseline_services: b["services"].as_object().unwrap().keys().cloned().collect(),
            gateway_volumes: gateway_volumes(&b),
            host_vars: ["WEB_UI_IP".to_string()].into(),
            host_values: values,
            ..Ctx::default()
        };
        let mut m = b.clone();
        m["services"][GATEWAY]["ports"] =
            Value::from(vec![entry(Some("127.0.0.1"), "8090", 8080, "tcp")]);
        let u = unsafe_settings(&m, &b, &host(), &ctx(vec!["127.0.0.1".to_string()]));
        assert!(
            has(&u, "+ (compose) host variable WEB_UI_IP"),
            "{:#?}",
            u.lines
        );
        assert!(
            u.lines
                .iter()
                .any(|l| l.starts_with("+ sekimore-gw ports ")),
            "{:#?}",
            u.lines
        );
        assert!("::1".len() < HIDE_MIN);
        m["services"][GATEWAY]["ports"] =
            Value::from(vec![entry(Some("::1"), "8090", 8080, "tcp")]);
        let u = unsafe_settings(&m, &b, &host(), &ctx(Vec::new()));
        assert_eq!(
            u.lines,
            ["+ (compose) host variable WEB_UI_IP"],
            "{:#?}",
            u.lines
        );
        // unsafe-b: its "::1" 8091 entry is sgw's; the udp one and the volume still count
        let u = settings(&fixture("unsafe-b.json"), &b);
        assert!(
            !u.lines.iter().any(|l| l.contains("8091")),
            "{:#?}",
            u.lines
        );
        assert!(
            u.lines.iter().any(|l| l.contains("\"udp\"")),
            "{:#?}",
            u.lines
        );
        assert!(
            u.lines.iter().any(|l| l.contains("other-data")),
            "{:#?}",
            u.lines
        );
    }

    #[test]
    fn a_service_of_the_projects_is_exempt_only_on_internal_net_as_it_is() {
        let b = fixture("baseline.json");
        let with = |f: &dyn Fn(&mut Value)| {
            let mut m = b.clone();
            m["services"]["db"] = serde_json::json!({
                "image": "postgres:17",
                "networks": {"internal-net": {}}
            });
            f(&mut m);
            settings(&m, &b)
        };
        assert!(with(&|_| {}).lines.is_empty());
        // a second network, an alias there, privileges, the definition changed: each counts
        let u = with(&|m| m["services"]["db"]["networks"]["internet"] = serde_json::json!({}));
        assert!(has(&u, "+ db networks internet"), "{:#?}", u.lines);
        assert!(has(&u, "+ db networks internal-net"));
        let u = with(&|m| {
            m["services"]["db"]["networks"]["internal-net"] =
                serde_json::json!({"aliases": ["sekimore-gw"]})
        });
        assert!(has(
            &u,
            r#"+ db networks internal-net {"aliases":["sekimore-gw"]}"#
        ));
        let u = with(&|m| m["services"]["db"]["privileged"] = Value::Bool(true));
        assert_eq!(u.lines, ["+ db privileged true"]);
        let u = with(&|m| m["networks"]["internal-net"]["internal"] = Value::Bool(false));
        assert!(u
            .lines
            .iter()
            .any(|l| l.starts_with("- (networks) definition internal-net ")));
        assert!(u
            .lines
            .iter()
            .any(|l| l.starts_with("+ (networks) definition internal-net ")
                && l.contains("\"internal\":false")));
        // no networks at all is Compose's default network, which reaches out
        let u = with(&|m| m["services"]["db"]["networks"] = serde_json::json!({"default": null}));
        assert!(has(&u, "+ db networks default"));
    }

    #[test]
    fn a_removed_setting_and_a_redefined_volume_count() {
        let b = fixture("baseline.json");
        let mut m = b.clone();
        // dev's DNS through the gateway, the gateway's pid, both taken away (!reset)
        m["services"]["dev"].as_object_mut().unwrap().remove("dns");
        m["services"]["sekimore-gw"]
            .as_object_mut()
            .unwrap()
            .remove("pid");
        // the gateway's /data on another volume, by its top-level name
        m["volumes"]["gateway-data"]["name"] = Value::String("other-data".into());
        let u = settings(&m, &b);
        assert!(has(&u, "- dev dns 127.0.0.1"), "{:#?}", u.lines);
        assert!(has(&u, "- sekimore-gw pid host"));
        assert!(u
            .lines
            .iter()
            .any(|l| l.starts_with("+ sekimore-gw volumes ") && l.contains("other-data")));
        // and dev, with the gateway's volume mounted
        let mut m = b.clone();
        m["services"]["dev"]["volumes"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"type": "volume", "source": "gateway-data", "target": "/gw"}));
        let u = settings(&m, &b);
        assert_eq!(
            u.lines,
            [r#"+ dev volumes gateway-data-sgw-sample {"name":"gateway-data-sgw-sample"}:/gw:rw"#]
        );
    }

    #[test]
    fn a_key_not_on_the_plain_list_counts_and_one_on_it_does_not() {
        let b = fixture("baseline.json");
        let mut m = b.clone();
        m["services"]["tool"] = serde_json::json!({
            "image": "example.com/tool:1",
            "networks": {"internal-net": {}},
            "mem_limit": "1g",
            "labels": {"a": "b"},
            "environment": {"A": "x"},
            "gpus": [{"count": -1}],
            "logging": {"driver": "syslog", "options": {"syslog-address": "udp://203.0.113.1:514"}},
            "label_file": ["/home/user/labels"],
            "build": {
                "context": "/home/user/proj/tool",
                "target": "x",
                "cache_to": ["type=local,dest=/home/user/cache"]
            }
        });
        let u = settings(&m, &b);
        assert_eq!(
            u.lines,
            [
                r#"+ tool build cache_to ["type=local,dest=/home/user/cache"]"#,
                r#"+ tool gpus {"count":-1}"#,
                "+ tool label_file /home/user/labels",
                "+ tool logging driver=syslog",
                r#"+ tool logging options={"syslog-address":"udp://203.0.113.1:514"}"#,
            ],
            "{:#?}",
            u.lines
        );
    }

    #[test]
    fn a_bare_name_takes_the_hosts_value() {
        let raw = serde_json::json!({"services": {
            "a": {"environment": ["BARE", "SET=x"], "build": {"args": {"LIT": "y"}}},
            "b": {"environment": {"MAPBARE": null, "LIT": "z"}}
        }});
        let resolved = serde_json::json!({"services": {
            "a": {"environment": {"BARE": "h", "SET": "x"},
                  "build": {"args": {"LIT": "y", "BAREARG": "h"}}},
            "b": {"environment": {"MAPBARE": "h", "LIT": "z"}}
        }});
        assert_eq!(
            bare_names(&raw, &resolved),
            ["BARE", "BAREARG", "MAPBARE"]
                .iter()
                .map(|s| s.to_string())
                .collect()
        );
    }

    #[test]
    fn a_hosts_value_is_hidden_on_both_sides_and_still_moves_the_hash() {
        let b = fixture("baseline.json");
        let mut m = b.clone();
        m["services"]["sekimore-gw"]["environment"]["HINT"] = Value::String("abc-123-host".into());
        let tag = |v: &str| format!("t{}", v.len());
        let ctx = |v: &str| Ctx {
            baseline_services: b["services"].as_object().unwrap().keys().cloned().collect(),
            gateway_volumes: gateway_volumes(&b),
            hide: Some(&tag),
            host_values: vec![v.to_string()],
            ..Ctx::default()
        };
        let u = unsafe_settings(&m, &b, &host(), &ctx("abc-123-host"));
        assert_eq!(u.lines, ["+ sekimore-gw environment HINT=(hidden t12)"]);
        let mut m2 = b.clone();
        m2["services"]["sekimore-gw"]["environment"]["HINT"] =
            Value::String("abc-1234-host".into());
        let u2 = unsafe_settings(&m2, &b, &host(), &ctx("abc-1234-host"));
        assert_ne!(u.hash, u2.hash);
    }

    #[test]
    fn a_sidecar_of_sgws_is_compared_whole() {
        let b = fixture("baseline.json");
        let mut m = b.clone();
        m["services"]["sekimore-github"]["image"] = Value::String("example.com/other:1".into());
        let u = settings(&m, &b);
        assert!(
            has(&u, "+ sekimore-github image example.com/other:1"),
            "{:#?}",
            u.lines
        );
        assert!(u
            .lines
            .iter()
            .any(|l| l.starts_with("- sekimore-github image ")));
    }

    #[test]
    fn another_projects_volume_counts_and_a_volume_of_the_projects_own_does_not() {
        let b = fixture("baseline.json");
        let mut m = b.clone();
        m["services"]["tool"] = serde_json::json!({
            "image": "example.com/tool:1",
            "networks": {"internal-net": {}},
            "volumes": [
                {"type": "volume", "source": "cache", "target": "/cache"},
                {"type": "volume", "source": "theirs", "target": "/theirs"}
            ]
        });
        m["volumes"]["cache"] = serde_json::json!({});
        m["volumes"]["theirs"] =
            serde_json::json!({"name": "claude-code-config-other", "external": true});
        let u = settings(&m, &b);
        assert_eq!(u.lines.len(), 1, "{:#?}", u.lines);
        assert!(u.lines[0].starts_with("+ tool volumes claude-code-config-other "));
        assert!(u.lines[0].ends_with(":/theirs:rw"));
    }

    #[test]
    fn a_variable_of_the_hosts_counts() {
        let b = fixture("baseline.json");
        let ctx = Ctx {
            baseline_services: b["services"].as_object().unwrap().keys().cloned().collect(),
            gateway_volumes: gateway_volumes(&b),
            host_vars: ["HOME".to_string()].into(),
            ..Ctx::default()
        };
        let u = unsafe_settings(&b, &b, &host(), &ctx);
        assert_eq!(u.lines, ["+ (compose) host variable HOME"]);
        assert_eq!(
            var_names("a: ${A:-x}\nb: $B/c\nc: $$NOT\nd: ${1}\ne: $_D"),
            ["A", "B", "_D"].iter().map(|s| s.to_string()).collect()
        );
    }

    #[test]
    fn a_bind_sgws_files_make_that_a_link_takes_out_counts() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("proj");
        std::fs::create_dir_all(&root).unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::os::unix::fs::symlink(home.join(".ssh"), root.join("keys")).unwrap();
        let h = Host {
            project_root: resolved(&root),
            given_root: root.clone(),
        };
        // sgw's own files bind root/keys too: the two sides alike, the link is still said
        let mut b = fixture("baseline.json");
        let bind = serde_json::json!({
            "type": "bind", "source": root.join("keys").display().to_string(), "target": "/k"
        });
        b["services"]["dev"]["volumes"]
            .as_array_mut()
            .unwrap()
            .push(bind);
        let ctx = Ctx {
            baseline_services: b["services"].as_object().unwrap().keys().cloned().collect(),
            gateway_volumes: gateway_volumes(&b),
            ..Ctx::default()
        };
        let u = unsafe_settings(&b, &b, &h, &ctx);
        assert_eq!(u.lines.len(), 1, "{:#?}", u.lines);
        assert!(u.lines[0].starts_with("+ dev volumes "), "{:?}", u.lines);
        assert!(u.lines[0].ends_with("(a link)"), "{:?}", u.lines);
    }

    #[test]
    fn host_files_through_env_files_secrets_configs_and_builds_count() {
        let b = fixture("baseline.json");
        let mut m = b.clone();
        m["secrets"] = serde_json::json!({
            "shadow": {"file": "/etc/shadow"},
            "mine": {"file": "/home/user/proj/secret.txt"},
            "gh": {"environment": "GH_TOKEN"}
        });
        m["configs"] = serde_json::json!({"c": {"file": "/home/user/.netrc"}});
        let dev = &mut m["services"]["dev"];
        dev["secrets"] =
            serde_json::json!([{"source": "shadow"}, {"source": "mine"}, {"source": "gh"}]);
        dev["configs"] = serde_json::json!([{"source": "c"}]);
        dev["build"]["additional_contexts"] = serde_json::json!({"home": "/home/user"});
        dev["build"]["ssh"] = serde_json::json!(["default"]);
        let mut ctx = Ctx {
            baseline_services: ["dev", "sekimore-gw", "sekimore-github"]
                .map(String::from)
                .into(),
            gateway_volumes: gateway_volumes(&b),
            ..Ctx::default()
        };
        ctx.env_files.insert(
            "dev".into(),
            vec![
                "/home/user/proj/.devcontainer/.env".into(),
                "/home/user/other/.env".into(),
            ],
        );
        let u = unsafe_settings(&m, &b, &host(), &ctx);
        for l in [
            "+ dev secrets shadow file=/etc/shadow",
            "+ dev secrets gh environment=GH_TOKEN",
            "+ dev configs c file=/home/user/.netrc",
            "+ dev env_file /home/user/other/.env",
            "+ dev build additional_contexts home=/home/user",
            r#"+ dev build ssh ["default"]"#,
        ] {
            assert!(has(&u, l), "{l} in {:#?}", u.lines);
        }
        assert!(!u
            .lines
            .iter()
            .any(|l| l.contains("proj/secret.txt") || l.contains("proj/.devcontainer/.env")));
    }

    #[test]
    fn a_link_in_the_project_to_the_hosts_files_is_outside_it() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("proj");
        std::fs::create_dir_all(root.join("data")).unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::os::unix::fs::symlink(home.join(".ssh"), root.join("keys")).unwrap();
        let h = Host {
            project_root: resolved(&root),
            given_root: root.clone(),
        };
        let at = |p: &str| root.join(p).display().to_string();
        assert!(!h.outside(&at("data")));
        assert!(!h.outside(&at("")));
        assert!(!h.outside(&at("not-there-yet/x")));
        assert!(h.outside(&at("keys")));
        assert!(h.outside(&at("keys/id_ed25519")));
        assert!(h.outside(&at("../home")));
        assert!(h.outside(&tmp.path().display().to_string()));
        assert!(
            h.outside(&format!("{}-x", root.display())),
            "a sibling sharing the prefix"
        );
        assert!(h.outside("relative/path"));
        assert!(h.outside("/"));
    }

    #[test]
    fn a_control_character_cannot_move_the_terminal_or_make_two_lines() {
        let b = fixture("baseline.json");
        let mut m = b.clone();
        m["services"]["sekimore-gw"]["environment"]["SEKIMORE_X"] =
            Value::String("a\u{1b}[3A\u{1b}[J\nb\\c\u{202e}d".into());
        let u = settings(&m, &b);
        assert_eq!(
            u.lines,
            [r"+ sekimore-gw environment SEKIMORE_X=a\u{1b}[3A\u{1b}[J\u{a}b\\c\u{202e}d"]
        );
        for l in u.lines.iter().chain(&u.diff) {
            assert!(!l.chars().any(|c| c.is_control()), "{l:?}");
        }
        // one line holding "x\ny" is not the two lines "x" and "y"
        let mut two = b.clone();
        two["services"]["sekimore-gw"]["environment"]["A"] = Value::String("x".into());
        two["services"]["sekimore-gw"]["environment"]["B"] = Value::String("y".into());
        let mut one = b.clone();
        one["services"]["sekimore-gw"]["environment"]["A"] = Value::String("x\nB=y".into());
        assert_ne!(settings(&one, &b).hash, settings(&two, &b).hash);
    }

    #[test]
    fn the_hash_moves_with_the_settings_and_not_with_the_pins() {
        let b = fixture("baseline.json");
        let m = fixture("unsafe-a.json");
        let h = settings(&m, &b).hash;
        // both sides on another release: the image tags move, the unsafe set does not
        let repin = |v: &Value| -> Value {
            serde_json::from_str(&v.to_string().replace("0.3.2-beta.6", "0.3.2-beta.7")).unwrap()
        };
        assert_eq!(settings(&repin(&m), &repin(&b)).hash, h);
        let mut m2 = m.clone();
        m2["services"]["db"]["privileged"] = Value::Bool(true);
        assert_ne!(settings(&m2, &b).hash, h);
    }

    #[test]
    fn a_secret_is_not_shown_and_its_change_still_counts() {
        let b = fixture("baseline.json");
        let tag = |v: &str| format!("t{}", v.len());
        let ctx = |b: &Value| Ctx {
            baseline_services: b["services"].as_object().unwrap().keys().cloned().collect(),
            gateway_volumes: gateway_volumes(b),
            hide: Some(&tag),
            ..Ctx::default()
        };
        let with = |k: &str, v: &str| {
            let mut m = b.clone();
            m["services"]["sekimore-gw"]["environment"][k] = Value::String(v.into());
            unsafe_settings(&m, &b, &host(), &ctx(&b))
        };
        let u = with("SEKIMORE_UPSTREAM_PROXY_PASSWORD", "hunter2");
        assert_eq!(
            u.lines,
            ["+ sekimore-gw environment SEKIMORE_UPSTREAM_PROXY_PASSWORD=(hidden t7)"]
        );
        assert_ne!(
            with("SEKIMORE_UPSTREAM_PROXY_PASSWORD", "hunter22").hash,
            u.hash
        );
        // a URL's user and password, whatever the variable's name
        let u = with(
            "SEKIMORE_UPSTREAM_PROXY",
            "http://u:p@proxy.example.com:3128/x",
        );
        assert_eq!(
            u.lines,
            ["+ sekimore-gw environment SEKIMORE_UPSTREAM_PROXY=http://(hidden t35)@proxy.example.com:3128/x"]
        );
        assert!(!u.diff.concat().contains("u:p"));
    }

    #[test]
    fn approve_takes_the_short_hash_or_the_whole() {
        let h = crate::gateway::approvals::hash_of(&["x".to_string()]);
        assert!(approves(&h[..24], &h));
        assert!(approves(&h[..24].to_ascii_uppercase(), &h));
        assert!(approves(&h, &h));
        assert!(
            !approves(&h[..12], &h),
            "the short form shown is not enough"
        );
        assert!(!approves(&"0".repeat(24), &h));
    }

    #[test]
    fn the_command_line_is_quoted_for_a_shell() {
        assert_eq!(quote("recreate"), "recreate");
        assert_eq!(quote("--project=/a b"), "'--project=/a b'");
        assert_eq!(quote("it's"), r"'it'\''s'");
    }

    /// #899: the gateway's data volume made as compose makes it: its definition's driver,
    /// options and labels, under compose's own labels for the project and the key.
    #[test]
    fn the_data_volume_is_made_as_compose_would() {
        let b = fixture("baseline.json");
        let def = volume_def(&b, "gateway-data-sgw-sample").unwrap();
        assert_eq!(def.key, "gateway-data");
        assert_eq!(
            volume_create_args(
                "gateway-data-sgw-sample",
                &def,
                "p_devcontainer",
                Some("2.40.3")
            ),
            [
                "volume",
                "create",
                "--label",
                "com.docker.compose.project=p_devcontainer",
                "--label",
                "com.docker.compose.version=2.40.3",
                "--label",
                "com.docker.compose.volume=gateway-data",
                "gateway-data-sgw-sample",
            ]
        );
        // a driver, its options and labels of the project's; compose's labels are compose's
        let cfg = serde_json::json!({
            "name": "p_devcontainer",
            "volumes": {"data": {
                "name": "gw-x",
                "driver": "local",
                "driver_opts": {"type": "tmpfs", "o": "size=1m"},
                "labels": {"team": "a", "com.docker.compose.project": "other"}
            }, "cache": {}}
        });
        let def = volume_def(&cfg, "gw-x").unwrap();
        assert_eq!(
            volume_create_args("gw-x", &def, "p_devcontainer", None),
            [
                "volume",
                "create",
                "--driver",
                "local",
                "--opt",
                "o=size=1m",
                "--opt",
                "type=tmpfs",
                "--label",
                "com.docker.compose.project=p_devcontainer",
                "--label",
                "com.docker.compose.volume=data",
                "--label",
                "team=a",
                "gw-x",
            ]
        );
        // `<project>_<key>` when it has no name; none for a volume not defined
        assert_eq!(
            volume_def(&cfg, "p_devcontainer_cache").unwrap().key,
            "cache"
        );
        assert!(volume_def(&cfg, "elsewhere").is_none());
        // compose never makes an external volume
        for ext in [serde_json::json!(true), serde_json::json!({"name": "x"})] {
            let mut cfg = cfg.clone();
            cfg["volumes"]["data"]["external"] = ext;
            assert!(volume_def(&cfg, "gw-x").is_none());
        }
        let mut cfg = cfg.clone();
        cfg["volumes"]["data"]["external"] = false.into();
        assert!(volume_def(&cfg, "gw-x").is_some());
    }

    /// #899: docker's "no such volume" is a volume not there; anything else is docker's error.
    #[test]
    fn only_docker_saying_so_is_a_volume_not_there() {
        for said in [
            "Error response from daemon: get v: no such volume",
            "Error: No such volume: v",
        ] {
            assert!(said_no_such_volume(said), "{said}");
        }
        assert!(!said_no_such_volume(
            "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?"
        ));
    }
}
