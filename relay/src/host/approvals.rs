//! #741: compose settings that weaken isolation, and the person's approval of them on the host.
//!
//! A project's compose.local.yml may change anything, the gateway included. What it changes that
//! weakens isolation is found by comparing the merged compose configuration (`docker compose
//! config`) with sgw's own files at the project's pins (the baseline): per service, a list of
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

use std::collections::BTreeSet;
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

/// Path components that hold the host's credentials.
const SECRET_DIRS: &[&str] = &[".ssh", ".aws", ".gnupg", ".docker", ".kube"];
/// System directories a bind from is host-sensitive (and anything under them).
const SYSTEM_DIRS: &[&str] = &["/etc", "/root", "/var/run", "/run"];
/// Words in an environment variable's name whose value is not shown or recorded.
const SECRET_WORDS: &[&str] = &["PASSWORD", "PASSPHRASE", "SECRET", "TOKEN", "CREDENTIAL"];

// ---- what is unsafe -----------------------------------------------------------------------

/// One setting of one service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fact {
    pub service: String,
    pub category: &'static str,
    /// What the baseline's line for the same setting is found by (a port's target, a mount's
    /// target, an environment variable's name)
    pub key: String,
    pub value: String,
    /// In a category that weakens isolation for this service
    pub flagged: bool,
}

impl Fact {
    pub fn line(&self) -> String {
        format!("{} {} {}", self.service, self.category, self.value)
    }
}

/// The host the bind sources are judged against.
#[derive(Debug, Clone)]
pub struct Host {
    /// The host user's home
    pub home: Option<PathBuf>,
    /// The project's root (the parent of .devcontainer/)
    pub project_root: PathBuf,
}

impl Host {
    pub fn of(project: &Project) -> Self {
        Host {
            home: std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|h| h.is_absolute()),
            project_root: project.root.clone(),
        }
    }

    /// A bind source that exposes the host: `/`, a system directory, docker.sock anywhere, the
    /// home itself, a credentials directory, or an ancestor of the project's root.
    pub fn sensitive(&self, source: &str) -> bool {
        let p = Path::new(source.trim_end_matches('/'));
        let p = if p.as_os_str().is_empty() {
            Path::new("/")
        } else {
            p
        };
        if p == Path::new("/") {
            return true;
        }
        if SYSTEM_DIRS.iter().any(|d| p.starts_with(d)) {
            return true;
        }
        if p.file_name().is_some_and(|n| n == "docker.sock") {
            return true;
        }
        if self.home.as_deref() == Some(p) {
            return true;
        }
        if p.components().any(|c| {
            SECRET_DIRS
                .iter()
                .any(|s| c.as_os_str() == std::ffi::OsStr::new(s))
        }) {
            return true;
        }
        let mut roots = vec![self.project_root.clone()];
        if let Ok(c) = self.project_root.canonicalize() {
            roots.push(c);
        }
        roots.iter().any(|r| r != p && r.starts_with(p))
    }
}

/// What the extraction of one configuration needs from the baseline.
#[derive(Debug, Default)]
struct FromBaseline {
    /// The networks the baseline defines (their redefinition is flagged)
    networks: BTreeSet<String>,
    /// The resolved names of the volumes the baseline mounts on the gateway
    gateway_volumes: BTreeSet<String>,
    /// The gateway's environment variables in the baseline
    gateway_env: BTreeSet<String>,
}

impl FromBaseline {
    fn of(baseline: &Value) -> Self {
        let mut fb = FromBaseline::default();
        if let Some(n) = baseline.get("networks").and_then(Value::as_object) {
            fb.networks = n.keys().cloned().collect();
        }
        if let Some(gw) = baseline.pointer("/services/sekimore-gw") {
            for m in gw
                .get("volumes")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if m.get("type").and_then(Value::as_str) == Some("volume") {
                    if let Some(src) = m.get("source").and_then(Value::as_str) {
                        fb.gateway_volumes.insert(volume_name(baseline, src));
                    }
                }
            }
            if let Some(env) = gw.get("environment").and_then(Value::as_object) {
                fb.gateway_env = env.keys().cloned().collect();
            }
        }
        fb
    }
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

fn loopback(host_ip: &str) -> bool {
    matches!(
        host_ip.trim_matches(['[', ']']),
        "127.0.0.1" | "::1" | "localhost"
    )
}

fn secret_name(key: &str) -> bool {
    let k = key.to_ascii_uppercase();
    SECRET_WORDS.iter().any(|w| k.contains(w))
}

/// Every setting of every service in `cfg` that falls in one of the categories, flagged where
/// it weakens isolation for that service.
fn facts(cfg: &Value, fb: &FromBaseline, host: &Host) -> Vec<Fact> {
    let mut out = Vec::new();
    // the gateway's volumes: the baseline's, and those this configuration gives it
    let mut gateway_volumes = fb.gateway_volumes.clone();
    gateway_volumes.extend(FromBaseline::of(cfg).gateway_volumes);
    let services = cfg.get("services").and_then(Value::as_object);
    for (name, svc) in services.into_iter().flatten() {
        let gw = name == GATEWAY;
        let mut push = |category: &'static str, key: String, value: String, flagged: bool| {
            out.push(Fact {
                service: name.clone(),
                category,
                key,
                value,
                flagged,
            })
        };
        // networks: any the service has beyond the baseline's ("default" reaches out). A
        // service the baseline does not have has none there, so even dev's network counts
        for n in svc
            .get("networks")
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|m| m.keys())
        {
            push("networks", n.clone(), n.clone(), true);
        }
        if let Some(mode) = svc.get("network_mode").and_then(Value::as_str) {
            // a service sharing another's namespace, the host's or the default bridge's
            // reaches what that one reaches; only "none" reaches nothing
            push(
                "network_mode",
                String::new(),
                mode.to_string(),
                mode != "none",
            );
        }
        if let Some(pid) = svc.get("pid").and_then(Value::as_str) {
            push("pid", String::new(), pid.to_string(), !pid.is_empty());
        }
        if svc.get("privileged").and_then(Value::as_bool) == Some(true) {
            push("privileged", String::new(), "true".into(), true);
        }
        for p in svc
            .get("ports")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let ip = p.get("host_ip").and_then(Value::as_str).unwrap_or_default();
            let published = match p.get("published") {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Number(n)) => n.to_string(),
                _ => String::new(),
            };
            let target = p.get("target").map(|t| t.to_string()).unwrap_or_default();
            let proto = p.get("protocol").and_then(Value::as_str).unwrap_or("tcp");
            // an empty host_ip is every interface
            let shown = match ip {
                "" => "0.0.0.0".to_string(),
                ip if ip.contains(':') => format!("[{}]", ip.trim_matches(['[', ']'])),
                ip => ip.to_string(),
            };
            let flagged = !gw || ip.is_empty() || !loopback(ip);
            push(
                "ports",
                format!("{target}/{proto}"),
                format!("{shown}:{published}->{target}/{proto}"),
                flagged,
            );
        }
        for m in svc
            .get("volumes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let kind = m.get("type").and_then(Value::as_str).unwrap_or_default();
            let target = m
                .get("target")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let src = m.get("source").and_then(Value::as_str).unwrap_or_default();
            let mode = if m.get("read_only").and_then(Value::as_bool) == Some(true) {
                "ro"
            } else {
                "rw"
            };
            let (shown, sensitive, gateway_volume) = match kind {
                "bind" => (src.to_string(), host.sensitive(src), false),
                "volume" if src.is_empty() => ("(anonymous)".to_string(), false, false),
                "volume" => {
                    let vname = volume_name(cfg, src);
                    // a local volume with a device is a bind of that device under a name
                    let device = cfg
                        .pointer(&format!(
                            "/volumes/{}/driver_opts/device",
                            pointer_escape(src)
                        ))
                        .and_then(Value::as_str);
                    let shown = match device {
                        Some(d) => format!("{vname}(device={d})"),
                        None => vname.clone(),
                    };
                    let sensitive = device.is_some_and(|d| host.sensitive(d));
                    let gwv = gateway_volumes.contains(&vname);
                    (shown, sensitive, gwv)
                }
                // tmpfs and the rest hold nothing of the host's
                _ => continue,
            };
            let flagged = if gw {
                mode == "rw" || sensitive
            } else {
                // the gateway's own volumes (its database, its sockets) in another service
                sensitive || gateway_volume
            };
            push(
                "volumes",
                target.clone(),
                format!("{shown}:{target}:{mode}"),
                flagged,
            );
        }
        for v in svc
            .get("volumes_from")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            push("volumes_from", v.to_string(), v.to_string(), true);
        }
        if !gw {
            continue;
        }
        for c in svc
            .get("cap_add")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            push("cap_add", c.to_string(), c.to_string(), true);
        }
        let env = svc.get("environment").and_then(Value::as_object);
        for (k, v) in env.into_iter().flatten() {
            let value = match v {
                Value::Null => k.clone(),
                _ if secret_name(k) => format!("{k}=(hidden)"),
                Value::String(s) => format!("{k}={s}"),
                other => format!("{k}={other}"),
            };
            let flagged = fb.gateway_env.contains(k) || k.starts_with("SEKIMORE_");
            push("environment", k.clone(), value, flagged);
        }
        for k in &fb.gateway_env {
            if !env.is_some_and(|e| e.contains_key(k)) {
                push("environment", k.clone(), format!("{k} (unset)"), true);
            }
        }
        for what in ["image", "entrypoint", "command", "build"] {
            match svc.get(what) {
                None | Some(Value::Null) => {}
                Some(Value::String(s)) => push(what, String::new(), s.clone(), true),
                Some(v) => push(what, String::new(), compact(v), true),
            }
        }
    }
    // a network the baseline defines, defined otherwise (another name, external, a driver):
    // every service on it is somewhere else than the baseline says
    for (key, def) in cfg
        .get("networks")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        out.push(Fact {
            service: "(networks)".into(),
            category: "definition",
            key: key.clone(),
            value: format!("{key} {}", compact(def)),
            flagged: fb.networks.contains(key),
        });
    }
    out
}

/// The unsafe settings of a merged configuration against the baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsafe {
    /// The unsafe set: sorted, each line once
    pub lines: Vec<String>,
    /// What is shown: `- <baseline's line>` for the same setting where there is one, then
    /// `+ <line>`
    pub diff: Vec<String>,
    /// sha256 over the lines
    pub hash: String,
}

impl Unsafe {
    pub fn short(&self) -> &str {
        self.hash.get(..12).unwrap_or(&self.hash)
    }
}

/// The settings of `merged` that weaken isolation and are not in `baseline`.
pub fn unsafe_settings(merged: &Value, baseline: &Value, host: &Host) -> Unsafe {
    let fb = FromBaseline::of(baseline);
    let base = facts(baseline, &fb, host);
    let mine = facts(merged, &fb, host);
    let base_lines: BTreeSet<String> = base.iter().map(Fact::line).collect();
    let mine_lines: BTreeSet<String> = mine.iter().map(Fact::line).collect();
    let mut flagged: Vec<&Fact> = mine
        .iter()
        .filter(|f| f.flagged && !base_lines.contains(&f.line()))
        .collect();
    flagged.sort_by_key(|f| f.line());
    flagged.dedup_by_key(|f| f.line());
    let mut diff = Vec::new();
    let mut shown: BTreeSet<String> = BTreeSet::new();
    for f in &flagged {
        for b in base.iter().filter(|b| {
            b.service == f.service
                && b.category == f.category
                && b.key == f.key
                && !mine_lines.contains(&b.line())
        }) {
            if shown.insert(b.line()) {
                diff.push(format!("- {}", b.line()));
            }
        }
        diff.push(format!("+ {}", f.line()));
    }
    let lines: Vec<String> = flagged.iter().map(|f| f.line()).collect();
    let hash = crate::gateway::approvals::hash_of(&lines);
    Unsafe { lines, diff, hash }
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

/// The settings that weaken isolation in `files`, against sgw's own files.
pub fn check(docker: &Docker, project: &Project, files: Files) -> anyhow::Result<Checked> {
    let (proj, dir, mut merged, env_file, (gw, base, debian), gateway) = match files {
        Files::Stack | Files::Running(_) => {
            let gateway = match files {
                Files::Running(cid) => Some(cid),
                _ => None,
            };
            let sf = docker.stack_files(gateway)?;
            (
                sf.proj,
                sf.dir,
                sf.files,
                sf.env_file,
                current_pins(project),
                Some(sf.gateway),
            )
        }
        Files::Next { gw, base, debian } => (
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
        let mut baseline_files = Vec::new();
        for name in ["docker-compose.yml", "docker-compose.relay.yml"] {
            let want = super::templates::template_of(&format!(".devcontainer/{name}"));
            let text = super::update::render(want, &gw, &base, debian);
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
        if next {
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
        let b = config(&baseline_files, "sgw's own files")?;
        let (volume, image) = approvals_home(&b);
        Ok(Checked {
            unsafe_: unsafe_settings(&m, &b, &Host::of(project)),
            volume,
            image,
            gateway: gateway.clone(),
        })
    })();
    let _ = std::fs::remove_dir_all(&scratch);
    result
}

// ---- the approvals, through a one-shot container ---------------------------------------------

/// `sekimore-relay approvals <args…> --db …` in a container of sgw's own: the baseline's image,
/// pulled (never one built or tagged on this host under its name), no network, no environment
/// from the project, and only the baseline's /data volume. A volume that is not there holds no
/// approval and is not created by asking (Compose would warn about it on every start).
fn oneshot(
    c: &Checked,
    docker: &Docker,
    args: &[&str],
    input: Option<&[u8]>,
) -> anyhow::Result<String> {
    let (Some(volume), Some(image)) = (&c.volume, &c.image) else {
        bail!("sgw's own compose gives the gateway no /data volume")
    };
    let probe = docker.run_capture(
        &[
            "volume".into(),
            "inspect".into(),
            "--format".into(),
            "{{.Name}}".into(),
            volume.clone(),
        ],
        None,
    )?;
    if probe.code != 0 {
        bail!(tf("sgw.approvals.no_volume", &[("volume", volume)]));
    }
    let mut argv: Vec<String> = vec!["run".into(), "--rm".into()];
    if input.is_some() {
        argv.push("-i".into());
    }
    argv.extend(
        [
            "--pull",
            "always",
            "--network",
            "none",
            "--entrypoint",
            "sekimore-relay",
            "-v",
        ]
        .map(String::from),
    );
    argv.push(format!("{volume}:/data"));
    argv.push(image.clone());
    argv.push("approvals".into());
    argv.extend(args.iter().map(|s| s.to_string()));
    argv.extend(["--db".to_string(), DB_IN_VOLUME.to_string()]);
    let out = docker.run_capture(&argv, input)?;
    if out.code != 0 {
        let why = out
            .stderr
            .lines()
            .last()
            .unwrap_or_default()
            .trim()
            .to_string();
        bail!(
            "docker run {image} approvals {} exited {}: {why}",
            args.first().unwrap_or(&""),
            out.code
        );
    }
    Ok(out.stdout)
}

/// The hashes approved in the gateway's data volume.
fn approved(c: &Checked, docker: &Docker) -> anyhow::Result<BTreeSet<String>> {
    // the running gateway's /data must be the volume sgw's files name: one the project moved
    // it to (the files, or the .env they read DEVCONTAINER_ID from) holds no approval of sgw's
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
        .filter_map(|r| r.get("hash").and_then(Value::as_str).map(str::to_string))
        .collect())
}

/// Who approves on this host: `$USER`, else `id -un`.
fn who() -> String {
    if let Some(u) = std::env::var("USER").ok().filter(|u| !u.trim().is_empty()) {
        return u;
    }
    std::process::Command::new("id")
        .arg("-un")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn record(c: &Checked, docker: &Docker, project: &str) -> anyhow::Result<()> {
    let settings = serde_json::to_string(&c.unsafe_.lines)?;
    let by = who();
    oneshot(
        c,
        docker,
        &[
            "add",
            "--hash",
            &c.unsafe_.hash,
            "--by",
            &by,
            "--project",
            project,
            "--audit",
            AUDIT_IN_VOLUME,
        ],
        Some(settings.as_bytes()),
    )
    .map(|_| ())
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
        if a == "--approve" {
            skip = true;
            continue;
        }
        if a.starts_with("--approve=") {
            continue;
        }
        out.push(quote(&a));
    }
    out.join(" ")
}

fn quote(a: &str) -> String {
    if !a.is_empty()
        && a.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./=:@,+".contains(c))
    {
        a.to_string()
    } else {
        format!("'{}'", a.replace('\'', r"'\''"))
    }
}

/// `--approve`'s value against a hash: its first 12 hex digits, or all of it.
pub fn approves(given: &str, hash: &str) -> bool {
    let g = given.trim().to_ascii_lowercase();
    (g.len() == 12 || g.len() == hash.len()) && hash.starts_with(&g)
}

impl Gate<'_> {
    fn project_name(&self) -> String {
        self.project.name()
    }

    fn print_diff(&self, u: &Unsafe, err: bool) {
        let mut lines = vec![tf("sgw.approvals.header", &[("hash", u.short())])];
        lines.extend(u.diff.iter().map(|d| format!("  {d}")));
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
            &[("cmd", &format!("{} --approve {}", self.cmd, u.short()))],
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
        Ok(self.decide(c))
    }

    fn decide(&self, c: Checked) -> Verdict {
        let project = self.project_name();
        observe(&c, self.docker, &project);
        let u = &c.unsafe_;
        if u.lines.is_empty() || self.preapproved == Some(u.hash.as_str()) {
            return Verdict::Go(u.hash.clone());
        }
        match approved(&c, self.docker) {
            Ok(set) if set.contains(&u.hash) => {
                println!("{}", tf("sgw.approvals.approved", &[("hash", u.short())]));
                return Verdict::Go(u.hash.clone());
            }
            Ok(_) => {}
            Err(e) => eprintln!(
                "{}",
                tf("sgw.approvals.list_failed", &[("error", &format!("{e:#}"))])
            ),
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
                return Verdict::Stop(1);
            }
            self.print_diff(u, false);
        } else if !self.no_tty && std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
        {
            self.print_diff(u, false);
            if !ask(&tf("sgw.approvals.ask", &[("project", &project)])) {
                eprintln!("{}", t("sgw.approvals.declined"));
                return Verdict::Stop(1);
            }
        } else {
            self.print_diff(u, true);
            eprintln!("{}", self.how(u));
            return Verdict::Stop(1);
        }
        match record(&c, self.docker, &project) {
            Ok(()) => println!("{}", tf("sgw.approvals.recorded", &[("hash", u.short())])),
            Err(e) => eprintln!(
                "{}",
                tf(
                    "sgw.approvals.record_failed",
                    &[("error", &format!("{e:#}"))]
                )
            ),
        }
        // the files could have changed while the person read them
        match check(self.docker, self.project, self.files) {
            Ok(again) if again.unsafe_.hash == u.hash => Verdict::Go(u.hash.clone()),
            Ok(again) => {
                eprintln!(
                    "{}",
                    tf(
                        "sgw.approvals.changed_before",
                        &[("hash", again.unsafe_.short())]
                    )
                );
                self.print_diff(&again.unsafe_, true);
                Verdict::Stop(1)
            }
            Err(e) => {
                eprintln!(
                    "{}",
                    tf("sgw.approvals.unread", &[("error", &format!("{e:#}"))])
                );
                Verdict::Stop(1)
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
            return 0;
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

fn ask(prompt: &str) -> bool {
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
}

/// #741: the running stack's unsafe settings against the approvals; `gateway` is its container.
pub fn verify(docker: &Docker, project: &Project, gateway: &str) -> anyhow::Result<Said> {
    let c = check(docker, project, Files::Running(gateway))?;
    observe(&c, docker, &project.name());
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
        diff: u.diff.clone(),
        how: format!("sgw recreate --approve {}", u.short()),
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
            home: Some(PathBuf::from("/home/user")),
            project_root: PathBuf::from("/home/user/proj"),
        }
    }

    #[test]
    fn sgws_own_files_are_never_a_question() {
        let b = fixture("baseline.json");
        let u = unsafe_settings(&b, &b, &host());
        assert!(u.lines.is_empty(), "{:?}", u.lines);
        assert!(u.diff.is_empty());
    }

    #[test]
    fn what_a_compose_local_weakens_is_listed_with_the_baselines_line() {
        let u = unsafe_settings(
            &fixture("unsafe-a.json"),
            &fixture("baseline.json"),
            &host(),
        );
        let want = [
            "- sekimore-gw ports 127.0.0.1:8080->8080/tcp",
            "+ sekimore-gw ports 0.0.0.0:8090->8080/tcp",
        ];
        let pos = |l: &str| u.diff.iter().position(|d| d == l);
        assert!(
            pos(want[0]).unwrap() + 1 == pos(want[1]).unwrap(),
            "{:#?}",
            u.diff
        );
        for l in [
            "sekimore-gw cap_add SYS_PTRACE",
            "sekimore-gw environment SEKIMORE_DB_PATH=/elsewhere/db",
            "sekimore-gw environment INTERNET_NETWORK_NAME=other",
            "sekimore-gw volumes /home/someone/.ssh:/root/.ssh:ro",
            "dev volumes /var/run/docker.sock:/var/run/docker.sock:rw",
            "dev volumes /home/user/.aws:/home/vscode/.aws:ro",
            "dev networks internet",
            "dev ports 0.0.0.0:3000->3000/tcp",
            "tool network_mode host",
            "tool pid host",
        ] {
            assert!(u.lines.contains(&l.to_string()), "{l} in {:#?}", u.lines);
        }
        assert!(u
            .diff
            .contains(&"- sekimore-gw environment INTERNET_NETWORK_NAME=internet".to_string()));
        // a new service: its networks, dev's included, and nothing outside the categories
        assert!(u.lines.contains(&"db networks internal-net".to_string()));
        for l in &u.lines {
            assert!(!l.contains("/home/user/proj/data"), "{l}");
            assert!(!l.starts_with("db image"), "{l}");
        }
        assert_eq!(u.hash, crate::gateway::approvals::hash_of(&u.lines));
        assert_eq!(u.short().len(), 12);
    }

    #[test]
    fn redefined_volumes_and_networks_and_shared_namespaces_are_listed() {
        let u = unsafe_settings(
            &fixture("unsafe-b.json"),
            &fixture("baseline.json"),
            &host(),
        );
        for l in [
            // the gateway's /data on another volume, through a redefined top-level name
            "sekimore-gw volumes other-data:/data:rw",
            // docker.sock made writable
            "sekimore-gw volumes /var/run/docker.sock:/var/run/docker.sock:rw",
            "sekimore-gw ports 0.0.0.0:8092->8081/udp",
            "dev volumes_from sekimore-gw:ro",
            "dev volumes other-data:/gwdata:rw",
            "dev volumes proj_devcontainer_hostkeys(device=/home/someone/.ssh):/keys:rw",
            "plain networks default",
            "shared network_mode service:sekimore-gw",
            "shared pid service:sekimore-gw",
        ] {
            assert!(u.lines.contains(&l.to_string()), "{l} in {:#?}", u.lines);
        }
        assert!(u.lines.iter().any(|l| l.starts_with("sekimore-gw build ")));
        assert!(u
            .lines
            .iter()
            .any(|l| l.starts_with("(networks) definition internal-net ")
                && l.contains("\"external\":true")));
        // the IPv6 loopback is loopback
        assert!(
            !u.lines.iter().any(|l| l.contains("[::1]")),
            "{:#?}",
            u.lines
        );
        assert!(u.diff.contains(
            &"- sekimore-gw volumes /var/run/docker.sock:/var/run/docker.sock:ro".into()
        ));
    }

    #[test]
    fn the_hash_moves_with_the_settings_and_not_with_the_pins() {
        let b = fixture("baseline.json");
        let m = fixture("unsafe-a.json");
        let h = unsafe_settings(&m, &b, &host()).hash;
        // both sides on another release: the image tags move, the unsafe set does not
        let repin = |v: &Value| -> Value {
            serde_json::from_str(&v.to_string().replace("0.3.2-beta.6", "0.3.2-beta.7")).unwrap()
        };
        assert_eq!(unsafe_settings(&repin(&m), &repin(&b), &host()).hash, h);
        let mut m2 = m.clone();
        m2["services"]["dev"]["privileged"] = Value::Bool(true);
        m2["services"]["db"]["privileged"] = Value::Bool(true);
        assert_ne!(unsafe_settings(&m2, &b, &host()).hash, h);
    }

    #[test]
    fn a_secret_in_the_gateways_environment_is_not_shown() {
        let b = fixture("baseline.json");
        let mut m = b.clone();
        m["services"]["sekimore-gw"]["environment"]["SEKIMORE_UPSTREAM_PROXY_PASSWORD"] =
            Value::String("hunter2".into());
        let u = unsafe_settings(&m, &b, &host());
        assert_eq!(
            u.lines,
            ["sekimore-gw environment SEKIMORE_UPSTREAM_PROXY_PASSWORD=(hidden)"]
        );
        assert!(!u.diff.concat().contains("hunter2"));
    }

    #[test]
    fn the_host_sensitive_binds() {
        let h = host();
        for p in [
            "/",
            "/etc",
            "/etc/passwd",
            "/root/x",
            "/var/run/docker.sock",
            "/run/host-services/ssh-auth.sock",
            "/srv/docker.sock",
            "/home/user",
            "/home/user/",
            "/home/user/.ssh",
            "/opt/x/.kube/config",
            "/home",
        ] {
            assert!(h.sensitive(p), "{p}");
        }
        for p in [
            "/home/user/proj",
            "/home/user/proj/data",
            "/home/user/other",
            "/srv/data",
            "/etcetera",
        ] {
            assert!(!h.sensitive(p), "{p}");
        }
    }

    #[test]
    fn approve_takes_the_short_hash_or_the_whole() {
        let h = crate::gateway::approvals::hash_of(&["x".to_string()]);
        assert!(approves(&h[..12], &h));
        assert!(approves(&h[..12].to_ascii_uppercase(), &h));
        assert!(approves(&h, &h));
        assert!(!approves(&h[..8], &h), "a shorter prefix is not one set");
        assert!(!approves("000000000000", &h));
    }

    #[test]
    fn the_command_line_is_quoted_for_a_shell() {
        assert_eq!(quote("recreate"), "recreate");
        assert_eq!(quote("--project=/a b"), "'--project=/a b'");
        assert_eq!(quote("it's"), r"'it'\''s'");
    }
}
