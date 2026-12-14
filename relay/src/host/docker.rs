//! The Docker side of `sgw`: finding the stack's containers and running things in them.
//!
//! Everything goes through the `docker` CLI (the one requirement on the host), by
//! `std::process::Command`. The container of a service is found by the compose labels, the way
//! `sgw.sh` did: the service name and the project's working directory, which is this project's
//! `.devcontainer/`. The project *name* depends on the folder name, so it is not used to find
//! anything.

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, Context};

use crate::i18n::tf;

use super::docker_bin::{self, DockerBin};

pub const GATEWAY: &str = "sekimore-gw";
pub const DEV: &str = "dev";
/// #329: the forge relay sidecars a project's compose may declare, each on the gateway's image.
pub const SIDECARS: &[&str] = &["sekimore-github"];

/// The sidecars among `docker compose config --services` output.
pub fn sidecars_in(services: &str) -> Vec<String> {
    services
        .lines()
        .map(str::trim)
        .filter(|s| SIDECARS.contains(s))
        .map(String::from)
        .collect()
}

/// #480: the compose service of the sidecar `<name>` under `relay.sidecars`, by convention.
pub fn sidecar_service(name: &str) -> String {
    format!("sekimore-{name}")
}

/// #480: the names under `relay.sidecars` in a config.yml. Only that much is read: whether the
/// rest is valid is the gateway's to say, and `sgw recreate` has just made it read the file.
pub fn configured_sidecars(config_yml: &str) -> Result<Vec<String>, String> {
    #[derive(serde::Deserialize)]
    struct Top {
        #[serde(default)]
        relay: Option<Relay>,
    }
    #[derive(serde::Deserialize)]
    struct Relay {
        #[serde(default)]
        sidecars: Option<std::collections::BTreeMap<String, serde::de::IgnoredAny>>,
    }
    if config_yml.trim().is_empty() {
        return Ok(Vec::new());
    }
    let top: Top = serde_yaml_ng::from_str(config_yml).map_err(|e| e.to_string())?;
    Ok(top
        .relay
        .and_then(|r| r.sidecars)
        .map(|s| s.into_keys().collect())
        .unwrap_or_default())
}

/// #480: what `recreate` does for the configured sidecars beyond moving the forge ones with the
/// gateway: the services to recreate (`sekimore-<name>`, declared by the compose), and the
/// configured names the compose declares no service for. The prefix keeps `dev` and every service
/// outside the convention out; `gw` would name the gateway, which is recreated already. A name
/// that is not a word is left alone (the gateway refuses it).
pub fn command_sidecars(configured: &[String], services: &str) -> (Vec<String>, Vec<String>) {
    let declared: Vec<&str> = services.lines().map(str::trim).collect();
    let mut start = Vec::new();
    let mut missing = Vec::new();
    for name in configured.iter().filter(|n| crate::config::valid_word(n)) {
        let svc = sidecar_service(name);
        if !declared.contains(&svc.as_str()) {
            missing.push(name.clone());
        } else if svc != GATEWAY && !SIDECARS.contains(&svc.as_str()) {
            start.push(svc);
        }
    }
    (start, missing)
}

/// #731: which side of the stack `sgw restart` / `sgw recreate` act on. Both unless told one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sides {
    pub gateway: bool,
    pub sidecars: bool,
}

impl Sides {
    /// `--gateway` / `--sidecars`: neither, or both, is both
    pub fn from_flags(gateway: bool, sidecars: bool) -> Self {
        if gateway || sidecars {
            Sides { gateway, sidecars }
        } else {
            Sides {
                gateway: true,
                sidecars: true,
            }
        }
    }
}

/// An image without its tag or digest: `ghcr.io/amakata/sekimore-gw:0.3.2` and
/// `…/sekimore-gw@sha256:…` are the same repository. A registry port (`host:5000/x`) stays.
pub fn image_repo(image: &str) -> &str {
    let image = image.split('@').next().unwrap_or(image);
    match image.rfind(':') {
        Some(i) if !image[i..].contains('/') => &image[..i],
        _ => image,
    }
}

/// #731: a sidecar service as `docker compose config --format json` declares it.
#[derive(Debug, PartialEq, Eq)]
pub struct DeclaredSidecar {
    pub service: String,
    pub image: Option<String>,
    /// declared with `build:`: compose builds it, there is nothing to pull
    pub build: bool,
}

/// #731: the sidecar services of a compose project, out of `docker compose config --format json`.
/// A service is one when it runs the gateway's image (the forge relay, the built-ins), mounts
/// the volume the gateway keeps the sidecars' sockets in (a sidecar of one's own, on its own
/// image: the protocol has its socket there), or carries a plugin's instance label (#743). Never
/// the gateway or dev, whatever they mount: dev shares the signing volume with the gateway, and
/// the sockets' volume never. A one-shot service on
/// the gateway's image (no `restart:` policy, or `no`), a job rather than a sidecar, is not one
/// unless it mounts the sockets' volume. Anything that is not that JSON gives nothing, and the
/// caller goes on with what the other rules find.
pub fn compose_sidecars(config_json: &str, running_gateway_image: &str) -> Vec<DeclaredSidecar> {
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(config_json) else {
        return Vec::new();
    };
    let Some(services) = doc.get("services").and_then(|s| s.as_object()) else {
        return Vec::new();
    };
    let gw = services.get(GATEWAY);
    let gw_image = gw
        .and_then(|g| g.get("image"))
        .and_then(|i| i.as_str())
        .unwrap_or(running_gateway_image);
    let gw_repo = image_repo(gw_image);
    // the named volume the gateway mounts at the sockets' directory
    let sockets: Option<String> = gw.and_then(|g| {
        volumes_of(g)
            .find(|(_, target)| target.trim_end_matches('/') == SIDECAR_SOCKETS)
            .map(|(source, _)| source)
    });
    let mut out = Vec::new();
    for (name, svc) in services {
        // a name that would read as an option never becomes an argument to compose
        if name == GATEWAY || name == DEV || name.is_empty() || name.starts_with('-') {
            continue;
        }
        let image = svc.get("image").and_then(|i| i.as_str()).map(String::from);
        let same_image = image
            .as_deref()
            .is_some_and(|i| !gw_repo.is_empty() && image_repo(i) == gw_repo);
        let mounts_sockets = sockets
            .as_deref()
            .is_some_and(|s| volumes_of(svc).any(|(source, _)| source == s));
        let one_shot = matches!(
            svc.get("restart").and_then(|r| r.as_str()),
            None | Some("no")
        );
        // the label any service may carry (labels are not asked about): only with the name
        // a plugin's service has
        let plugin = svc
            .get("labels")
            .and_then(|l| l.get(super::plugins::INSTANCE_LABEL))
            .and_then(|v| v.as_str())
            .is_some_and(|i| *name == sidecar_service(i));
        if plugin || mounts_sockets || (same_image && !one_shot) {
            out.push(DeclaredSidecar {
                service: name.clone(),
                image,
                build: svc.get("build").is_some_and(|b| !b.is_null()),
            });
        }
    }
    out
}

/// Where the gateway keeps the sidecars' sockets (docker-compose.relay.yml).
const SIDECAR_SOCKETS: &str = "/run/sekimore-sidecars";

/// A service's named-volume mounts, `(source, target)`. Bind mounts are not volumes to share.
fn volumes_of(svc: &serde_json::Value) -> impl Iterator<Item = (String, String)> + '_ {
    svc.get("volumes")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter(|v| v.get("type").and_then(|t| t.as_str()) == Some("volume"))
        .filter_map(|v| {
            let source = v.get("source")?.as_str()?;
            let target = v.get("target")?.as_str()?;
            Some((source.to_string(), target.to_string()))
        })
}

/// The terminal decision for a `docker exec` (#230, #50 of the base).
///
/// `-t` only when both ends are the person's terminal: an interactive shell needs it, and output
/// piped on (`sgw check | sed`) must not get the carriage returns a pty adds. A command that
/// reads a passphrase or a yes/no is `Interactive`: it needs `-t` whenever stdin is a terminal,
/// stdout piped or not, and refuses a piped stdin. `Never` is `--no-tty`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tty {
    Auto,
    Interactive,
    Never,
}

/// `-it` or `-i`, from the mode and the two ends. `None` when an interactive command has no
/// terminal on stdin.
pub fn tty_flag(mode: Tty, stdin_tty: bool, stdout_tty: bool) -> Option<&'static str> {
    match mode {
        Tty::Never => Some("-i"),
        Tty::Auto => Some(if stdin_tty && stdout_tty { "-it" } else { "-i" }),
        Tty::Interactive => stdin_tty.then_some("-it"),
    }
}

/// The colour variables handed to the relay inside the container.
///
/// An explicit `SEKIMORE_COLOR` from the caller wins; otherwise the relay is told to colour when
/// a person is watching (stdout a terminal, `NO_COLOR` unset). `NO_COLOR` is handed through when
/// it is set. Decided here on the host, because inside `docker exec` the relay cannot see whether
/// the host's stdout is a terminal.
pub fn color_env(
    stdout_tty: bool,
    sekimore_color: Option<&str>,
    no_color: Option<&str>,
) -> Vec<(String, String)> {
    let mut env = Vec::new();
    if let Some(v) = sekimore_color {
        env.push(("SEKIMORE_COLOR".to_string(), v.to_string()));
    } else if stdout_tty && no_color.is_none() {
        env.push(("SEKIMORE_COLOR".to_string(), "always".to_string()));
    }
    if let Some(v) = no_color {
        env.push(("NO_COLOR".to_string(), v.to_string()));
    }
    env
}

/// compose's `-f` / `--env-file` arguments for a stack, from the labels of a running container.
///
/// Dev Containers layers several compose files (the project's, the relay overlay, its own
/// generated one), and `up --force-recreate` with one of them missing drops that overlay: without
/// the relay one, the agent socket mount goes. So every file the container was created with is
/// named again (the `config_files` label, relative paths against the working directory), the
/// relay overlay is always added when it exists (a container recreated without it in the past has
/// it in no label), and files that do not exist are skipped.
pub fn compose_args(
    working_dir: &Path,
    config_files: &str,
    env_file: &str,
    exists: impl Fn(&Path) -> bool,
) -> Vec<String> {
    let mut files: Vec<PathBuf> = Vec::new();
    fn add(files: &mut Vec<PathBuf>, exists: &impl Fn(&Path) -> bool, p: PathBuf) {
        if exists(&p) && !files.contains(&p) {
            files.push(p);
        }
    }
    for c in config_files
        .split(',')
        .map(str::trim)
        .filter(|c| !c.is_empty())
    {
        let p = Path::new(c);
        let full = if p.is_absolute() {
            p.to_path_buf()
        } else {
            working_dir.join(p)
        };
        add(&mut files, &exists, full);
    }
    if files.is_empty() {
        add(&mut files, &exists, working_dir.join("docker-compose.yml"));
    }
    add(
        &mut files,
        &exists,
        working_dir.join("docker-compose.relay.yml"),
    );
    // #743: the plugins file, then #741: the project's own compose.local.yml, as
    // devcontainer.json lists them after sgw's two; a container created before one was there has
    // it in no label. Each right after the file before it, so they still come before the files
    // Dev Containers generates, and compose.local.yml wins over sgw's
    let mut after = working_dir.join("docker-compose.relay.yml");
    for name in [super::plugins::NAME, super::local::COMPOSE_LOCAL_NAME] {
        let file = working_dir.join(name);
        if exists(&file) && !files.contains(&file) {
            let at = files
                .iter()
                .position(|f| *f == after)
                .or_else(|| {
                    files
                        .iter()
                        .position(|f| *f == working_dir.join("docker-compose.yml"))
                })
                .map_or(files.len(), |i| i + 1);
            files.insert(at, file.clone());
        }
        if files.contains(&file) {
            after = file;
        }
    }
    let mut args: Vec<String> = files
        .iter()
        .flat_map(|f| ["-f".to_string(), f.display().to_string()])
        .collect();
    if !env_file.is_empty() && exists(Path::new(env_file)) {
        args.push("--env-file".into());
        args.push(env_file.to_string());
    }
    args
}

/// The host port a container publishes for `cport`, out of `docker port`'s first line
/// (`0.0.0.0:8091` or `[::]:8091`).
pub fn parse_port(docker_port_output: &str) -> Option<u16> {
    let first = docker_port_output.lines().next()?.trim();
    first.rsplit(':').next()?.parse().ok()
}

/// What `sekimore-relay ready` in the gateway said after a recreate.
#[derive(Debug, PartialEq, Eq)]
pub enum Readiness {
    /// 0: the Web UI answered
    Ready,
    /// The gateway is still starting (1), or docker could not reach it yet
    NotYet,
    /// The relay has no `ready` (clap's 2 for an unknown word), or there is no relay to run (126,
    /// 127): a gateway older than 0.3.0-alpha.5, probed through its Python instead
    NoProbe,
}

pub fn readiness(code: Option<i32>) -> Readiness {
    match code {
        Some(0) => Readiness::Ready,
        Some(2 | 126 | 127) => Readiness::NoProbe,
        _ => Readiness::NotYet,
    }
}

/// #739: `/bin/sh -c` this, the seconds and a command: the command under the container's
/// `timeout` when it has one. Both by their full path: the image's PATH starts with mise's
/// shims, which the agent can write.
pub const IN_CONTAINER_LIMIT: &str =
    r#"if [ -x /usr/bin/timeout ]; then exec /usr/bin/timeout -k 5 "$0" "$@"; fi; exec "$@""#;

/// `sh -c` this in the gateway: the configuration it runs (#793: the approved one, written at
/// start; a gateway from before reads its config.yml), or nothing when there is none (no file is
/// an empty configuration to the gateway, `config::load`, and so here).
pub const READ_GATEWAY_CONFIG: &str = r#"f=/var/lib/sekimore/config.yml; [ -e "$f" ] || f="${SEKIMORE_CONFIG_PATH:-/etc/sekimore/config.yml}"; [ -e "$f" ] || exit 0; cat "$f""#;

/// #760: the most [`Docker::copy_out`] reads: a key or an env file is a few kilobytes.
pub const COPY_OUT_MAX: u64 = 1024 * 1024;

/// #760: the one regular file in a tar stream as `docker cp … -` writes it (ustar; a pax or GNU
/// long-name header before it is skipped), or None when its first entry is anything else or the
/// stream is cut short.
pub fn file_in_tar(tar: &[u8]) -> Option<Vec<u8>> {
    let mut at = 0;
    loop {
        let header = tar.get(at..at + 512)?;
        let size_field = std::str::from_utf8(&header[124..136]).ok()?;
        let size =
            usize::from_str_radix(size_field.trim_matches(|c: char| c == '\0' || c == ' '), 8)
                .ok()?;
        let body = at + 512;
        match header[156] {
            b'0' | 0 => return tar.get(body..body + size).map(<[u8]>::to_vec),
            b'x' | b'g' | b'L' | b'K' => at = body + size.div_ceil(512) * 512,
            _ => return None,
        }
    }
}

/// #739: every container `docker ps -a` listed, at one moment ([`Docker::containers`]).
pub struct Containers {
    /// `ID\tState\tworking_dir\tName\tStatus\tservice`, one container a line
    rows: String,
}

/// What a captured `docker exec` gave back.
#[derive(Debug, Clone)]
pub struct Captured {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// #731: what became of the sidecars: those not running afterwards (each said on stderr), and
/// whether compose could not read the files to find them all.
#[derive(Debug, Default)]
pub struct SidecarReport {
    pub failed: Vec<String>,
    pub compose_unread: bool,
}

/// #731: how long a sidecar is given, after it was started, to show it does not stay up.
fn settle_time() -> std::time::Duration {
    #[cfg(feature = "test-hooks")]
    if let Some(ms) = std::env::var("SGW_TEST_SETTLE_MS")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        return std::time::Duration::from_millis(ms);
    }
    std::time::Duration::from_secs(3)
}

/// #731: the running containers among `docker ps -a` rows (`ID\tState\tworking_dir\t…`) whose
/// working directory is this stack's.
fn running_in(rows: &str, ours: impl Fn(&str) -> bool) -> Vec<String> {
    rows.lines()
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .filter(|f| f.len() >= 5 && !f[0].trim().is_empty() && f[1] == "running" && ours(f[2]))
        .map(|f| f[0].trim().to_string())
        .collect()
}

/// #741: a running container of a compose project, as its labels say it was made.
#[derive(Debug, Clone, Default)]
pub struct Running {
    pub service: String,
    pub hash: String,
    /// `com.docker.compose.project.config_files`: comma-separated
    pub files: String,
    pub dir: String,
    pub env_file: String,
}

/// #741: the compose files of the running stack, as `recreate` and `restart` run compose with
/// them: what the unsafe settings are read from.
#[derive(Debug, Clone)]
pub struct StackFiles {
    /// the compose project (`-p`)
    pub proj: String,
    /// `--project-directory`
    pub dir: PathBuf,
    /// every `-f`, absolute
    pub files: Vec<String>,
    /// `--env-file`, when the stack has one
    pub env_file: Option<String>,
    /// the gateway's container
    pub gateway: String,
}

/// #731: the running stack, as `recreate` and `restart` run compose against it.
struct Stack {
    /// the gateway's container
    gateway: String,
    /// the image the gateway's container was created from
    running: String,
    /// the compose project
    proj: String,
    /// the `-f` / `--env-file` arguments
    fargs: Vec<String>,
    /// `compose -p <proj> --project-directory <dir> <fargs…>`
    compose: Vec<String>,
}

pub struct Docker {
    /// #790: the docker to run and how, or why there is none. Said when docker is first
    /// needed, so a command that needs none still runs
    bin: Result<DockerBin, String>,
    pub compose_dir: PathBuf,
}

impl Docker {
    pub fn new(compose_dir: PathBuf) -> Self {
        Docker {
            bin: docker_bin::resolve(),
            compose_dir,
        }
    }

    /// #800: the docker chosen, if any, for what `sgw verify` says about where it is.
    pub fn docker_bin(&self) -> Option<&DockerBin> {
        self.bin.as_ref().ok()
    }

    /// #790: which docker, Compose plugin and daemon are used, for `sgw check`; Err why none is.
    pub fn describe(&self) -> Result<String, String> {
        self.bin
            .as_ref()
            .map(DockerBin::describe)
            .map_err(Clone::clone)
    }

    /// The docker run, for messages.
    fn bin(&self) -> String {
        match &self.bin {
            Ok(b) => b.path.display().to_string(),
            Err(_) => "docker".to_string(),
        }
    }

    /// docker with `args`. #790: never one found on PATH; with no Docker configuration of the
    /// user's (an empty one of root's), the system's PATH, and the daemon read once; `compose`
    /// through the plugin judged trusted, by its path when docker would not find it.
    fn command<S: AsRef<std::ffi::OsStr>>(&self, args: &[S]) -> anyhow::Result<Command> {
        let bin = self.bin.as_ref().map_err(|e| anyhow::anyhow!("{e}"))?;
        let compose = args.first().is_some_and(|a| a.as_ref() == "compose");
        let mut c = match (&bin.compose, compose) {
            (Err(e), true) => bail!("{e}"),
            (Ok(docker_bin::Compose::Plugin(p)), true) => {
                // standalone: the plugin takes compose's arguments without the word
                let mut c = Command::new(p);
                c.args(&args[1..]);
                c
            }
            _ => {
                let mut c = Command::new(&bin.path);
                c.args(args);
                c
            }
        };
        // a build (buildx, `compose build`) would need a DOCKER_CONFIG it can write; sgw builds
        // nothing today, so root's empty one is given
        c.env("DOCKER_CONFIG", &bin.config)
            .env("DOCKER_HOST", &bin.host)
            .env("PATH", docker_bin::CHILD_PATH)
            .env_remove("DOCKER_CONTEXT")
            .env_remove("DOCKER_TLS_VERIFY")
            .env_remove("DOCKER_CERT_PATH");
        // The Docker CLI's "What's next: Try Docker Debug…" hint after `docker exec` landed in
        // the middle of relay:verify's output (base #102)
        c.env("DOCKER_CLI_HINTS", "false");
        // never the project as the working directory: a `provider:` of type `sh` runs
        // `./compose` from it, and dev can write there. Every path sgw gives docker is absolute
        c.current_dir("/");
        Ok(c)
    }

    /// Runs docker with the output captured; the error carries stderr.
    fn out(&self, args: &[&str]) -> anyhow::Result<String> {
        let o = self
            .command(args)?
            .stdin(Stdio::null())
            .output()
            .with_context(|| format!("run {} {}", self.bin(), args.join(" ")))?;
        if !o.status.success() {
            bail!(
                "{} {} failed: {}",
                self.bin(),
                args.join(" "),
                String::from_utf8_lossy(&o.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&o.stdout).into_owned())
    }

    /// #741: `docker compose config --format json` of `files` in `dir` (the project directory),
    /// under a project name of its own: the same for every call, so two sets of files compare.
    pub fn compose_config(&self, dir: &Path, files: &[String]) -> anyhow::Result<String> {
        self.compose_config_as("sgw-migrate", dir, files, None)
    }

    /// #741: [`Docker::compose_config`] under the project name `proj` and with `env_file`: the
    /// stack's own, so that `${COMPOSE_PROJECT_NAME}` and the `.env` values come out as they do
    /// when the stack starts.
    pub fn compose_config_as(
        &self,
        proj: &str,
        dir: &Path,
        files: &[String],
        env_file: Option<&str>,
    ) -> anyhow::Result<String> {
        self.compose_with(proj, dir, files, env_file, &["config", "--format", "json"])
    }

    /// `docker compose -p <proj> --project-directory <dir> -f … [--env-file …] <tail…>`, every
    /// profile on (#741: a service behind a profile still starts when named, so it is read too).
    fn compose_with(
        &self,
        proj: &str,
        dir: &Path,
        files: &[String],
        env_file: Option<&str>,
        tail: &[&str],
    ) -> anyhow::Result<String> {
        // -f is read against the working directory, not --project-directory
        let paths: Vec<String> = files
            .iter()
            .map(|f| dir.join(f).display().to_string())
            .collect();
        let dir = dir.display().to_string();
        let mut args: Vec<&str> = vec![
            "compose",
            "--profile",
            "*",
            "-p",
            proj,
            "--project-directory",
            &dir,
        ];
        for f in &paths {
            args.extend(["-f", f.as_str()]);
        }
        if let Some(e) = env_file {
            args.extend(["--env-file", e]);
        }
        args.extend(tail);
        self.out(&args)
    }

    /// #741: `docker compose … config --hash '*'`: each service and the hash Compose labels its
    /// containers with (`com.docker.compose.config-hash`), as `service hash` lines.
    pub fn compose_config_hashes(
        &self,
        proj: &str,
        dir: &Path,
        files: &[String],
        env_file: Option<&str>,
    ) -> anyhow::Result<String> {
        self.compose_with(proj, dir, files, env_file, &["config", "--hash", "*"])
    }

    /// #741: the running containers of compose project `proj`, each with the labels Compose
    /// made it with: its service, config hash, files, directory and env file.
    /// #741: each running container of compose project `proj`: its service and its id.
    pub fn running_containers_of(&self, proj: &str) -> anyhow::Result<Vec<(String, String)>> {
        let filter = format!("label=com.docker.compose.project={proj}");
        let out = self.out(&[
            "ps",
            "--filter",
            &filter,
            "--format",
            concat!(
                r#"{{.Label "com.docker.compose.service"}}"#,
                "\t",
                "{{.ID}}"
            ),
        ])?;
        Ok(out
            .lines()
            .filter_map(|l| l.split_once('\t'))
            .map(|(s, id)| (s.trim().to_string(), id.trim().to_string()))
            .filter(|(s, id)| !s.is_empty() && !id.is_empty())
            .collect())
    }

    pub fn running_config_hashes(&self, proj: &str) -> anyhow::Result<Vec<Running>> {
        let filter = format!("label=com.docker.compose.project={proj}");
        let out = self.out(&[
            "ps",
            "--filter",
            &filter,
            "--format",
            concat!(
                r#"{{.Label "com.docker.compose.service"}}"#,
                "\t",
                r#"{{.Label "com.docker.compose.config-hash"}}"#,
                "\t",
                r#"{{.Label "com.docker.compose.project.config_files"}}"#,
                "\t",
                r#"{{.Label "com.docker.compose.project.working_dir"}}"#,
                "\t",
                r#"{{.Label "com.docker.compose.project.environment_file"}}"#,
            ),
        ])?;
        Ok(out
            .lines()
            .map(|l| {
                let mut f = l.split('\t').map(|s| s.trim().to_string());
                let mut next = || f.next().unwrap_or_default();
                Running {
                    service: next(),
                    hash: next(),
                    files: next(),
                    dir: next(),
                    env_file: next(),
                }
            })
            .filter(|r| !r.service.is_empty())
            .collect())
    }

    /// #741: `compose_config_as` with no variable put in: what the files take from the
    /// environment shows as `${NAME}`.
    pub fn compose_config_raw(
        &self,
        proj: &str,
        dir: &Path,
        files: &[String],
        env_file: Option<&str>,
    ) -> anyhow::Result<String> {
        self.compose_with(
            proj,
            dir,
            files,
            env_file,
            &["config", "--format", "json", "--no-interpolate"],
        )
    }

    /// #741: `compose_config_as`, without resolving the services' env files (they stay as files,
    /// and their variables out): what is read from the host's files shows as the files.
    pub fn compose_config_unresolved(
        &self,
        proj: &str,
        dir: &Path,
        files: &[String],
        env_file: Option<&str>,
    ) -> anyhow::Result<String> {
        self.compose_with(
            proj,
            dir,
            files,
            env_file,
            &["config", "--format", "json", "--no-env-resolution"],
        )
    }

    /// #741: `docker <args…>` with `input` on its stdin (none: stdin closed) and both outputs
    /// captured: the one-shot container of the approvals, whose pull progress and errors are
    /// not the person's to read.
    pub fn run_capture(&self, args: &[String], input: Option<&[u8]>) -> anyhow::Result<Captured> {
        let mut child = self
            .command(args)?
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("run {} {}", self.bin(), args.join(" ")))?;
        if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
            // a command that refuses before reading closes its end: its exit status says so
            let _ = stdin.write_all(input);
        }
        let o = child.wait_with_output()?;
        Ok(Captured {
            code: o.status.code().unwrap_or(1),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        })
    }

    /// Runs docker with the terminal inherited; the exit status is the result.
    pub fn run(&self, args: &[String]) -> anyhow::Result<i32> {
        let st = self
            .command(args)?
            .status()
            .with_context(|| format!("run {} {}", self.bin(), args.join(" ")))?;
        Ok(st.code().unwrap_or(1))
    }

    fn working_dir_filter(&self) -> String {
        format!(
            "label=com.docker.compose.project.working_dir={}",
            self.compose_dir.display()
        )
    }

    /// The one running container of `service` in this project's stack.
    ///
    /// Only by the working-directory label, compared as paths so that a spelling the Docker side
    /// normalised differently still matches. Never another project's: picking the only gateway
    /// that happened to run answered `sgw open` with another project's store, and would have
    /// unlocked it. None is an error that lists this stack's stopped containers; several is an
    /// error that lists them.
    pub fn find_container(&self, service: &str) -> anyhow::Result<String> {
        let svc = format!("label=com.docker.compose.service={service}");
        let rows = self.out(&[
            "ps",
            "-a",
            "--filter",
            &svc,
            "--format",
            "{{.ID}}\t{{.State}}\t{{.Label \"com.docker.compose.project.working_dir\"}}\t{{.Names}}\t{{.Status}}",
        ])?;
        self.picked(service, &rows)
    }

    /// #873: every container of `service` in this project's stack, running or not, as
    /// `(id, state)`. Never another project's.
    pub fn all_of(&self, service: &str) -> anyhow::Result<Vec<(String, String)>> {
        let svc = format!("label=com.docker.compose.service={service}");
        let rows = self.out(&[
            "ps",
            "-a",
            "--filter",
            &svc,
            "--format",
            "{{.ID}}\t{{.State}}\t{{.Label \"com.docker.compose.project.working_dir\"}}\t{{.Names}}\t{{.Status}}",
        ])?;
        Ok(self.ours_in(&rows))
    }

    /// #873: [`Docker::all_of`], out of [`Docker::containers`].
    pub fn all_in(&self, all: &Containers, service: &str) -> Vec<(String, String)> {
        let rows: String = all
            .rows
            .lines()
            .filter(|l| l.split('\t').nth(5).map(str::trim) == Some(service))
            .map(|l| format!("{l}\n"))
            .collect();
        self.ours_in(&rows)
    }

    /// The `(id, state)` of the rows whose working directory is this stack's.
    fn ours_in(&self, rows: &str) -> Vec<(String, String)> {
        rows.lines()
            .map(|l| l.split('\t').collect::<Vec<_>>())
            .filter(|f| {
                f.len() >= 5
                    && !f[0].trim().is_empty()
                    && same_dir(Path::new(f[2]), &self.compose_dir)
            })
            .map(|f| (f[0].trim().to_string(), f[1].trim().to_string()))
            .collect()
    }

    /// `find_container`'s answer from its `docker ps -a` rows.
    fn picked(&self, service: &str, rows: &str) -> anyhow::Result<String> {
        let ours = |wd: &str| same_dir(Path::new(wd), &self.compose_dir);
        match pick_container(rows, ours) {
            Picked::One(id) => Ok(id),
            Picked::None(listing) => bail!(
                "{}{}",
                tf(
                    "sgw.none",
                    &[
                        ("service", service),
                        ("dir", &self.compose_dir.display().to_string())
                    ]
                ),
                listing
            ),
            Picked::Several(listing) => {
                bail!("{}{}", tf("sgw.several", &[("service", service)]), listing)
            }
        }
    }

    /// #739: every container, once (`docker ps -a`), for [`Docker::find_in`]: `verify` looks up
    /// several services and would run `docker ps` for each. Taken at one moment: a command that
    /// recreates containers asks [`Docker::find_container`] instead.
    pub fn containers(&self) -> anyhow::Result<Containers> {
        let rows = self.out(&[
            "ps",
            "-a",
            "--format",
            "{{.ID}}\t{{.State}}\t{{.Label \"com.docker.compose.project.working_dir\"}}\t{{.Names}}\t{{.Status}}\t{{.Label \"com.docker.compose.service\"}}",
        ])?;
        Ok(Containers { rows })
    }

    /// #739: [`Docker::find_container`], out of [`Docker::containers`]: the same answer, the same
    /// errors.
    pub fn find_in(&self, all: &Containers, service: &str) -> anyhow::Result<String> {
        let rows: String = all
            .rows
            .lines()
            .filter(|l| l.split('\t').nth(5).map(str::trim) == Some(service))
            .map(|l| format!("{l}\n"))
            .collect();
        self.picked(service, &rows)
    }

    /// `docker exec` with the terminal decided here. `env` is handed in as `-e`.
    pub fn exec(
        &self,
        cid: &str,
        user: Option<&str>,
        tty: Tty,
        env: &[(String, String)],
        argv: &[String],
    ) -> anyhow::Result<i32> {
        let flag = match tty_flag(
            tty,
            std::io::stdin().is_terminal(),
            std::io::stdout().is_terminal(),
        ) {
            Some(f) => f,
            None => bail!(tf("sgw.needs_tty", &[("cmd", &argv.join(" "))])),
        };
        let mut args: Vec<String> = vec!["exec".into(), flag.into()];
        if let Some(u) = user {
            args.push("-u".into());
            args.push(u.into());
        }
        for (k, v) in env {
            args.push("-e".into());
            args.push(format!("{k}={v}"));
        }
        args.push(cid.into());
        args.extend(argv.iter().cloned());
        self.run(&args)
    }

    /// `docker exec -i` with `input` on the command's stdin and nothing else: the way a
    /// passphrase travels (`unlock --stdin`). It is never an argument and never an environment
    /// variable; it goes down this pipe and nowhere else.
    pub fn exec_with_stdin(&self, cid: &str, argv: &[String], input: &[u8]) -> anyhow::Result<i32> {
        let mut args: Vec<String> = vec!["exec".into(), "-i".into(), cid.into()];
        args.extend(argv.iter().cloned());
        let mut child = self
            .command(&args)?
            .stdin(Stdio::piped())
            .spawn()
            .with_context(|| format!("run {} exec", self.bin()))?;
        {
            let mut stdin = child.stdin.take().context("no stdin on docker exec")?;
            // A relay that refuses before reading (store not initialised, wrong state) closes
            // its end first; the exit status below says what happened, EPIPE would not
            let _ = stdin.write_all(input);
        }
        let st = child.wait()?;
        Ok(st.code().unwrap_or(1))
    }

    /// `docker exec -i` with both outputs captured and stdin closed: for `verify`, which reads
    /// answers rather than showing a terminal.
    pub fn exec_capture(
        &self,
        cid: &str,
        user: Option<&str>,
        argv: &[String],
    ) -> anyhow::Result<Captured> {
        let mut args: Vec<String> = vec!["exec".into(), "-i".into()];
        if let Some(u) = user {
            args.push("-u".into());
            args.push(u.into());
        }
        args.push(cid.into());
        args.extend(argv.iter().cloned());
        let o = self
            .command(&args)?
            .stdin(Stdio::null())
            .output()
            .with_context(|| format!("run {} exec", self.bin()))?;
        Ok(Captured {
            code: o.status.code().unwrap_or(1),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        })
    }

    /// #739: [`Docker::exec_capture`] given at most `limit`: a command still running then is
    /// killed (the `docker exec` client; the process in the container may outlive it) and the
    /// answer is an error, never an exit status, since some probes pass on a failing one. `what`
    /// names the command in that error.
    pub fn exec_capture_within(
        &self,
        cid: &str,
        user: Option<&str>,
        argv: &[String],
        limit: std::time::Duration,
        what: &str,
    ) -> anyhow::Result<Captured> {
        let mut args: Vec<String> = vec!["exec".into(), "-i".into()];
        if let Some(u) = user {
            args.push("-u".into());
            args.push(u.into());
        }
        args.push(cid.into());
        // the container's own `timeout`, a little past ours: killing the docker CLI leaves
        // the command running in the container, and this ends it there. Without `timeout` in
        // the image the command runs as it is: a missing one must not read as a failing probe
        let secs = limit.as_secs() + 5;
        args.extend([
            "/bin/sh".into(),
            "-c".into(),
            IN_CONTAINER_LIMIT.into(),
            secs.to_string(),
        ]);
        args.extend(argv.iter().cloned());
        self.capture_within(&args, None, limit, what, || {})
    }

    /// #841: [`Docker::exec_capture_within`] that reads at most `cap` bytes of the command's
    /// output: one that writes more is killed and the answer is an error. For a file of a
    /// container sgw does not trust (dev's), which may be a FIFO, `/dev/zero` or huge.
    pub fn exec_capture_capped(
        &self,
        cid: &str,
        argv: &[String],
        limit: std::time::Duration,
        cap: u64,
        what: &str,
    ) -> anyhow::Result<(i32, Vec<u8>)> {
        let mut args: Vec<String> = vec!["exec".into(), "-i".into(), cid.into()];
        let secs = limit.as_secs() + 5;
        args.extend([
            "/bin/sh".into(),
            "-c".into(),
            IN_CONTAINER_LIMIT.into(),
            secs.to_string(),
        ]);
        args.extend(argv.iter().cloned());
        let (code, out, _) = self.capture_bytes(&args, None, Some(cap), limit, what, || {})?;
        if out.len() as u64 > cap {
            bail!("{what} is larger than {cap} bytes");
        }
        Ok((code, out))
    }

    /// #842: waits, as `recreate` does, until the gateway that runs now answers; nothing when
    /// there is none.
    pub fn wait_gateway_ready(&self) {
        if let Ok(cid) = self.find_container(GATEWAY) {
            self.wait_ready(&cid);
        }
    }

    /// #760: `docker run` with `run_args` (everything after `run`), given at most `limit` like
    /// [`Docker::exec_capture_within`]. `input` goes down its stdin, which is then closed. The
    /// container must be named `name`: past the limit it is stopped (SIGTERM lets the probe's
    /// shell undo what it did, the route probe's route) and removed, since killing the client
    /// leaves it running; each of those is given a limit of its own.
    pub fn run_capture_within(
        &self,
        run_args: &[String],
        name: &str,
        input: &[u8],
        limit: std::time::Duration,
        what: &str,
    ) -> anyhow::Result<Captured> {
        let mut args: Vec<String> = vec!["run".into()];
        args.extend(run_args.iter().cloned());
        self.capture_within(&args, Some(input), limit, what, || {
            let secs = std::time::Duration::from_secs;
            self.quietly_within(&["stop", "-t", "2", name], secs(15));
            self.quietly_within(&["rm", "-f", "--", name], secs(10));
        })
    }

    /// docker with `args`, its output thrown away, killed if it is still running after `limit`.
    fn quietly_within(&self, args: &[&str], limit: std::time::Duration) {
        let Ok(Ok(mut child)) = self.command(args).map(|mut c| {
            c.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
        }) else {
            return;
        };
        let started = std::time::Instant::now();
        while matches!(child.try_wait(), Ok(None)) {
            if started.elapsed() >= limit {
                let _ = child.kill();
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let _ = child.wait();
    }

    /// #739: docker with `args`, both outputs captured, given at most `limit`: `input` on its
    /// stdin when there is one (then closed), else stdin closed; `on_limit` runs once the client
    /// has been killed.
    fn capture_within(
        &self,
        args: &[String],
        input: Option<&[u8]>,
        limit: std::time::Duration,
        what: &str,
        on_limit: impl FnOnce(),
    ) -> anyhow::Result<Captured> {
        let (code, out, err) = self.capture_bytes(args, input, None, limit, what, on_limit)?;
        Ok(Captured {
            code,
            stdout: String::from_utf8_lossy(&out).into_owned(),
            stderr: String::from_utf8_lossy(&err).into_owned(),
        })
    }

    /// [`Docker::capture_within`]'s bytes; with `stdout_cap`, a client that writes more than that
    /// is killed and what it wrote up to one byte past the cap is returned.
    fn capture_bytes(
        &self,
        args: &[String],
        input: Option<&[u8]>,
        stdout_cap: Option<u64>,
        limit: std::time::Duration,
        what: &str,
        on_limit: impl FnOnce(),
    ) -> anyhow::Result<(i32, Vec<u8>, Vec<u8>)> {
        use std::io::Read;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::time::Instant;
        let mut child = self
            .command(args)?
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("run {} {}", self.bin(), args[0]))?;
        if let (Some(bytes), Some(mut stdin)) = (input, child.stdin.take()) {
            // a few kilobytes, within a pipe's buffer; a client that went away early says so
            // in its exit status, not in an EPIPE here
            let _ = stdin.write_all(bytes);
        }
        // read on threads of their own, so a full pipe never stops the command; detached, so a
        // process that keeps the pipe open past a kill cannot hold this one
        let over = Arc::new(AtomicBool::new(false));
        let drain = |r: Option<Box<dyn Read + Send>>, cap: Option<u64>| {
            let (tx, rx) = std::sync::mpsc::channel();
            if let Some(r) = r {
                let over = over.clone();
                std::thread::spawn(move || {
                    let mut buf = Vec::new();
                    match cap {
                        Some(cap) => {
                            let _ = r.take(cap + 1).read_to_end(&mut buf);
                            if buf.len() as u64 > cap {
                                over.store(true, Ordering::SeqCst);
                            }
                        }
                        None => {
                            let mut r = r;
                            let _ = r.read_to_end(&mut buf);
                        }
                    }
                    let _ = tx.send(buf);
                });
            }
            rx
        };
        let out = drain(
            child
                .stdout
                .take()
                .map(|r| Box::new(r) as Box<dyn Read + Send>),
            stdout_cap,
        );
        let err = drain(
            child
                .stderr
                .take()
                .map(|r| Box::new(r) as Box<dyn Read + Send>),
            None,
        );
        let started = Instant::now();
        let code = loop {
            if let Some(st) = child.try_wait()? {
                break st.code().unwrap_or(1);
            }
            if over.load(Ordering::SeqCst) {
                let _ = child.kill();
                let _ = child.wait();
                break 1;
            }
            if started.elapsed() >= limit {
                let _ = child.kill();
                let _ = child.wait();
                on_limit();
                bail!(
                    "{what} did not finish within {}",
                    humantime::format_duration(limit)
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        // what it wrote, once its pipes close; a child of it that holds them is not waited for
        let grace = std::time::Duration::from_secs(5);
        let bytes =
            |rx: std::sync::mpsc::Receiver<Vec<u8>>| rx.recv_timeout(grace).unwrap_or_default();
        Ok((code, bytes(out), bytes(err)))
    }

    /// #760: one file out of a container, as data: `docker cp <cid>:<path> -` reads the
    /// container's filesystem from the Docker side and runs nothing in it. Ok(None) when there
    /// is no regular file there: none at all, a directory, or a symbolic link (the archive holds
    /// the link, not what it points at). What is there is the container's to choose, so at most
    /// [`COPY_OUT_MAX`] of it is read, within `limit`.
    pub fn copy_out(
        &self,
        cid: &str,
        path: &str,
        limit: std::time::Duration,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        let args = ["cp".to_string(), format!("{cid}:{path}"), "-".to_string()];
        let what = format!("docker cp of {path}");
        let (code, tar, err) =
            self.capture_bytes(&args, None, Some(COPY_OUT_MAX), limit, &what, || {})?;
        if tar.len() as u64 > COPY_OUT_MAX {
            bail!("{path} in the container is larger than {COPY_OUT_MAX} bytes");
        }
        if code != 0 {
            let err = String::from_utf8_lossy(&err);
            let err_l = err.to_lowercase();
            // what Docker says now, and what older versions said
            if err_l.contains("could not find the file") || err_l.contains("no such container:path")
            {
                return Ok(None);
            }
            bail!("{} cp {cid}:{path} failed: {}", self.bin(), err.trim());
        }
        Ok(file_in_tar(&tar))
    }

    /// The gateway address of a Docker network (the bridge's `.1`), or None.
    pub fn network_gateway(&self, network: &str) -> Option<String> {
        let out = self
            .out(&[
                "network",
                "inspect",
                "-f",
                "{{(index .IPAM.Config 0).Gateway}}",
                network,
            ])
            .ok()?;
        let s = out.trim().to_string();
        (!s.is_empty() && s != "<no value>").then_some(s)
    }

    pub fn inspect(&self, cid: &str, format: &str) -> anyhow::Result<String> {
        Ok(self
            .out(&["inspect", "-f", format, cid])?
            .trim()
            .to_string())
    }

    pub fn label(&self, cid: &str, key: &str) -> anyhow::Result<String> {
        self.inspect(cid, &format!("{{{{index .Config.Labels \"{key}\"}}}}"))
    }

    /// The host port `service` publishes for `cport`, asked of the running container rather
    /// than the compose file: a project moves the published port when 8090 is taken, and a
    /// number written down drifts the moment that happens.
    pub fn port(&self, service: &str, cport: u16) -> anyhow::Result<u16> {
        let cid = self.find_container(service)?;
        let out = self.port_bindings(&cid, cport).unwrap_or_default();
        parse_port(&out).ok_or_else(|| {
            anyhow::anyhow!(tf(
                "sgw.no_port",
                &[("service", service), ("port", &cport.to_string())]
            ))
        })
    }

    /// `docker port <cid> <cport>` as it printed it, one `address:port` a line. Ok("") when the
    /// port is not published: docker exits 1 then, saying "No public port"; any other failure
    /// is an error, not "unpublished".
    pub fn port_bindings(&self, cid: &str, cport: u16) -> anyhow::Result<String> {
        match self.out(&["port", cid, &cport.to_string()]) {
            Err(e) if format!("{e:#}").to_lowercase().contains("no public port") => {
                Ok(String::new())
            }
            r => r,
        }
    }

    pub fn ps(&self) -> anyhow::Result<i32> {
        self.run(&[
            "ps".into(),
            "--format".into(),
            "table {{.Names}}\t{{.Status}}\t{{.Image}}".into(),
            "--filter".into(),
            self.working_dir_filter(),
        ])
    }

    /// Any container of this stack, stopped ones included, by the working-directory label alone
    /// (never another project's). None when the stack has nothing at all.
    fn stack_container(&self) -> anyhow::Result<Option<String>> {
        let ids = self.out(&["ps", "-a", "-q", "--filter", &self.working_dir_filter()])?;
        Ok(ids
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .map(str::to_string))
    }

    /// `docker compose down --remove-orphans` for the whole stack, dev container included.
    ///
    /// The project name and files come from a container's labels when the stack has one, even
    /// stopped: that is the case this exists for, a start that fails with "network … already
    /// exists" because the previous containers still hold it, when `find_container` (running
    /// ones only) sees nothing. With no container at all, the name is what Dev Containers would
    /// have used (`fallback_project`) and the files are those in the compose directory.
    pub fn down(&self, fallback_project: &str) -> anyhow::Result<i32> {
        let wd = self.compose_dir.display().to_string();
        let (proj, wd, cfgs, envfile) = match self.stack_container()? {
            Some(cid) => (
                self.label(&cid, "com.docker.compose.project")?,
                self.label(&cid, "com.docker.compose.project.working_dir")?,
                self.label(&cid, "com.docker.compose.project.config_files")?,
                self.label(&cid, "com.docker.compose.project.environment_file")?,
            ),
            None => (
                fallback_project.to_string(),
                wd,
                String::new(),
                String::new(),
            ),
        };
        let fargs = compose_args(Path::new(&wd), &cfgs, &envfile, |p| p.is_file());
        println!("project={proj}");
        println!("compose: {}", fargs.join(" "));
        let mut args: Vec<String> = vec![
            "compose".into(),
            "-p".into(),
            proj,
            "--project-directory".into(),
            wd,
        ];
        args.extend(fargs);
        args.extend(["down".into(), "--remove-orphans".into()]);
        self.run(&args)
    }

    /// The compose project of the gateway's container, for `docker compose -p`.
    pub fn compose_project(&self) -> anyhow::Result<String> {
        let cid = self.find_container(GATEWAY)?;
        self.label(&cid, "com.docker.compose.project")
    }

    /// The running stack as compose knows it, from the gateway container's labels: what every
    /// `docker compose` call of `recreate` and `restart` is run against.
    fn stack(&self) -> anyhow::Result<Stack> {
        let cid = self.find_container(GATEWAY)?;
        self.stack_of(cid)
    }

    /// [`Docker::stack`] of the gateway container `cid`.
    fn stack_of(&self, cid: String) -> anyhow::Result<Stack> {
        let running = self.inspect(&cid, "{{.Config.Image}}")?;
        let proj = self.label(&cid, "com.docker.compose.project")?;
        let wd = self.label(&cid, "com.docker.compose.project.working_dir")?;
        let cfgs = self.label(&cid, "com.docker.compose.project.config_files")?;
        let envfile = self.label(&cid, "com.docker.compose.project.environment_file")?;
        let fargs = compose_args(Path::new(&wd), &cfgs, &envfile, |p| p.is_file());
        let mut compose: Vec<String> = vec![
            "compose".into(),
            "-p".into(),
            proj.clone(),
            "--project-directory".into(),
            wd,
        ];
        compose.extend(fargs.iter().cloned());
        Ok(Stack {
            gateway: cid,
            running,
            proj,
            fargs,
            compose,
        })
    }

    /// #741: the running stack's compose files, project name and directory, from the gateway's
    /// labels: the files `recreate` and `restart` act on. `gateway`: its container, when the
    /// caller has found it already.
    pub fn stack_files(&self, gateway: Option<&str>) -> anyhow::Result<StackFiles> {
        let st = match gateway {
            Some(cid) => self.stack_of(cid.to_string())?,
            None => self.stack()?,
        };
        let mut files = Vec::new();
        let mut env_file = None;
        let mut it = st.fargs.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "-f" => files.extend(it.next().cloned()),
                "--env-file" => env_file = it.next().cloned(),
                _ => {}
            }
        }
        let dir = st
            .compose
            .get(4)
            .map(PathBuf::from)
            .unwrap_or_else(|| self.compose_dir.clone());
        Ok(StackFiles {
            proj: st.proj,
            dir,
            files,
            env_file,
            gateway: st.gateway,
        })
    }

    /// `docker compose <the stack's files> <args…>`, captured.
    fn compose_out(&self, st: &Stack, args: &[&str]) -> anyhow::Result<String> {
        let mut all: Vec<&str> = st.compose.iter().map(String::as_str).collect();
        all.extend(args);
        self.out(&all)
    }

    /// The container's name (`proj-sekimore-gw-1`), its id when docker does not say.
    pub fn container_name(&self, cid: &str) -> String {
        match self.inspect(cid, "{{.Name}}") {
            Ok(n) if !n.trim_start_matches('/').is_empty() => n.trim_start_matches('/').to_string(),
            _ => cid.to_string(),
        }
    }

    /// #731: the sidecar services of this stack, by name. Those the compose declares on the
    /// gateway's image or with the sockets' volume (`compose_sidecars`), the forge relays by name
    /// (#329), and `sekimore-<name>` for each name under `relay.sidecars` in the gateway's
    /// config.yml (#480). The rules overlap; together they still find the sidecars when one source
    /// cannot be read (an older compose without `--format json`, a config.yml that does not
    /// parse). Never dev or the gateway. A configured sidecar the compose has no service for is
    /// named in one line.
    ///
    /// The flag is true (said on stderr) when compose could not read the files at all: what was
    /// found then comes from the gateway's config.yml alone, and may not be the lot.
    fn sidecars(&self, st: &Stack) -> (Vec<DeclaredSidecar>, bool) {
        let mut unread = false;
        let services = match self.compose_out(st, &["config", "--services"]) {
            Ok(s) => s,
            Err(e) => {
                let e = format!("{e:#}");
                eprintln!("{}", tf("sgw.sidecars.compose_unread", &[("error", &e)]));
                unread = true;
                String::new()
            }
        };
        let json = match self.compose_out(st, &["config", "--format", "json"]) {
            Ok(j) => j,
            Err(e) => {
                // an older compose without JSON: the sidecars by name only
                if !unread {
                    let e = format!("{e:#}");
                    eprintln!("{}", tf("sgw.sidecars.json_unread", &[("error", &e)]));
                }
                String::new()
            }
        };
        let mut found = compose_sidecars(&json, &st.running);
        let mut declared: Vec<String> = services.lines().map(|l| l.trim().to_string()).collect();
        if let Ok(doc) = serde_json::from_str::<serde_json::Value>(&json) {
            if let Some(s) = doc.get("services").and_then(|s| s.as_object()) {
                declared.extend(s.keys().cloned());
            }
        }
        let mut by_name = sidecars_in(&services);
        let read = [
            "sh".to_string(),
            "-c".to_string(),
            READ_GATEWAY_CONFIG.to_string(),
        ];
        let configured = match self.exec_capture(&st.gateway, None, &read) {
            Ok(c) if c.code == 0 => configured_sidecars(&c.stdout),
            Ok(c) => Err(c.stderr.trim().to_string()),
            Err(e) => Err(format!("{e:#}")),
        };
        match configured {
            Ok(configured) => {
                let (start, missing) = command_sidecars(&configured, &declared.join("\n"));
                for name in &missing {
                    println!(
                        "{}",
                        tf(
                            "sgw.recreate.sidecar_no_service",
                            &[("name", name), ("service", &sidecar_service(name))]
                        )
                    );
                }
                by_name.extend(start);
            }
            Err(e) => eprintln!("{}", tf("sgw.recreate.sidecars_unread", &[("error", &e)])),
        }
        for service in by_name {
            if !found.iter().any(|d| d.service == service) {
                found.push(DeclaredSidecar {
                    service,
                    image: None,
                    build: false,
                });
            }
        }
        found.sort_by(|a, b| a.service.cmp(&b.service));
        (found, unread)
    }

    /// #731: `sgw recreate`. The gateway (unless `sides` leaves it out): pull the image compose
    /// declares for it and recreate the container on it (`docker restart` keeps the old image).
    /// Then the sidecars (unless left out): pull what they declare, recreate them, and name each
    /// one's container. Then, when the gateway was recreated, wait until the Web UI answers.
    /// Errors only when the gateway could not be recreated; the sidecars that are not running
    /// afterwards are named on stderr and reported.
    pub fn recreate(&self, sides: Sides) -> anyhow::Result<SidecarReport> {
        let mut st = self.stack()?;
        // What is pulled is the image compose declares: right after a tag bump it is newer than
        // the running container's. Where compose config is unavailable, the running image
        let declared = self
            .compose_out(&st, &["config", "--images", GATEWAY])
            .ok()
            .and_then(|o| o.lines().next().map(|l| l.trim().to_string()))
            .filter(|s| !s.is_empty());
        let image = declared.unwrap_or_else(|| st.running.clone());
        let mut pulled: Vec<String> = Vec::new();
        if sides.gateway {
            if image != st.running {
                println!("gateway: {} → {image} (project={})", st.running, st.proj);
            } else {
                println!("gateway: {image} (project={})", st.proj);
            }
            println!("compose: {}", st.fargs.join(" "));
            println!("before:  {}", self.inspect(&st.gateway, "{{.Image}}")?);
            let rc = self.run(&["pull".into(), image.clone()])?;
            if rc != 0 {
                bail!(tf("sgw.docker.pull_failed", &[("image", image.as_str())]));
            }
            pulled.push(image.clone());
            // #632: `--remove-orphans` takes away the containers of this compose project whose
            // service the compose files no longer define — a sidecar of a newer line after going
            // back to an older one's files, left running and restarted with Docker otherwise. Only
            // this project's (`-p`), and only services no file names: dev and every other defined
            // service stay
            let mut up = st.compose.clone();
            up.extend([
                "up".into(),
                "-d".into(),
                "--force-recreate".into(),
                "--remove-orphans".into(),
                GATEWAY.into(),
            ]);
            if self.run(&up)? != 0 {
                bail!("docker compose up failed");
            }
            st.gateway = self.find_container(GATEWAY)?;
            println!("after:   {}", self.inspect(&st.gateway, "{{.Image}}")?);
            println!(
                "recreated: {GATEWAY} ({})",
                self.container_name(&st.gateway)
            );
        } else if sides.sidecars && image != st.running {
            // the sidecars on the gateway's image would move to a version the gateway is not on
            eprintln!(
                "{}",
                tf(
                    "sgw.recreate.sidecars_ahead",
                    &[("running", &st.running), ("declared", &image)]
                )
            );
        }
        let mut report = SidecarReport::default();
        let mut acted = Vec::new();
        if sides.sidecars {
            // read after the gateway's recreate: the config.yml it now serves names them
            let (sidecars, unread) = self.sidecars(&st);
            report.compose_unread = unread;
            if sidecars.is_empty() && !sides.gateway && !unread {
                println!("{}", crate::i18n::t("sgw.sidecars.none"));
            }
            if !sidecars.is_empty() {
                acted = self.recreate_sidecars(&st, &sidecars, &image, &mut pulled, &mut report);
            }
        }
        if sides.gateway {
            self.wait_ready(&st.gateway);
        }
        self.check_sidecars(&acted, "recreated", true, &mut report);
        println!("{}", crate::i18n::t("sgw.recreated"));
        Ok(report)
    }

    /// #731: pull each sidecar's image (the gateway's for one whose image the compose did not
    /// tell), once, and not one compose builds; then `up -d --force-recreate --no-deps` them
    /// together. A sidecar holds no state (the protocol says so), and one left running would keep
    /// serving its old code beside a gateway that has just re-read its config. `--no-deps`: the
    /// gateway, dev and every other service stay as they are. A failed pull is said and the
    /// recreate goes on. A failed `up`, or a container that is the one from before, puts the
    /// service in `report`; the containers that are new are returned, to be checked.
    fn recreate_sidecars(
        &self,
        st: &Stack,
        sidecars: &[DeclaredSidecar],
        gateway_image: &str,
        pulled: &mut Vec<String>,
        report: &mut SidecarReport,
    ) -> Vec<(String, String)> {
        let names: Vec<String> = sidecars.iter().map(|d| d.service.clone()).collect();
        println!("sidecars: {}", names.join(" "));
        for d in sidecars.iter().filter(|d| !d.build) {
            let image = d.image.as_deref().unwrap_or(gateway_image);
            // an image that reads as an option never becomes an argument to docker
            if image.starts_with('-') || pulled.iter().any(|p| p == image) {
                continue;
            }
            pulled.push(image.to_string());
            if !matches!(self.run(&["pull".into(), image.to_string()]), Ok(0)) {
                eprintln!(
                    "{}",
                    tf(
                        "sgw.recreate.sidecar_pull_failed",
                        &[("image", image), ("service", &d.service)]
                    )
                );
            }
        }
        let before: Vec<(String, Vec<String>)> = names
            .iter()
            .map(|n| (n.clone(), self.running_containers(n)))
            .collect();
        let mut up = st.compose.clone();
        up.extend([
            "up".into(),
            "-d".into(),
            "--force-recreate".into(),
            "--no-deps".into(),
        ]);
        up.extend(names.iter().cloned());
        if !matches!(self.run(&up), Ok(0)) {
            // what compose did of each is not known: none is taken for recreated
            eprintln!(
                "{}",
                tf(
                    "sgw.recreate.sidecars_failed",
                    &[("services", &names.join(" "))]
                )
            );
            report.failed.extend(names);
            return Vec::new();
        }
        let mut acted = Vec::new();
        for (service, old) in before {
            let now = self.running_containers(&service);
            if now.is_empty() {
                self.not_running(&service, report);
            }
            for cid in now {
                if old.contains(&cid) {
                    eprintln!(
                        "{}",
                        tf(
                            "sgw.sidecar.not_recreated",
                            &[
                                ("service", &service),
                                ("container", &self.container_name(&cid))
                            ]
                        )
                    );
                    report.failed.push(service.clone());
                } else {
                    acted.push((service.clone(), cid));
                }
            }
        }
        acted
    }

    /// #731: `sgw restart` for the sidecars: `docker restart` each one's running containers, in
    /// turn, then check and name them. One that is not running, or does not come back, is named
    /// on stderr and put in the report; the others are restarted all the same.
    pub fn restart_sidecars(&self, gateway_too: bool) -> anyhow::Result<SidecarReport> {
        let st = self.stack()?;
        let (sidecars, unread) = self.sidecars(&st);
        let mut report = SidecarReport {
            compose_unread: unread,
            ..Default::default()
        };
        if sidecars.is_empty() && !gateway_too && !unread {
            println!("{}", crate::i18n::t("sgw.sidecars.none"));
        }
        let mut acted = Vec::new();
        for d in &sidecars {
            let running = self.running_containers(&d.service);
            if running.is_empty() {
                self.not_running(&d.service, &mut report);
            }
            for cid in running {
                if matches!(self.run(&["restart".into(), cid.clone()]), Ok(0)) {
                    acted.push((d.service.clone(), cid));
                } else {
                    eprintln!(
                        "{}",
                        tf(
                            "sgw.sidecar.restart_failed",
                            &[
                                ("service", &d.service),
                                ("container", &self.container_name(&cid))
                            ]
                        )
                    );
                    report.failed.push(d.service.clone());
                }
            }
        }
        self.check_sidecars(&acted, "restarted", false, &mut report);
        Ok(report)
    }

    /// The service has no running container: said with the stopped ones `find_container` lists.
    fn not_running(&self, service: &str, report: &mut SidecarReport) {
        let why = match self.find_container(service) {
            Err(e) => format!("{e:#}"),
            Ok(_) => String::new(),
        };
        eprintln!(
            "{}",
            tf(
                "sgw.sidecar.not_running",
                &[("service", service), ("error", &why)]
            )
        );
        report.failed.push(service.to_string());
    }

    /// #731: a few seconds after acting on them, each container is named (`<verb>: <service>
    /// (<container>)`) when it is still running; one that is not, or (`fresh`, a container just
    /// created) that Docker has already restarted, crash-looping, is said on stderr and put in
    /// the report. The wait is what lets a sidecar that exits at start be seen exiting.
    fn check_sidecars(
        &self,
        acted: &[(String, String)],
        verb: &str,
        fresh: bool,
        report: &mut SidecarReport,
    ) {
        if acted.is_empty() {
            return;
        }
        std::thread::sleep(settle_time());
        for (service, cid) in acted {
            let name = self.container_name(cid);
            let status = self.inspect(cid, "{{.State.Status}}").unwrap_or_default();
            let restarts: u32 = self
                .inspect(cid, "{{.RestartCount}}")
                .ok()
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
            if status != "running" || (fresh && restarts > 0) {
                eprintln!(
                    "{}",
                    tf(
                        "sgw.sidecar.down_after",
                        &[
                            ("service", service),
                            ("container", &name),
                            ("status", &status),
                            ("restarts", &restarts.to_string())
                        ]
                    )
                );
                report.failed.push(service.clone());
            } else {
                println!("{verb}: {service} ({name})");
            }
        }
    }

    /// The running containers of `service` in this project's stack (several when it has
    /// replicas), by the working-directory label as `find_container` finds them. None when docker
    /// does not answer.
    fn running_containers(&self, service: &str) -> Vec<String> {
        let svc = format!("label=com.docker.compose.service={service}");
        let rows = self
            .out(&[
                "ps",
                "-a",
                "--filter",
                &svc,
                "--format",
                "{{.ID}}\t{{.State}}\t{{.Label \"com.docker.compose.project.working_dir\"}}\t{{.Names}}\t{{.Status}}",
            ])
            .unwrap_or_default();
        running_in(&rows, |wd| same_dir(Path::new(wd), &self.compose_dir))
    }

    /// Waits, up to 30 seconds, until the gateway's Web UI answers.
    fn wait_ready(&self, gateway: &str) {
        print!("{}", crate::i18n::t("sgw.waiting"));
        std::io::stdout().flush().ok();
        let mut python = false;
        for _ in 0..30 {
            let ready = if python {
                self.python_probe(gateway)
            } else {
                match readiness(self.exec_status(gateway, &["sekimore-relay", "ready"])) {
                    Readiness::Ready => true,
                    Readiness::NotYet => false,
                    Readiness::NoProbe => {
                        // a gateway from before 0.3.0-alpha.5: its relay has no `ready`
                        python = true;
                        self.python_probe(gateway)
                    }
                }
            };
            if ready {
                println!(" ok");
                return;
            }
            print!(".");
            std::io::stdout().flush().ok();
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    }

    /// `docker exec <cid> <argv…>` with nothing attached; the exit code, None when docker did
    /// not run.
    fn exec_status(&self, cid: &str, argv: &[&str]) -> Option<i32> {
        self.command(&["exec"])
            .ok()?
            .arg(cid)
            .args(argv)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()
            .and_then(|s| s.code())
    }

    /// The probe of a gateway older than 0.3.0-alpha.5, which has no curl and whose relay has no
    /// `ready`: the same request through its Python.
    fn python_probe(&self, cid: &str) -> bool {
        self.exec_status(
            cid,
            &[
                "python",
                "-c",
                "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/config', timeout=3)",
            ],
        ) == Some(0)
    }
}

/// What `find_container` made of `docker ps -a` for one service.
#[derive(Debug, PartialEq)]
enum Picked {
    One(String),
    /// This stack's containers of the service, none running, one per line after a newline
    None(String),
    /// The running ones, one per line after a newline
    Several(String),
}

/// From `docker ps -a` rows (`ID\tState\tworking_dir\tName\tStatus`), the running container
/// whose working directory is this stack's (`ours`). Another project's is never picked, however
/// alone it runs.
fn pick_container(rows: &str, ours: impl Fn(&str) -> bool) -> Picked {
    let mine: Vec<Vec<&str>> = rows
        .lines()
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .filter(|f| f.len() >= 5 && !f[0].trim().is_empty() && ours(f[2]))
        .collect();
    let running: Vec<&Vec<&str>> = mine.iter().filter(|f| f[1] == "running").collect();
    let line = |f: &Vec<&str>| format!("\n  {}  {}", f[3], f[4]);
    match running.len() {
        1 => Picked::One(running[0][0].trim().to_string()),
        0 => Picked::None(mine.iter().map(line).collect()),
        _ => Picked::Several(running.into_iter().map(line).collect()),
    }
}

/// The same directory, spelled alike or not (`/private/var` and `/var` on macOS, a symlink).
fn same_dir(a: &Path, b: &Path) -> bool {
    a == b || matches!((a.canonicalize(), b.canonicalize()), (Ok(x), Ok(y)) if x == y)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tar of what is at `name` under `dir`, as `tar` writes it (`format`: ustar, pax, gnu).
    fn tar_of(dir: &Path, name: &str, format: &str) -> Vec<u8> {
        // bsdtar (macOS) calls GNU's format `gnutar`
        let gnu = Command::new("tar")
            .arg("--version")
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("GNU tar"));
        let format = if format == "gnu" && !gnu {
            "gnutar"
        } else {
            format
        };
        let o = Command::new("tar")
            .args(["--format", format, "-cf", "-", "-C"])
            .arg(dir)
            .arg(name)
            .output()
            .unwrap();
        assert!(o.status.success(), "{o:?}");
        o.stdout
    }

    /// #760: `docker cp … -` gives one file as data: its bytes whatever header comes first; a
    /// link, a directory or a stream cut short is no file.
    #[test]
    fn one_regular_file_comes_out_of_a_tar_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let body = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n";
        std::fs::write(dir.path().join("id_ed25519"), body).unwrap();
        let long = "a".repeat(120);
        std::fs::write(dir.path().join(&long), "long\n").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", dir.path().join("link")).unwrap();
        std::fs::create_dir(dir.path().join("d")).unwrap();
        for format in ["ustar", "gnu", "pax"] {
            let t = tar_of(dir.path(), "id_ed25519", format);
            assert_eq!(
                file_in_tar(&t).as_deref(),
                Some(body.as_bytes()),
                "{format}"
            );
            assert_eq!(file_in_tar(&t[..520]), None, "{format}: cut short");
            assert_eq!(
                file_in_tar(&tar_of(dir.path(), "link", format)),
                None,
                "{format}"
            );
            assert_eq!(
                file_in_tar(&tar_of(dir.path(), "d", format)),
                None,
                "{format}"
            );
        }
        // a name too long for ustar: an extended header first
        for format in ["gnu", "pax"] {
            let t = tar_of(dir.path(), &long, format);
            assert_eq!(file_in_tar(&t).as_deref(), Some(&b"long\n"[..]), "{format}");
        }
        assert_eq!(file_in_tar(b""), None);
        assert_eq!(file_in_tar(&[0u8; 100]), None);
    }

    #[test]
    fn the_readiness_probe_falls_back_only_when_the_relay_has_none() {
        assert_eq!(readiness(Some(0)), Readiness::Ready);
        assert_eq!(readiness(Some(1)), Readiness::NotYet);
        assert_eq!(readiness(None), Readiness::NotYet);
        // docker's own failures (a container still starting) are not an old gateway
        assert_eq!(readiness(Some(125)), Readiness::NotYet);
        for old in [2, 126, 127] {
            assert_eq!(readiness(Some(old)), Readiness::NoProbe);
        }
    }

    /// #329: the sidecar moves with the gateway when the project has one, and an older compose
    /// without it is not asked for a service it does not declare.
    #[test]
    fn a_recreate_takes_the_sidecars_the_compose_declares_and_no_others() {
        assert_eq!(
            sidecars_in("dev\nsekimore-gw\nsekimore-github\n"),
            vec!["sekimore-github".to_string()]
        );
        assert!(sidecars_in("dev\nsekimore-gw\n").is_empty());
        assert!(sidecars_in("").is_empty());
        assert!(
            sidecars_in("sekimore-github-old\n").is_empty(),
            "a name that only starts like one is not one"
        );
    }

    /// #480: a command sidecar's service is `sekimore-<name>`, recreated when the compose has it
    /// and named when it does not; dev, the gateway and the forge relays are not its business.
    #[test]
    fn a_recreate_brings_up_the_configured_sidecars_services_and_nothing_else() {
        let names = configured_sidecars(
            "relay:\n  sidecars:\n    github: {}\n    notes:\n      socket: /run/s/notes.sock\n    s3: {socket: /x}\n    gw: {}\n",
        )
        .unwrap();
        assert_eq!(names, ["github", "gw", "notes", "s3"]);
        let services = "dev\nsekimore-gw\nsekimore-github\nsekimore-notes\nsekimore-other\nnotes\n";
        let (start, missing) = command_sidecars(&names, services);
        assert_eq!(
            start,
            ["sekimore-notes"],
            "not dev, the gateway, github or other"
        );
        assert_eq!(missing, ["s3"]);
        // no sidecars, or no relay at all: nothing to do, as before
        for text in [
            "",
            "relay:\n  project: {name: p}\n",
            "relay:\n  sidecars:\n",
            "allow_domains: [a]\n",
        ] {
            assert_eq!(
                configured_sidecars(text).unwrap(),
                Vec::<String>::new(),
                "{text}"
            );
        }
        assert_eq!(command_sidecars(&[], services), (vec![], vec![]));
        // a name that is not a word never becomes an argument to compose
        let (start, missing) = command_sidecars(
            &["--build".to_string(), "a b".to_string()],
            "sekimore---build\n",
        );
        assert!(start.is_empty() && missing.is_empty());
        assert!(configured_sidecars("relay: [").is_err());
    }

    /// #731: a sidecar is a service on the gateway's image or with the sockets' volume; never the
    /// gateway, dev (which shares another volume with it), or a bind mount at the same path.
    #[test]
    fn the_sidecars_are_the_services_on_the_gateways_image_or_with_its_sockets_volume() {
        let json = r#"{"services":{
          "sekimore-gw":{"image":"ghcr.io/amakata/sekimore-gw:0.3.2","volumes":[
            {"type":"volume","source":"signing","target":"/run/sekimore"},
            {"type":"volume","source":"socks","target":"/run/sekimore-sidecars/"}]},
          "dev":{"image":"ghcr.io/amakata/sekimore-gw:0.3.2","build":{"context":"."},"volumes":[
            {"type":"volume","source":"signing","target":"/run/sekimore"},
            {"type":"volume","source":"socks","target":"/x"}]},
          "github":{"image":"ghcr.io/amakata/sekimore-gw@sha256:aa","restart":"always"},
          "job":{"image":"ghcr.io/amakata/sekimore-gw:0.3.2"},
          "job2":{"image":"ghcr.io/amakata/sekimore-gw:0.3.2","restart":"no"},
          "mine":{"build":{"context":"s"},"volumes":[{"type":"volume","source":"socks","target":"/s"}]},
          "signer":{"image":"other","volumes":[{"type":"volume","source":"signing","target":"/run/sekimore"}]},
          "db":{"image":"postgres:16","volumes":[{"type":"bind","source":"socks","target":"/run/sekimore-sidecars"}]},
          "near":{"image":"ghcr.io/amakata/sekimore-gw-other:0.3.2"},
          "--build":{"image":"ghcr.io/amakata/sekimore-gw:0.3.2","restart":"always"}
        }}"#;
        let found = compose_sidecars(json, "unused:1");
        let names: Vec<&str> = found.iter().map(|d| d.service.as_str()).collect();
        assert_eq!(names, ["github", "mine"]);
        assert!(found[1].build && found[1].image.is_none());
        // no image on the gateway's service: the running one's
        let json = r#"{"services":{"sekimore-gw":{},"s":{"image":"r/gw:2","restart":"always"}}}"#;
        assert_eq!(compose_sidecars(json, "r/gw:1").len(), 1);
        for bad in ["", "not json", "{}", r#"{"services":[]}"#] {
            assert!(compose_sidecars(bad, "r/gw:1").is_empty(), "{bad}");
        }
        assert_eq!(image_repo("host:5000/a/b:1.2"), "host:5000/a/b");
        assert_eq!(image_repo("host:5000/a/b"), "host:5000/a/b");
        assert_eq!(image_repo("a/b@sha256:ff"), "a/b");
        assert_eq!(
            Sides::from_flags(false, false),
            Sides {
                gateway: true,
                sidecars: true
            }
        );
        assert_eq!(
            Sides::from_flags(false, true),
            Sides {
                gateway: false,
                sidecars: true
            }
        );
    }

    #[test]
    fn another_projects_gateway_is_never_taken_for_this_one() {
        // the case seen: this stack's gateway stopped, another project's the only one running
        let rows = "aaa\trunning\t/p/nopse/.devcontainer\tnopse-gw-1\tUp 18 minutes\n\
                    bbb\texited\t/p/sgw/.devcontainer\tsgw-gw-1\tExited (143) 1 hour ago\n";
        let ours = |wd: &str| wd == "/p/sgw/.devcontainer";
        assert_eq!(
            pick_container(rows, ours),
            Picked::None("\n  sgw-gw-1  Exited (143) 1 hour ago".into())
        );
        // nothing of this stack at all: nothing to list, and still not the other one
        assert_eq!(
            pick_container(rows, |wd| wd == "/p/other/.devcontainer"),
            Picked::None(String::new())
        );
    }

    #[test]
    fn this_stacks_running_container_is_picked_among_others() {
        let rows = "aaa\trunning\t/p/nopse/.devcontainer\tnopse-gw-1\tUp\n\
                    bbb\trunning\t/p/sgw/.devcontainer\tsgw-gw-1\tUp\n\
                    ccc\texited\t/p/sgw/.devcontainer\tsgw-gw-old\tExited\n";
        assert_eq!(
            pick_container(rows, |wd| wd == "/p/sgw/.devcontainer"),
            Picked::One("bbb".into())
        );
        let two = "bbb\trunning\t/p/sgw/.devcontainer\ta\tUp\nddd\trunning\t/p/sgw/.devcontainer\tb\tUp\n";
        assert!(matches!(
            pick_container(two, |wd| wd == "/p/sgw/.devcontainer"),
            Picked::Several(_)
        ));
    }

    #[test]
    fn a_directory_matches_however_it_is_spelled() {
        let d = std::env::temp_dir().canonicalize().unwrap();
        let sub = d.join(format!("sgw-same-dir-{}", std::process::id()));
        std::fs::create_dir_all(&sub).unwrap();
        let matched = same_dir(&d, &sub.join(".."));
        std::fs::remove_dir(&sub).unwrap();
        assert!(matched);
        assert!(!same_dir(&d, &d.join("does-not-exist")));
    }

    #[test]
    fn a_terminal_at_both_ends_gets_a_pty_and_a_pipe_does_not() {
        assert_eq!(tty_flag(Tty::Auto, true, true), Some("-it"));
        assert_eq!(
            tty_flag(Tty::Auto, true, false),
            Some("-i"),
            "piped on: no carriage returns"
        );
        assert_eq!(tty_flag(Tty::Auto, false, true), Some("-i"));
        assert_eq!(tty_flag(Tty::Never, true, true), Some("-i"));
    }

    #[test]
    fn a_command_that_reads_input_needs_stdin_to_be_a_terminal_and_nothing_else() {
        // #230: the passphrase and the yes/no are typed; stdout may well be a pipe
        assert_eq!(tty_flag(Tty::Interactive, true, false), Some("-it"));
        assert_eq!(tty_flag(Tty::Interactive, true, true), Some("-it"));
        assert_eq!(tty_flag(Tty::Interactive, false, true), None);
    }

    #[test]
    fn colour_is_told_to_the_relay_when_a_person_is_watching() {
        assert_eq!(
            color_env(true, None, None),
            vec![("SEKIMORE_COLOR".to_string(), "always".to_string())]
        );
        assert_eq!(color_env(false, None, None), vec![]);
        assert_eq!(
            color_env(true, None, Some("1")),
            vec![("NO_COLOR".to_string(), "1".to_string())],
            "NO_COLOR wins over the terminal"
        );
        assert_eq!(
            color_env(false, Some("never"), None),
            vec![("SEKIMORE_COLOR".to_string(), "never".to_string())],
            "an explicit SEKIMORE_COLOR is handed through as it is"
        );
    }

    #[test]
    fn compose_args_keep_every_overlay_and_skip_what_does_not_exist() {
        let wd = Path::new("/p/.devcontainer");
        let existing = [
            "/p/.devcontainer/docker-compose.yml",
            "/p/.devcontainer/docker-compose.relay.yml",
            "/Users/me/Library/Application Support/Code/docker-compose.devcontainer.yml",
            "/p/.devcontainer/.env",
        ];
        let exists = |p: &Path| existing.contains(&p.to_str().unwrap());
        let args = compose_args(
            wd,
            "docker-compose.yml,docker-compose.relay.yml,/Users/me/Library/Application Support/Code/docker-compose.devcontainer.yml,gone.yml",
            "/p/.devcontainer/.env",
            exists,
        );
        assert_eq!(
            args,
            vec![
                "-f",
                "/p/.devcontainer/docker-compose.yml",
                "-f",
                "/p/.devcontainer/docker-compose.relay.yml",
                "-f",
                "/Users/me/Library/Application Support/Code/docker-compose.devcontainer.yml",
                "--env-file",
                "/p/.devcontainer/.env",
            ]
        );
        // a container recreated in the past without the overlay has it in no label: still added
        let args = compose_args(wd, "docker-compose.yml", "", exists);
        assert_eq!(
            args,
            vec![
                "-f",
                "/p/.devcontainer/docker-compose.yml",
                "-f",
                "/p/.devcontainer/docker-compose.relay.yml",
            ]
        );
        // no label at all: the project's file
        let args = compose_args(wd, "", "", exists);
        assert_eq!(args[1], "/p/.devcontainer/docker-compose.yml");
        // an env file that does not exist is not named
        let args = compose_args(wd, "docker-compose.yml", "/nowhere/.env", exists);
        assert!(!args.contains(&"--env-file".to_string()));
    }

    /// #741: the project's compose.local.yml comes after sgw's two files and before what Dev
    /// Containers generates, whether the container's label names it or not.
    #[test]
    fn compose_args_put_the_project_s_compose_after_sgw_s() {
        let wd = Path::new("/p/.devcontainer");
        let generated =
            "/Users/me/Library/Application Support/Code/docker-compose.devcontainer.yml";
        let existing = [
            "/p/.devcontainer/docker-compose.yml",
            "/p/.devcontainer/docker-compose.relay.yml",
            "/p/.devcontainer/compose.local.yml",
            generated,
        ];
        let exists = |p: &Path| existing.contains(&p.to_str().unwrap());
        let files =
            |args: Vec<String>| -> Vec<String> { args.into_iter().filter(|a| a != "-f").collect() };
        let want = vec![
            "/p/.devcontainer/docker-compose.yml".to_string(),
            "/p/.devcontainer/docker-compose.relay.yml".to_string(),
            "/p/.devcontainer/compose.local.yml".to_string(),
            generated.to_string(),
        ];
        // named in the label, in its place
        let label =
            format!("docker-compose.yml,docker-compose.relay.yml,compose.local.yml,{generated}");
        assert_eq!(files(compose_args(wd, &label, "", exists)), want);
        // a container from before it: added after the relay overlay
        let label = format!("docker-compose.yml,docker-compose.relay.yml,{generated}");
        assert_eq!(files(compose_args(wd, &label, "", exists)), want);
        // and after the relay overlay when that was not in the label either
        let label = format!("docker-compose.yml,{generated}");
        let got = files(compose_args(wd, &label, "", exists));
        assert_eq!(
            got[2..],
            [
                "/p/.devcontainer/docker-compose.relay.yml".to_string(),
                "/p/.devcontainer/compose.local.yml".to_string()
            ]
        );
        // not there: not named
        let none = |p: &Path| existing[..2].contains(&p.to_str().unwrap());
        assert_eq!(
            files(compose_args(wd, "docker-compose.yml", "", none)).len(),
            2
        );
    }

    /// #743: the plugins file comes after sgw's two and before the project's compose.local.yml,
    /// whether the label names it (a container a Rebuild made) or not (one made before it).
    #[test]
    fn compose_args_put_the_plugins_between_sgw_s_and_the_project_s() {
        let wd = Path::new("/p/.devcontainer");
        let generated = "/Users/me/Code/docker-compose.devcontainer.yml";
        let existing = [
            "/p/.devcontainer/docker-compose.yml",
            "/p/.devcontainer/docker-compose.relay.yml",
            "/p/.devcontainer/docker-compose.plugins.yml",
            "/p/.devcontainer/compose.local.yml",
            generated,
        ];
        let exists = |p: &Path| existing.contains(&p.to_str().unwrap());
        let want: Vec<String> = existing.iter().map(|s| s.to_string()).collect();
        for label in [
            format!("docker-compose.yml,docker-compose.relay.yml,{generated}"),
            format!("docker-compose.yml,docker-compose.relay.yml,compose.local.yml,{generated}"),
            format!("docker-compose.yml,docker-compose.relay.yml,docker-compose.plugins.yml,compose.local.yml,{generated}"),
        ] {
            let got: Vec<String> = compose_args(wd, &label, "", exists)
                .chunks(2)
                .map(|c| c[1].clone())
                .collect();
            assert_eq!(got, want, "{label}");
        }
    }

    /// #743: a plugin's service is a sidecar by its label, whatever its image.
    #[test]
    fn a_plugin_is_a_sidecar_by_its_label() {
        let json = r#"{"services":{"sekimore-gw":{"image":"ghcr.io/amakata/sekimore-gw:0.3.2"},
          "sekimore-notes":{"image":"example.com/notes:1","labels":{"io.sekimore.instance":"notes"}},
          "other":{"image":"example.com/other:1","labels":{"io.sekimore.instance":"notes"}},
          "db":{"image":"postgres:16"}}}"#;
        let found: Vec<String> = compose_sidecars(json, "")
            .into_iter()
            .map(|d| d.service)
            .collect();
        assert_eq!(found, ["sekimore-notes"]);
    }

    #[test]
    fn the_host_port_comes_out_of_docker_ports_first_line() {
        assert_eq!(parse_port("0.0.0.0:8091\n[::]:8091\n"), Some(8091));
        assert_eq!(parse_port("[::]:8080"), Some(8080));
        assert_eq!(parse_port(""), None);
    }
}
