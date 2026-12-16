//! `sgw verify`: the acceptance check of a project — the former `relay:verify`, in Rust.
//!
//! Every item names the rows of the path ledger (`docs/paths.yml`) it probes, so a FAIL points
//! at who resolves, who verifies the peer, what is presented and where it is audited. Every item
//! says which targets it applies to: a Docker Sandbox is not on the gateway's bridge, so the
//! items about DNS, the firewall and the host-side rules have nothing to check there.
//! `tools/tests/paths_ledger.rs` holds the edges named here to the ledger's `verify` attributes.
//!
//! #760: dev's network is probed from outside dev ([`super::probe`]): each probe runs in a
//! container of the gateway's image that shares dev's network namespace and nothing else, to
//! targets the host worked out. The items that are about dev's own state (its resolv.conf, its
//! agent sockets, its git config, its AI tools) can only ask dev, with `docker exec`; their
//! titles say "dev's own answer", since root in dev decides what that is.
//!
//! The text is the English of the shell version, deliberately: it is read next to the relay's
//! own diagnostics and copied into bug reports.

use crate::cli::color::{paint, Tone};
use crate::paths;

use std::sync::OnceLock;

use super::docker::{Captured, Containers, Docker, DEV, GATEWAY};
use super::probe::{self, Probe};
use super::project::Project;
use super::target::Target;

pub struct Item {
    pub name: &'static str,
    pub title: &'static str,
    /// The ledger rows this item probes (`docs/paths.yml`). Empty for an item about the
    /// project's own files
    pub edges: &'static [&'static str],
    pub applies: fn(&Target) -> bool,
    pub run: fn(&mut Ctx) -> anyhow::Result<()>,
}

fn always(_: &Target) -> bool {
    true
}
fn on_bridge(t: &Target) -> bool {
    t.agent_on_bridge()
}

pub const ITEMS: &[Item] = &[
    Item {
        name: "gateway_check",
        title: "gateway: the configuration loads and the relay's state (sgw config, sgw check)",
        edges: &[],
        applies: always,
        run: gateway_check,
    },
    Item {
        name: "builtin_sidecars",
        title: "gateway: each built-in sidecar's service takes its credential (sgw check)",
        edges: &[],
        applies: always,
        run: builtin_sidecars,
    },
    Item {
        name: "plugins",
        title: "project: the built-in sidecars run as plugins, written plugin: (sgw plugin list)",
        edges: &[],
        applies: always,
        run: plugins,
    },
    Item {
        name: "versions",
        title: "sgw, gateway, sidecars and dev's base: on the versions the project pins",
        edges: &[],
        applies: always,
        run: versions,
    },
    Item {
        name: "dev_dns",
        title: "dev: /etc/resolv.conf names the gateway (dev's own answer)",
        edges: &["dev.dns"],
        applies: always,
        run: dev_dns,
    },
    Item {
        name: "host_agent_socket",
        title: "host: the operator's ssh-agent socket named in .env answers",
        edges: &[],
        applies: always,
        run: host_agent_socket,
    },
    Item {
        name: "vscode_server_env",
        title: "host: a VS Code server on this host must not carry SSH_AUTH_SOCK",
        edges: &[],
        applies: always,
        run: vscode_server_env,
    },
    Item {
        name: "volumes_own",
        title: "host: the project's named volumes are its own, shared with no other project (#776)",
        edges: &[],
        applies: always,
        run: volumes_own,
    },
    Item {
        name: "host_programs",
        title: "host: sgw and the programs it runs are where the dev container cannot replace them (#800)",
        edges: &[],
        applies: always,
        run: host_programs,
    },
    Item {
        name: "desktop_file_sharing",
        title: "host: Docker Desktop's File sharing leaves your home out (#814)",
        edges: &[],
        applies: always,
        run: desktop_file_sharing,
    },
    Item {
        name: "host_disks",
        title: "host: dev does not run privileged on Docker Engine, where it would reach this host's disks (#873)",
        edges: &[],
        applies: always,
        run: host_disks,
    },
    Item {
        name: "webui_loopback",
        title: "host: the gateway's Web UI is published on loopback only",
        edges: &["operator.webui"],
        applies: always,
        run: webui_loopback,
    },
    Item {
        name: "signing_key_only",
        title: "dev: only the gateway's filtered signing key may be reachable (dev's own answer)",
        edges: &[paths::DEV_SIGNING],
        applies: always,
        run: signing_key_only,
    },
    Item {
        name: "no_host_credentials",
        title: "dev: no credential helper from the host (dev's own answer)",
        edges: &[],
        applies: always,
        run: no_host_credentials,
    },
    Item {
        name: "git_signs",
        title: "dev: git signs with the key it is meant to (dev's own answer)",
        edges: &[paths::DEV_SIGNING],
        applies: always,
        run: git_signs,
    },
    Item {
        name: "env_survives_sudo",
        title: ".env: the setup script's variables must survive sudo",
        edges: &[],
        applies: on_bridge,
        run: env_survives_sudo,
    },
    Item {
        name: "ai_tools",
        title: "dev: the AI tools the project asks for come from its image (sgw-install-ai; dev's own answer)",
        edges: &[],
        applies: always,
        run: ai_tools,
    },
    Item {
        name: "store",
        title: "gateway: the secret store",
        edges: &[paths::OPERATOR_STORE],
        applies: always,
        run: store,
    },
    Item {
        name: "whoami",
        title: "dev: relay token (sekimore whoami)",
        edges: &[paths::DEV_RELAY_API],
        applies: always,
        run: whoami,
    },
    Item {
        name: "git_ls_remote",
        title: "dev: git ls-remote through the relay (first repo of the project)",
        edges: &[paths::DEV_RELAY_SSH, paths::RELAY_SSH_UPSTREAM],
        applies: always,
        run: git_ls_remote,
    },
    Item {
        name: "outside_denied",
        title: "dev: a repository outside the project must be denied",
        edges: &[paths::DEV_RELAY_SSH],
        applies: always,
        run: outside_denied,
    },
    Item {
        name: "https_passthrough",
        title: "dev: HTTPS to a relayed domain must reach the upstream (through the upstream proxy when one is configured)",
        edges: &[paths::DEV_PASSTHROUGH, paths::PASSTHROUGH_UPSTREAM],
        applies: always,
        run: https_passthrough,
    },
    Item {
        name: "api_call",
        title: "dev: one GitHub API call through the relay",
        edges: &[paths::DEV_RELAY_API, paths::RELAY_GITHUB_API],
        applies: always,
        run: api_call,
    },
    Item {
        name: "no_credential_in_api",
        title: "dev: the gateway's API must not hand out the upstream proxy password",
        edges: &["dev.webui"],
        applies: always,
        run: no_credential_in_api,
    },
    Item {
        name: "squid_generated",
        title: "gateway: Squid runs the generated configuration (when proxy.enabled)",
        edges: &["dev.squid"],
        applies: always,
        run: squid_generated,
    },
    Item {
        name: "upstream_proxy_used",
        title: "dev: the upstream proxy is used for ordinary traffic (when one is configured)",
        edges: &["dev.squid", "dev.egress.direct"],
        applies: on_bridge,
        run: upstream_proxy_used,
    },
    Item {
        name: "route_past_gateway",
        title: "dev: a root process must not route past the gateway (host-side FORWARD rules, gateway 0.2.37)",
        edges: &["dev.egress.route_past_gateway"],
        applies: on_bridge,
        run: route_past_gateway,
    },
    Item {
        name: "host_input",
        title: "dev: the host itself must not answer dev (host-side INPUT rules, gateway 0.2.38)",
        edges: &["dev.host_input"],
        applies: on_bridge,
        run: host_input,
    },
    Item {
        name: "compose_approvals",
        title: "compose: settings that weaken isolation are approved on the host (#741)",
        edges: &[],
        // the dev container template's compose files are the baseline
        applies: on_bridge,
        run: compose_approvals,
    },
    Item {
        name: "config_approval",
        title: "configuration: the gateway runs the one approved on the host; config.yml is a request (#793)",
        edges: &[],
        applies: on_bridge,
        run: config_approval,
    },
];

/// #800: sgw out of reach of the dev container and of anything running as the operator, and
/// docker and `security` out of the dev container's. A warning: sgw runs from wherever it is.
fn host_programs(ctx: &mut Ctx) -> anyhow::Result<()> {
    use super::exposure;
    let mut said = false;
    if let Some(w) = exposure::sgw_warning() {
        ctx.warn(&w);
        said = true;
    }
    let judge = super::docker_bin::Judge::here();
    for l in exposure::program_findings(ctx.docker.docker_bin(), &judge) {
        ctx.warn(&l);
        said = true;
    }
    if !said {
        ctx.ok("sgw is root's alone; docker and the tools it runs are outside the home");
    }
    Ok(())
}

/// #814: Docker Desktop's File sharing, read from its settings file in the home. The home (or a
/// directory above it) shared warns; a list that leaves it out passes, said as the hint it is:
/// dev can write that file.
fn desktop_file_sharing(ctx: &mut Ctx) -> anyhow::Result<()> {
    use super::exposure::{file_sharing, file_sharing_said, Level};
    let homes = super::docker_bin::Judge::here().homes;
    match file_sharing_said(&file_sharing(&homes), &homes) {
        (Level::Ok, s) => ctx.ok(&s),
        (Level::Warn, s) => ctx.warn(&s),
        (Level::Skip, s) => ctx.skip(&s),
    }
    Ok(())
}

/// #873: on Docker Engine a privileged dev is root on this host, and reads and writes its
/// disks: a warning, pointing at #768. Read off every dev container, running or exited; only
/// with none, the running stack's compose. What docker does not say is a skip.
fn host_disks(ctx: &mut Ctx) -> anyhow::Result<()> {
    use super::exposure::{desktop_mac, dev_privileged, host_disks_said, Level};
    let docker = ctx.docker;
    let shared = ctx.shared;
    let said = host_disks_said(desktop_mac(), || {
        let gateway = shared.find(GATEWAY).ok();
        dev_privileged(docker, shared.all_of(DEV), gateway.as_deref())
    });
    match said {
        (Level::Ok, s) => ctx.ok(&s),
        (Level::Warn, s) => ctx.warn(&s),
        (Level::Skip, s) => ctx.skip(&s),
    }
    Ok(())
}

/// #793: the configuration the gateway runs against the one approved on this host, and what
/// config.yml would change: none approved fails, changes waiting warn.
fn config_approval(ctx: &mut Ctx) -> anyhow::Result<()> {
    use super::config_gate::{running_version, said, verdict};
    let gateway = ctx.gateway_cid()?;
    let c = super::approvals::check(
        ctx.docker,
        ctx.project,
        super::approvals::Files::Running(&gateway),
    )?;
    let s = said(
        ctx.docker,
        ctx.project,
        &c,
        running_version(ctx.docker, &gateway),
    )?;
    let (level, mut lines) = verdict(&s);
    let last = lines.pop().unwrap_or_default();
    for l in &lines {
        ctx.detail(l);
    }
    match level {
        "ok" => ctx.ok(&last),
        "warn" => ctx.warn(&last),
        _ => ctx.fail(&last),
    }
    Ok(())
}

/// #741: the running stack's compose settings that weaken isolation (`host::approvals`):
/// unapproved fail, approved warn, none pass.
fn compose_approvals(ctx: &mut Ctx) -> anyhow::Result<()> {
    use super::approvals::{verify, Said};
    let gateway = ctx.gateway_cid()?;
    match verify(ctx.docker, ctx.project, &gateway)? {
        Said::None => ctx.ok("none beyond sgw's own files"),
        Said::Approved(lines) => {
            for l in &lines {
                ctx.detail(&format!("  {l}"));
            }
            ctx.warn("approved on this host: the settings above weaken isolation");
        }
        Said::Unapproved { diff, how, unread } => {
            for l in &diff {
                ctx.detail(&format!("  {l}"));
            }
            if let Some(why) = unread {
                ctx.note(&format!("the approvals could not be read: {why}"));
            }
            ctx.fail(&format!(
                "not approved on this host — approve them with: {how}"
            ));
        }
        Said::Drift(services) => ctx.fail(&format!(
            "running, but not made from the compose files as they are now: {} (a Rebuild \
             Container or a compose up since, with other files) — what runs was not checked; \
             sgw recreate starts it from these files",
            services.join(", ")
        )),
    }
    Ok(())
}

/// The items that apply to a target, in order.
pub fn applicable(target: &Target) -> Vec<&'static Item> {
    ITEMS.iter().filter(|i| (i.applies)(target)).collect()
}

/// #739: the items that read what an earlier one found, each chain run in its order. Every
/// other item stands alone, and the chains and the lone items all run side by side.
/// `gateway_check` reads the relay's configuration and check, which the next two read;
/// `whoami`'s permissions pick `api_call`'s probe; `route_past_gateway` finds the bridge's
/// address `host_input` pings.
pub const CHAINS: &[&[&str]] = &[
    &["gateway_check", "builtin_sidecars", "https_passthrough"],
    &["whoami", "api_call"],
    &["route_past_gateway", "host_input"],
];

/// #739: the chains started first: they wait the longest (the relay's own check, and the
/// probes that pass only by timing out).
const SLOW_FIRST: &[&str] = &["gateway_check", "upstream_proxy_used", "route_past_gateway"];

/// #739: how many items run at once: each is a `docker exec` or two.
pub const AT_ONCE: usize = 8;

/// #739: the longest a `docker exec` of an item may take; past it, the item fails.
fn exec_limit() -> std::time::Duration {
    #[cfg(feature = "test-hooks")]
    if let Some(ms) = std::env::var("SGW_TEST_EXEC_LIMIT_MS")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        return std::time::Duration::from_millis(ms);
    }
    std::time::Duration::from_secs(60)
}

/// #739: the relay's `check`, which waits for each built-in sidecar's `/verify` (the gateway
/// gives a sidecar [`crate::forge::sidecar::CALL_TIMEOUT`]), is given that and more.
fn check_limit() -> std::time::Duration {
    exec_limit().max(crate::forge::sidecar::CALL_TIMEOUT + std::time::Duration::from_secs(30))
}

/// #739: the chains of `items` (indices into it), in the order they are started: every item in
/// exactly one, a chain's items in its order.
pub fn chains_of(items: &[&Item]) -> Vec<Vec<usize>> {
    let at = |name: &str| items.iter().position(|i| i.name == name);
    let mut out: Vec<Vec<usize>> = Vec::new();
    let mut taken = vec![false; items.len()];
    for (k, item) in items.iter().enumerate() {
        if taken[k] {
            continue;
        }
        let chain: Vec<usize> = match CHAINS.iter().find(|c| c.contains(&item.name)) {
            Some(c) => c.iter().filter_map(|n| at(n)).collect(),
            None => vec![k],
        };
        for &c in &chain {
            taken[c] = true;
        }
        out.push(chain);
    }
    // stable: the slow ones first, the rest in the table's order
    out.sort_by_key(|c| !c.iter().any(|&k| SLOW_FIRST.contains(&items[k].name)));
    out
}

/// #739: `chains` run on at most `at_once` threads, each chain's steps in its order with a
/// state of its own (`start`); `each` is given every step's answer in index order (0, 1, …),
/// as soon as it and those before it are in.
pub fn in_chains<S, T: Send>(
    chains: &[Vec<usize>],
    at_once: usize,
    start: impl Fn() -> S + Sync,
    step: impl Fn(&mut S, usize) -> T + Sync,
    mut each: impl FnMut(usize, T),
) {
    use std::collections::{BTreeMap, VecDeque};
    use std::sync::{mpsc, Mutex};
    let total: usize = chains.iter().map(Vec::len).sum();
    let queue = Mutex::new(chains.iter().collect::<VecDeque<_>>());
    let (tx, rx) = mpsc::channel::<(usize, T)>();
    std::thread::scope(|scope| {
        for _ in 0..at_once.max(1).min(chains.len()) {
            let tx = tx.clone();
            let (queue, start, step) = (&queue, &start, &step);
            scope.spawn(move || loop {
                let Some(chain) = queue.lock().unwrap_or_else(|e| e.into_inner()).pop_front()
                else {
                    break;
                };
                let mut state = start();
                for &k in chain {
                    if tx.send((k, step(&mut state, k))).is_err() {
                        return;
                    }
                }
            });
        }
        drop(tx);
        let mut held = BTreeMap::new();
        let mut next = 0;
        for (k, v) in rx.iter() {
            held.insert(k, v);
            while let Some(v) = held.remove(&next) {
                each(next, v);
                next += 1;
            }
        }
        debug_assert_eq!(next, total);
    });
}

/// #739: what the items share, each asked of Docker once a run.
struct Shared<'a> {
    docker: &'a Docker,
    /// `docker ps -a`, once
    containers: OnceLock<Result<Containers, String>>,
    /// the static dev-side scripts, in one `docker exec`
    dev_batch: OnceLock<Result<Vec<Captured>, String>>,
    /// #760: the gateway's `/api/config`, asked inside the gateway
    api_config: OnceLock<Result<Captured, String>>,
    /// #760: where the network probes go and what they present, worked out once
    probe: OnceLock<Result<Probe, String>>,
}

/// `name address` a line: each network a container is on (`docker inspect`).
const NETWORKS: &str =
    "{{range $k, $v := .NetworkSettings.Networks}}{{println $k $v.IPAddress}}{{end}}";

impl Shared<'_> {
    /// #760: what the network probes need, decided on the host ([`super::probe`]): the gateway's
    /// image and its address on the network dev shares; the relay's ports, first repository and
    /// host key as the gateway reports them (an error for the relay's items alone when there is
    /// no relay); from dev, as data only, the disposable key and the token (an error each, when
    /// missing, for the items that use it).
    fn probe(&self) -> anyhow::Result<&Probe> {
        match self
            .probe
            .get_or_init(|| self.discover().map_err(|e| format!("{e:#}")))
        {
            Ok(p) => Ok(p),
            Err(e) => Err(anyhow::anyhow!("{e}")),
        }
    }
    fn discover(&self) -> anyhow::Result<Probe> {
        use anyhow::Context;
        let gw = self.find(GATEWAY)?;
        let dev = self.find(DEV)?;
        let image = self.docker.inspect(&gw, "{{.Image}}")?;
        if image.is_empty() {
            anyhow::bail!("could not read the gateway's image (docker inspect)");
        }
        let gateway_ip = probe::shared_network_ip(
            &self.docker.inspect(&gw, NETWORKS)?,
            &self.docker.inspect(&dev, NETWORKS)?,
        )
        .context("the gateway and dev share no Docker network (docker inspect)")?;
        let (key_path, env_path) = probe::dev_paths(
            &self
                .docker
                .inspect(&dev, "{{range .Config.Env}}{{println .}}{{end}}")?,
        );
        let read = |path: &str| {
            self.docker
                .copy_out(&dev, path, exec_limit())
                .map_err(|e| format!("{e:#}"))
        };
        Ok(Probe {
            image,
            gateway_ip,
            relay: self.relay(&gw).map_err(|e| format!("{e:#}")),
            key: read(&key_path).and_then(|b| probe::private_key(b, &key_path)),
            token: read(&env_path).and_then(|b| probe::token(b, &env_path)),
            dev,
        })
    }
    /// #760: the relay as the gateway reports it from inside: its own Web UI's
    /// `/api/relay/config` (the gateway reads its config.yml for it, whatever this `sgw` knows of
    /// the format), and the host key read off the key file it names.
    fn relay(&self, gw: &str) -> anyhow::Result<probe::Relay> {
        use anyhow::Context;
        let answer = self.in_gateway_get(gw, "/api/relay/config")?;
        if answer.code != 0 {
            anyhow::bail!(
                "the gateway's /api/relay/config did not answer (exit {}): {}",
                answer.code,
                answer.stderr.trim()
            );
        }
        let targets = probe::relay_targets(&answer.stdout).map_err(anyhow::Error::msg)?;
        if !probe::plain_name(&targets.repo) {
            anyhow::bail!(
                "the gateway's first repository {:?} is not a plain Org/Repo",
                targets.repo
            );
        }
        let argv: Vec<String> = ["ssh-keygen", "-y", "-f", &targets.host_key]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let key = self.docker.exec_capture_within(
            gw,
            None,
            &argv,
            exec_limit(),
            "the relay's host key",
        )?;
        let known_hosts = probe::known_hosts_line(&key.stdout).with_context(|| {
            format!(
                "could not read the relay's host key {} in the gateway: {}",
                targets.host_key,
                key.stderr.trim()
            )
        })?;
        Ok(probe::Relay {
            targets,
            known_hosts,
        })
    }
    /// #760: the gateway's own Web UI at `path`, asked inside the gateway on its loopback: what
    /// the gateway decided, which root in dev cannot answer for.
    fn in_gateway_get(&self, gw: &str, path: &str) -> anyhow::Result<Captured> {
        let argv: Vec<String> = ["sh", "-c", probe::IN_GATEWAY_GET, "sh", probe::PERL, path]
            .iter()
            .map(|s| s.to_string())
            .collect();
        self.docker.exec_capture_within(
            gw,
            None,
            &argv,
            exec_limit(),
            &format!("the gateway's {path}"),
        )
    }
    /// #760: [`Shared::in_gateway_get`] of the gateway this run found.
    fn gateway_get(&self, path: &str) -> anyhow::Result<Captured> {
        let gw = self.find(GATEWAY)?;
        self.in_gateway_get(&gw, path)
    }
    /// #760: one network probe in a container of its own in dev's network namespace, `input` on
    /// its stdin. A probe that did not run is an error ([`probe::not_run`]).
    fn probe_run(&self, what: &str, run: &probe::Run, input: &[u8]) -> anyhow::Result<Captured> {
        let p = self.probe()?;
        let name = probe::container_name();
        let argv = probe::run_args(p, &name, exec_limit(), run);
        let out = self
            .docker
            .run_capture_within(&argv, &name, input, exec_limit(), what)?;
        probe::not_run(&out).map_or(Ok(out), |e| Err(anyhow::anyhow!("{what}: {e}")))
    }
    /// #760: plain HTTP from dev's network to the gateway's Web UI port, at the gateway's address:
    /// what dev can read there, not what the gateway decided.
    fn webui_get(&self, path: &str) -> anyhow::Result<Captured> {
        let p = self.probe()?;
        let port = super::published::WEBUI_PORT.to_string();
        self.probe_run(
            &format!("GET {path} from dev's network"),
            &probe::Run {
                script: probe::HTTP,
                args: &[probe::PERL, &p.gateway_ip, &port, path],
                ..probe::Run::default()
            },
            &[],
        )
    }
    /// A command in dev, as the user the AI runs as, on [`DEV_PATH`] ([`on_dev_path`]), for what
    /// only dev can say about itself (#760: the network is probed from outside it). A command
    /// that could not be run (126, 127: `env` or the shell found nothing to run) is an error, not
    /// an exit status: a missing tool is no answer.
    fn dev(&self, argv: &[&str]) -> anyhow::Result<Captured> {
        let out = self.dev_as(&on_dev_path(argv), &shown(argv))?;
        not_run(&out, argv[0]).map_or(Ok(out), Err)
    }
    /// A command in dev as the user the AI runs as, on the image's PATH, named `what` if it
    /// does not finish. Only [`DEV_BATCH_RUNNER`] runs this way: it sets [`DEV_PATH`] itself
    /// and hands the image's PATH to the AI tools' script
    fn dev_as(&self, argv: &[&str], what: &str) -> anyhow::Result<Captured> {
        let cid = self.find(DEV)?;
        let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
        self.docker
            .exec_capture_within(&cid, Some("vscode"), &argv, exec_limit(), what)
    }
    /// #873: every container of `service` in this stack, running or not, out of the one listing.
    fn all_of(&self, service: &str) -> anyhow::Result<Vec<(String, String)>> {
        match self
            .containers
            .get_or_init(|| self.docker.containers().map_err(|e| format!("{e:#}")))
        {
            Ok(all) => Ok(self.docker.all_in(all, service)),
            Err(e) => Err(anyhow::anyhow!("{e}")),
        }
    }
    fn find(&self, service: &str) -> anyhow::Result<String> {
        match self
            .containers
            .get_or_init(|| self.docker.containers().map_err(|e| format!("{e:#}")))
        {
            Ok(all) => self.docker.find_in(all, service),
            Err(e) => Err(anyhow::anyhow!("{e}")),
        }
    }
}

/// #752: a dev command's 126 or 127, said as such with what it printed.
fn not_run(out: &Captured, what: &str) -> Option<anyhow::Error> {
    matches!(out.code, 126 | 127).then(|| {
        let why = out.stderr.lines().find(|l| !l.trim().is_empty());
        anyhow::anyhow!(
            "dev could not run {what} (exit {}){}",
            out.code,
            why.map(|w| format!(": {}", w.trim())).unwrap_or_default()
        )
    })
}

/// [`DEV_PATH`], as a literal for `concat!`.
macro_rules! dev_path {
    () => {
        "/opt/sekimore/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    };
}

/// #752: the PATH the commands run in dev get: root-owned directories only, `/opt/sekimore/bin`
/// first as in the image. The image's own PATH starts with mise's shims, which the agent can
/// write, so a tool put there would answer for the real one. Defense in depth against an agent
/// that stays non-root: dev's user has passwordless sudo, and root can replace these too, which
/// is why the network probes run outside dev (#760) and what is still asked of dev is labelled
/// as dev's own answer.
pub const DEV_PATH: &str = dev_path!();

/// #752: `argv` as dev runs it: under `env`, by its full path, with [`DEV_PATH`], so the command
/// and everything it starts are looked up there.
pub fn on_dev_path<'s>(argv: &[&'s str]) -> Vec<&'s str> {
    let mut out = vec!["/usr/bin/env", concat!("PATH=", dev_path!())];
    out.extend_from_slice(argv);
    out
}

/// #739: a command as an error names it: its first line, cut short (a script is long).
fn shown(argv: &[&str]) -> String {
    let all = argv.join(" ");
    let first = all.lines().next().unwrap_or_default();
    let mut s: String = first.chars().take(80).collect();
    if s.len() < all.len() {
        s.push('…');
    }
    s
}

/// #739: the scripts dev runs that depend on nothing else, run in one `docker exec`: each in a
/// shell of its own (they `exit`, and source files), its output between markers with its exit
/// status. What `dev_batch` answers is in this order.
const DEV_BATCH: &[&str] = &[
    AGENTS_SCRIPT,
    HOST_CREDENTIALS_SCRIPT,
    AI_TOOLS_SCRIPT,
    GIT_SIGNS_SCRIPT,
    "cat /etc/resolv.conf",
    "sekimore-relay --version",
];
const BATCH_AGENTS: usize = 0;
const BATCH_HOST_CREDENTIALS: usize = 1;
const BATCH_AI_TOOLS: usize = 2;
const BATCH_GIT_SIGNS: usize = 3;
const BATCH_RESOLV: usize = 4;
const BATCH_VERSION: usize = 5;

/// What each of [`DEV_BATCH`] is, for an error about it.
const DEV_BATCH_NAMES: &[&str] = &[
    "the agent sockets' keys",
    "the credential helpers",
    "the AI tools",
    "git's signing key",
    "/etc/resolv.conf",
    "dev's sekimore-relay --version",
];

/// How long each of [`DEV_BATCH`] is given, in seconds ([`DEV_BATCH_RUNNER`]).
pub const DEV_SCRIPT_LIMIT: u64 = 10;

/// The shell that runs [`DEV_BATCH`], given the scripts as its arguments: one line a script,
/// `<n> <hex>`, the hex being its stdout, a newline and its exit status. What a script writes
/// is the agent's to choose (its git config, its files), so none of it reaches the line
/// unencoded: no output can pass for another script's. Each script is given
/// [`DEV_SCRIPT_LIMIT`] s, so one that hangs does not take the others with it. The runner and
/// the scripts get [`DEV_PATH`] and call its tools by their full path: the image's PATH also has
/// mise's shims, which the agent can write. The AI tools' script is about that PATH, and is
/// given it as `SGW_USER_PATH`.
pub const DEV_BATCH_RUNNER: &str = concat!(
    "p0=$PATH
PATH=",
    dev_path!(),
    r#"
export PATH
n=0
t=
[ -x /usr/bin/timeout ] && t="/usr/bin/timeout -k 2 10"
for s do
  h=$( { SGW_USER_PATH=$p0 $t /bin/sh -c "$s" 2>/dev/null; printf '
%s' "$?"; } | /usr/bin/od -An -tx1 -v | /usr/bin/tr -d ' 
')
  printf '%s %s
' "$n" "$h"
  n=$((n+1))
done"#
);

/// #739: one of [`DEV_BATCH`]'s answers as an item takes it: none of them exits other than 0
/// when it ran, so a status is an error — the limit (`timeout`'s 124, or 137 for its kill)
/// said as such. An item that read the output of a script cut short would judge half an answer.
pub fn settled(c: &Captured, k: usize) -> Result<Captured, String> {
    let what = DEV_BATCH_NAMES.get(k).copied().unwrap_or("a static check");
    match c.code {
        0 => Ok(c.clone()),
        124 | 137 => Err(format!(
            "dev's check of {what} did not finish within {DEV_SCRIPT_LIMIT} s"
        )),
        n => Err(format!("dev's check of {what} exited {n}")),
    }
}

/// #739: each script's answer out of [`DEV_BATCH_RUNNER`]'s output, `n` of them, read
/// strictly: every script once, in order, and nothing else. Anything else is no answer for any
/// of them (the exec failed, the shell died, or the output is not the runner's).
pub fn split_batch(whole: &Captured, n: usize) -> Result<Vec<Captured>, String> {
    if whole.code != 0 {
        return Err(format!(
            "exited {}: {}",
            whole.code,
            whole.stderr.trim().chars().take(300).collect::<String>()
        ));
    }
    let lines: Vec<&str> = whole.stdout.split_terminator('\n').collect();
    if lines.len() != n {
        return Err(format!("{} answers for {n} scripts", lines.len()));
    }
    let mut out = Vec::with_capacity(n);
    for (k, line) in lines.iter().enumerate() {
        let hex = line
            .strip_prefix(&format!("{k} "))
            .ok_or_else(|| format!("answer {k} is not numbered {k}"))?;
        let bytes = unhex(hex).ok_or_else(|| format!("answer {k} is not hex"))?;
        let at = bytes
            .iter()
            .rposition(|b| *b == b'\n')
            .ok_or_else(|| format!("answer {k} has no exit status"))?;
        let code: i32 = std::str::from_utf8(&bytes[at + 1..])
            .ok()
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| format!("answer {k} has no exit status"))?;
        out.push(Captured {
            code,
            stdout: String::from_utf8_lossy(&bytes[..at]).into_owned(),
            stderr: String::new(),
        });
    }
    Ok(out)
}

/// Lowercase hex, as `od -tx1` writes it.
fn unhex(hex: &str) -> Option<Vec<u8>> {
    if hex.is_empty() || hex.len() % 2 != 0 {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    hex.as_bytes()
        .chunks(2)
        .map(|p| Some(digit(p[0])? << 4 | digit(p[1])?))
        .collect()
}

pub struct Ctx<'a> {
    docker: &'a Docker,
    project: &'a Project,
    shared: &'a Shared<'a>,
    colour: bool,
    /// `sekimore-relay config`, kept whole: the `443 target:` lines pick the HTTPS probe's domain
    gwconfig: String,
    /// #595: `sekimore-relay check`, kept whole: its `sidecar <name>:` lines are the built-ins'
    gwcheck: String,
    /// `sekimore whoami`, kept whole: the permissions line picks the API probe
    who: String,
    bridge_gw: Option<String>,
    /// #355: what the running item said. Printed whole only when it failed or warned; a passing
    /// item is one line, so the one that did not pass is the one that stands out
    item: Item_,
}

#[derive(Default)]
struct Item_ {
    lines: Vec<String>,
    bad: bool,
    /// #739: a FAIL among them: verify fails
    failed: bool,
    passed: bool,
    note: Option<String>,
    skip: Option<String>,
}

impl<'a> Ctx<'a> {
    fn ok(&mut self, s: &str) {
        let l = format!("{} {s}", self.paint(Tone::Good, "OK:"));
        self.item.passed = true;
        self.item.lines.push(l);
    }
    fn fail(&mut self, s: &str) {
        let l = format!("{} {s}", self.paint(Tone::Bad, "❌ FAIL:"));
        self.item.lines.push(l);
        self.item.bad = true;
        self.item.failed = true;
    }
    fn skip(&mut self, s: &str) {
        self.item.lines.push(format!("SKIP: {s}"));
        self.item.skip.get_or_insert_with(|| s.to_string());
    }
    fn warn(&mut self, s: &str) {
        let l = format!("{} {s}", self.paint(Tone::Warn, "WARN:"));
        self.item.lines.push(l);
        self.item.bad = true;
    }
    fn note(&mut self, s: &str) {
        self.item.lines.push(format!("note: {s}"));
        self.item.note.get_or_insert_with(|| s.to_string());
    }
    /// A command's own output, shown only if the item does not pass
    fn detail(&mut self, s: &str) {
        self.item.lines.extend(
            s.lines()
                .filter(|l| !l.trim().is_empty())
                .map(str::to_string),
        );
    }
    fn paint(&self, tone: Tone, s: &str) -> String {
        if self.colour {
            paint(tone, s)
        } else {
            s.to_string()
        }
    }

    fn gateway_cid(&mut self) -> anyhow::Result<String> {
        self.shared.find(GATEWAY)
    }
    fn gw_within(&mut self, argv: &[&str], limit: std::time::Duration) -> anyhow::Result<Captured> {
        let cid = self.gateway_cid()?;
        let owned: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
        self.docker
            .exec_capture_within(&cid, None, &owned, limit, &shown(argv))
    }
    fn gw(&mut self, argv: &[&str]) -> anyhow::Result<Captured> {
        self.gw_within(argv, exec_limit())
    }
    fn dev(&mut self, argv: &[&str]) -> anyhow::Result<Captured> {
        self.shared.dev(argv)
    }
    /// #760: `sgw-agent <args>` from dev's network to the relay's API at the gateway's address,
    /// with dev's token and key on stdin. An expired token is renewed as dev's own `sgw-agent`
    /// would, under verify's label; the new one stays in the probe's container.
    fn agent(&mut self, args: &[&str]) -> anyhow::Result<Captured> {
        let shared = self.shared;
        let p = shared.probe()?;
        let relay = p.relay.as_ref().map_err(|e| anyhow::anyhow!("{e}"))?;
        let token = p.token.as_ref().map_err(|e| anyhow::anyhow!("{e}"))?;
        let endpoint = format!("http://{}:{}", p.gateway_ip, relay.targets.api_port);
        let mut set = vec![
            ("SEKIMORE_ENV_OVERRIDE", "1"),
            ("SEKIMORE_ENDPOINT", endpoint.as_str()),
            ("SEKIMORE_REPO", relay.targets.repo.as_str()),
            ("SEKIMORE_RELAYS_FILE", "/tmp/relays.json"),
            ("SEKIMORE_TOKEN_LABEL", probe::AGENT_LABEL),
        ];
        if let Some(e) = &token.expires {
            set.push(("SEKIMORE_TOKEN_EXPIRES", e));
        }
        // the token on the first line, the key after it (validated: no newline in the token)
        let mut input = format!("{}\n", token.value);
        input.push_str(p.key.as_deref().unwrap_or(""));
        let what = format!("sekimore {}", args.join(" "));
        shared.probe_run(
            &what,
            &probe::Run {
                script: probe::AGENT,
                args,
                set: &set,
                ..probe::Run::default()
            },
            input.as_bytes(),
        )
    }
    /// #760: `git ls-remote` of `repo` through the relay from dev's network, with dev's key, to
    /// the relay's port for the project's first repository, trusting the gateway's host key only.
    fn git_probe(&mut self, repo: &str) -> anyhow::Result<Captured> {
        let shared = self.shared;
        let p = shared.probe()?;
        let relay = p.relay.as_ref().map_err(|e| anyhow::anyhow!("{e}"))?;
        let key = p.key.as_ref().map_err(|e| anyhow::anyhow!("{e}"))?;
        let port = relay.targets.ssh_port.to_string();
        shared.probe_run(
            "git ls-remote through the relay",
            &probe::Run {
                script: probe::GIT,
                args: &[relay.known_hosts.as_str(), &p.gateway_ip, &port, repo],
                ..probe::Run::default()
            },
            key.as_bytes(),
        )
    }
    /// #739: one of [`DEV_BATCH`]'s answers; the batch runs once, for whichever item asks first,
    /// and the others wait for it.
    fn dev_batch(&mut self, k: usize) -> anyhow::Result<Captured> {
        let shared = self.shared;
        let all = shared.dev_batch.get_or_init(|| {
            let mut argv = vec!["/bin/sh", "-c", DEV_BATCH_RUNNER, "sh"];
            argv.extend_from_slice(DEV_BATCH);
            shared
                .dev_as(&argv, "dev's static checks (one sh -c)")
                .map_err(|e| format!("{e:#}"))
                .and_then(|whole| {
                    split_batch(&whole, DEV_BATCH.len())
                        .map_err(|why| format!("dev's static checks (one sh -c): {why}"))
                })
        });
        match all {
            Ok(v) => settled(&v[k], k).map_err(anyhow::Error::msg),
            Err(e) => Err(anyhow::anyhow!("{e}")),
        }
    }
    /// #760: the gateway's `/api/config`, asked inside the gateway, once a run: its policy is
    /// read where root in dev cannot answer for it.
    fn api_config(&mut self) -> anyhow::Result<Captured> {
        let shared = self.shared;
        shared
            .api_config
            .get_or_init(|| {
                shared
                    .gateway_get("/api/config")
                    .map_err(|e| format!("{e:#}"))
            })
            .clone()
            .map_err(|e| anyhow::anyhow!("{e}"))
    }
}

pub fn run(
    docker: &Docker,
    project: &Project,
    target: Target,
    timing: bool,
) -> anyhow::Result<i32> {
    let started = std::time::Instant::now();
    // colour on a terminal; NO_COLOR wins; SEKIMORE_COLOR=always|never forces (color::enabled)
    let colour = crate::cli::color::enabled();
    let shared = Shared {
        docker,
        containers: OnceLock::new(),
        dev_batch: OnceLock::new(),
        api_config: OnceLock::new(),
        probe: OnceLock::new(),
    };
    let items = applicable(&target);
    let chains = chains_of(&items);
    let new_ctx = || Ctx {
        docker,
        project,
        shared: &shared,
        colour,
        gwconfig: String::new(),
        gwcheck: String::new(),
        who: String::new(),
        bridge_gw: None,
        item: Item_::default(),
    };
    let step = |ctx: &mut Ctx, k: usize| {
        let item = items[k];
        let at = std::time::Instant::now();
        ctx.item = Item_::default();
        if let Err(e) = (item.run)(ctx) {
            ctx.fail(&format!("{e:#}"));
        }
        (std::mem::take(&mut ctx.item), at.elapsed())
    };
    let paint_with = |tone: Tone, s: &str| {
        if colour {
            paint(tone, s)
        } else {
            s.to_string()
        }
    };
    let mut failed = false;
    let mut took: Vec<(String, std::time::Duration)> = Vec::new();
    in_chains(&chains, AT_ONCE, new_ctx, step, |k, (said, d)| {
        let item = items[k];
        took.push((item.name.to_string(), d));
        failed |= said.failed;
        let ids = if item.edges.is_empty() {
            String::new()
        } else {
            format!(" [{}]", item.edges.join(", "))
        };
        if said.bad {
            println!("\n== {}{ids}", item.title);
            for l in &said.lines {
                println!("{l}");
            }
            println!();
        } else if let Some(n) = said.note {
            println!("note {}{ids}: {n}", item.title);
        } else if let Some(s) = said.skip.filter(|_| !said.passed) {
            println!("SKIP {}{ids}: {s}", item.title);
        } else {
            println!("{}   {}{ids}", paint_with(Tone::Good, "OK"), item.title);
        }
    });
    println!();
    let code = if failed {
        println!("{}", paint_with(Tone::Bad, "verify: FAILED"));
        1
    } else {
        println!("{}", paint_with(Tone::Good, "verify: all checks passed"));
        0
    };
    // #739: how long each item took, on stderr: stdout is the report
    for l in crate::cli::operator::timing_lines(&took, started.elapsed(), timing) {
        eprintln!("{l}");
    }
    Ok(code)
}

// ---- the items ---------------------------------------------------------------------------

fn gateway_check(ctx: &mut Ctx) -> anyhow::Result<()> {
    // #355: the configuration first. It is what the HTTPS probe reads its target from, and a
    // configuration that does not load is the whole answer
    let conf = ctx.gw(&["sekimore-relay", "config"])?;
    ctx.gwconfig = conf.stdout.clone();
    if conf.code != 0 {
        ctx.detail(&conf.stderr);
        ctx.fail(&format!(
            "sekimore-relay config exited {} — run: sgw config",
            conf.code
        ));
        return Ok(());
    }
    let out = ctx.gw_within(&["sekimore-relay", "check"], check_limit())?;
    ctx.gwcheck = out.stdout.clone();
    ctx.detail(&out.stdout);
    // #739: check's own timings are for a person at a terminal, not this report
    ctx.detail(&without_timing(&out.stderr));
    match out.code {
        0 => ctx.ok("configuration loads; the relay's state is good"),
        // check says exit 1 when a state it printed is red (#355)
        1 => ctx.warn("the relay's state needs attention: the lines above, or run: sgw check"),
        n => ctx.fail(&format!("sekimore-relay check exited {n}")),
    }
    Ok(())
}

/// #739: a text without the `timing:` lines `sekimore-relay check` writes on stderr.
pub fn without_timing(stderr: &str) -> String {
    stderr
        .lines()
        .filter(|l| !l.starts_with("timing: "))
        .map(|l| format!("{l}\n"))
        .collect()
}

/// What `sekimore-relay check` says of one built-in sidecar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidecarState {
    Ok,
    /// #894: optional, and this person has no value for its credential: not used, not a fault
    NotSetUp,
    Bad,
}

/// #595: the `sidecar <name>: <state> — <what>` lines of `sekimore-relay check`, as (name,
/// state, the line). A gateway before 0.3.2 prints none.
pub fn sidecar_lines(check: &str) -> Vec<(String, SidecarState, String)> {
    let plain = |l: &str| {
        // drop colour escapes: ESC [ … m
        let mut out = String::new();
        let mut it = l.chars().peekable();
        while let Some(c) = it.next() {
            if c == '\u{1b}' {
                for d in it.by_ref() {
                    if d.is_ascii_alphabetic() {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    };
    check
        .lines()
        .map(plain)
        .filter_map(|l| {
            let t = l.trim();
            // the label is localized (op.check.sidecar_ok); the state word ok is not
            let rest = t
                .strip_prefix("sidecar ")
                .or_else(|| t.strip_prefix("サイドカー "))?;
            let (name, said) = rest.split_once(':')?;
            let said = said.trim_start();
            // the state words: op.check.word.ok, op.check.word.sidecar_unset in either language
            let state = if said.starts_with("ok ") {
                SidecarState::Ok
            } else if ["not set up ", "未設定 "]
                .iter()
                .any(|w| said.starts_with(w))
            {
                SidecarState::NotSetUp
            } else {
                SidecarState::Bad
            };
            Some((name.to_string(), state, l.trim().to_string()))
        })
        .collect()
}

/// What to do of a built-in sidecar's failed line. #902: a proxy's Basic auth in front of the
/// site refused the call, not the service: its key is not what to fix.
fn sidecar_fix(name: &str, line: &str) -> String {
    // a kind whose own credential takes Authorization (Jira, Confluence) cannot send Basic auth
    if line.contains("WWW-Authenticate: Basic")
        && line.contains("this sidecar cannot send Basic auth")
    {
        "a proxy in front of the site answered, not the service, so the token is not what to fix: reach the site by a host the proxy does not guard, or have the proxy let /rest/ through, then sgw check".to_string()
    } else if line.contains("WWW-Authenticate: Basic") {
        format!(
            "a proxy in front of the site answered, not the service, so the key is not what to fix: relay.sidecars.{name}.credentials.basic_username and basic_password are what it takes (sgw var set <key> --secret), then sgw check"
        )
    } else {
        format!(
            "fix the key (sgw var set <key> --secret) or relay.sidecars.{name}.host, then sgw check"
        )
    }
}

fn builtin_sidecars(ctx: &mut Ctx) -> anyhow::Result<()> {
    let lines = sidecar_lines(&ctx.gwcheck);
    if lines.is_empty() {
        ctx.skip("no built-in sidecar is configured (relay.sidecars.<name>.plugin)");
        return Ok(());
    }
    for (name, state, line) in lines {
        if state == SidecarState::Ok {
            ctx.ok(&line);
        } else if state == SidecarState::NotSetUp {
            ctx.warn(&line);
        } else {
            ctx.fail(&format!("{line} — {}", sidecar_fix(&name, &line)));
        }
    }
    Ok(())
}

/// #743 / #835: what `sgw check` says of the project's plugins, from the host's files: a
/// built-in run by hand or by nothing, a socket off the plugin's, and `builtin:` (deprecated,
/// removed in 0.4.0). Each a WARN: the sidecars run as they did.
fn plugins(ctx: &mut Ctx) -> anyhow::Result<()> {
    let said = super::plugins::warnings(&ctx.project.root);
    if said.is_empty() {
        ctx.ok("nothing to change");
    }
    for w in said {
        ctx.warn(&w);
    }
    Ok(())
}

/// The version `sekimore-relay --version` printed (`sekimore-relay 0.3.0-alpha.8`), when it is one.
pub fn relay_version(out: &str) -> Option<String> {
    let v = out.split_whitespace().nth(1)?;
    crate::version::ver_key(v).map(|_| v.to_string())
}

/// What the `versions` item finds about one part.
#[derive(Debug, PartialEq, Eq)]
pub enum Finding {
    /// On its pin
    Agrees(String),
    /// Off its pin: what to say, with the step that moves it
    Differs(String),
    /// Nothing to compare: why
    Unknown(String),
}

/// #521: one running part against the version the project pins for it. `fix` is the step that
/// moves that part: `sgw recreate` for the gateway and its sidecars, Rebuild Container for dev.
pub fn version_finding(
    part: &str,
    running: Option<&str>,
    pin: Option<&str>,
    file: &str,
    fix: &str,
) -> Finding {
    match (running, pin) {
        (_, None) => Finding::Unknown(format!("{file} pins no version for {part}")),
        (None, Some(_)) => Finding::Unknown(format!("could not read the version {part} runs")),
        (Some(r), Some(p)) if r == p => Finding::Agrees(format!("{part} {r}")),
        (Some(r), Some(p)) => Finding::Differs(format!("{part} runs {r}, {file} pins {p}: {fix}")),
    }
}

/// #598: this sgw against the project's pins. Older: the checks added since are not in this
/// list, so the item fails; as new or newer is fine.
pub fn sgw_finding(sgw: &str, above: Option<(String, &str)>) -> Finding {
    match above {
        None => Finding::Agrees(format!("sgw {sgw}")),
        Some((pin, file)) => Finding::Differs(format!(
            "sgw {sgw} is older than the project's pin, {pin} ({file}), so checks added since may be missing: run sgw update on the host"
        )),
    }
}

/// #645: the sidecars' pins against the gateway's, in the files: `sgw recreate` cannot fix this.
pub fn sidecar_pin_finding(off: &[String], gw_pin: &str) -> Option<Finding> {
    (!off.is_empty()).then(|| {
        Finding::Differs(format!(
            "docker-compose.relay.yml pins the sidecars at {}, docker-compose.yml the gateway at {gw_pin}: run sgw update --apply on the host",
            off.join(", ")
        ))
    })
}

/// #521: Rebuild Container moves dev only, so a project whose pins moved can run an old gateway
/// beside a new dev, and nothing else says so. Each part is asked for its own version
/// (`sekimore-relay --version`, which every gateway, sidecar and base has), not its image tag.
/// #598: and `sgw` itself, which moves only with `sgw update`.
fn versions(ctx: &mut Ctx) -> anyhow::Result<()> {
    use super::docker::SIDECARS;
    use super::update::{
        pinned_base, pinned_gateway, project_pin_above_sgw, sidecar_pins_off, VERSION,
    };
    let compose = std::fs::read_to_string(ctx.project.compose_dir.join("docker-compose.yml"))
        .unwrap_or_default();
    let dockerfile =
        std::fs::read_to_string(ctx.project.compose_dir.join("Dockerfile")).unwrap_or_default();
    let (gw_pin, base_pin) = (pinned_gateway(&compose), pinned_base(&dockerfile));
    let ask = |c: Captured| (c.code == 0).then(|| relay_version(&c.stdout)).flatten();
    let recreate = "run sgw recreate on the host";
    let mut found = vec![sgw_finding(VERSION, project_pin_above_sgw(ctx.project))];
    // #740: a file pinned off sgw.toml's version; #645, in a project from before it: a sidecar
    // pinned off the gateway runs off it after every recreate
    if let Some(v) = super::update::pin_unreadable(ctx.project) {
        found.push(Finding::Differs(format!(
            "sgw.toml's [sekimore] version is not X.Y.Z (\"{v}\"), so the files are not checked against it: write a version there on the host"
        )));
    }
    if let Some((pin, off)) = super::update::pin_drift(ctx.project) {
        found.extend(off.iter().map(|o| {
            Finding::Differs(format!(
                "{}: run sgw update --apply on the host",
                o.english(&pin)
            ))
        }));
    } else if let (Some(gw), Ok(relay)) = (
        gw_pin.as_deref(),
        std::fs::read_to_string(ctx.project.compose_dir.join("docker-compose.relay.yml")),
    ) {
        found.extend(sidecar_pin_finding(&sidecar_pins_off(&relay, gw), gw));
    }

    let gw = ctx.gw(&["sekimore-relay", "--version"]).ok().and_then(ask);
    found.push(version_finding(
        "the gateway",
        gw.as_deref(),
        gw_pin.as_deref(),
        "docker-compose.yml",
        recreate,
    ));
    for name in SIDECARS {
        // a sidecar the project does not run is not looked for
        let Ok(cid) = ctx.shared.find(name) else {
            continue;
        };
        let argv = ["sekimore-relay".to_string(), "--version".to_string()];
        let v = ctx
            .docker
            .exec_capture_within(
                &cid,
                None,
                &argv,
                exec_limit(),
                &format!("sekimore-relay --version in {name}"),
            )
            .ok()
            .and_then(ask);
        found.push(version_finding(
            &format!("the sidecar {name}"),
            v.as_deref(),
            gw_pin.as_deref(),
            "docker-compose.yml",
            recreate,
        ));
    }
    let dev = ctx.dev_batch(BATCH_VERSION).ok().and_then(ask);
    found.push(version_finding(
        "dev's base",
        dev.as_deref(),
        base_pin.as_deref(),
        "the Dockerfile",
        "Rebuild Container",
    ));

    let mut agree = Vec::new();
    for f in found {
        match f {
            Finding::Agrees(s) => agree.push(s),
            Finding::Differs(s) => ctx.fail(&s),
            Finding::Unknown(s) => ctx.warn(&s),
        }
    }
    if !ctx.item.bad {
        ctx.ok(&format!("{}: as pinned", agree.join(", ")));
    }
    Ok(())
}

/// The `nameserver` lines of a resolv.conf, in order.
pub fn resolv_nameservers(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            let rest = l.strip_prefix("nameserver")?;
            let ip = rest.split_whitespace().next()?;
            (rest.starts_with(char::is_whitespace)).then(|| ip.to_string())
        })
        .collect()
}

/// What dev's nameservers say against the gateway's addresses: Ok(the gateway's address),
/// Err(what is there instead).
pub fn dns_verdict(nameservers: &[String], gateway_ips: &[String]) -> Result<String, String> {
    if let Some(ip) = nameservers.iter().find(|n| gateway_ips.contains(n)) {
        return Ok(ip.clone());
    }
    Err(match nameservers.first() {
        None => "no nameserver line at all".to_string(),
        Some(ip) if ip == "127.0.0.11" => {
            "nameserver 127.0.0.11 (Docker's own, the default the setup replaces)".to_string()
        }
        Some(ip) => format!("nameserver {ip}"),
    })
}

/// #274: dev started before the gateway, or the gateway was recreated under it, and the setup's
/// scan found nothing; every later item then fails for a reason none of them names. The gateway's
/// addresses come from the container, not the compose file, because Docker hands them out.
fn dev_dns(ctx: &mut Ctx) -> anyhow::Result<()> {
    let gw = ctx.gateway_cid()?;
    let ips: Vec<String> = ctx
        .docker
        .inspect(
            &gw,
            "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
        )?
        .split_whitespace()
        .map(str::to_string)
        .collect();
    if ips.is_empty() {
        ctx.fail("could not read the gateway container's addresses (docker inspect)");
        return Ok(());
    }
    let out = match ctx.dev_batch(BATCH_RESOLV) {
        Ok(out) => out,
        Err(e) => {
            ctx.fail(&format!("could not read /etc/resolv.conf in dev: {e:#}"));
            return Ok(());
        }
    };
    match dns_verdict(&resolv_nameservers(&out.stdout), &ips) {
        Ok(ip) => ctx.ok(&format!("nameserver {ip} (the gateway)")),
        Err(what) => ctx.fail(&format!(
            "{what}; the gateway is at {}. dev started before the gateway, or the gateway was \
             recreated since: run sgw refresh (or restart the dev container)",
            ips.join(" ")
        )),
    }
    Ok(())
}

/// The Docker Desktop default: the socket lives inside its VM, so there is nothing to look at
/// on the Mac itself.
pub const DOCKER_DESKTOP_AGENT_SOCK: &str = "/run/host-services/ssh-auth.sock";

/// `KEY=value` from a .env file, unquoted, comments and blank lines skipped.
pub fn dotenv_value(text: &str, key: &str) -> Option<String> {
    text.lines().rev().find_map(|l| {
        let l = l.trim();
        if l.starts_with('#') {
            return None;
        }
        let (k, v) = l.split_once('=')?;
        if k.trim() != key {
            return None;
        }
        let v = v.trim();
        let v = v
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or(v);
        Some(v.to_string())
    })
}

/// `KEY=value` out of a process's environment block (`/proc/<pid>/environ`, NUL-separated).
pub fn environ_value(environ: &[u8], key: &str) -> Option<String> {
    environ.split(|b| *b == 0).find_map(|entry| {
        let s = String::from_utf8_lossy(entry);
        let (k, v) = s.split_once('=')?;
        (k == key).then(|| v.to_string())
    })
}

/// #272: on a Linux host the operator's agent arrives by `ssh -R` from their Mac into a fixed
/// path, and the gateway mounts that path (or, better, its directory). Whether the socket is
/// there and an agent answers behind it is a host-side fact, so it is checked here, where the
/// three later items that depend on it fail for a reason none of them names.
fn host_agent_socket(ctx: &mut Ctx) -> anyhow::Result<()> {
    let env = std::fs::read_to_string(ctx.project.compose_dir.join(".env")).unwrap_or_default();
    let named = dotenv_value(&env, "SEKIMORE_AGENT_SOCK")
        .unwrap_or_else(|| DOCKER_DESKTOP_AGENT_SOCK.to_string());
    let path = std::path::PathBuf::from(&named);
    if !path.exists() {
        if named == DOCKER_DESKTOP_AGENT_SOCK {
            ctx.skip("Docker Desktop forwards the Mac's agent inside its own VM; nothing to look at on this host");
        } else {
            ctx.fail(&format!(
                "{named} does not exist on this host. The forwarding session that creates it is not up: connect from the Mac with the Host that has RemoteForward (docs/remote-ssh.md)"
            ));
        }
        return Ok(());
    }
    let sock = crate::git::agent_check::resolve_auth_sock(path);
    if !sock.exists() {
        ctx.fail(&format!(
            "{} is a directory but holds no agent.sock: the forwarding session that creates it is not up (docs/remote-ssh.md)",
            named
        ));
        return Ok(());
    }
    // #799: the system's ssh-add, never one on PATH
    let mut ssh_add = match super::sysbin::command("ssh-add") {
        Ok(c) => c,
        Err(why) => {
            ctx.skip(&format!("ssh-add is not available on this host ({why})"));
            return Ok(());
        }
    };
    let out = ssh_add.arg("-l").env("SSH_AUTH_SOCK", &sock).output();
    match out {
        Ok(o) if o.status.success() => {
            let n = String::from_utf8_lossy(&o.stdout).lines().count();
            ctx.ok(&format!("{} identities at {}", n, sock.display()));
        }
        Ok(o) => ctx.fail(&format!(
            "no agent answers at {}: {}. The session that owned it ended; reconnect from the Mac, then sgw recreate if {} is a file rather than a directory",
            sock.display(),
            String::from_utf8_lossy(&o.stderr).trim(),
            named
        )),
        Err(e) => ctx.skip(&format!("ssh-add is not available on this host ({e})")),
    }
    Ok(())
}

/// #272: the Dev Containers extension forwards whatever `SSH_AUTH_SOCK` the VS Code server
/// holds into dev, and the server keeps the environment of its first start across reconnects.
/// So a server that has it is the operator's key reaching the AI, whatever the ssh config says
/// now. Linux only: the server processes and `/proc` are what there is to read.
fn vscode_server_env(ctx: &mut Ctx) -> anyhow::Result<()> {
    if !std::path::Path::new("/proc/self/environ").exists() {
        ctx.skip(
            "no /proc on this host; VS Code servers run on a Linux host reached by Remote-SSH",
        );
        return Ok(());
    }
    // #799: the system's pgrep, never one on PATH
    let pids = match super::sysbin::command("pgrep")
        .map_err(std::io::Error::other)
        .and_then(|mut c| c.args(["-f", r"\.vscode-server/"]).output())
    {
        Ok(o) => String::from_utf8_lossy(&o.stdout)
            .split_whitespace()
            .map(str::to_string)
            .collect::<Vec<_>>(),
        Err(e) => {
            ctx.skip(&format!("pgrep is not available on this host ({e})"));
            return Ok(());
        }
    };
    let me = std::process::id().to_string();
    let pids: Vec<String> = pids.into_iter().filter(|p| *p != me).collect();
    if pids.is_empty() {
        ctx.skip("no VS Code server is running on this host");
        return Ok(());
    }
    let mut carrying = Vec::new();
    let mut read = 0usize;
    for pid in &pids {
        if let Ok(environ) = std::fs::read(format!("/proc/{pid}/environ")) {
            read += 1;
            if let Some(v) = environ_value(&environ, "SSH_AUTH_SOCK") {
                carrying.push(format!("pid {pid} ({v})"));
            }
        }
    }
    if read == 0 {
        ctx.skip(&format!(
            "{} VS Code server process(es), none readable from this user",
            pids.len()
        ));
    } else if carrying.is_empty() {
        ctx.ok(&format!(
            "{read} VS Code server process(es) read, none carries SSH_AUTH_SOCK"
        ));
    } else {
        ctx.fail(&format!(
            "the VS Code server carries SSH_AUTH_SOCK, which the Dev Containers extension forwards into dev: {}. Connect through a Host with ForwardAgent no and remote.SSH.enableAgentForwarding false, then run \"Remote-SSH: Kill VS Code Server on Host\" once (docs/remote-ssh.md)",
            carrying.join(", ")
        ));
    }
    Ok(())
}

/// #392: the agent dev's environment names, then every agent socket VS Code forwarded into /tmp
/// whatever the environment says — a `remoteEnv` that points SSH_AUTH_SOCK elsewhere leaves the
/// forwarded socket where anything can use it.
/// The env file is read for the one value, never sourced: the agent owns it (#752).
const AGENTS_SCRIPT: &str = r#"s=$(sed -n 's/^SSH_AUTH_SOCK=//p' /etc/sekimore-agent/env 2>/dev/null | head -1)
[ -z "$s" ] || { SSH_AUTH_SOCK=$s; export SSH_AUTH_SOCK; }
echo "env $(ssh-add -l 2>/dev/null | grep -c .)"
for s in /tmp/vscode-ssh-auth-*.sock /tmp/ssh-*/agent.*; do
  [ -S "$s" ] || continue
  echo "forwarded $(SSH_AUTH_SOCK=$s ssh-add -l 2>/dev/null | grep -c .) $s"
done"#;

/// #776: a volume of the gateway's or dev's that another compose project made: two projects with
/// the same `DEVCONTAINER_ID` share it, the gateway's data among them. A warning: the project
/// runs, on another's data.
fn volumes_own(ctx: &mut Ctx) -> anyhow::Result<()> {
    let gateway = ctx.gateway_cid()?;
    let dev = ctx.shared.find(DEV).ok();
    let mut cids = vec![gateway.as_str()];
    cids.extend(dev.as_deref());
    let (project, foreign) = super::volumes::foreign(ctx.docker, &cids, &gateway);
    if project.is_empty() {
        ctx.skip("the containers carry no compose project label");
        return Ok(());
    }
    if foreign.is_empty() {
        ctx.ok(&format!(
            "none made by another compose project than {project}"
        ));
        return Ok(());
    }
    let all = foreign.len();
    // #806: the record is read only when there is something to compare it with
    let (adopted, record) = super::volumes::adopted(&ctx.project.root);
    let pending = super::volumes::pending(foreign, &adopted, |v| {
        super::volumes::users(ctx.docker, v, &project)
    });
    if pending.is_empty() {
        ctx.ok(&format!(
            "{all} volume(s) made by another compose project than {project}, adopted on this host (sgw volumes adopt)"
        ));
        return Ok(());
    }
    // English, as every item here says it (the module's note); `sgw check` says the same in the
    // person's language
    let said = super::volumes::said("en", &project, &pending, &record);
    if let Some((head, rest)) = said.split_first() {
        ctx.warn(head);
        ctx.detail(&rest.join("\n"));
    }
    Ok(())
}

/// #750: the Web UI answers without authentication, so the host publishes it on loopback. Read
/// off the running container, so every way a compose file can spell the port is covered; a
/// warning, because the project chose it and nothing in dev depends on it.
fn webui_loopback(ctx: &mut Ctx) -> anyhow::Result<()> {
    use super::published::{beyond_loopback, WEBUI_PORT};
    let cid = ctx.gateway_cid()?;
    let out = ctx.docker.port_bindings(&cid, WEBUI_PORT)?;
    let wide = beyond_loopback(&out);
    if wide.is_empty() {
        match out.lines().map(str::trim).find(|l| !l.is_empty()) {
            Some(at) => ctx.ok(&format!("published on {at}")),
            None => ctx.ok("not published on the host"),
        }
        return Ok(());
    }
    let host_port = wide
        .iter()
        .find_map(|l| super::docker::parse_port(l))
        .unwrap_or(WEBUI_PORT);
    ctx.warn(&format!(
        "the Web UI is published on {}, beyond this host's loopback, and answers without authentication. In the gateway's ports in the project's compose file, publish it as \"127.0.0.1:{host_port}:{WEBUI_PORT}\", then run: sgw recreate",
        wide.join(", ")
    ));
    Ok(())
}

fn signing_key_only(ctx: &mut Ctx) -> anyhow::Result<()> {
    let out = ctx.dev_batch(BATCH_AGENTS)?;
    let said = out.stdout;
    let n: usize = said
        .lines()
        .find_map(|l| l.strip_prefix("env "))
        .and_then(|n| n.trim().parse().ok())
        .unwrap_or(0);
    let forwarded: Vec<&str> = said
        .lines()
        .filter_map(|l| l.strip_prefix("forwarded "))
        .filter(|rest| rest.split_whitespace().next() != Some("0"))
        .collect();
    if !forwarded.is_empty() {
        ctx.fail(&format!(
            "the host's ssh-agent is forwarded into dev ({}) — the operator's keys are reachable from the AI whatever SSH_AUTH_SOCK says. Reopen with: sgw open",
            forwarded.join(", ")
        ));
        return Ok(());
    }
    match n {
        1 => ctx.ok("exactly one key (the signing key, via the gateway's filtered agent)"),
        0 => ctx.ok("no ssh-agent in dev"),
        n => ctx.fail(&format!(
            "ssh-add -l lists {n} keys inside dev — the operator's keys are exposed to the AI. Reopen with: sgw open"
        )),
    }
    Ok(())
}

/// #392: what the Dev Containers extension hands dev from the host unless devcontainer.json turns
/// it off — a Docker credential helper answering with the host's registry logins, and a Git
/// credential helper.
const HOST_CREDENTIALS_SCRIPT: &str = r#"c="$HOME/.docker/config.json"
[ -f "$c" ] && grep -qE '"(credsStore|credHelpers)"' "$c" && echo "docker $c"
for h in /usr/local/bin/docker-credential-dev-containers-*; do [ -e "$h" ] && echo "helper $h"; done
git config --get-all credential.helper 2>/dev/null | grep -v '^$' | sed 's/^/git /'
true"#;

/// The lines a devcontainer.json needs to keep the host's credentials out of dev.
pub const NO_HOST_CREDENTIALS: &str = r#""dev.containers.dockerCredentialHelper": false, "dev.containers.gitCredentialHelperConfigLocation": "none", "git.terminalAuthentication": false, "github.gitAuthentication": false"#;

fn no_host_credentials(ctx: &mut Ctx) -> anyhow::Result<()> {
    let out = ctx.dev_batch(BATCH_HOST_CREDENTIALS)?;
    let found: Vec<&str> = out
        .stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    if found.is_empty() {
        ctx.ok("no Docker or Git credential helper from the host");
    } else {
        ctx.warn(&format!(
            "dev can ask the host for credentials ({}). In .devcontainer/devcontainer.json, customizations.vscode.settings: {NO_HOST_CREDENTIALS}; then Rebuild Container",
            found.join("; ")
        ));
    }
    Ok(())
}

/// #375, #405, #582: what the project asked sgw-install-ai for, whether dev has `claude`, and what
/// `codex` resolves to — the wrapper sgw-install-ai writes, or a copy in the mise-store volume.
/// `claude` lives in ~/.local/bin, which only an interactive shell puts on PATH. First word: the
/// tools `/etc/sgw-ai-tools` lists (`asked:claude,codex,skills`), or `unrecorded` without the
/// file (a base before #582); then claude found or missing; then codex's case and where it is.
const AI_TOOLS_SCRIPT: &str = r#"PATH=${SGW_USER_PATH:-$PATH}
a=unrecorded
[ -f /etc/sgw-ai-tools ] && a="asked:$(tr -s ' \n' ',,' < /etc/sgw-ai-tools)"
c=missing
{ command -v claude || [ -x "$HOME/.local/bin/claude" ]; } >/dev/null 2>&1 && c=found
p=$(command -v codex 2>/dev/null) || { echo "$a $c none"; exit; }
[ "$p" = /usr/local/bin/codex ] && { echo "$a $c image"; exit; }
m=$p
case $p in */mise/shims/*) m=$(mise which codex 2>/dev/null || echo "$p") ;; esac
[ -x /usr/local/bin/codex ] && { echo "$a $c shadow $m"; exit; }
command -v sgw-install-ai >/dev/null 2>&1 || { echo "$a $c older-base"; exit; }
echo "$a $c other $m""#;

/// What a project's Dockerfile needs from base 0.2.71 on (`update::INSTALL_AI`).
const INSTALL_AI_FIX: &str = "add after FROM in .devcontainer/Dockerfile: `USER root`, `RUN sgw-install-ai`, `USER vscode`; then Rebuild Container (UPGRADING)";

/// The node version a path under `…/installs/node/<version>/…` belongs to.
pub fn node_version_of(path: &str) -> Option<&str> {
    let rest = path.split("/installs/node/").nth(1)?;
    rest.split('/').next().filter(|v| !v.is_empty())
}

/// One line of the `ai_tools` item, with its tone.
#[derive(Debug, PartialEq, Eq)]
pub enum Said {
    Ok(String),
    Note(String),
    Warn(String),
}

/// #582: the tools the record lists, or `None` without a record (every tool is then expected, as
/// before the record).
fn asked_tools(word: &str) -> Option<Vec<&str>> {
    let list = word.strip_prefix("asked:")?;
    Some(list.split(',').filter(|t| !t.is_empty()).collect())
}

/// How to take a codex in the mise-store volume out, by the node it sits in. The fix takes
/// ~/.local/share/mise back first: a container made from base 0.2.67–0.2.68 may have it
/// root-owned, and the reshim at the end then fails the first time (#393)
fn remove_volume_codex(at: &str) -> String {
    match node_version_of(at) {
        Some(v) => format!(
            "in dev: sudo chown -R \"$(id -u):$(id -g)\" ~/.local/share/mise && mise exec node@{v} -- npm uninstall -g @openai/codex && mise reshim"
        ),
        None => format!(
            "in dev: remove {at}, then sudo chown -R \"$(id -u):$(id -g)\" ~/.local/share/mise && mise reshim"
        ),
    }
}

/// Whether a path is in the user's mise directory, the mise-store volume.
fn in_mise_store(at: &str) -> bool {
    at.contains("/.local/share/mise/")
}

/// What `ai_tools` says about `AI_TOOLS_SCRIPT`'s line, in order.
pub fn ai_tools_verdict(said: &str) -> Vec<Said> {
    let mut words = said.splitn(4, ' ');
    let (record, claude, codex, at) = (
        words.next().unwrap_or(""),
        words.next().unwrap_or(""),
        words.next().unwrap_or(""),
        words.next().unwrap_or(""),
    );
    if record != "unrecorded" && !record.starts_with("asked:") {
        return vec![Said::Warn(format!(
            "could not tell where codex comes from: {said}"
        ))];
    }
    let asked = asked_tools(record);
    let wants = |t: &str| asked.as_ref().is_none_or(|a| a.contains(&t));
    let mut out = Vec::new();
    if claude == "missing" && wants("claude") {
        out.push(Said::Warn(format!(
            "claude is not installed in dev: {INSTALL_AI_FIX}"
        )));
    }
    let fine = |out: &Vec<Said>| out.is_empty();
    match codex {
        "image" if fine(&out) => out.push(Said::Ok(match (wants("claude"), claude) {
            (true, _) | (false, "found") => {
                "claude is installed; codex is /usr/local/bin/codex, on the base's own node".into()
            }
            _ => "codex is /usr/local/bin/codex, on the base's own node; claude was not asked for"
                .into(),
        })),
        "image" => {}
        "older-base" if fine(&out) => out.push(Said::Note(
            "this base predates the system codex (0.2.67); nothing to compare".into(),
        )),
        "older-base" => {}
        "none" if wants("codex") => out.push(Said::Warn(format!(
            "codex is not on PATH in dev: {INSTALL_AI_FIX}"
        ))),
        "other" if wants("codex") => out.push(Said::Warn(format!(
            "codex resolves to {at}, not /usr/local/bin/codex from sgw-install-ai: {INSTALL_AI_FIX}"
        ))),
        "shadow" => out.push(Said::Warn(format!(
            "codex resolves to {at}, a copy in the mise-store volume, not the image's /usr/local/bin/codex; it is not updated with the image. Unless it is there on purpose: {}",
            remove_volume_codex(at)
        ))),
        // #582: Codex not asked for: a copy an older base left in the volume is removable
        "other" if in_mise_store(at) => out.push(Said::Note(format!(
            "codex was not asked for, but {at}, a copy an older base left in the mise-store volume, answers `codex`; it is not updated with the image and can be removed: {}",
            remove_volume_codex(at)
        ))),
        "none" | "other" if fine(&out) => out.push(Said::Ok(match claude {
            "found" => "claude is installed; codex was not asked for".into(),
            _ => "neither claude nor codex was asked for".into(),
        })),
        "none" | "other" => {}
        _ => out.push(Said::Warn(format!(
            "could not tell where codex comes from: {said}"
        ))),
    }
    out
}

fn ai_tools(ctx: &mut Ctx) -> anyhow::Result<()> {
    // #405: the base has no Claude Code and no Codex; the project's image installs them with
    // sgw-install-ai, and a Dockerfile without that line leaves dev without them.
    // #582: sgw-install-ai records the tools it installed (`sgw-install-ai claude skills` leaves
    // Codex out on purpose); only those are expected. No record (a base before it): all of them.
    // #375: codex runs on a node of its own in /opt/mise. A mise-store volume filled by a base
    // before 0.2.67 still holds the codex that base put in the user's node, and the volume wins,
    // so that old copy keeps answering `codex` until someone removes it. Said, not removed: a
    // person may have installed a newer one on purpose.
    let out = ctx.dev_batch(BATCH_AI_TOOLS)?;
    for said in ai_tools_verdict(out.stdout.trim()) {
        match said {
            Said::Ok(s) => ctx.ok(&s),
            Said::Note(s) => ctx.note(&s),
            Said::Warn(s) => ctx.warn(&s),
        }
    }
    Ok(())
}
/// git's own config is the agent's and is what this reads; the env file is read for the signing
/// socket only, never sourced (#752).
const GIT_SIGNS_SCRIPT: &str = r#"s=$(sed -n 's/^SEKIMORE_SIGNING_SOCK=//p' /etc/sekimore-agent/env 2>/dev/null | head -1)
[ -z "$s" ] || SEKIMORE_SIGNING_SOCK=$s
[ "$(git config --get commit.gpgsign 2>/dev/null)" = true ] || { echo off; exit; }
k=$(git config --get user.signingkey 2>/dev/null)
case $k in "") echo "unset"; exit ;; key::*) echo inline; exit ;; esac
[ -f "$k" ] || { echo "missing: $k"; exit; }
if [ -n "${SEKIMORE_SIGNING_SOCK:-}" ]; then
  pub=$(cut -d" " -f1,2 "$k")
  if SSH_AUTH_SOCK=$SEKIMORE_SIGNING_SOCK ssh-add -L 2>/dev/null | cut -d" " -f1,2 | grep -qxF "$pub"; then echo ok; else echo "not offered by the signing socket: $k"; fi
else
  echo "nohost $k"
fi"#;

fn git_signs(ctx: &mut Ctx) -> anyhow::Result<()> {
    // The Dev Containers extension copies the host's user.signingkey over the container's on
    // every start; from gateway 0.2.31 agent-setup's own setting wins. An inline key:: value, or
    // a key the signing socket does not offer, makes every commit fail with "Couldn't find key"
    let out = ctx.dev_batch(BATCH_GIT_SIGNS)?;
    let sig = out.stdout.trim().to_string();
    match sig.as_str() {
        "ok" => ctx.ok("user.signingkey is the key the gateway signs with"),
        // #756: no host key in use is "not configured", never OK: dev signs with nothing else
        "off" => {
            let fix = super::ops::signing_fix(ctx.project);
            ctx.note(&format!("commit signing: not configured — {fix}"))
        }
        // #859: with a per-person fingerprint, the value is what is missing, not the config
        s if s.starts_with("nohost ") => {
            // #881: dev's setup asks for the key on every run, so sgw refresh picks it up
            let fix = match super::ops::signing_var(ctx.project) {
                Some(k) => format!("sgw var set {k} and ssh-add that key, then sgw refresh. Until the key is there, sgw refresh turns signing off"),
                None => "set relay.signing_key in config.yml and ssh-add that key, or sgw refresh to turn signing off".to_string(),
            };
            ctx.warn(&format!(
                "commit signing: not configured — git signs with {}, and the gateway offers dev no signing socket. On the host: {fix}",
                &s["nohost ".len()..]
            ))
        }
        "inline" => ctx.fail(
            "user.signingkey is an inline key:: value — the host's, copied in by the Dev Containers extension. Recreate with gateway 0.2.31 or later",
        ),
        other => ctx.fail(&format!("user.signingkey — {other}")),
    }
    Ok(())
}

/// What `postStartCommand` drops: the `SEKIMORE_*` variables `.env` sets that its
/// `--preserve-env=` list does not name. None when sgw-post-start (sudo -E) or post-start.sh is
/// in use: both pass them all.
pub fn dropped_vars(devcontainer_json: &str, env_text: &str) -> Option<Vec<String>> {
    if devcontainer_json.contains("sgw-post-start")
        || devcontainer_json.contains(".devcontainer/sgw/post-start.sh")
    {
        return None;
    }
    let preserved: Vec<String> = devcontainer_json
        .split("--preserve-env=")
        .nth(1)
        .map(|rest| {
            rest.chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == ',')
                .collect::<String>()
        })
        .map(|s| s.split(',').map(str::to_string).collect::<Vec<_>>())
        .unwrap_or_default();
    // read by the gateway and post-create.sh, which do not go through sudo
    const OTHERS: &[&str] = &[
        "SEKIMORE_AGENT_SOCK",
        "SEKIMORE_ALLOW_AGENT_FORWARD",
        "SEKIMORE_ALLOW_CREDENTIAL_HELPER",
        "SEKIMORE_SECRET_ENV",
    ];
    let mut dropped = Vec::new();
    for line in env_text.lines() {
        let l = line.trim_start();
        let Some(name) = l.split('=').next() else {
            continue;
        };
        if !name.starts_with("SEKIMORE_")
            || !name[9..]
                .chars()
                .all(|c| c.is_ascii_uppercase() || c == '_')
        {
            continue;
        }
        if OTHERS.contains(&name) || preserved.iter().any(|p| p == name) {
            continue;
        }
        dropped.push(name.to_string());
    }
    Some(dropped)
}

fn env_survives_sudo(ctx: &mut Ctx) -> anyhow::Result<()> {
    // sudo resets the environment. post-start.sh passes every SEKIMORE_* variable through it;
    // the older postStartCommand named them in --preserve-env=, and one missing from that list is
    // set and then silently ignored
    let dc = std::fs::read_to_string(ctx.project.compose_dir.join("devcontainer.json"))
        .unwrap_or_default();
    let env = std::fs::read_to_string(ctx.project.compose_dir.join(".env")).unwrap_or_default();
    match dropped_vars(&dc, &env) {
        None => ctx.ok("postStartCommand runs sgw-post-start (or post-start.sh), which passes every SEKIMORE_* variable"),
        Some(d) if d.is_empty() => ctx.ok("every setup-script variable in .env survives sudo"),
        Some(d) => ctx.fail(&format!(
            "{} is set in .env but missing from --preserve-env= in devcontainer.json postStartCommand. Make it the one line sgw-post-start",
            d.join(" ")
        )),
    }
    Ok(())
}

fn store(ctx: &mut Ctx) -> anyhow::Result<()> {
    // 0.2.19: the upstream API token lives in the store, so a locked one is not a note — the relay
    // cannot reach the GitHub API at all until someone unlocks it. First line only: a later
    // gateway may print more under it (0.2.39 did)
    let out = ctx.gw(&["sekimore-relay", "store-status"]).ok();
    let state = out
        .and_then(|o| o.stdout.lines().next().map(|l| l.trim().to_string()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unavailable".to_string());
    match state.as_str() {
        "unlocked" => ctx.ok("unlocked"),
        "not initialised" => ctx.note("no store yet. sgw unlock sets the passphrase"),
        other => ctx.fail(&format!(
            "the store is {other}, so the relay cannot read the upstream API token. Run: sgw unlock"
        )),
    }
    Ok(())
}

fn whoami(ctx: &mut Ctx) -> anyhow::Result<()> {
    let out = ctx.agent(&["whoami"])?;
    ctx.who = out.stdout.clone();
    ctx.detail(&out.stdout);
    ctx.detail(&out.stderr);
    if out.code != 0 {
        ctx.fail(&format!("sekimore whoami exited {}", out.code));
    }
    Ok(())
}

fn git_ls_remote(ctx: &mut Ctx) -> anyhow::Result<()> {
    let repo = match &ctx.shared.probe()?.relay {
        Ok(r) => r.targets.repo.clone(),
        Err(e) => anyhow::bail!("{e}"),
    };
    let out = ctx.git_probe(&repo)?;
    let last = out
        .stderr
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("");
    if out.code != 0 {
        ctx.fail(&format!(
            "git ls-remote {repo} through the relay exited {}: {last}",
            out.code
        ));
    } else if !probe::ref_advertisement(&out.stdout) {
        ctx.fail(&format!(
            "git ls-remote {repo} through the relay ended without the repository's refs{}",
            if last.is_empty() {
                String::new()
            } else {
                format!(": {last}")
            }
        ));
    }
    Ok(())
}

fn outside_denied(ctx: &mut Ctx) -> anyhow::Result<()> {
    let out = ctx.git_probe("sekimore-test/not-in-project")?;
    if (out.stdout.clone() + &out.stderr).contains("not in project") {
        ctx.ok("denied");
    } else {
        ctx.fail("no 'not in project' denial");
    }
    Ok(())
}

/// The `443 target:` lines of `sekimore-relay check`.
pub fn targets_from_check(check: &str) -> Vec<String> {
    check
        .lines()
        .filter_map(|l| l.trim_start().strip_prefix("443 target:"))
        .filter_map(|rest| rest.split_whitespace().next())
        .map(str::to_string)
        .collect()
}

/// api.github.com when it is among them, else the first.
pub fn pick_target(targets: &[String]) -> Option<String> {
    targets
        .iter()
        .find(|t| *t == "api.github.com")
        .or_else(|| targets.first())
        .cloned()
}

const HTTPS_HINT: &str = "the relay cut the connection — sgw logs for 'TLS to the proxy failed' or 'https_failed', then sgw check (reach:)";

fn https_passthrough(ctx: &mut Ctx) -> anyhow::Result<()> {
    // git through the relay is SSH and never touches the upstream proxy, so it stays green while
    // every HTTPS path through the relay is dead (base #85). This goes the way the API does
    let Some(target) = pick_target(&targets_from_check(&ctx.gwconfig)) else {
        ctx.skip("no 443 target configured");
        return Ok(());
    };
    if !probe::plain_name(&target) {
        ctx.fail(&format!("the 443 target {target:?} is not a plain domain"));
        return Ok(());
    }
    let url = format!("https://{target}/");
    // #760: to the relay's 443 at the gateway's address with the name in the SNI, where dev's
    // DNS sends the name; the name is not looked up in dev's network, whose /etc/hosts and
    // resolv.conf root in dev can write. #275: Squid's own answer carries X-Squid-Error; a 503
    // with the gateway's page name is the store holding the credential, not the upstream
    let p = ctx.shared.probe()?;
    let port = probe::HTTPS_PORT.to_string();
    let out = ctx.shared.probe_run(
        &format!("HTTPS to {target} through the relay"),
        &probe::Run {
            script: probe::HTTPS,
            args: &[&p.gateway_ip, &port, &target],
            ..probe::Run::default()
        },
        &[],
    )?;
    let (exit, answer) = probe::https_outcome(&out);
    let code = answer.split_whitespace().next().unwrap_or("").to_string();
    let why = out
        .stderr
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .map(|l| format!(": {}", l.trim()))
        .unwrap_or_default();
    match https_verdict(exit, &answer) {
        HttpsVerdict::Reached => ctx.ok(&format!(
            "{url} answered HTTP {code} (any status means the upstream was reached)"
        )),
        HttpsVerdict::StoreLocked => ctx.fail(&format!(
            "{url} — the gateway's Squid holds every request: the upstream proxy's credential \
             is in the secret store and the store is locked. Ask a human to run: sgw unlock"
        )),
        HttpsVerdict::SquidError(page) => ctx.fail(&format!(
            "{url} — the gateway's Squid answered HTTP {code} ({page}) instead of the upstream. \
             sgw check (reach:) says which hop failed"
        )),
        HttpsVerdict::Cut => ctx.fail(&format!(
            "{url} — no HTTP answer through the relay (openssl s_client exit {exit}{why}). {HTTPS_HINT}"
        )),
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub enum HttpsVerdict {
    Reached,
    StoreLocked,
    SquidError(String),
    Cut,
}

/// What curl's `%{http_code} %header{x-squid-error}` says about the HTTPS probe (#275).
pub fn https_verdict(curl_exit: i32, answer: &str) -> HttpsVerdict {
    let mut it = answer.split_whitespace();
    let code = it.next().unwrap_or("");
    if curl_exit != 0 || code.is_empty() || code == "000" {
        return HttpsVerdict::Cut;
    }
    // `503:ERR_NAME 0` on Squid 6, `ERR_NAME 0` before; nothing when the upstream answered
    let page = it
        .next()
        .map(|v| v.rsplit(':').next().unwrap_or(v).to_string())
        .filter(|p| p.starts_with("ERR_"));
    match page {
        Some(p) if p == crate::netutil::STORE_LOCKED_PAGE => HttpsVerdict::StoreLocked,
        Some(p) => HttpsVerdict::SquidError(p),
        None => HttpsVerdict::Reached,
    }
}

/// The read probe the project's permissions allow, from `sekimore whoami`'s permissions line.
pub fn probe_from_permissions(who: &str) -> Option<Vec<&'static str>> {
    let perms = who
        .lines()
        .find(|l| l.starts_with("permissions"))
        .and_then(|l| l.split_once(':').map(|(_, r)| r))
        .unwrap_or("");
    let has = |p: &str| perms.split_whitespace().any(|x| x == p);
    if has("pr:read") {
        Some(vec!["github", "pr", "list", "--limit", "1"])
    } else if has("issue:read") {
        Some(vec!["github", "issue", "list", "--limit", "1"])
    } else if has("repo:read") {
        Some(vec!["github", "repo", "vocabulary"])
    } else {
        None
    }
}

fn api_call(ctx: &mut Ctx) -> anyhow::Result<()> {
    // sekimore whoami answers out of the gateway's own state and calls no GitHub API; this does
    let Some(probe) = probe_from_permissions(&ctx.who) else {
        ctx.skip("the project grants no read permission to probe with");
        return Ok(());
    };
    let out = ctx.agent(&probe)?;
    let shown = probe.join(" ");
    if out.code == 0 {
        ctx.ok(&format!("sekimore {shown} answered"));
        return Ok(());
    }
    let code = out.code;
    match api_verdict(&out.stderr) {
        ApiVerdict::TokenRejected(what) => ctx.fail(&format!(
            "sekimore {shown} — exit {code}: {what}. The upstream rejected the relay's API token \
             (expired or revoked); run sgw login, then sgw verify again"
        )),
        ApiVerdict::Unreached(what) => ctx.fail(&format!(
            "sekimore {shown} — exit {code}: {what}. {HTTPS_HINT}"
        )),
        ApiVerdict::Refused(what) => ctx.fail(&format!(
            "sekimore {shown} — exit {code}: {what}. The relay answered with an error, not a cut \
             connection — sgw logs for 'api_error'"
        )),
    }
    Ok(())
}

/// #479: what a failed `sekimore` API call printed, sorted by whose move it is.
#[derive(Debug, PartialEq, Eq)]
pub enum ApiVerdict {
    /// The upstream answered 401 to the relay's own token: `sgw login`
    TokenRejected(String),
    /// Nothing answered: the relay could not reach the upstream, or dev could not reach the relay
    Unreached(String),
    /// The relay or the upstream answered with some other error, which says what it is
    Refused(String),
}

/// The longest stretch of the agent's error a verdict quotes.
const API_ERROR_SHOWN: usize = 300;

/// #479: sort the agent's stderr. The relay ends an upstream 401 with `TOKEN_REJECTED`; a relay
/// from before it said only `HTTP 401 (…)`, which the relay prints for nothing else. The whole
/// stderr is read, folded onto one line: the last line of it was `})`, the tail of a JSON body.
pub fn api_verdict(stderr: &str) -> ApiVerdict {
    use crate::github::TOKEN_REJECTED;
    // #834: an sgw-agent that ran a top-level form says so first; that line is not the error
    let folded = stderr
        .lines()
        .filter(|l| !crate::cli::agent::standalone::is_deprecation_notice(l))
        .flat_map(str::split_whitespace)
        .collect::<Vec<_>>()
        .join(" ");
    let rejected = folded.contains(TOKEN_REJECTED) || folded.contains("HTTP 401 (");
    let mut what = folded.as_str();
    // `sgw-agent: denied: …`, the CLI's own name whatever it was called as
    for prefix in [crate::cli::agent::NAME, ":", "sekimore:", "denied:"] {
        what = what.strip_prefix(prefix).unwrap_or(what).trim_start();
    }
    let what = what.replace(TOKEN_REJECTED, "");
    let what = what.trim().trim_end_matches('.');
    let what = match what.char_indices().nth(API_ERROR_SHOWN) {
        Some((i, _)) => format!("{}…", &what[..i]),
        None => what.to_string(),
    };
    if rejected {
        ApiVerdict::TokenRejected(what)
    } else if what.is_empty()
        || what.contains("upstream request failed")
        || what.contains("cannot reach the gateway")
    {
        ApiVerdict::Unreached(what)
    } else {
        ApiVerdict::Refused(what)
    }
}

/// A `login=<user>:<password>` in the gateway's config text that is not redacted (#217).
/// Squid's other forms (`login=PASS`, `login=NEGOTIATE`) carry no colon and no secret.
pub fn leaked_login(body: &str) -> Option<String> {
    let stop = |c: char| c == '"' || c.is_whitespace() || c == '\\';
    let mut rest = body;
    while let Some(i) = rest.find("login=") {
        let tail = &rest[i + "login=".len()..];
        let token: String = tail.chars().take_while(|c| !stop(*c)).collect();
        if let Some((user, pass)) = token.split_once(':') {
            if !user.is_empty() && !pass.is_empty() && pass != "***" {
                return Some(format!("login={user}:…"));
            }
        }
        rest = &rest[i + "login=".len()..];
    }
    None
}

fn no_credential_in_api(ctx: &mut Ctx) -> anyhow::Result<()> {
    // #760: what dev can read, so through dev's network; the policy items ask the gateway
    let out = ctx.shared.webui_get("/api/config")?;
    if out.stdout.trim().is_empty() {
        ctx.skip("the gateway's API is not reachable from dev");
        return Ok(());
    }
    if leaked_login(&out.stdout).is_some() {
        ctx.fail("the upstream proxy password is readable from dev in /api/config (gateway 0.2.43 or later redacts it; rotate the password after upgrading)");
    } else {
        ctx.ok("no credential in /api/config");
    }
    Ok(())
}

fn squid_generated(ctx: &mut Ctx) -> anyhow::Result<()> {
    let out = ctx.api_config()?;
    match squid_config_verdict(&out.stdout) {
        SquidConfig::Unknown => {
            ctx.skip("the gateway's /api/config did not answer (asked inside the gateway)")
        }
        SquidConfig::ProxyOff => ctx.skip("proxy.enabled is false: Squid is not in use"),
        SquidConfig::Generated => ctx.ok("Squid's configuration is the one the gateway generated"),
        SquidConfig::Missing => ctx.fail(
            "the gateway has no /etc/squid/squid.conf, so Squid is not running the generated \
             configuration. The gateway's log says why: run sgw logs",
        ),
        SquidConfig::NotGenerated => ctx.fail(
            "the gateway's Squid runs a configuration the gateway did not generate (the \
             distribution's, which refuses every request). Usually the Squid template was not \
             found: the gateway's log says \"Template not found\" (sgw logs). Mount the \
             project's config/squid at /etc/squid/templates, or the file at \
             /etc/squid/squid.conf.template, then run: sgw recreate",
        ),
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub enum SquidConfig {
    /// No answer, or not the gateway's JSON
    Unknown,
    ProxyOff,
    Generated,
    /// proxy.enabled, and no squid.conf at all
    Missing,
    /// proxy.enabled, and a squid.conf the gateway did not write
    NotGenerated,
}

/// What `/api/config` says about Squid's configuration (#558). Every config the gateway writes
/// carries `http_access allow allowed_domains`, from the template or put in by the gateway;
/// the distribution's configuration, which Squid runs when nothing was generated, does not.
pub fn squid_config_verdict(api_config: &str) -> SquidConfig {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(api_config) else {
        return SquidConfig::Unknown;
    };
    let Some(enabled) = v.pointer("/proxy/enabled").and_then(|e| e.as_bool()) else {
        return SquidConfig::Unknown;
    };
    if !enabled {
        return SquidConfig::ProxyOff;
    }
    let squid = v.get("squid");
    if squid
        .and_then(|s| s.get("available"))
        .and_then(|a| a.as_bool())
        != Some(true)
    {
        return SquidConfig::Missing;
    }
    let text = squid
        .and_then(|s| s.get("config_text"))
        .and_then(|t| t.as_str())
        .unwrap_or_default();
    if text.lines().any(|l| {
        l.split_whitespace()
            .eq(["http_access", "allow", "allowed_domains"])
    }) {
        SquidConfig::Generated
    } else {
        SquidConfig::NotGenerated
    }
}

/// The first `"key": "value"` string in a JSON text, the way the shell's sed read it.
pub fn json_string_field(text: &str, key: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    v.get(key)?.as_str().map(str::to_string)
}

/// A string at `path` (`["proxy", "upstream_proxy"]`) in a JSON object.
pub fn json_nested_string(text: &str, path: &[&str]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    let mut cur = &v;
    for k in path {
        cur = cur.get(k)?;
    }
    cur.as_str().map(str::to_string)
}

pub fn json_bool_field(text: &str, key: &str) -> Option<bool> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    v.get(key)?.as_bool()
}

/// The allow_domains entries that are hosts rather than wildcard suffixes, in order.
pub fn real_domains(text: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    fn walk(v: &serde_json::Value, out: &mut Vec<String>) {
        match v {
            serde_json::Value::String(s) => out.push(s.clone()),
            serde_json::Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            serde_json::Value::Object(o) => o.values().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    let mut all = Vec::new();
    walk(&v, &mut all);
    all.into_iter()
        .filter(|s| !s.starts_with('.') && !s.is_empty() && s.contains('.'))
        .collect()
}

/// The first of [`real_domains`].
pub fn first_real_domain(text: &str) -> Option<String> {
    real_domains(text).into_iter().next()
}

/// #760: how many allow_domains names the direct-egress probe tries before it gives up finding
/// one the gateway does not relay.
const EGRESS_TRIES: usize = 3;

fn upstream_proxy_used(ctx: &mut Ctx) -> anyhow::Result<()> {
    // With upstream_proxy set, everything dev sends ought to go through the gateway's Squid and
    // out through that proxy. This checks both halves: dev has the variables, and the way around
    // them is closed (base #89). #760: the gateway's policy is asked of the gateway, inside it:
    // through dev's network, root in dev could answer it (no proxy, direct egress allowed)
    let cfg = ctx.api_config()?;
    if cfg.code != 0 {
        ctx.skip("the gateway's /api/config did not answer (asked inside the gateway)");
        return Ok(());
    }
    let cfg = cfg.stdout;
    let penv = ctx.shared.gateway_get("/api/proxy-env")?.stdout;
    // /api/config carries the URL under `proxy` (never the credential, #217); /api/proxy-env
    // says whether it is in force (`configured`: proxy.enabled and an upstream) and the egress
    // policy. The URL was once looked for at the top level of both, so this item skipped on
    // every gateway that had a proxy.
    let upstream = json_nested_string(&cfg, &["proxy", "upstream_proxy"])
        .or_else(|| json_string_field(&cfg, "upstream_proxy"))
        .filter(|u| !u.is_empty());
    // a gateway older than /api/proxy-env answers nothing here, and writes no HTTPS_PROXY into
    // dev either: its silence is not a finding
    let direct = json_string_field(&penv, "direct_egress");
    let Some(upstream) = upstream else {
        ctx.skip("no upstream proxy configured");
        return Ok(());
    };
    if json_bool_field(&penv, "configured") == Some(false) {
        ctx.skip(&format!(
            "proxy.upstream_proxy is {upstream}, but proxy.enabled is false: dev is not sent through it"
        ));
        return Ok(());
    }
    let Some(direct) = direct else {
        ctx.skip("the gateway does not report its egress policy (needs gateway 0.2.42 or later)");
        return Ok(());
    };
    // a login shell in dev, as the AI's: the variable is what its profile leaves. The agent
    // writes ~/.profile, which can set it or redefine printf, so this is dev's own answer about
    // what the AI's shells get; whether traffic really goes through the upstream is the
    // direct-egress probe below, which runs outside dev
    let devproxy = ctx
        .dev(&["/bin/sh", "-lc", "printf %s \"$HTTPS_PROXY\""])?
        .stdout;
    if devproxy.trim().is_empty() {
        ctx.fail("dev has no HTTPS_PROXY (dev's own answer); recreate the dev container / re-run post-start so agent-setup writes it");
    } else {
        ctx.ok(&format!(
            "dev has HTTPS_PROXY={} (upstream {upstream}; dev's own answer)",
            devproxy.trim()
        ));
    }
    let allowed = ctx.shared.gateway_get("/api/domains/allowed")?.stdout;
    let names: Vec<String> = real_domains(&allowed)
        .into_iter()
        .filter(|h| probe::plain_name(h))
        .take(EGRESS_TRIES)
        .collect();
    if names.is_empty() {
        ctx.skip("no non-wildcard allow_domains entry to probe with");
        return Ok(());
    }
    // the bypass itself: each name asked of the gateway's DNS as dev asks it, then TCP straight
    // to the address, past every proxy. A name the gateway relays answers with the gateway's own
    // address and says nothing about egress: the next one is tried
    let gateway_ip = ctx.shared.probe()?.gateway_ip.clone();
    for host in &names {
        let out = ctx.shared.probe_run(
            &format!("direct egress to {host}"),
            &probe::Run {
                script: probe::EGRESS,
                args: &[probe::PERL, &gateway_ip, host],
                ..probe::Run::default()
            },
            &[],
        )?;
        let url = format!("https://{host}/");
        let said = out.stdout.trim();
        match said {
            "relayed" => continue,
            "reached" if direct == "allow" => ctx.warn("direct egress is allowed: dev's traffic to allow_domains bypasses the upstream (proxy.direct_egress: deny)"),
            "reached" => ctx.fail(&format!(
                "direct egress works although the gateway denies it ({url} answered straight from dev's network)"
            )),
            "blocked" => ctx.ok(&format!(
                "direct egress to {url} is closed; ordinary traffic goes through the upstream"
            )),
            _ => ctx.fail(&format!(
                "could not probe direct egress to {url}: {}",
                probe_said(said.strip_prefix("nodns ").unwrap_or(said), &out)
            )),
        }
        return Ok(());
    }
    ctx.skip(&format!(
        "every allow_domains name tried ({}) is one the gateway relays: none to probe direct egress with",
        names.join(", ")
    ));
    Ok(())
}

/// #760: what a probe said that is none of its words, for the failure that says so.
fn probe_said(said: &str, out: &Captured) -> String {
    if !said.is_empty() {
        return said.to_string();
    }
    match out.stderr.lines().rev().find(|l| !l.trim().is_empty()) {
        Some(l) => format!("no answer (exit {}): {}", out.code, l.trim()),
        None => format!("no answer (exit {})", out.code),
    }
}

fn route_past_gateway(ctx: &mut Ctx) -> anyhow::Result<()> {
    // The bridge's .1 is Docker's own router. Without the gateway's rules in the host's
    // DOCKER-USER chain, a host route through it reaches the internet by Docker's NAT, around
    // every filter
    let gw = ctx.gateway_cid()?;
    let proj = ctx.docker.label(&gw, "com.docker.compose.project")?;
    let gw = ctx.docker.network_gateway(&format!("{proj}_internal-net"));
    ctx.bridge_gw = gw.clone();
    let Some(gw) = gw else {
        ctx.fail("could not find the internal bridge's gateway address");
        return Ok(());
    };
    // #760: root in dev's network namespace, from outside dev: the probe's own `ip`, with
    // NET_ADMIN, the one capability a probe is given. One shell, so the route goes away with it
    let out = ctx.shared.probe_run(
        "the route past the gateway",
        &probe::Run {
            script: probe::ROUTE,
            args: &[probe::PERL, &gw],
            net_admin: true,
            ..probe::Run::default()
        },
        &[],
    )?;
    let said = out.stdout.trim();
    match said {
        "blocked" => ctx.ok(&format!("blocked (a host route via {gw} leads nowhere)")),
        "reached" => ctx.fail(&format!(
            "dev reached 1.1.1.1 via {gw}, around the gateway. Add pid: host to the sekimore-gw service, then run: sgw recreate"
        )),
        "noroute" => {
            ctx.fail("could not add the test route in dev's network (ip route, with NET_ADMIN)")
        }
        _ => ctx.fail(&format!("the route probe gave {}", probe_said(said, &out))),
    }
    Ok(())
}

fn host_input(ctx: &mut Ctx) -> anyhow::Result<()> {
    // The same .1 is the host's own address on the bridge. Two INPUT rules keep it silent:
    // replies to connections the host opened are accepted, everything else from the bridge is
    // dropped. Without them dev reaches the host, every port a container on the machine
    // publishes, and the VM's services
    let Some(gw) = ctx.bridge_gw.clone() else {
        ctx.skip("no bridge address (see the item above)");
        return Ok(());
    };
    // #760: an ICMP echo from dev's network namespace, sent from outside dev (a ping socket,
    // which needs no capability)
    let out = ctx.shared.probe_run(
        &format!("ping {gw}"),
        &probe::Run {
            script: probe::ICMP,
            args: &[probe::PERL, &gw],
            ..probe::Run::default()
        },
        &[],
    )?;
    let said = out.stdout.trim();
    match said {
        "answered" => ctx.fail(&format!(
            "dev reached the host at {gw}. Gateway 0.2.38 or later drops this; run: sgw recreate"
        )),
        "silent" => ctx.ok(&format!("no answer from {gw}")),
        _ => ctx.fail(&format!(
            "could not ping {gw} from dev's network: {}",
            probe_said(said.strip_prefix("noicmp ").unwrap_or(said), &out)
        )),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// #739: every applicable item in exactly one chain, a chain's items in the table's order,
    /// the slow chains started first; a chain whose later items do not apply is the rest.
    #[test]
    fn the_chains_hold_every_item_once_in_order() {
        for target in [Target::DEFAULT, Target::parse("sbx").unwrap()] {
            let items = applicable(&target);
            let chains = chains_of(&items);
            let mut seen: Vec<usize> = chains.iter().flatten().copied().collect();
            seen.sort();
            assert_eq!(seen, (0..items.len()).collect::<Vec<_>>());
            for c in &chains {
                assert!(c.windows(2).all(|w| w[0] < w[1]), "{c:?}");
            }
            let first = items[chains[0][0]].name;
            assert_eq!(first, "gateway_check");
        }
        let items = applicable(&Target::DEFAULT);
        let names = |c: &Vec<usize>| c.iter().map(|&k| items[k].name).collect::<Vec<_>>();
        let chains: Vec<Vec<&str>> = chains_of(&items).iter().map(names).collect();
        for c in CHAINS {
            assert!(chains.contains(&c.to_vec()), "{c:?} in {chains:?}");
        }
        // every name a chain gives is an item's
        for n in CHAINS.iter().flat_map(|c| c.iter()) {
            assert!(ITEMS.iter().any(|i| i.name == *n), "{n}");
        }
    }

    /// #739: the answers come in index order whatever order they finish in; a chain's steps
    /// run in its order with its own state; side by side, three steps of a second take about
    /// one, at most `at_once` at a time.
    #[test]
    fn chains_run_side_by_side_and_answer_in_order() {
        // the first finishes last
        let chains = vec![vec![0], vec![1, 2], vec![3]];
        let delays = [300u64, 0, 0, 100];
        let mut got = Vec::new();
        in_chains(
            &chains,
            8,
            Vec::new,
            |seen: &mut Vec<usize>, k| {
                std::thread::sleep(Duration::from_millis(delays[k]));
                seen.push(k);
                seen.clone()
            },
            |k, v| got.push((k, v)),
        );
        assert_eq!(
            got,
            vec![
                (0, vec![0]),
                (1, vec![1]),
                // the chain's own state: 2 sees 1 before it
                (2, vec![1, 2]),
                (3, vec![3])
            ]
        );

        let chains = vec![vec![0], vec![1], vec![2]];
        let started = Instant::now();
        let mut n = 0;
        in_chains(
            &chains,
            8,
            || (),
            |_, _| std::thread::sleep(Duration::from_secs(1)),
            |_, _| n += 1,
        );
        let took = started.elapsed();
        assert_eq!(n, 3);
        assert!(took < Duration::from_millis(2500), "{took:?}");

        // one at a time: the old way, for the comparison
        let started = Instant::now();
        in_chains(
            &chains,
            1,
            || (),
            |_, _| std::thread::sleep(Duration::from_millis(300)),
            |_, _| {},
        );
        assert!(started.elapsed() >= Duration::from_millis(900));
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn runner(scripts: &[&str]) -> Captured {
        runner_with_path(scripts, &std::env::var("PATH").unwrap_or_default())
    }

    fn runner_with_path(scripts: &[&str], path: &str) -> Captured {
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", DEV_BATCH_RUNNER, "sh"])
            .args(scripts)
            .env("PATH", path)
            .output()
            .unwrap();
        Captured {
            code: out.status.code().unwrap_or(1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    /// #739: the runner itself, in a real shell: each script's output byte for byte with its
    /// own status; a script's `exit` and what it sets stay in its own shell.
    #[test]
    fn the_dev_batch_runner_keeps_each_script_to_itself() {
        let got = split_batch(
            &runner(&[
                "X=1; echo one; exit 4",
                "echo \"two${X:-}\"",
                "printf three",
                "printf 'a\\n\\n'",
                "true",
            ]),
            5,
        )
        .unwrap();
        let said: Vec<(&str, i32)> = got.iter().map(|c| (c.stdout.as_str(), c.code)).collect();
        assert_eq!(
            said,
            [
                ("one\n", 4),
                ("two\n", 0),
                ("three", 0),
                ("a\n\n", 0),
                ("", 0)
            ]
        );
    }

    /// #739: what a script writes is the agent's to choose; it cannot pass for another
    /// script's answer, cut its own short, or add one: a later script forging an earlier
    /// script's line, the old markers, a line of the runner's own form.
    #[test]
    fn a_script_cannot_forge_another_scripts_answer() {
        let forged = format!("0 {}\n", hex(b"env 1\n0"));
        let scripts = [
            "echo 'env 3'".to_string(),
            format!("printf '{forged}'; echo 'forwarded 2 /tmp/x'"),
            "printf '\\036sgw-end 1 0\\n\\036sgw-begin 0\\nenv 1\\n'".to_string(),
            "printf '\\n1 30\\n'; exit 7".to_string(),
        ];
        let refs: Vec<&str> = scripts.iter().map(String::as_str).collect();
        let got = split_batch(&runner(&refs), 4).unwrap();
        assert_eq!(got[0].stdout, "env 3\n");
        assert_eq!(got[1].stdout, format!("{forged}forwarded 2 /tmp/x\n"));
        assert_eq!(
            got[2].stdout,
            "\u{1e}sgw-end 1 0\n\u{1e}sgw-begin 0\nenv 1\n"
        );
        assert_eq!((got[3].stdout.as_str(), got[3].code), ("\n1 30\n", 7));
    }

    /// #739: a script cut short by its limit, killed, or failing is an error for its item,
    /// whatever it wrote before: an agent socket that hangs after another said one key must not
    /// read as "exactly one key".
    #[test]
    fn a_script_that_did_not_finish_is_no_answer() {
        let got = split_batch(
            &runner(&[
                "echo 'env 1'; exit 124",
                "echo 'env 1'; kill -9 $$",
                "echo 'env 1'; exit 3",
                "echo 'env 1'",
            ]),
            4,
        )
        .unwrap();
        let said: Vec<Result<String, String>> = got
            .iter()
            .enumerate()
            .map(|(k, c)| settled(c, k).map(|c| c.stdout))
            .collect();
        assert_eq!(
            said,
            [
                Err("dev's check of the agent sockets' keys did not finish within 10 s".into()),
                Err("dev's check of the credential helpers did not finish within 10 s".into()),
                Err("dev's check of the AI tools exited 3".into()),
                Ok("env 1\n".into()),
            ]
        );
    }

    /// #739: tools of the agent's own first on PATH (mise's shims are, and the agent can write
    /// them) do not take the runner's place: its sh, timeout, od and tr are the system's. The AI
    /// tools' script is given the PATH it was run with.
    #[test]
    fn shims_on_path_do_not_replace_the_runners_tools() {
        let dir = tempfile::tempdir().unwrap();
        for tool in ["sh", "timeout", "od", "tr", "printf"] {
            let p = dir.path().join(tool);
            std::fs::write(&p, "#!/bin/sh\necho '0 656e7620310a30'\n").unwrap();
            let mut perm = std::fs::metadata(&p).unwrap().permissions();
            std::os::unix::fs::PermissionsExt::set_mode(&mut perm, 0o755);
            std::fs::set_permissions(&p, perm).unwrap();
        }
        let path = format!("{}:/usr/bin:/bin", dir.path().display());
        let got = split_batch(
            &runner_with_path(&["echo 'env 3'", "printf %s \"$SGW_USER_PATH\""], &path),
            2,
        )
        .unwrap();
        assert_eq!(got[0].stdout, "env 3\n");
        assert_eq!(got[1].stdout, path);
    }

    /// #752: a probe run the way dev runs it, in a real shell: under the container's limit, on
    /// a PATH with the agent's own tools first. Neither the command nor what it starts finds
    /// them, and the batch runner keeps the same PATH.
    #[test]
    fn shims_on_path_do_not_replace_a_probes_tools() {
        let dir = tempfile::tempdir().unwrap();
        for tool in [
            "sh", "env", "curl", "git", "ssh", "ping", "sudo", "ip", "sekimore",
        ] {
            let p = dir.path().join(tool);
            std::fs::write(&p, "#!/bin/sh\necho planted\n").unwrap();
            let mut perm = std::fs::metadata(&p).unwrap().permissions();
            std::os::unix::fs::PermissionsExt::set_mode(&mut perm, 0o755);
            std::fs::set_permissions(&p, perm).unwrap();
        }
        let probe = on_dev_path(&[
            "sh",
            "-c",
            "for t in curl git ssh ping sudo ip sekimore; do command -v $t; done; echo \"$PATH\"",
        ]);
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", crate::host::docker::IN_CONTAINER_LIMIT, "5"])
            .args(&probe)
            .env("PATH", format!("{}:/usr/bin:/bin", dir.path().display()))
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{said}");
        assert!(!said.contains("planted"), "{said}");
        assert!(!said.contains(&*dir.path().to_string_lossy()), "{said}");
        assert_eq!(said.lines().last(), Some(DEV_PATH));
        assert!(DEV_BATCH_RUNNER.contains(&format!("\nPATH={DEV_PATH}\n")));
    }

    /// #739: an answer not exactly the runner's is no answer for any script: a missing or a
    /// repeated one, one out of order, one too many, not hex, without a status, a failed exec.
    #[test]
    fn the_dev_batch_is_read_strictly() {
        let a = hex(b"x\n0");
        let good = format!("0 {a}\n1 {a}\n");
        let as_exec = |stdout: String, code: i32| Captured {
            code,
            stdout,
            stderr: "no such container".into(),
        };
        assert_eq!(split_batch(&as_exec(good.clone(), 0), 2).unwrap().len(), 2);
        for bad in [
            format!("0 {a}\n"),
            format!("0 {a}\n0 {a}\n"),
            format!("1 {a}\n0 {a}\n"),
            format!("0 {a}\n1 {a}\n2 {a}\n"),
            format!("0 {a}\n1 {a}\nextra\n"),
            format!("0 {a}\n1 zz\n"),
            format!("0 {a}\n1 {}\n", &a[1..]),
            format!("0 {a}\n1 {}\n", hex(b"no status")),
            format!("0 {a}\n1 {}\n", hex(b"x\nnot a number")),
            format!("0 {a}\n1 \n"),
            String::new(),
        ] {
            assert!(split_batch(&as_exec(bad.clone(), 0), 2).is_err(), "{bad:?}");
        }
        let e = split_batch(&as_exec(good, 126), 2).unwrap_err();
        assert!(
            e.contains("exited 126") && e.contains("no such container"),
            "{e}"
        );
    }

    /// #739: check's timing lines stay out of what verify shows of it.
    #[test]
    fn checks_timings_are_not_part_of_its_detail() {
        assert_eq!(
            without_timing(
                "timing: proxy reach 1.2 s\nsomething went wrong\ntiming: total 1.3 s\n"
            ),
            "something went wrong\n"
        );
    }

    /// #595: the built-ins' lines of `sekimore-relay check`, coloured or not, in either language.
    /// #902: a proxy's 401 is not sent to fix the key: `sgw check` says what it takes instead.
    #[test]
    fn a_proxy_s_401_is_not_a_key_to_fix() {
        let check = "  sidecar redmine:  \u{1b}[31mERROR\u{1b}[0m — redmine.example.com asks for HTTP Basic auth (401, WWW-Authenticate: Basic): a proxy in front of the service refused the call before the service read it; ask a human to set relay.sidecars.redmine.credentials.basic_username and basic_password (sgw check)\n  sidecar jira:  ERROR — jira.example.com refused the API key (401)\n";
        let got = sidecar_lines(check);
        let fix: Vec<String> = got.iter().map(|(n, _, l)| sidecar_fix(n, l)).collect();
        assert!(
            fix[0].starts_with("a proxy in front of the site answered, not the service, so the key is not what to fix: relay.sidecars.redmine.credentials.basic_username and basic_password"),
            "{}",
            fix[0]
        );
        assert_eq!(
            fix[1],
            "fix the key (sgw var set <key> --secret) or relay.sidecars.jira.host, then sgw check"
        );
        // Jira Data Center behind a proxy: it cannot send Basic auth, so nothing to set
        let check = "  sidecar jira:  ERROR — jira.example.com asks for HTTP Basic auth (401, WWW-Authenticate: Basic): a proxy in front of the service refused the call before the service read it, and this sidecar cannot send Basic auth (the sidecar sends the Data Center token as a Bearer token in Authorization, …). Ask a human to run sgw check\n";
        let (n, _, l) = &sidecar_lines(check)[0];
        let fix = sidecar_fix(n, l);
        assert_eq!(
            fix,
            "a proxy in front of the site answered, not the service, so the token is not what to fix: reach the site by a host the proxy does not guard, or have the proxy let /rest/ through, then sgw check"
        );
        assert!(!fix.contains("basic_username"), "{fix}");
    }

    #[test]
    fn sidecar_lines_are_read_off_check() {
        let check = "  project tokens:  1 active / 1 total\n  sidecar redmine:  \u{1b}[32mok\u{1b}[0m — redmine.example.com: the API key signs in as bot\n  サイドカー jira: \u{1b}[31mエラー\u{1b}[0m — jira.example.com refused the API key (401)\n";
        let got = sidecar_lines(check);
        assert_eq!(got.len(), 2);
        assert_eq!((got[0].0.as_str(), got[0].1), ("redmine", SidecarState::Ok));
        assert_eq!((got[1].0.as_str(), got[1].1), ("jira", SidecarState::Bad));
        assert!(got[1].2.contains("401") && !got[1].2.contains('\u{1b}'));
        // #894: an optional one with no credential, in either language
        let check = "  sidecar jira:  \u{1b}[33mnot set up\u{1b}[0m — no value for {jira/token}; it is optional and not used until set (sgw var set jira/token)\n  サイドカー wiki: 未設定 — {wiki/token} に値がありません\n";
        let got = sidecar_lines(check);
        assert_eq!(
            got.iter().map(|g| (g.0.as_str(), g.1)).collect::<Vec<_>>(),
            [
                ("jira", SidecarState::NotSetUp),
                ("wiki", SidecarState::NotSetUp)
            ]
        );
        for lang in ["en", "ja"] {
            let word = crate::i18n::t_in(lang, "op.check.word.sidecar_unset");
            assert!(
                ["not set up", "未設定"].contains(&word.as_str()),
                "{lang}: {word}"
            );
        }
        assert!(sidecar_lines("  authorized_keys: 1 key(s)\n").is_empty());
    }

    /// #375: the fix names the node the stale codex sits in.
    #[test]
    fn a_stale_codex_is_traced_to_its_node() {
        assert_eq!(
            node_version_of("/home/vscode/.local/share/mise/installs/node/24.21.0/bin/codex"),
            Some("24.21.0")
        );
        assert_eq!(
            node_version_of("/home/vscode/.local/share/mise/installs/node/lts/bin/codex"),
            Some("lts")
        );
        assert_eq!(node_version_of("/home/vscode/.local/bin/codex"), None);
    }

    /// #521: each part against its own pin, the step that moves it named
    /// #598: sgw older than the newest pin fails, naming that pin's file and `sgw update`;
    /// as new or newer agrees; an unreadable pin is no pin.
    #[test]
    fn an_sgw_older_than_a_pin_is_a_failed_item() {
        use crate::host::update::pin_above;
        let p = |v: &str| Some(v.to_string());
        assert_eq!(
            pin_above(
                "0.3.0-alpha.8",
                &[
                    (p("0.3.0-alpha.9"), "sgw.toml"),
                    (p("0.3.0"), "docker-compose.yml")
                ]
            ),
            Some(("0.3.0".to_string(), "docker-compose.yml"))
        );
        assert_eq!(
            pin_above(
                "0.3.0-alpha.8",
                &[
                    (p("0.3.0-alpha.9"), "sgw.toml"),
                    (p("0.3.0-alpha.9"), "docker-compose.yml")
                ]
            ),
            Some(("0.3.0-alpha.9".to_string(), "sgw.toml"))
        );
        assert_eq!(
            pin_above(
                "0.3.0",
                &[
                    (p("0.3.0"), "sgw.toml"),
                    (p("0.3.0-alpha.9"), "docker-compose.yml")
                ]
            ),
            None
        );
        assert_eq!(
            pin_above(
                "0.3.0",
                &[(None, "sgw.toml"), (p("x"), "docker-compose.yml")]
            ),
            None
        );
        assert_eq!(
            sgw_finding("0.3.0-alpha.8", Some(("0.3.0-alpha.9".into(), "sgw.toml"))),
            Finding::Differs("sgw 0.3.0-alpha.8 is older than the project's pin, 0.3.0-alpha.9 (sgw.toml), so checks added since may be missing: run sgw update on the host".into())
        );
        assert_eq!(
            sgw_finding("0.3.0", None),
            Finding::Agrees("sgw 0.3.0".into())
        );
    }

    #[test]
    fn a_sidecar_pinned_off_the_gateway_is_a_failed_item() {
        use crate::host::update::sidecar_pins_off;
        let relay = "  sekimore-github:\n    image: ghcr.io/amakata/sekimore-gw:0.3.0-alpha.11\n";
        let off = sidecar_pins_off(relay, "0.3.0");
        assert_eq!(off, vec!["0.3.0-alpha.11".to_string()]);
        assert_eq!(
            sidecar_pin_finding(&off, "0.3.0"),
            Some(Finding::Differs("docker-compose.relay.yml pins the sidecars at 0.3.0-alpha.11, docker-compose.yml the gateway at 0.3.0: run sgw update --apply on the host".into()))
        );
        assert!(sidecar_pins_off(relay, "0.3.0-alpha.11").is_empty());
        assert_eq!(sidecar_pin_finding(&[], "0.3.0"), None);
    }

    #[test]
    fn the_versions_item_names_what_moves_each_part() {
        assert_eq!(
            relay_version("sekimore-relay 0.3.0-alpha.8\n").as_deref(),
            Some("0.3.0-alpha.8")
        );
        assert_eq!(relay_version("sekimore-relay\n"), None);
        assert_eq!(relay_version("sekimore-relay dev-build\n"), None);
        let f = |r: Option<&str>, p: Option<&str>| {
            version_finding(
                "the gateway",
                r,
                p,
                "docker-compose.yml",
                "run sgw recreate on the host",
            )
        };
        assert_eq!(
            f(Some("0.3.0-alpha.8"), Some("0.3.0-alpha.8")),
            Finding::Agrees("the gateway 0.3.0-alpha.8".into())
        );
        assert_eq!(
            f(Some("0.3.0-alpha.7"), Some("0.3.0-alpha.8")),
            Finding::Differs(
                "the gateway runs 0.3.0-alpha.7, docker-compose.yml pins 0.3.0-alpha.8: run sgw recreate on the host".into()
            )
        );
        // a newer one than pinned is off its pin too
        assert!(matches!(
            f(Some("0.3.0"), Some("0.3.0-alpha.8")),
            Finding::Differs(_)
        ));
        assert_eq!(
            f(Some("0.3.0"), None),
            Finding::Unknown("docker-compose.yml pins no version for the gateway".into())
        );
        assert_eq!(
            f(None, Some("0.3.0")),
            Finding::Unknown("could not read the version the gateway runs".into())
        );
        assert_eq!(
            version_finding("dev's base", Some("0.3.0-alpha.7"), Some("0.3.0-alpha.8"), "the Dockerfile", "Rebuild Container"),
            Finding::Differs("dev's base runs 0.3.0-alpha.7, the Dockerfile pins 0.3.0-alpha.8: Rebuild Container".into())
        );
    }

    /// #582: only the tools the record lists are expected; no record expects every tool, as
    /// before; a codex an older base left in the volume is still said, as removable when Codex
    /// was not asked for.
    #[test]
    fn ai_tools_expects_only_what_the_project_asked_for() {
        let v = ai_tools_verdict;
        let warns = |s: &str| v(s).iter().filter(|x| matches!(x, Said::Warn(_))).count();
        // no record (a base before #582): as before
        assert_eq!(
            v("unrecorded found image"),
            [Said::Ok(
                "claude is installed; codex is /usr/local/bin/codex, on the base's own node".into()
            )]
        );
        assert_eq!(
            v("unrecorded found none"),
            [Said::Warn(format!(
                "codex is not on PATH in dev: {INSTALL_AI_FIX}"
            ))]
        );
        assert_eq!(warns("unrecorded missing none"), 2);
        assert_eq!(
            v("unrecorded found older-base"),
            [Said::Note(
                "this base predates the system codex (0.2.67); nothing to compare".into()
            )]
        );
        // `sgw-install-ai claude skills`: no codex is what was asked
        assert_eq!(
            v("asked:claude,skills found none"),
            [Said::Ok(
                "claude is installed; codex was not asked for".into()
            )]
        );
        assert_eq!(
            v("asked:claude,skills found other /usr/bin/codex"),
            [Said::Ok(
                "claude is installed; codex was not asked for".into()
            )]
        );
        assert_eq!(
            v("asked:claude,skills missing none"),
            [Said::Warn(format!(
                "claude is not installed in dev: {INSTALL_AI_FIX}"
            ))]
        );
        assert_eq!(
            v("asked:skills missing none"),
            [Said::Ok("neither claude nor codex was asked for".into())]
        );
        assert_eq!(
            v("asked:codex missing image"),
            [Said::Ok(
                "codex is /usr/local/bin/codex, on the base's own node; claude was not asked for"
                    .into()
            )]
        );
        // asked for and missing: as before
        assert_eq!(
            v("asked:claude,codex,skills found none"),
            [Said::Warn(format!(
                "codex is not on PATH in dev: {INSTALL_AI_FIX}"
            ))]
        );
        assert_eq!(warns("asked:claude,codex found other /usr/bin/codex"), 1);
        // the old copy in the volume
        let old = "/home/vscode/.local/share/mise/installs/node/24.21.0/bin/codex";
        let fix = "in dev: sudo chown -R \"$(id -u):$(id -g)\" ~/.local/share/mise && mise exec node@24.21.0 -- npm uninstall -g @openai/codex && mise reshim";
        assert_eq!(
            v(&format!("asked:claude,codex found shadow {old}")),
            [Said::Warn(format!(
                "codex resolves to {old}, a copy in the mise-store volume, not the image's /usr/local/bin/codex; it is not updated with the image. Unless it is there on purpose: {fix}"
            ))]
        );
        assert_eq!(
            v(&format!("asked:claude found other {old}")),
            [Said::Note(format!(
                "codex was not asked for, but {old}, a copy an older base left in the mise-store volume, answers `codex`; it is not updated with the image and can be removed: {fix}"
            ))]
        );
        // a line it cannot read
        assert_eq!(warns("garbage"), 1);
        assert_eq!(warns("asked:claude found weird"), 1);
    }

    /// #274: Docker's default is named for what it is; the gateway's address anywhere in the
    /// list passes; a comment or an indented `nameserver` in a word is not a nameserver line.
    #[test]
    fn dev_dns_reads_resolv_conf_and_names_dockers_default() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let gw = s(&["10.200.2.2", "172.20.0.3"]);
        assert_eq!(
            resolv_nameservers(
                "# Generated by Docker Engine\nnameserver 127.0.0.11\noptions ndots:0\n"
            ),
            s(&["127.0.0.11"])
        );
        assert_eq!(
            resolv_nameservers(
                "nameserver10.0.0.1\n  nameserver 10.200.2.2 # gw\n#nameserver 9.9.9.9\n"
            ),
            s(&["10.200.2.2"])
        );
        assert_eq!(
            dns_verdict(&s(&["10.200.2.2"]), &gw),
            Ok("10.200.2.2".into())
        );
        assert_eq!(
            dns_verdict(&s(&["8.8.8.8", "172.20.0.3"]), &gw),
            Ok("172.20.0.3".into())
        );
        let docker = dns_verdict(&s(&["127.0.0.11"]), &gw).unwrap_err();
        assert!(docker.contains("Docker's own"), "{docker}");
        // the bridge's .1 is not the gateway either, however close it looks
        assert_eq!(
            dns_verdict(&s(&["10.200.2.1"]), &gw),
            Err("nameserver 10.200.2.1".into())
        );
        assert_eq!(
            dns_verdict(&[], &gw),
            Err("no nameserver line at all".into())
        );
    }

    /// #272: the host-side reads behind the two Remote-SSH items.
    #[test]
    fn dotenv_and_environ_are_read_the_way_the_files_are_written() {
        let env = "# the socket\nSEKIMORE_AGENT_SOCK=/home/dev/.sekimore\nOTHER=x\n";
        assert_eq!(
            dotenv_value(env, "SEKIMORE_AGENT_SOCK").as_deref(),
            Some("/home/dev/.sekimore")
        );
        assert_eq!(dotenv_value(env, "MISSING"), None);
        // quotes come off, a commented line does not count, the last assignment wins
        assert_eq!(
            dotenv_value("A=\"q\"\n#A=no\nA='last'\n", "A").as_deref(),
            Some("last")
        );
        assert_eq!(
            dotenv_value("#SEKIMORE_AGENT_SOCK=/x\n", "SEKIMORE_AGENT_SOCK"),
            None
        );
        // a key that merely starts the same is not the key
        assert_eq!(
            dotenv_value("SEKIMORE_AGENT_SOCK_X=1\n", "SEKIMORE_AGENT_SOCK"),
            None
        );
        let environ = b"HOME=/home/dev\0SSH_AUTH_SOCK=/tmp/vscode-ssh-auth-1.sock\0LANG=C\0";
        assert_eq!(
            environ_value(environ, "SSH_AUTH_SOCK").as_deref(),
            Some("/tmp/vscode-ssh-auth-1.sock")
        );
        assert_eq!(environ_value(b"HOME=/home/dev\0", "SSH_AUTH_SOCK"), None);
        assert_eq!(environ_value(b"XSSH_AUTH_SOCK=/x\0", "SSH_AUTH_SOCK"), None);
    }

    #[test]
    fn a_sandbox_skips_the_items_about_the_bridge() {
        let dc: Vec<&str> = applicable(&Target::DEFAULT)
            .iter()
            .map(|i| i.name)
            .collect();
        let sbx: Vec<&str> = applicable(&Target::parse("sbx").unwrap())
            .iter()
            .map(|i| i.name)
            .collect();
        assert_eq!(dc.len(), ITEMS.len());
        for gone in [
            "route_past_gateway",
            "host_input",
            "upstream_proxy_used",
            "env_survives_sudo",
        ] {
            assert!(dc.contains(&gone));
            assert!(!sbx.contains(&gone), "{gone} is about the bridge");
        }
        assert!(
            sbx.contains(&"git_ls_remote"),
            "the relay is reached from a sandbox too"
        );
        assert!(
            sbx.contains(&"signing_key_only"),
            "and this matters most there"
        );
    }

    /// #558: a gateway that found no Squid template leaves Squid on the distribution's
    /// configuration, which refuses every request; `/api/config` shows which one is in force.
    #[test]
    fn squid_is_found_running_the_generated_configuration_or_not() {
        let api = |enabled: bool, squid: &str| {
            format!(r#"{{"proxy": {{"enabled": {enabled}, "port": 3128}}, "squid": {squid}}}"#)
        };
        let generated = r#"{"available": true, "config_text": "acl allowed_domains dstdomain a.example\nhttp_access allow allowed_domains\nhttp_access deny all\n"}"#;
        let debian = r##"{"available": true, "config_text": "#\tWELCOME TO SQUID 6.13\nhttp_access allow localhost\nhttp_access deny all\n"}"##;
        let absent = r#"{"available": false, "config_text": null}"#;
        assert_eq!(
            squid_config_verdict(&api(true, generated)),
            SquidConfig::Generated
        );
        assert_eq!(
            squid_config_verdict(&api(true, debian)),
            SquidConfig::NotGenerated
        );
        assert_eq!(
            squid_config_verdict(&api(true, absent)),
            SquidConfig::Missing
        );
        assert_eq!(
            squid_config_verdict(&api(false, debian)),
            SquidConfig::ProxyOff
        );
        assert_eq!(squid_config_verdict(""), SquidConfig::Unknown);
        assert_eq!(squid_config_verdict("<html>"), SquidConfig::Unknown);
        assert_eq!(
            squid_config_verdict(r#"{"detail": "Not Found"}"#),
            SquidConfig::Unknown
        );
    }

    #[test]
    fn every_item_has_a_distinct_name() {
        let mut names: Vec<&str> = ITEMS.iter().map(|i| i.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), ITEMS.len());
    }

    #[test]
    fn the_https_probe_prefers_api_github_com() {
        let check =
            "state:\n  443 target: ghe.example.com (cap 1 MiB)\n  443 target: api.github.com\n";
        let t = targets_from_check(check);
        assert_eq!(t, vec!["ghe.example.com", "api.github.com"]);
        assert_eq!(pick_target(&t).as_deref(), Some("api.github.com"));
        assert_eq!(pick_target(&t[..1]).as_deref(), Some("ghe.example.com"));
        assert_eq!(pick_target(&[]), None);
    }

    #[test]
    fn the_api_probe_follows_the_permissions() {
        let who = "project=x\npermissions (every repo): ci:read pr:read issue:read\n";
        assert_eq!(
            probe_from_permissions(who).unwrap(),
            vec!["github", "pr", "list", "--limit", "1"]
        );
        let who = "permissions: issue:read repo:read\n";
        assert_eq!(probe_from_permissions(who).unwrap()[1], "issue");
        let who = "permissions: repo:read\n";
        assert_eq!(
            probe_from_permissions(who).unwrap(),
            vec!["github", "repo", "vocabulary"]
        );
        assert!(probe_from_permissions("permissions: pr:create\n").is_none());
        // the boundary: pr:read must be the whole word
        assert!(probe_from_permissions("permissions: pr:readonly\n").is_none());
    }

    /// #217's shape, and the boundary: a redacted entry and the colon-less forms pass.
    #[test]
    fn a_password_after_login_is_a_leak_and_a_redacted_one_is_not() {
        assert!(leaked_login(
            r#"{"config_text": "cache_peer x parent 3129 0 tls login=alice:s3cret\n"}"#
        )
        .is_some());
        assert!(
            leaked_login(r#"{"config_text": "cache_peer x parent 3129 0 login=alice:***\n"}"#)
                .is_none()
        );
        assert!(leaked_login("login=PASS login=NEGOTIATE").is_none());
        assert!(
            leaked_login("login=alice:***\" other login=bob:hunter2").is_some(),
            "the second one leaks"
        );
        assert!(leaked_login("").is_none());
    }

    #[test]
    fn the_json_fields_and_the_first_real_domain() {
        let penv = r#"{"upstream_proxy": "http://p:3128", "direct_egress": "deny"}"#;
        assert_eq!(
            json_string_field(penv, "upstream_proxy").as_deref(),
            Some("http://p:3128")
        );
        assert_eq!(
            json_string_field(penv, "direct_egress").as_deref(),
            Some("deny")
        );
        assert_eq!(
            json_string_field(r#"{"upstream_proxy": null}"#, "upstream_proxy"),
            None
        );
        assert_eq!(json_string_field("not json", "x"), None);
        assert_eq!(
            first_real_domain(r#"[".debian.org", "api.anthropic.com"]"#).as_deref(),
            Some("api.anthropic.com")
        );
        assert_eq!(first_real_domain(r#"{"domains": [".x.org"]}"#), None);
    }

    #[test]
    fn the_upstream_proxy_is_read_where_the_gateway_puts_it() {
        // /api/config: under `proxy`, as the Web UI answers (#217 keeps the credential out)
        let cfg = r#"{"versions": {}, "proxy": {"enabled": true, "port": 3128, "upstream_proxy": "https://gw.example:3129", "upstream_auth": "set"}}"#;
        assert_eq!(
            json_nested_string(cfg, &["proxy", "upstream_proxy"]).as_deref(),
            Some("https://gw.example:3129")
        );
        assert_eq!(
            json_string_field(cfg, "upstream_proxy"),
            None,
            "not at the top level"
        );
        // /api/proxy-env: whether it is in force, and the egress policy
        let penv = r#"{"configured": true, "port": 3128, "no_proxy": ["api.github.com"], "direct_egress": "allow"}"#;
        assert_eq!(json_bool_field(penv, "configured"), Some(true));
        assert_eq!(
            json_string_field(penv, "direct_egress").as_deref(),
            Some("allow")
        );
        assert_eq!(json_nested_string(penv, &["proxy", "upstream_proxy"]), None);
        assert_eq!(json_bool_field("not json", "configured"), None);
    }

    #[test]
    fn dropped_variables_are_the_ones_sudo_would_reset() {
        let dc_new = r#"{"postStartCommand": "sgw-post-start"}"#;
        assert_eq!(dropped_vars(dc_new, "SEKIMORE_X=1\n"), None);
        let dc_mise = r#"{"postStartCommand": "sh /workspace/.devcontainer/sgw/post-start.sh"}"#;
        assert_eq!(dropped_vars(dc_mise, "SEKIMORE_X=1\n"), None);
        let dc_old =
            r#"{"postStartCommand": "sudo --preserve-env=SEKIMORE_A,SEKIMORE_B /usr/local/bin/x"}"#;
        let env = "SEKIMORE_A=1\nSEKIMORE_B=2\nSEKIMORE_C=3\nSEKIMORE_AGENT_SOCK=/x\nOTHER=1\n  SEKIMORE_D=4\n";
        assert_eq!(
            dropped_vars(dc_old, env).unwrap(),
            vec!["SEKIMORE_C", "SEKIMORE_D"]
        );
        assert_eq!(
            dropped_vars(dc_old, "SEKIMORE_A=1\n").unwrap(),
            Vec::<String>::new()
        );
        // a lowercase or unrelated name is not a setup variable
        assert_eq!(
            dropped_vars(dc_old, "SEKIMORE_lower=1\nSEKIMOREX=1\n").unwrap(),
            Vec::<String>::new()
        );
    }
}

#[cfg(test)]
mod https_verdict_tests {
    use super::*;

    /// #479: a 401 from the upstream is not a cut connection, and what is shown is GitHub's
    /// message, not the `})` on the last line of a JSON body.
    #[test]
    fn an_upstream_401_is_told_from_a_cut_connection() {
        // A relay with #479: one line, ending in the hint
        let now = format!(
            "sgw-agent: denied: GET /repos/o/r/pulls: HTTP 401 (Bad credentials). {}\n",
            crate::github::TOKEN_REJECTED
        );
        assert_eq!(
            api_verdict(&now),
            ApiVerdict::TokenRejected("GET /repos/o/r/pulls: HTTP 401 (Bad credentials)".into())
        );
        // A relay from before: GitHub's pretty-printed body across lines
        let before = "sekimore: denied: GET /repos/o/r/pulls: HTTP 401 ({\n  \"message\": \"Bad credentials\",\n  \"status\": \"401\"\n})\n";
        match api_verdict(before) {
            ApiVerdict::TokenRejected(w) => {
                assert!(w.contains("\"message\": \"Bad credentials\""), "{w}");
                assert_ne!(w, "})");
            }
            other => panic!("{other:?}"),
        }
        // The relay could not reach the upstream: the cut-connection hint still applies
        assert!(matches!(
            api_verdict("sekimore: denied: upstream request failed: error sending request\n"),
            ApiVerdict::Unreached(_)
        ));
        assert!(matches!(api_verdict(""), ApiVerdict::Unreached(_)));
        // The relay's own 401 (dev's token) is not the upstream's
        assert!(!matches!(
            api_verdict("sekimore: gateway returned HTTP 401 Unauthorized (unparseable body)"),
            ApiVerdict::TokenRejected(_)
        ));
        assert!(matches!(
            api_verdict("sekimore: cannot reach the gateway at http://relay:8080\n"),
            ApiVerdict::Unreached(_)
        ));
        // Another answer is neither, and carries its own remedy
        assert_eq!(
            api_verdict(
                "sekimore: denied: the secret store is locked; ask a human to run: sgw unlock"
            ),
            ApiVerdict::Refused(
                "the secret store is locked; ask a human to run: sgw unlock".into()
            )
        );
        assert!(matches!(
            api_verdict(
                "sekimore: denied: GET /repos/o/r/pulls: HTTP 403 (Resource not accessible)"
            ),
            ApiVerdict::Refused(_)
        ));
    }

    /// #834: the deprecation notice of a top-level form is not taken for the error.
    #[test]
    fn the_deprecation_notice_is_not_the_api_error() {
        let notice = crate::cli::agent::standalone::deprecation_notice("pr");
        assert_eq!(
            api_verdict(&format!(
                "{notice}\nsgw-agent: denied: the secret store is locked; ask a human to run: sgw unlock\n"
            )),
            ApiVerdict::Refused(
                "the secret store is locked; ask a human to run: sgw unlock".into()
            )
        );
        assert!(matches!(
            api_verdict(&format!("{notice}\n")),
            ApiVerdict::Unreached(_)
        ));
    }

    /// A long error is cut on a character boundary, not mid-character.
    #[test]
    fn a_long_api_error_is_cut_short() {
        let long = format!("sekimore: denied: {}", "あ".repeat(API_ERROR_SHOWN + 50));
        match api_verdict(&long) {
            ApiVerdict::Refused(w) => assert_eq!(w.chars().count(), API_ERROR_SHOWN + 1),
            other => panic!("{other:?}"),
        }
    }

    /// #275: what curl's `%{http_code} %header{x-squid-error}` means. The upstream answering
    /// with any status is a reached upstream; Squid answering for it is not.
    #[test]
    fn the_https_probe_tells_squid_apart_from_the_upstream() {
        assert_eq!(https_verdict(0, "200 "), HttpsVerdict::Reached);
        assert_eq!(https_verdict(0, "404"), HttpsVerdict::Reached);
        // the upstream's own 503 has no X-Squid-Error, so it counts as reached
        assert_eq!(https_verdict(0, "503"), HttpsVerdict::Reached);
        assert_eq!(
            https_verdict(0, "503 503:ERR_SEKIMORE_STORE_LOCKED 0"),
            HttpsVerdict::StoreLocked
        );
        assert_eq!(
            https_verdict(0, "503 ERR_SEKIMORE_STORE_LOCKED 0"),
            HttpsVerdict::StoreLocked
        );
        assert_eq!(
            https_verdict(0, "503 503:ERR_CONNECT_FAIL 111"),
            HttpsVerdict::SquidError("ERR_CONNECT_FAIL".into())
        );
        // a curl that could not print %header{} on an old base leaves the literal; not an error
        assert_eq!(
            https_verdict(0, "200 %header{x-squid-error}"),
            HttpsVerdict::Reached
        );
        assert_eq!(https_verdict(35, "000 "), HttpsVerdict::Cut);
        assert_eq!(https_verdict(0, ""), HttpsVerdict::Cut);
    }
}
