//! The `sgw` command line. Help text comes from `relay/locales/*.json` at runtime, like the
//! relay's (`crate::i18n`).

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::cli::color::{paint_err, Tone};
use crate::i18n::t;

use super::docker::{Docker, Sides, Tty};
use super::{approvals, open, ops, passphrase, project};

#[derive(Parser, Debug)]
#[command(
    name = "sgw",
    version,
    about = t("sgw.about"),
    disable_help_subcommand = true,
    // the commands are listed by group (host::groups), not by clap
    override_usage = "sgw [OPTIONS] <COMMAND> [ARGS]",
    arg_required_else_help = true,
    help_template = "{about-with-newline}\n{usage-heading} {usage}{after-help}{all-args}",
    after_help = super::groups::commands_help()
)]
pub struct Cli {
    /// The project (the directory that holds .devcontainer/). Default: found from the current directory
    #[arg(long, global = true, value_name = "DIR", env = "SGW_PROJECT_ROOT", help = t("sgw.project"))]
    pub project: Option<PathBuf>,
    #[arg(long = "no-tty", global = true, help = t("sgw.no_tty"))]
    pub no_tty: bool,
    #[command(subcommand)]
    pub cmd: Cmd,
}

/// `args…` on a relay passthrough: handed to `sekimore-relay <sub>` as they are.
macro_rules! passthrough {
    ($($name:ident => $key:literal),* $(,)?) => {
        #[derive(Subcommand, Debug)]
        pub enum Cmd {
            $(
                #[command(hide = true, about = t($key))]
                $name {
                    #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 0..)]
                    args: Vec<String>,
                },
            )*
            #[command(hide = true, about = t("sgw.cmd.relay"))]
            Relay {
                #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 0..)]
                args: Vec<String>,
            },
            #[command(hide = true, name = "unlock-auto", about = t("sgw.cmd.unlock_auto"))]
            UnlockAuto,
            #[command(hide = true, name = "keychain-set", about = t("sgw.cmd.keychain_set"))]
            KeychainSet,
            #[command(hide = true, about = t("sgw.cmd.recreate"))]
            Recreate {
                #[arg(long = "no-unlock", help = t("sgw.cmd.recreate.no_unlock"))]
                no_unlock: bool,
                #[arg(long, help = t("sgw.cmd.recreate.gateway"))]
                gateway: bool,
                #[arg(long, help = t("sgw.cmd.recreate.sidecars"))]
                sidecars: bool,
                #[arg(long, value_name = "HASH", help = t("sgw.cmd.approve"))]
                approve: Option<String>,
                #[arg(long = "approve-config", value_name = "SHA", help = t("sgw.cmd.approve_config"))]
                approve_config: Option<String>,
            },
            #[command(hide = true, about = t("sgw.cmd.restart"))]
            Restart {
                #[arg(long, help = t("sgw.cmd.restart.gateway"))]
                gateway: bool,
                #[arg(long, help = t("sgw.cmd.restart.sidecars"))]
                sidecars: bool,
                #[arg(long, value_name = "HASH", help = t("sgw.cmd.approve"))]
                approve: Option<String>,
                #[arg(long = "approve-config", value_name = "SHA", help = t("sgw.cmd.approve_config"))]
                approve_config: Option<String>,
            },
            #[command(hide = true, about = t("sgw.cmd.logs"))]
            Logs {
                #[arg(long, default_value_t = 100, help = t("sgw.cmd.logs.tail"))]
                tail: u32,
            },
            #[command(hide = true, about = t("sgw.cmd.audit"))]
            Audit {
                #[arg(long, default_value_t = 50, help = t("sgw.cmd.audit.tail"))]
                tail: u64,
                #[arg(long, conflicts_with = "tail", help = t("sgw.cmd.audit.all"))]
                all: bool,
            },
            #[command(hide = true, about = t("sgw.cmd.shell"))]
            Shell,
            #[command(hide = true, name = "db-stats", about = t("sgw.cmd.db_stats"))]
            DbStats {
                #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 0..)]
                args: Vec<String>,
            },
            #[command(hide = true, name = "db-prune", about = t("sgw.cmd.db_prune"))]
            DbPrune {
                #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 0..)]
                args: Vec<String>,
            },
            #[command(hide = true, name = "db-reset", about = t("sgw.cmd.db_reset"))]
            DbReset {
                #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 0..)]
                args: Vec<String>,
            },
            #[command(hide = true, name = "reload-status", about = t("sgw.cmd.reload_status"))]
            ReloadStatus,
            #[command(hide = true, name = "reload-follow", about = t("sgw.cmd.reload_follow"))]
            ReloadFollow {
                #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 0..)]
                args: Vec<String>,
            },
            #[command(hide = true, name = "reload-freeze", about = t("sgw.cmd.reload_freeze"))]
            ReloadFreeze,
            #[command(hide = true, about = t("sgw.cmd.dev"))]
            Dev {
                #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 0..)]
                args: Vec<String>,
            },
            #[command(hide = true, name = "agent-setup", about = t("sgw.cmd.agent_setup"))]
            AgentSetup,
            #[command(hide = true, name = "signing-key", about = t("sgw.cmd.signing_key"))]
            SigningKey,
            #[command(hide = true, about = t("sgw.cmd.refresh"))]
            Refresh,
            #[command(hide = true, about = t("sgw.cmd.verify"))]
            Verify {
                /// #739: how long each item took, on stderr
                #[arg(long, help = t("sgw.cmd.verify.timing"))]
                timing: bool,
            },
            #[command(hide = true, name = "redact-test", about = t("sgw.cmd.redact_test"))]
            RedactTest {
                #[arg(long, help = t("cli.redact_test.sidecar"))]
                sidecar: Option<String>,
                #[arg(help = t("sgw.cmd.redact_test.file"))]
                file: PathBuf,
            },
            #[command(hide = true, about = t("sgw.cmd.web"))]
            Web,
            #[command(hide = true, about = t("sgw.cmd.ps"))]
            Ps,
            #[command(hide = true, about = t("sgw.cmd.port"))]
            Port {
                service: String,
                #[arg(default_value_t = 8080)]
                container_port: u16,
            },
            #[command(hide = true, about = t("sgw.cmd.id"))]
            Id { service: String },
            #[command(hide = true, name = "project", about = t("sgw.cmd.project"))]
            ProjectName,
            #[command(hide = true, name = "volumes-adopt", about = t("sgw.cmd.volumes_adopt"))]
            VolumesAdopt {
                #[arg(long, value_name = "HASH", help = t("sgw.cmd.volumes_adopt.approve"))]
                approve: Option<String>,
            },
            #[command(hide = true, name = "plugin-install", about = t("sgw.cmd.plugin_install"))]
            PluginInstall {
                #[arg(value_name = "PLUGIN[@VERSION]", help = t("sgw.cmd.plugin_install.spec"))]
                spec: String,
                #[arg(long = "as", value_name = "INSTANCE", help = t("sgw.cmd.plugin_install.as"))]
                as_: Option<String>,
            },
            #[command(hide = true, name = "plugin-list", about = t("sgw.cmd.plugin_list"))]
            PluginList,
            #[command(hide = true, name = "plugin-remove", about = t("sgw.cmd.plugin_remove"))]
            PluginRemove {
                #[arg(value_name = "INSTANCE", help = t("sgw.cmd.plugin_remove.instance"))]
                instance: String,
            },
            #[command(hide = true, name = "record-reset", about = t("sgw.cmd.record_reset"))]
            RecordReset {
                #[arg(long, help = t("sgw.cmd.record_reset.yes"))]
                yes: bool,
            },
            #[command(hide = true, about = t("sgw.cmd.down"))]
            Down,
            #[command(hide = true, about = t("sgw.cmd.init"))]
            Init {
                #[arg(long, default_value = "devcontainer", help = t("sgw.cmd.init.target"))]
                target: String,
                #[arg(long, help = t("sgw.cmd.init.force"))]
                force: bool,
                #[arg(long = "accept-local", help = t("sgw.cmd.update.accept_local"))]
                accept_local: bool,
                #[arg(long, value_parser = super::update::DEBIANS, help = t("sgw.cmd.init.debian"))]
                debian: Option<String>,
                #[arg(long, value_name = "NAME", help = t("sgw.cmd.init.name"))]
                name: Option<String>,
                #[arg(long = "reuse-volumes", help = t("sgw.cmd.init.reuse_volumes"))]
                reuse_volumes: bool,
                #[arg(long, requires = "reuse_volumes", help = t("sgw.cmd.init.yes"))]
                yes: bool,
                #[arg(value_name = "DIR", help = t("sgw.cmd.init.dir"))]
                dir: Option<PathBuf>,
            },
            #[command(hide = true, about = t("sgw.cmd.update"))]
            Update {
                #[arg(long, help = t("sgw.cmd.update.apply"))]
                apply: bool,
                #[arg(long, help = t("sgw.cmd.update.notes"))]
                notes: bool,
                #[arg(long, help = t("sgw.cmd.update.owned"))]
                owned: bool,
                #[arg(long, conflicts_with_all = ["notes", "owned", "to", "force"], help = t("sgw.cmd.update.migrate"))]
                migrate: bool,
                #[arg(long, requires = "migrate", help = t("sgw.cmd.update.show"))]
                show: bool,
                #[arg(long = "take-mine", value_name = "PATH", requires = "migrate", help = t("sgw.cmd.update.take_mine"))]
                take_mine: Vec<String>,
                #[arg(long, help = t("sgw.cmd.update.yes"))]
                yes: bool,
                #[arg(long, help = t("sgw.cmd.update.force"))]
                force: bool,
                #[arg(long = "accept-local", help = t("sgw.cmd.update.accept_local"))]
                accept_local: bool,
                #[arg(long, help = t("sgw.cmd.update.offline"))]
                offline: bool,
                #[arg(long, value_name = "X.Y", conflicts_with = "offline", help = t("sgw.cmd.update.to"))]
                to: Option<String>,
                #[arg(long, value_name = "X.Y.Z", requires = "notes", help = t("sgw.cmd.update.since"))]
                since: Option<String>,
                #[arg(long, value_name = "HASH", requires = "apply", conflicts_with = "migrate", help = t("sgw.cmd.approve"))]
                approve: Option<String>,
                #[arg(long = "approve-config", value_name = "SHA", requires = "apply", conflicts_with = "migrate", help = t("sgw.cmd.approve_config"))]
                approve_config: Option<String>,
            },
            #[command(hide = true, name = "self-update", about = t("sgw.cmd.self_update"))]
            SelfUpdate {
                #[arg(long, value_name = "X.Y.Z", help = t("sgw.cmd.self_update.version"))]
                version: Option<String>,
            },
            #[command(hide = true, about = t("sgw.cmd.open"))]
            Open {
                #[arg(long, help = t("sgw.cmd.open.check"))]
                check: bool,
                #[arg(long = "restore-agent-env", help = t("sgw.cmd.open.restore"))]
                restore_agent_env: bool,
            },
        }
    };
}

passthrough! {
    Config => "sgw.cmd.config",
    Check => "sgw.cmd.check",
    Whoami => "sgw.cmd.whoami",
    Login => "sgw.cmd.login",
    Logout => "sgw.cmd.logout",
    Unlock => "sgw.cmd.unlock",
    Lock => "sgw.cmd.lock",
    StoreStatus => "sgw.cmd.store_status",
    Passphrase => "sgw.cmd.passphrase",
    ProxyCredential => "sgw.cmd.proxy_credential",
    Var => "sgw.cmd.var",
    StoreExport => "sgw.cmd.store_export",
    StoreImport => "sgw.cmd.store_import",
    Tokens => "sgw.cmd.tokens",
    Revoke => "sgw.cmd.revoke",
    RevokeProject => "sgw.cmd.revoke_project",
    Bootstrap => "sgw.cmd.bootstrap",
    Keyscan => "sgw.cmd.keyscan",
}

fn relay_sub(sub: &str, args: &[String]) -> Vec<String> {
    let mut v = vec![sub.to_string()];
    v.extend(args.iter().cloned());
    v
}

pub fn main() -> i32 {
    use super::groups::{group_help, rewrite, Rewritten};
    let argv = match rewrite(std::env::args().collect()) {
        Rewritten::Args(a) => a,
        Rewritten::GroupHelp(g) => {
            // #495: a listing and nothing else (see `crate::cli::sigpipe`)
            crate::cli::sigpipe::end_quietly_on_broken_pipe();
            print!("{}", group_help(g));
            return 0;
        }
        Rewritten::Unknown { group, leaf } => {
            eprintln!(
                "{} {}",
                paint_err(Tone::Bad, "sgw:"),
                crate::i18n::tf("sgw.help.unknown", &[("group", group), ("leaf", &leaf)])
            );
            eprint!("{}", group_help(group));
            return 2;
        }
    };
    // each command's own --help says its grouped name: `Usage: sgw store export …`
    use clap::{CommandFactory, FromArgMatches};
    // (clap composes the usage name from the flat name and has no setter for it, so the usage
    // it renders is taken and its head replaced)
    let mut cmd = Cli::command();
    cmd.build();
    let usages: Vec<(String, String)> = cmd
        .get_subcommands_mut()
        .map(|sc| {
            let n = sc.get_name().to_string();
            let u = sc.render_usage().to_string();
            let u = u.trim_start_matches("Usage: ").replacen(
                &format!("sgw {n}"),
                &super::groups::path(&n),
                1,
            );
            (n, u)
        })
        .collect();
    for (n, u) in usages {
        cmd = cmd.mut_subcommand(n, |c| c.override_usage(u));
    }
    let matches = cmd.get_matches_from(argv);
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    if takes_default_sigpipe(&cli.cmd) {
        crate::cli::sigpipe::end_quietly_on_broken_pipe();
    }
    crate::cli::sigpipe::probe();
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{} {e:#}", paint_err(Tone::Bad, "sgw:"));
            1
        }
    }
}

/// #495: the commands whose own output is the answer, read from a container that is already
/// running. Most of `sgw` hands the terminal to `docker` (whose disposition is its own: std resets
/// it in children), and the commands that unlock the store write a passphrase to a child's stdin,
/// where a child that exits first must come back as an exit status, not end `sgw`.
fn takes_default_sigpipe(cmd: &Cmd) -> bool {
    matches!(cmd, Cmd::Port { .. } | Cmd::Id { .. } | Cmd::ProjectName)
}

fn run(cli: Cli) -> anyhow::Result<i32> {
    let env = |k: &str| std::env::var(k).ok();
    project::refuse_inside_devcontainer(env)?;
    let cwd = std::env::current_dir()?;
    // init needs no project yet: it makes one
    if let Cmd::Init {
        target,
        force,
        accept_local,
        debian,
        name,
        reuse_volumes,
        yes,
        dir,
    } = &cli.cmd
    {
        return init(
            target,
            *force,
            *accept_local,
            debian.as_deref(),
            name.as_deref(),
            Reuse {
                volumes: *reuse_volumes,
                yes: *yes,
                no_tty: cli.no_tty,
            },
            dir.as_deref().unwrap_or(&cwd),
        );
    }
    // #294: neither does replacing this binary
    if let Cmd::SelfUpdate { version } = &cli.cmd {
        return super::selfupdate::run(version.as_deref());
    }
    // #818: nor starting the host's record over: a directory made again where a project was
    // (`sgw init` refused for its record) has no compose file yet. The project's root when one
    // is found, else the directory named or the current one
    if let Cmd::RecordReset { yes } = &cli.cmd {
        use anyhow::Context as _;
        let root = match project::discover(cli.project.as_deref(), &cwd, env) {
            Ok(p) => p.root,
            Err(_) => {
                let dir = cli.project.clone().unwrap_or_else(|| cwd.clone());
                dir.canonicalize()
                    .with_context(|| format!("{}", dir.display()))?
            }
        };
        return record_reset(&root, *yes, cli.no_tty);
    }
    let proj = project::discover(cli.project.as_deref(), &cwd, env)?;
    let docker = Docker::new(proj.compose_dir.clone());
    let no_tty = cli.no_tty;
    let tty = if no_tty { Tty::Never } else { Tty::Auto };
    // #362: a command that reads or writes the store opens it first if it is locked
    let store_cmd = |sub: &str, args: &[String]| {
        if ops::needs_store(sub, args) {
            ops::unlock_if_locked(&docker, &proj.name(), no_tty);
        }
        ops::relay(&docker, &relay_sub(sub, args), no_tty)
    };
    use Cmd::*;
    match cli.cmd {
        Config { args } => ops::relay(&docker, &relay_sub("config", &args), no_tty),
        Check { args } => {
            // #790: which docker sgw runs (on stderr: stdout is the relay's check). One that
            // is refused says why when the relay is asked through it
            if let Ok(line) = docker.describe() {
                eprintln!("{line}");
            }
            // #800: an sgw the dev container (or anything running as you) could replace
            if let Some(w) = super::exposure::sgw_warning() {
                eprintln!("{w}");
            }
            // #814: Docker Desktop sharing the home with containers
            if let Some(w) = super::exposure::file_sharing_warning() {
                eprintln!("{w}");
            }
            // #873: a privileged dev on Docker Engine is root on this host
            if let Some(w) = super::exposure::host_disks_warning(&docker) {
                eprintln!("{w}");
            }
            super::update::warn_on_pins(&proj);
            // #793: the configuration the gateway runs, and what config.yml would change
            super::config_gate::check_lines(&docker, &proj);
            // config.yml is checked as the request it is (the gateway reads the approved one)
            let mut argv = relay_sub("check", &args);
            argv.extend([
                "--config".to_string(),
                crate::config::REQUEST_CONFIG_PATH.to_string(),
            ]);
            let code = ops::relay(&docker, &argv, no_tty);
            warn_on_foreign_volumes(&docker, &proj.root);
            code
        }
        Whoami { args } => store_cmd("whoami", &args),
        Login { args } => store_cmd("login", &args),
        Logout { args } => store_cmd("logout", &args),
        Unlock { args } => ops::relay(&docker, &relay_sub("unlock", &args), no_tty),
        Lock { args } => ops::relay(&docker, &relay_sub("lock", &args), no_tty),
        StoreStatus { args } => ops::relay(&docker, &relay_sub("store-status", &args), no_tty),
        Passphrase { args } => ops::relay(&docker, &relay_sub("passphrase", &args), no_tty),
        ProxyCredential { args } => store_cmd("proxy-credential", &args),
        Var { args } => store_cmd("var", &args),
        StoreExport { args } => store_cmd("store-export", &args),
        StoreImport { args } => ops::relay(&docker, &relay_sub("store-import", &args), no_tty),
        Tokens { args } => ops::relay(&docker, &relay_sub("tokens", &args), no_tty),
        Revoke { args } => ops::relay(&docker, &relay_sub("revoke", &args), no_tty),
        RevokeProject { args } => ops::relay(&docker, &relay_sub("revoke-project", &args), no_tty),
        Bootstrap { args } => ops::relay(&docker, &relay_sub("bootstrap", &args), no_tty),
        Keyscan { args } => ops::relay(&docker, &relay_sub("keyscan", &args), no_tty),
        Relay { args } => ops::relay(&docker, &args, no_tty),
        RedactTest { sidecar, file } => ops::redact_test(&docker, sidecar.as_deref(), &file),
        UnlockAuto => passphrase::unlock_auto(&docker, &proj.name()),
        KeychainSet => passphrase::keychain_set(&proj.name()),
        Recreate {
            no_unlock,
            gateway,
            sidecars,
            approve,
            approve_config,
        } => {
            super::update::warn_on_pins(&proj);
            let mut sides = Sides::from_flags(gateway, sidecars);
            // #741: settings that weaken isolation, approved on this host before anything acts
            let gate = approvals::Gate {
                docker: &docker,
                project: &proj,
                files: approvals::Files::Stack,
                approve: approve.as_deref(),
                no_tty,
                cmd: approvals::command_line(),
                preapproved: None,
                approve_config: approve_config.as_deref(),
                config_changed: Default::default(),
            };
            let approvals::Verdict::Go(hash) = gate.before()? else {
                return Ok(1);
            };
            if gate.config_changed.get() && !sides.gateway {
                println!("{}", crate::i18n::t("sgw.config.gateway_too"));
                sides.gateway = true;
            }
            let rc = ops::recreate(&docker, &proj.name(), no_unlock, no_tty, sides)?;
            let rc = rc.max(gate.after(&hash, "sgw recreate"));
            // #841: a removed plugin's socket volume, once no container mounts it
            if sides.sidecars {
                super::plugins::offer_to_delete_left_volumes(&docker, &proj.root, no_tty);
            }
            Ok(rc)
        }
        Restart {
            gateway,
            sidecars,
            approve,
            approve_config,
        } => {
            let gate = approvals::Gate {
                docker: &docker,
                project: &proj,
                files: approvals::Files::Stack,
                approve: approve.as_deref(),
                no_tty,
                cmd: approvals::command_line(),
                preapproved: None,
                approve_config: approve_config.as_deref(),
                config_changed: Default::default(),
            };
            let approvals::Verdict::Go(hash) = gate.before()? else {
                return Ok(1);
            };
            let mut sides = Sides::from_flags(gateway, sidecars);
            if gate.config_changed.get() && !sides.gateway {
                println!("{}", crate::i18n::t("sgw.config.gateway_too"));
                sides.gateway = true;
            }
            // #842: a new configuration can change the sidecars dev's sgw-agent saved at setup
            let rc = ops::restart(
                &docker,
                &proj.name(),
                no_tty,
                sides,
                gate.config_changed.get(),
            )?;
            Ok(rc.max(gate.after(&hash, "sgw restart")))
        }
        Logs { tail } => ops::logs(&docker, tail),
        // #827: the last `--tail` lines, or the whole log with `--all`, then follow it
        Audit { tail, all } => ops::gateway(
            &docker,
            &[
                "tail".into(),
                "-n".into(),
                if all { "+1".into() } else { tail.to_string() },
                "-f".into(),
                "/data/relay/audit.jsonl".into(),
            ],
            tty,
        ),
        Shell => ops::gateway(
            &docker,
            &["bash".into()],
            if no_tty { Tty::Never } else { Tty::Interactive },
        ),
        DbStats { args } => ops::maint(&docker, "db-stats", &args, no_tty),
        DbPrune { args } => ops::maint(&docker, "db-prune", &args, no_tty),
        DbReset { args } => ops::maint(&docker, "db-reset", &args, no_tty),
        ReloadStatus => ops::maint(&docker, "reload-status", &[], no_tty),
        ReloadFollow { args } => {
            eprintln!("{}", crate::i18n::t("sgw.config.reload_moot"));
            ops::maint(&docker, "reload-follow", &args, no_tty)
        }
        ReloadFreeze => {
            eprintln!("{}", crate::i18n::t("sgw.config.reload_moot"));
            ops::maint(&docker, "reload-freeze", &[], no_tty)
        }
        Dev { args } => ops::dev(&docker, &args, no_tty),
        AgentSetup => ops::dev(
            &docker,
            &["sh".into(), "-c".into(), ops::SETUP_IN_DEV.into()],
            no_tty,
        ),
        // #756: the host's key the gateway offers, the only one dev signs with
        SigningKey => ops::dev(
            &docker,
            &[
                "sh".into(),
                "-c".into(),
                ops::signing_key_in_dev(&ops::signing_fix(&proj)),
            ],
            true,
        ),
        Refresh => ops::refresh(&docker),
        Verify { timing } => {
            super::verify::run(&docker, &proj, super::target::Target::DEFAULT, timing)
        }
        Web => ops::web(&docker),
        Ps => docker.ps(),
        VolumesAdopt { approve } => volumes_adopt(&docker, &proj.root, approve.as_deref(), no_tty),
        // #743: the project's files and this host's record; no container is needed (`list` asks
        // docker what runs, #841, and says so when it cannot say)
        PluginInstall { spec, as_ } => super::plugins::install(&proj.root, &spec, as_.as_deref()),
        PluginList => super::plugins::list(&proj.root, &docker),
        PluginRemove { instance } => super::plugins::remove(&proj.root, &instance),
        RecordReset { .. } => unreachable!("run before the project is found"),
        Port {
            service,
            container_port,
        } => {
            println!("{}", docker.port(&service, container_port)?);
            Ok(0)
        }
        Id { service } => {
            println!("{}", docker.find_container(&service)?);
            Ok(0)
        }
        ProjectName => {
            println!("{}", docker.compose_project()?);
            Ok(0)
        }
        Down => ops::down(&docker, &proj),
        Init { .. } => unreachable!("handled above"),
        SelfUpdate { .. } => unreachable!("handled above"),
        Update {
            apply,
            notes,
            owned,
            migrate,
            show,
            take_mine,
            yes,
            force,
            accept_local,
            offline,
            to,
            since,
            approve,
            approve_config,
        } => {
            use super::update::{Mode, Options, To};
            // #741: the project's edits to sgw's files, into its own files
            if migrate {
                return super::migrate::run(&docker, &proj, apply, show, &take_mine);
            }
            let since = since.map(|s| s.strip_prefix('v').unwrap_or(&s).to_string());
            if let Some(s) = since
                .as_deref()
                .filter(|s| crate::version::ver_key(s).is_none())
            {
                anyhow::bail!(crate::i18n::tf("sgw.update.since_bad", &[("since", s)]));
            }
            // #619: a second run after a self-update gets --to from the first (selfupdate::reexec)
            let to = match to.or_else(super::selfupdate::handed_to) {
                Some(arg) => match To::parse(&arg) {
                    Some(parsed) => Some((arg, parsed)),
                    None => anyhow::bail!(crate::i18n::tf("sgw.update.to_bad", &[("to", &arg)])),
                },
                None => None,
            };
            let mode = if owned {
                Mode::Owned
            } else if notes {
                Mode::Notes
            } else if apply {
                Mode::Apply
            } else {
                Mode::Check
            };
            super::update::run(
                &docker,
                &proj,
                Options {
                    mode,
                    yes,
                    force,
                    accept_local,
                    offline,
                    to,
                    since,
                    approve,
                    approve_config,
                    no_tty,
                },
            )
        }
        Open {
            check,
            restore_agent_env,
        } => {
            let mode = if check {
                Some("--check")
            } else if restore_agent_env {
                Some("--restore-agent-env")
            } else {
                None
            };
            open::run(&docker, &proj.root, mode)
        }
    }
}

/// #776: the volumes of the gateway's or dev's that another compose project made, and are not
/// adopted on this host (#806): the containers' compose project, what is to be said of each, and
/// what this host's record is (read only when there is something to compare it with).
fn foreign_volumes(
    docker: &Docker,
    root: &std::path::Path,
) -> (
    String,
    Vec<super::volumes::Pending>,
    super::volumes::RecordIs,
) {
    use super::volumes::RecordIs;
    let Ok(gateway) = docker.find_container(super::docker::GATEWAY) else {
        return (String::new(), Vec::new(), RecordIs::Good);
    };
    let dev = docker.find_container(super::docker::DEV).ok();
    let mut cids = vec![gateway.as_str()];
    cids.extend(dev.as_deref());
    let (project, foreign) = super::volumes::foreign(docker, &cids, &gateway);
    if foreign.is_empty() {
        return (project, Vec::new(), RecordIs::Good);
    }
    let (adopted, record) = super::volumes::adopted(root);
    let pending = super::volumes::pending(foreign, &adopted, |v| {
        super::volumes::users(docker, v, &project)
    });
    (project, pending, record)
}

/// #776: after `sgw check`, on stderr, one warning for the volumes another compose project made
/// (`host::volumes`). Silent when docker cannot say: the relay's check is the answer.
fn warn_on_foreign_volumes(docker: &Docker, root: &std::path::Path) {
    let (project, pending, record) = foreign_volumes(docker, root);
    let said = super::volumes::said(crate::i18n::lang(), &project, &pending, &record);
    if let Some((head, rest)) = said.split_first() {
        eprintln!("{} {head}", paint_err(Tone::Warn, "WARN:"));
        for l in rest {
            eprintln!("{l}");
        }
    }
}

/// #806: `sgw volumes adopt [--approve HASH]`: records, in this host's signed record of the
/// project, that the volumes another compose project made are this project's own, with the label
/// each carries. Asked on a terminal; elsewhere only with `--approve` for exactly these. A volume
/// another compose project's containers mount (shared, #791), or one docker cannot answer for, is
/// never adopted: then the exit is 1, with why.
fn volumes_adopt(
    docker: &Docker,
    root: &std::path::Path,
    approve: Option<&str>,
    no_tty: bool,
) -> anyhow::Result<i32> {
    use super::volumes::RecordIs;
    use crate::i18n::{t, tf};
    // the volumes are read off the running containers: with none, there is nothing to read
    docker.find_container(super::docker::GATEWAY)?;
    let (project, pending, record) = foreign_volumes(docker, root);
    let (mine, not): (Vec<_>, Vec<_>) = pending.iter().partition(|p| p.adoptable());
    let refusals = super::volumes::not_adopted(&not);
    if mine.is_empty() {
        if refusals.is_empty() {
            println!("{}", t("sgw.volumes.adopt_none"));
            return Ok(0);
        }
        refusals.iter().for_each(|l| eprintln!("{l}"));
        return Ok(1);
    }
    // checked before anything is asked: a record that does not hold is not written over here,
    // which would make it hold again
    match record {
        RecordIs::Good => {}
        RecordIs::Bad => anyhow::bail!(t("sgw.volumes.adopt_record_bad")),
        RecordIs::Unread(e) => anyhow::bail!(e),
    }
    let hash = super::volumes::adopt_hash(&mine);
    let arg = hash.get(..approvals::APPROVE_LEN).unwrap_or(&hash);
    let mut shown = vec![tf("sgw.volumes.adopt_head", &[("project", &project)])];
    shown.extend(
        mine.iter()
            .map(|p| format!("  {} ({})", p.foreign.volume, p.foreign.owner)),
    );
    let how = tf(
        "sgw.volumes.adopt_how",
        &[("cmd", &format!("sgw volumes adopt --approve {arg}"))],
    );
    if let Some(given) = approve {
        if !approvals::approves(given, &hash) {
            shown.iter().for_each(|l| eprintln!("{l}"));
            eprintln!("{}", tf("sgw.volumes.adopt_mismatch", &[("given", given)]));
            eprintln!("{how}");
            return Ok(1);
        }
        shown.iter().for_each(|l| println!("{l}"));
    } else if !no_tty
        && std::io::IsTerminal::is_terminal(&std::io::stdin())
        && std::io::IsTerminal::is_terminal(&std::io::stdout())
    {
        shown.iter().for_each(|l| println!("{l}"));
        if !approvals::ask(&t("sgw.volumes.adopt_ask")) {
            eprintln!("{}", t("sgw.volumes.adopt_declined"));
            return Ok(1);
        }
    } else {
        shown.iter().for_each(|l| eprintln!("{l}"));
        eprintln!("{how}");
        return Ok(1);
    }
    super::hostkey::update_record(root, |r| {
        for p in &mine {
            r.adopted_volumes
                .insert(p.foreign.volume.clone(), p.foreign.owner.clone());
        }
    })?;
    println!(
        "{}",
        tf("sgw.volumes.adopted", &[("n", &mine.len().to_string())])
    );
    // the rest, and why the exit is 1
    refusals.iter().for_each(|l| eprintln!("{l}"));
    Ok(if refusals.is_empty() { 0 } else { 1 })
}

/// #818: `sgw record reset [--yes]`: this host's record of the project started over, empty
/// (`hostkey::reset_record`). Asked on a terminal; elsewhere only with `--yes`.
fn record_reset(root: &std::path::Path, yes: bool, no_tty: bool) -> anyhow::Result<i32> {
    use crate::i18n::{t, tf};
    if !super::hostkey::resettable(root)? {
        anyhow::bail!(tf(
            "sgw.record.nothing_to_reset",
            &[("root", &root.display().to_string())]
        ));
    }
    let file = super::hostkey::record_file(root)
        .unwrap_or_default()
        .display()
        .to_string();
    let head = tf(
        "sgw.record.reset_head",
        &[("root", &root.display().to_string()), ("file", &file)],
    );
    if !yes {
        if no_tty
            || !std::io::IsTerminal::is_terminal(&std::io::stdin())
            || !std::io::IsTerminal::is_terminal(&std::io::stdout())
        {
            eprintln!("{head}");
            eprintln!("{}", t("sgw.record.reset_how"));
            return Ok(1);
        }
        println!("{head}");
        if !approvals::ask(&t("sgw.record.reset_ask")) {
            eprintln!("{}", t("sgw.record.reset_declined"));
            return Ok(1);
        }
    } else {
        println!("{head}");
    }
    super::hostkey::reset_record(root)?;
    println!("{}", t("sgw.record.reset_done"));
    Ok(0)
}

/// #776: refuses `name` for the project at `root` when another project on this host has it: the
/// host recorded it for another root (two directories of the same name, whose compose projects
/// are named alike too), or the gateway's data volume it would name was made by another compose
/// project. #807: volumes named after it on this host are refused too, whatever the records say
/// (a record can be deleted, and a directory of the same name is the same compose project): the
/// person may take them over with `--reuse-volumes`, asked on a terminal, elsewhere only with
/// `--yes`. Docker not answering is not a refusal, except for a started project whose directory
/// is gone: it holds the name while its volumes are there, and that is docker's to say.
/// Ok(true): the volumes are taken over.
fn refuse_taken_name(
    root: &std::path::Path,
    name: &str,
    reuse_volumes: bool,
    yes: bool,
    no_tty: bool,
    by_hand: bool,
) -> anyhow::Result<bool> {
    use crate::i18n::tf;
    let docker = Docker::new(root.join(".devcontainer"));
    let holders = super::hostkey::roots_with_id(root, name)?;
    if let Some(other) = holders.iter().find(|h| !h.gone) {
        anyhow::bail!(tf(
            "sgw.init.name_recorded",
            &[("name", name), ("other", &other.root)]
        ));
    }
    // what is left: started projects whose directory is gone
    let gone = holders.first();
    // docker not answering is refused: dev can make it so from the home (the socket, the
    // context), and a name whose volumes cannot be seen would be taken over unchecked
    let Some(all) = super::volumes::all(&docker) else {
        anyhow::bail!(match gone {
            Some(other) => tf(
                "sgw.init.name_gone_unknown",
                &[("name", name), ("other", &other.root)]
            ),
            None => tf("sgw.init.docker_unknown", &[("name", name)]),
        });
    };
    let left = super::volumes::left_of(name, &all);
    let mut reused = false;
    if !left.is_empty() {
        let volumes = left.join(", ");
        let cmd = format!("docker volume rm {}", left.join(" "));
        if !reuse_volumes {
            anyhow::bail!(match gone {
                Some(other) => tf(
                    "sgw.init.name_gone_volumes",
                    &[
                        ("name", name),
                        ("other", &other.root),
                        ("volumes", &volumes),
                        ("cmd", &cmd),
                    ],
                ),
                None => tf(
                    "sgw.init.name_volumes_left",
                    &[("name", name), ("volumes", &volumes), ("cmd", &cmd)],
                ),
            });
        }
        // whose they were: the compose project that made each, and the project gone from here
        let mut head = tf("sgw.init.reuse_head", &[("name", name)]);
        for v in &left {
            let made_by = super::volumes::owner(&docker, v)
                .map(|o| tf("sgw.init.reuse_made_by", &[("owner", &o)]))
                .unwrap_or_else(|| t("sgw.init.reuse_made_by_unknown"));
            head.push_str(&format!("\n  {v} ({made_by})"));
        }
        if let Some(other) = gone {
            head.push('\n');
            head.push_str(&tf("sgw.init.reuse_from", &[("other", &other.root)]));
        }
        if by_hand {
            head.push('\n');
            head.push_str(&tf("sgw.init.reuse_by_hand", &[("name", name)]));
        }
        if yes {
            println!("{head}");
        } else if !no_tty
            && std::io::IsTerminal::is_terminal(&std::io::stdin())
            && std::io::IsTerminal::is_terminal(&std::io::stdout())
        {
            println!("{head}");
            if !approvals::ask(&t("sgw.init.reuse_ask")) {
                anyhow::bail!(t("sgw.init.reuse_declined"));
            }
        } else {
            eprintln!("{head}");
            anyhow::bail!(t("sgw.init.reuse_how"));
        }
        reused = true;
    }
    if let Some((volume, owner)) = foreign_gateway_data(&docker, root, name) {
        anyhow::bail!(tf(
            "sgw.init.name_volume",
            &[("name", name), ("volume", &volume), ("owner", &owner)]
        ));
    }
    Ok(reused)
}

/// #776: the gateway's data volume `name` gives, when another compose project than the one of
/// the project at `root` made it: the volume and that project.
fn foreign_gateway_data(
    docker: &Docker,
    root: &std::path::Path,
    name: &str,
) -> Option<(String, String)> {
    let volume = format!("gateway-data-{name}");
    let ours = project::devcontainer_project_name(
        &root
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default(),
    );
    let owner = super::volumes::owner(docker, &volume).filter(|o| *o != ours)?;
    Some((volume, owner))
}

/// #812: refuses `name`, the `DEVCONTAINER_ID` of `.env` (which dev can write, and the person may
/// have edited), as the id the project at `root` is recorded with at its first start, when
/// another project on this host holds it (as `sgw init` refuses it), or when volumes named after
/// it are on this host and are not known to be this project's. `own`: `sgw init` reserved
/// `name` for this directory, having found none of them then (under the records' lock), so
/// those there now were made by this project. Otherwise they may be another project's: a record
/// can be deleted, and a directory of the same name is the same compose project, so neither a
/// record nor a label can tell. Docker not answering is refused: it runs at a first start.
pub(super) fn refuse_first_start_id(
    docker: &Docker,
    root: &std::path::Path,
    name: &str,
    own: bool,
) -> anyhow::Result<()> {
    use crate::i18n::tf;
    let holders = super::hostkey::roots_with_id(root, name)?;
    if let Some(other) = holders.iter().find(|h| !h.gone) {
        anyhow::bail!(tf(
            "sgw.start.name_recorded",
            &[("name", name), ("other", &other.root)]
        ));
    }
    if !own {
        let Some(all) = super::volumes::all(docker) else {
            anyhow::bail!(tf("sgw.start.docker_unknown", &[("name", name)]));
        };
        let left = super::volumes::left_of(name, &all);
        if !left.is_empty() {
            anyhow::bail!(tf(
                "sgw.start.name_volumes_left",
                &[
                    ("name", name),
                    ("volumes", &left.join(", ")),
                    ("cmd", &format!("docker volume rm {}", left.join(" "))),
                ]
            ));
        }
    }
    if let Some((volume, owner)) = foreign_gateway_data(docker, root, name) {
        anyhow::bail!(tf(
            "sgw.start.name_volume",
            &[("name", name), ("volume", &volume), ("owner", &owner)]
        ));
    }
    Ok(())
}

/// #812: `sgw init --reuse-volumes` over a kept `.env`: the volumes its `DEVCONTAINER_ID` names
/// are taken over as for a new `.env` (asked; refused when another project holds the name), and
/// the name is recorded as the project's, as at a first start. `recorded`: the id this host
/// started the project with, if any: then its volumes are its own already.
fn take_kept_volumes(
    root: &std::path::Path,
    recorded: Option<&str>,
    reserved: Option<&str>,
    reuse: &Reuse,
) -> anyhow::Result<()> {
    use crate::i18n::tf;
    if let Some(id) = recorded {
        println!("{}", tf("sgw.init.reuse_started", &[("name", id)]));
        return Ok(());
    }
    let env = root.join(".devcontainer/.env");
    let Some(name) = std::fs::read_to_string(&env)
        .ok()
        .and_then(|t| approvals::devcontainer_id_in(&t))
    else {
        anyhow::bail!(t("sgw.init.reuse_no_name"));
    };
    // the samples' old name is the project's already: taken over, it is held for this project
    // alone, and another with it is refused at its first start
    if name != project::SAMPLE_NAME {
        project::check_name(&name)?;
    }
    // written by hand: neither the name init held for this directory nor the one it would give
    let by_hand = reserved != Some(name.as_str()) && project::derive_name(root) != name;
    let reused = refuse_taken_name(root, &name, true, reuse.yes, reuse.no_tty, by_hand)?;
    // none of its volumes here: free (checked under the lock), so held for this directory as
    // init holds a name it writes, and its first start records it
    super::hostkey::update_record(root, |r| {
        if reused {
            r.devcontainer_id = Some(name.clone());
            r.reserved_id = None;
        } else {
            r.reserved_id = Some(name.clone());
        }
    })?;
    let said = if reused {
        "sgw.init.reused"
    } else {
        "sgw.init.reuse_none"
    };
    println!("{}", tf(said, &[("name", &name)]));
    Ok(())
}

/// #807: `sgw init --reuse-volumes [--yes]`: volumes named after the project's name, left on the
/// host, taken over rather than refused.
struct Reuse {
    volumes: bool,
    yes: bool,
    no_tty: bool,
}

/// `sgw init [--target T] [--debian D] [--name N] [DIR]`: the project template, for the one
/// target this version knows, on the plain base tag or on the Debian asked for (#507). #776: the
/// project is named `N`, else after its directory; never the samples' name, which every project
/// shared with its volumes.
fn init(
    target: &str,
    force: bool,
    accept_local: bool,
    debian: Option<&str>,
    name: Option<&str>,
    reuse: Reuse,
    dir: &std::path::Path,
) -> anyhow::Result<i32> {
    use crate::i18n::tf;
    let target = super::target::Target::parse(target).map_err(anyhow::Error::msg)?;
    if !target.supported() {
        anyhow::bail!(tf(
            "sgw.init.unsupported",
            &[("target", &target.to_string())]
        ));
    }
    if let Some(n) = name {
        project::check_name(n)?;
    }
    std::fs::create_dir_all(dir)?;
    // `sgw init` and `sgw init .` have no basename until made absolute
    let shown = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    let given = name.map(str::to_string);
    let mut name = given
        .clone()
        .unwrap_or_else(|| project::derive_name(&shown));
    // only a name init is about to write: a kept .env keeps its own. A project this host has
    // started keeps the id it recorded: dev can delete .env, and a new one must not move the
    // gateway onto another project's volumes (#741)
    let fresh_env = std::fs::symlink_metadata(dir.join(".devcontainer/.env")).is_err();
    // #812: --reuse-volumes over a kept .env takes over the volumes its DEVCONTAINER_ID names,
    // which the project's first start refused to record as its own
    let take_kept = !fresh_env && reuse.volumes;
    let decides = fresh_env || take_kept;
    // #807: from the check to the reservation, no other init on this host decides a name
    let _lock = decides
        .then(|| super::hostkey::lock_records(&shown))
        .transpose()?;
    // #811: a key the Keychain does not give cannot check another project's record: the name
    // would be given out unchecked. Said before anything is written (no key yet is not this)
    if decides {
        if let Err(e) = super::hostkey::key(&shown, false) {
            anyhow::bail!(tf("sgw.init.key_unread", &[("error", &format!("{e:#}"))]));
        }
    }
    // #807: a record that does not hold may have had the id: it is neither read as none nor
    // written over with a reservation, so nothing is written
    let mut reserved_before = None;
    let recorded = if decides {
        use super::hostkey::RecordState;
        match super::hostkey::record_state(&shown) {
            RecordState::Good(r) => {
                reserved_before = r.reserved_id;
                r.devcontainer_id
            }
            RecordState::None => None,
            RecordState::Bad => anyhow::bail!(tf(
                "sgw.init.record_bad",
                &[(
                    "file",
                    &super::hostkey::record_file(&shown)
                        .unwrap_or_default()
                        .display()
                        .to_string()
                )]
            )),
            RecordState::Unread(e) => anyhow::bail!(e),
        }
    } else {
        None
    };
    if take_kept {
        take_kept_volumes(
            &shown,
            recorded.as_deref(),
            reserved_before.as_deref(),
            &reuse,
        )?;
        // sgw's files there, without --force: the takeover was all; the templates would refuse
        if !force && !super::templates::conflicts(dir).is_empty() {
            // the kept .env's name is the one taken over
            if let Some(g) = &given {
                eprintln!("{}", tf("sgw.init.name_not_applied", &[("name", g)]));
            }
            return Ok(0);
        }
    }
    let mut reused = false;
    match &recorded {
        Some(_) if take_kept => {}
        Some(id) => name = id.clone(),
        None if fresh_env => {
            reused =
                refuse_taken_name(&shown, &name, reuse.volumes, reuse.yes, reuse.no_tty, false)?
        }
        None => {}
    }
    // #807: the name is held for this directory from now on, not from its first start: another
    // directory's init is refused it before either project has started. Volumes taken over are
    // this project's from now on: their id is recorded as a started project's
    let reserve = fresh_env && recorded.is_none();
    if reserve {
        super::hostkey::update_record(&shown, |r| {
            if reused {
                r.devcontainer_id = Some(name.clone());
            } else {
                r.reserved_id = Some(name.clone());
            }
        })?;
    }
    let written = match super::templates::write(dir, &name, force, debian, accept_local) {
        Ok(w) => w,
        Err(e) => {
            // nothing written: the name is not held for it
            if reserve {
                if let Err(u) = super::hostkey::update_record(&shown, |r| {
                    r.reserved_id = reserved_before.clone();
                    if reused {
                        r.devcontainer_id = None;
                    }
                }) {
                    eprintln!(
                        "{} {}",
                        paint_err(Tone::Warn, "WARN:"),
                        tf(
                            "sgw.init.unreserve_failed",
                            &[("name", &name), ("error", &format!("{u:#}"))]
                        )
                    );
                }
            }
            return Err(e);
        }
    };
    if reused {
        println!("{}", tf("sgw.init.reused", &[("name", &name)]));
    }
    let report = &written.report;
    println!(
        "{}",
        tf(
            "sgw.init.wrote",
            &[
                ("dir", &shown.display().to_string()),
                ("target", &target.to_string())
            ]
        )
    );
    for f in &report.written {
        println!("  {f}");
    }
    for f in &report.existed {
        println!("  {f}  {}", t("sgw.init.kept"));
    }
    match (&written.name, written.kept_env) {
        (Some(n), false) if recorded.is_some() => {
            println!("{}", tf("sgw.init.name_recorded_kept", &[("name", n)]))
        }
        (Some(n), false) => println!("{}", tf("sgw.init.named", &[("name", n)])),
        (Some(n), true) => println!("{}", tf("sgw.init.name_kept", &[("name", n)])),
        (None, _) => println!("{}", t("sgw.init.name_missing")),
    }
    // a name asked for that the project does not get: its kept .env's, or the host's record's
    if let Some(g) = &given {
        if written.name.as_deref() != Some(g.as_str()) {
            eprintln!("{}", tf("sgw.init.name_not_applied", &[("name", g)]));
        }
    }
    // kept: the samples' old name, which other projects of this host may have too
    if written.name.as_deref() == Some(project::SAMPLE_NAME) {
        eprintln!(
            "{}",
            tf("sgw.init.sample_kept", &[("name", project::SAMPLE_NAME)])
        );
    }
    if let Some(d) = debian {
        let tag = super::update::base_tag(super::update::VERSION, Some(d));
        println!(
            "{}",
            tf(
                "sgw.init.debian",
                &[("image", &format!("{}:{tag}", super::update::BASE_IMAGE))]
            )
        );
    }
    println!();
    println!("{}", t("sgw.init.next"));
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_line_parses_and_passes_arguments_through() {
        let cli = Cli::try_parse_from(["sgw", "revoke", "--label", "skm_x"]).unwrap();
        match cli.cmd {
            Cmd::Revoke { args } => assert_eq!(args, vec!["--label", "skm_x"]),
            other => panic!("{other:?}"),
        }
        let cli =
            Cli::try_parse_from(["sgw", "--no-tty", "relay", "keyscan", "h", "--port", "2222"])
                .unwrap();
        assert!(cli.no_tty);
        match cli.cmd {
            Cmd::Relay { args } => assert_eq!(args, vec!["keyscan", "h", "--port", "2222"]),
            other => panic!("{other:?}"),
        }
        let cli = Cli::try_parse_from(["sgw", "port", "sekimore-gw"]).unwrap();
        match cli.cmd {
            Cmd::Port {
                service,
                container_port,
            } => {
                assert_eq!(service, "sekimore-gw");
                assert_eq!(container_port, 8080);
            }
            other => panic!("{other:?}"),
        }
        assert!(
            Cli::try_parse_from(["sgw"]).is_err(),
            "a subcommand is required"
        );
    }

    #[test]
    fn every_command_has_help_in_both_languages() {
        // clap resolves the `about` strings at parse time; a key missing from the locale would
        // print the key itself. Both tables are held to the same set by tests/unit on the Python
        // side; here, that no about is a bare key.
        use clap::CommandFactory;
        let cmd = Cli::command();
        for sub in cmd.get_subcommands() {
            let about = sub.get_about().map(|a| a.to_string()).unwrap_or_default();
            assert!(
                !about.starts_with("sgw."),
                "{}: about is the bare key {about}",
                sub.get_name()
            );
        }
    }
}
