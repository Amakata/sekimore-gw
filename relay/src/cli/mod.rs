//! Command line. Operator-facing (run inside the gateway as `docker compose exec sekimore-gw sekimore-relay …`)
//! and agent-facing (run inside the devcontainer as `sekimore-relay agent …`).
//!
//! 0.2.4: help text is looked up at runtime from `relay/locales/*.json` (see `crate::i18n`). clap's doc comments
//! are not used because they would be baked in at compile time.

pub mod agent;
pub mod color;
pub mod operator;
pub mod serve;
pub mod sigpipe;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::config::DEFAULT_CONFIG_PATH;
use crate::i18n::t;

#[derive(Parser, Debug)]
#[command(name = "sekimore-relay", version, about = t("cli.about"))]
pub struct Cli {
    #[arg(long, global = true, default_value = DEFAULT_CONFIG_PATH, env = "SEKIMORE_CONFIG_PATH", help = t("cli.config"))]
    pub config: PathBuf,
    #[arg(short, long, global = true, action = clap::ArgAction::Count, help = t("cli.verbose"))]
    pub verbose: u8,
    #[command(subcommand)]
    pub cmd: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    #[command(about = t("cli.needs_relay"))]
    NeedsRelay,
    #[command(about = t("cli.serve"))]
    Serve,
    #[command(about = t("cli.gateway"))]
    Gateway {
        #[arg(long, help = t("cli.gateway.core"))]
        core: bool,
    },
    /// `maint`'s own command line, read the way `python -m src.maint` (the Python gateway's) read it
    #[command(about = t("cli.maint"), disable_help_flag = true)]
    Maint {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 0.., help = t("cli.maint.args"))]
        args: Vec<String>,
    },
    #[command(about = t("cli.ready"))]
    Ready,
    /// #741: the host's approvals of compose settings that weaken isolation (for sgw)
    #[command(hide = true, about = t("cli.approvals"))]
    Approvals {
        #[command(subcommand)]
        action: ApprovalsAction,
    },
    /// #793: the approved configurations, in the gateway's database (for sgw and the entrypoint)
    #[command(name = "config-approvals", hide = true, about = t("cli.config_approvals"))]
    ConfigApprovals {
        #[command(subcommand)]
        action: ConfigApprovalsAction,
    },
    #[command(about = t("cli.sidecar"))]
    Sidecar {
        #[arg(help = t("cli.sidecar.name"))]
        name: String,
        /// #595: a built-in's key under `relay.sidecars`
        #[arg(long = "name", id = "as_name", help = t("cli.sidecar.as"))]
        as_name: Option<String>,
        #[arg(long, help = t("cli.sidecar.socket"))]
        socket: PathBuf,
        #[arg(long, help = t("cli.sidecar.via"))]
        via: Option<String>,
    },
    #[command(about = t("cli.login"))]
    Login {
        #[arg(long, help = t("cli.login.upstream"))]
        upstream: Option<String>,
    },
    #[command(about = t("cli.logout"))]
    Logout {
        #[arg(long, help = t("cli.upstream"))]
        upstream: Option<String>,
    },
    #[command(about = t("cli.whoami"))]
    Whoami {
        #[arg(long, help = t("cli.upstream"))]
        upstream: Option<String>,
    },
    #[command(about = t("cli.config_cmd"))]
    Config,
    #[command(about = t("cli.check"))]
    Check {
        /// #739: how long each step took, on stderr
        #[arg(long, help = t("cli.check.timing"))]
        timing: bool,
    },
    #[command(name = "redact-test", about = t("cli.redact_test"))]
    RedactTest {
        #[arg(long, help = t("cli.redact_test.sidecar"))]
        sidecar: Option<String>,
        #[arg(help = t("cli.redact_test.file"))]
        file: PathBuf,
    },
    #[command(about = t("cli.unlock"))]
    Unlock {
        #[arg(long, help = t("cli.unlock.stdin"))]
        stdin: bool,
    },
    #[command(about = t("cli.lock"))]
    Lock,
    #[command(about = t("cli.passphrase"))]
    Passphrase {
        #[arg(long, help = t("cli.passphrase.kdf"))]
        kdf: Option<String>,
    },
    #[command(about = t("cli.store_status"))]
    StoreStatus,
    #[command(name = "proxy-credential", about = t("cli.proxy_credential"))]
    ProxyCredential {
        #[command(subcommand)]
        action: ProxyCredentialAction,
    },
    #[command(about = t("cli.var"))]
    Var {
        #[command(subcommand)]
        action: VarAction,
    },
    #[command(name = "store-export", about = t("cli.store_export"))]
    StoreExport {
        #[arg(long, help = t("cli.store_export.out"))]
        out: Option<PathBuf>,
    },
    #[command(name = "store-import", about = t("cli.store_import"))]
    StoreImport {
        #[arg(long = "in", help = t("cli.store_import.file"))]
        file: Option<PathBuf>,
    },
    #[command(about = t("cli.token"))]
    Token {
        #[arg(long, help = t("cli.token.ttl"))]
        ttl: Option<String>,
    },
    #[command(about = t("cli.tokens"))]
    Tokens,
    #[command(about = t("cli.revoke"))]
    Revoke {
        #[arg(long, help = t("cli.revoke.label"))]
        label: String,
    },
    #[command(about = t("cli.revoke_project"))]
    RevokeProject,
    #[command(about = t("cli.add_key"))]
    AddKey {
        #[arg(help = t("cli.add_key.line"))]
        line: Option<String>,
        #[arg(long, help = t("cli.add_key.file"))]
        file: Option<PathBuf>,
    },
    #[command(about = t("cli.keyscan"))]
    Keyscan {
        #[arg(help = t("cli.keyscan.host"))]
        host: String,
        #[arg(long, default_value_t = 22, help = t("cli.keyscan.port"))]
        port: u16,
        #[arg(long, help = t("cli.keyscan.upstream"))]
        upstream: Option<String>,
    },
    #[command(about = t("cli.bootstrap"))]
    Bootstrap {
        #[command(subcommand)]
        action: BootstrapAction,
    },
    #[command(about = t("cli.agent"))]
    Agent {
        #[arg(long, global = true, env = "SEKIMORE_REPO", help = t("cli.agent.repo"))]
        repo: Option<String>,
        #[command(subcommand)]
        cmd: agent::AgentCmd,
    },
}

/// #741: `sgw` runs these in a one-shot container on the gateway's data volume.
#[derive(Subcommand, Debug)]
pub enum ApprovalsAction {
    #[command(about = t("cli.approvals.list"))]
    List {
        #[arg(long, help = t("cli.approvals.json"))]
        json: bool,
        #[arg(long, default_value = crate::gateway::approvals::DEFAULT_DB, help = t("cli.approvals.db"))]
        db: PathBuf,
    },
    #[command(about = t("cli.approvals.add"))]
    Add {
        #[arg(long, help = t("cli.approvals.hash"))]
        hash: String,
        #[arg(long, help = t("cli.approvals.mac"))]
        mac: String,
        #[arg(long, help = t("cli.approvals.by"))]
        by: String,
        #[arg(long, help = t("cli.approvals.project"))]
        project: String,
        #[arg(long, default_value = crate::gateway::approvals::DEFAULT_DB, help = t("cli.approvals.db"))]
        db: PathBuf,
        #[arg(long, default_value = crate::gateway::approvals::DEFAULT_AUDIT, help = t("cli.approvals.audit"))]
        audit: PathBuf,
    },
    #[command(about = t("cli.approvals.observe"))]
    Observe {
        #[arg(long, help = t("cli.approvals.project"))]
        project: String,
        #[arg(long, help = t("cli.approvals.hash"))]
        hash: String,
        #[arg(long, default_value = crate::gateway::approvals::DEFAULT_DB, help = t("cli.approvals.db"))]
        db: PathBuf,
    },
}

/// #793: `sgw` runs these in a one-shot container on the gateway's data volume; the entrypoint
/// runs `materialize` before anything reads the configuration.
#[derive(Subcommand, Debug)]
pub enum ConfigApprovalsAction {
    #[command(about = t("cli.config_approvals.current"))]
    Current {
        #[arg(long, help = t("cli.approvals.json"))]
        json: bool,
        #[arg(long, default_value = crate::gateway::approvals::DEFAULT_DB, help = t("cli.approvals.db"))]
        db: PathBuf,
    },
    #[command(about = t("cli.config_approvals.list"))]
    List {
        #[arg(long, help = t("cli.approvals.json"))]
        json: bool,
        #[arg(long, default_value = crate::gateway::approvals::DEFAULT_DB, help = t("cli.approvals.db"))]
        db: PathBuf,
    },
    #[command(about = t("cli.config_approvals.add"))]
    Add {
        #[arg(long, help = t("cli.config_approvals.version"))]
        version: i64,
        #[arg(long, help = t("cli.config_approvals.sha256"))]
        sha256: String,
        #[arg(long, help = t("cli.approvals.mac"))]
        mac: String,
        #[arg(long, help = t("cli.approvals.by"))]
        by: String,
        #[arg(long, help = t("cli.approvals.project"))]
        project: String,
        #[arg(long, default_value = crate::gateway::approvals::DEFAULT_DB, help = t("cli.approvals.db"))]
        db: PathBuf,
        #[arg(long, default_value = crate::gateway::approvals::DEFAULT_AUDIT, help = t("cli.approvals.audit"))]
        audit: PathBuf,
    },
    #[command(about = t("cli.config_approvals.remove"))]
    Remove {
        #[arg(long, help = t("cli.config_approvals.version"))]
        version: i64,
        #[arg(long, default_value = crate::gateway::approvals::DEFAULT_DB, help = t("cli.approvals.db"))]
        db: PathBuf,
    },
    #[command(about = t("cli.config_approvals.materialize"))]
    Materialize {
        #[arg(long, default_value = crate::gateway::approvals::DEFAULT_DB, help = t("cli.approvals.db"))]
        db: PathBuf,
        #[arg(long, default_value = crate::gateway::config_versions::EFFECTIVE, help = t("cli.config_approvals.out"))]
        out: PathBuf,
        #[arg(long, default_value = crate::gateway::config_versions::STATE, help = t("cli.config_approvals.state"))]
        state: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
pub enum VarAction {
    #[command(about = t("cli.var.set"))]
    Set {
        #[arg(help = t("cli.var.key"))]
        key: String,
        #[arg(long, help = t("cli.var.secret"))]
        secret: bool,
    },
    #[command(about = t("cli.var.get"))]
    Get {
        #[arg(help = t("cli.var.key"))]
        key: String,
    },
    #[command(about = t("cli.var.list"))]
    List,
    #[command(about = t("cli.var.delete"))]
    Delete {
        #[arg(help = t("cli.var.key"))]
        key: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum ProxyCredentialAction {
    #[command(about = t("cli.proxy_credential.set"))]
    Set,
    #[command(about = t("cli.proxy_credential.clear"))]
    Clear,
}

#[derive(Subcommand, Debug)]
pub enum BootstrapAction {
    #[command(about = t("cli.bootstrap.disable"))]
    Disable,
    #[command(about = t("cli.bootstrap.enable"))]
    Enable,
}

/// #495: the commands that end quietly when the reader of their output goes away.
///
/// Each prints what it was asked for and makes no write that could meet a closed peer other than
/// to stdout: `agent` speaks to the relay over TCP, and `config` and `tokens` read files. Every
/// other command keeps SIGPIPE ignored: `serve` writes to sockets and children, and the rest reach
/// the store's control socket or the ssh-agent socket, or run ssh (see `sigpipe`).
pub fn takes_default_sigpipe(cmd: &Command) -> bool {
    matches!(
        cmd,
        Command::Agent { .. } | Command::Config | Command::Tokens
    )
}

/// Runs the command and returns the exit code.
pub async fn run(cli: Cli) -> i32 {
    if takes_default_sigpipe(&cli.cmd) {
        sigpipe::end_quietly_on_broken_pipe();
    }
    sigpipe::probe();
    // #305: every ssh this process spawns must see the socket the relay sees
    crate::git::agent_check::normalize_auth_sock_env();
    // #213: the operator's error lines are red on a terminal. The agent's are not: `sekimore`
    // runs `agent`, and what it prints is read by agents and scripts, never painted.
    let operator_side = !matches!(cli.cmd, Command::Agent { .. });
    let result: anyhow::Result<i32> = match cli.cmd {
        Command::NeedsRelay => operator::needs_relay(&cli.config),
        Command::Serve => serve::serve(&cli.config).await.map(|_| 0),
        Command::Gateway { core } => crate::gateway::run(&cli.config, core).await,
        Command::Maint { args } => {
            let raw: Vec<String> = std::env::args().collect();
            let args = crate::gateway::maint::raw_args(&raw).unwrap_or(args);
            Ok(crate::gateway::maint::main(
                &args,
                &cli.config,
                crate::i18n::lang(),
            ))
        }
        Command::Ready => crate::gateway::ready::run().await,
        Command::Approvals { action } => {
            use crate::gateway::approvals as ap;
            match action {
                ApprovalsAction::List { json, db } => ap::cmd_list(&db, json),
                ApprovalsAction::Add {
                    hash,
                    mac,
                    by,
                    project,
                    db,
                    audit,
                } => ap::cmd_add(&db, &audit, &hash, &mac, &by, &project, std::io::stdin()),
                ApprovalsAction::Observe { project, hash, db } => {
                    ap::cmd_observe(&db, &project, &hash, std::io::stdin())
                }
            }
        }
        Command::ConfigApprovals { action } => {
            use crate::gateway::config_versions as cv;
            match action {
                ConfigApprovalsAction::Current { json, db } => cv::cmd_current(&db, json),
                ConfigApprovalsAction::List { json, db } => cv::cmd_list(&db, json),
                ConfigApprovalsAction::Add {
                    version,
                    sha256,
                    mac,
                    by,
                    project,
                    db,
                    audit,
                } => cv::cmd_add(
                    &db,
                    &audit,
                    version,
                    &sha256,
                    &mac,
                    &by,
                    &project,
                    std::io::stdin(),
                ),
                ConfigApprovalsAction::Remove { version, db } => cv::cmd_remove(&db, version),
                ConfigApprovalsAction::Materialize { db, out, state } => {
                    cv::cmd_materialize(&db, &out, &state)
                }
            }
        }
        Command::Sidecar {
            name,
            as_name,
            socket,
            via,
        } => sidecar(&name, as_name, &socket, via).await,
        Command::Login { upstream } => operator::login(&cli.config, upstream.as_deref())
            .await
            .map(|_| 0),
        Command::Logout { upstream } => operator::logout(&cli.config, upstream.as_deref())
            .await
            .map(|_| 0),
        Command::Whoami { upstream } => operator::whoami(&cli.config, upstream.as_deref())
            .await
            .map(|_| 0),
        Command::Config => operator::config(&cli.config).await.map(|_| 0),
        Command::Check { timing } => operator::check(&cli.config, timing).await,
        Command::RedactTest { sidecar, file } => {
            operator::redact_test(&cli.config, sidecar.as_deref(), &file)
        }
        Command::Unlock { stdin } => operator::unlock(&cli.config, stdin).await.map(|_| 0),
        Command::Lock => operator::store_control(&cli.config, "lock")
            .await
            .map(|_| 0),
        Command::Passphrase { kdf } => operator::change_passphrase(&cli.config, kdf.as_deref())
            .await
            .map(|_| 0),
        Command::StoreStatus => operator::store_control(&cli.config, "status")
            .await
            .map(|_| 0),
        Command::ProxyCredential { action } => match action {
            ProxyCredentialAction::Set => {
                operator::proxy_credential_set(&cli.config).await.map(|_| 0)
            }
            ProxyCredentialAction::Clear => operator::proxy_credential_clear(&cli.config)
                .await
                .map(|_| 0),
        },
        Command::Var { action } => match action {
            VarAction::Set { key, secret } => operator::var_set(&cli.config, &key, secret)
                .await
                .map(|_| 0),
            VarAction::Get { key } => operator::var_get(&cli.config, &key).await.map(|_| 0),
            VarAction::List => operator::var_list(&cli.config).await.map(|_| 0),
            VarAction::Delete { key } => operator::var_delete(&cli.config, &key).await.map(|_| 0),
        },
        Command::StoreExport { out } => operator::store_export(&cli.config, out.as_deref())
            .await
            .map(|_| 0),
        Command::StoreImport { file } => operator::store_import(&cli.config, file.as_deref())
            .await
            .map(|_| 0),
        Command::Token { ttl } => operator::token(&cli.config, ttl.as_deref()).map(|_| 0),
        Command::Tokens => operator::tokens(&cli.config).map(|_| 0),
        Command::Revoke { label } => operator::revoke(&cli.config, &label).map(|_| 0),
        Command::RevokeProject => operator::revoke_project(&cli.config).map(|_| 0),
        Command::AddKey { line, file } => {
            operator::add_key(&cli.config, line.as_deref(), file.as_deref()).map(|_| 0)
        }
        Command::Keyscan {
            host,
            port,
            upstream,
        } => operator::keyscan(&cli.config, &host, port, upstream.as_deref())
            .await
            .map(|_| 0),
        Command::Bootstrap { action } => operator::bootstrap(&cli.config, action).map(|_| 0),
        Command::Agent { repo, cmd } => agent::run(repo.as_deref(), cmd).await,
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            let line = format!("sekimore-relay: {e:#}");
            if operator_side {
                eprintln!("{}", color::paint_err(color::Tone::Bad, &line));
            } else {
                eprintln!("{line}");
            }
            1
        }
    }
}

/// #329: run a forge relay as a sidecar. Only the gateway connects; the relay holds no
/// configuration and no credential of its own.
async fn sidecar(
    name: &str,
    as_name: Option<String>,
    socket: &std::path::Path,
    via: Option<String>,
) -> anyhow::Result<i32> {
    // #595: a built-in command sidecar, under the key relay.sidecars gives it
    if let Some(kind) = crate::forge::builtin::kind(name) {
        let as_name = as_name.unwrap_or_else(|| name.to_string());
        if !crate::config::valid_word(&as_name) {
            anyhow::bail!(
                "--name {as_name:?}: lower-case letters, digits, _ and -, starting with a letter"
            );
        }
        log::info!(
            "built-in {name} sidecar {} as {as_name} on {} (service via {})",
            env!("CARGO_PKG_VERSION"),
            socket.display(),
            via.as_deref().unwrap_or("its own address")
        );
        let s = std::sync::Arc::new(crate::forge::builtin::Server::new(&as_name, kind, via));
        return crate::forge::builtin::serve(socket, s).await.map(|_| 0);
    }
    if name != "github" || as_name.is_some() {
        anyhow::bail!(
            "there is no forge relay or built-in sidecar named {name:?}; the forge relays are {}, the built-in ones {}",
            crate::config::FORGE_RELAYS.join(", "),
            crate::forge::builtin::kinds_named()
        );
    }

    log::info!(
        "{name} relay sidecar {} on {} (upstream API via {})",
        env!("CARGO_PKG_VERSION"),
        socket.display(),
        via.as_deref().unwrap_or("its own address")
    );
    let s = std::sync::Arc::new(crate::forge::sidecar::Sidecar::new(via));
    crate::forge::sidecar::serve(socket, s).await.map(|_| 0)
}
