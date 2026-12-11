//! `sgw-agent`: the AI's command in the dev container, as one binary (#257).
//!
//! It is `sekimore-relay agent …` with what the `sekimore` shell wrapper used to do in front of
//! it: the env file that agent-setup wrote (`/etc/sekimore-agent/env`) wins over the process
//! environment, a token whose `SEKIMORE_TOKEN_EXPIRES` has passed is renewed through
//! `POST /bootstrap` with the disposable key before the command runs, and a token the relay
//! rejects is renewed once and the command run again. `sekimore` stays as an alias that execs
//! this binary.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{bail, Context};
use clap::{Parser, Subcommand};

use super::{AgentClient, AgentCmd, NAME};
use crate::api::types::{ApiRequest, BootstrapRequest, BootstrapResponse};
use crate::i18n::t;

pub const DEFAULT_ENV_FILE: &str = "/etc/sekimore-agent/env";

#[derive(Parser, Debug)]
#[command(name = "sgw-agent", version, about = t("cli.agent"))]
pub struct AgentCli {
    #[arg(long, global = true, env = "SEKIMORE_REPO", help = t("cli.agent.repo"))]
    pub repo: Option<String>,
    #[arg(short, long, action = clap::ArgAction::Count, global = true, help = t("cli.verbose"))]
    pub verbose: u8,
    /// #330: list the sidecars and commands this project cannot use too, each with why
    #[arg(long = "show-unavailable", global = true, help = t("cli.agent.show_unavailable"))]
    pub show_unavailable: bool,
    #[command(subcommand)]
    pub cmd: Top,
    /// #834: the GitHub command typed at the top level (`pr`, not `github pr`), which is
    /// deprecated. Set by `parse_with`, never by clap.
    #[arg(skip)]
    pub top_level_github: Option<String>,
}

/// `setup` is sgw-agent's own; everything else is the relay's agent command set.
#[derive(Subcommand, Debug)]
pub enum Top {
    /// What the dev container needs from the gateway, on every start (run as root by postStart)
    #[command(about = t("cli.agent.setup"))]
    Setup {
        // #320: no `env = "SEKIMORE_IP"`. The env file, loaded into the environment before this
        // parse, carries the last run's address, and taking it skipped /etc/resolv.conf on every
        // start after the first
        #[arg(long, value_name = "IP", help = t("cli.agent.setup.gateway"))]
        gateway: Option<std::net::Ipv4Addr>,
    },
    #[command(flatten)]
    Agent(AgentCmd),
}

/// `KEY=VALUE` lines of the env file, in order. `export KEY=…` and a value in single or double
/// quotes are read the way a shell sourcing the file would read them; comments and blank lines
/// are skipped. Anything else is left out rather than guessed at.
pub fn parse_env(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let line = line.strip_prefix("export ").unwrap_or(line).trim_start();
            let (k, v) = line.split_once('=')?;
            let k = k.trim();
            let mut chars = k.chars();
            let first_ok = chars
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
            if !first_ok || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return None;
            }
            let v = v.trim();
            let v = v
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                .unwrap_or(v);
            Some((k.to_string(), v.to_string()))
        })
        .collect()
}

/// Whether an RFC 3339 expiry has passed. One that does not parse is treated as not expired:
/// the refresh after a rejected token is the fallback, as it was in the wrapper.
pub fn token_expired(expires: &str, now: SystemTime) -> bool {
    match humantime::parse_rfc3339(expires.trim()) {
        Ok(exp) => now >= exp,
        Err(_) => false,
    }
}

/// The env file with the token lines replaced and every other line kept in its place.
pub fn with_new_token(text: &str, token: &str, expires: Option<&str>) -> String {
    let mut out: Vec<String> = text
        .lines()
        .filter(|l| {
            let l = l.trim_start();
            let l = l.strip_prefix("export ").unwrap_or(l);
            !(l.starts_with("SEKIMORE_TOKEN=") || l.starts_with("SEKIMORE_TOKEN_EXPIRES="))
        })
        .map(str::to_string)
        .collect();
    out.push(format!("SEKIMORE_TOKEN={token}"));
    if let Some(e) = expires {
        out.push(format!("SEKIMORE_TOKEN_EXPIRES={e}"));
    }
    out.join("\n") + "\n"
}

/// The label a refreshed token is registered under on the gateway: `SEKIMORE_TOKEN_LABEL` when
/// set (#760: `sgw verify`'s probe, so the audit tells its tokens from dev's), else the hostname,
/// reduced to characters that need no escaping. Only a display name.
fn label() -> String {
    let raw = std::env::var("SEKIMORE_TOKEN_LABEL")
        .ok()
        .filter(|l| !l.trim().is_empty())
        .unwrap_or_else(|| std::fs::read_to_string("/etc/hostname").unwrap_or_default());
    let s: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .collect();
    if s.is_empty() {
        "sgw-agent".to_string()
    } else {
        s
    }
}

pub struct Env {
    pub file: PathBuf,
    pub endpoint: String,
    pub key: PathBuf,
}

impl Env {
    /// Where things are, once the env file has been applied to the process environment.
    pub fn from_process() -> Env {
        let var = |k: &str| std::env::var(k).ok().filter(|s| !s.is_empty());
        let home = var("HOME").unwrap_or_else(|| "/root".into());
        Env {
            file: var("SEKIMORE_AGENT_ENV_FILE")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(DEFAULT_ENV_FILE)),
            endpoint: var("SEKIMORE_ENDPOINT").unwrap_or_else(|| super::DEFAULT_ENDPOINT.into()),
            key: var("SEKIMORE_AGENT_KEY")
                .map(PathBuf::from)
                .unwrap_or_else(|| Path::new(&home).join(".ssh/sekimore/id_ed25519.pub")),
        }
    }
}

/// The env file into the process environment. The file wins over what is already there: a
/// shell opened before a refresh still carries the old token, and the file is the source of
/// truth. `SEKIMORE_ENV_OVERRIDE=1` keeps the environment as it is (manual testing).
pub fn apply_env_file(path: &Path) {
    if std::env::var("SEKIMORE_ENV_OVERRIDE").ok().as_deref() == Some("1") {
        return;
    }
    if let Ok(text) = std::fs::read_to_string(path) {
        for (k, v) in parse_env(&text) {
            std::env::set_var(k, v);
        }
    }
}

/// A new token from `POST /bootstrap` with the disposable key, written into the env file in
/// place (the directory is root's, the file is the agent user's, so no temp file beside it) and
/// into the process environment. The response body is never printed: it is the one place a
/// token could land in a log.
pub async fn refresh(env: &Env) -> anyhow::Result<String> {
    let pub_line = std::fs::read_to_string(&env.key)
        .with_context(|| format!("cannot read the disposable key {}", env.key.display()))?;
    let pub_line = pub_line.lines().next().unwrap_or("").trim().to_string();
    if pub_line.is_empty() {
        bail!("{} is empty", env.key.display());
    }
    if pub_line.contains('"') || pub_line.contains('\\') {
        bail!(
            "{} holds a quote or a backslash, so it is not an ssh public key line",
            env.key.display()
        );
    }
    let current = std::fs::read_to_string(&env.file)
        .with_context(|| format!("cannot read {}", env.file.display()))?;
    let meta = std::fs::metadata(&env.file)?;
    if meta.permissions().readonly() {
        bail!("{} is not writable", env.file.display());
    }
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(5))
        .build()?;
    let resp = http
        .post(format!("{}/bootstrap", env.endpoint.trim_end_matches('/')))
        .json(&BootstrapRequest {
            public_key: pub_line,
            label: Some(label()),
        })
        .send()
        .await
        .with_context(|| format!("POST {}/bootstrap failed", env.endpoint))?;
    let status = resp.status();
    let body: BootstrapResponse = resp.json().await.map_err(|_| {
        anyhow::anyhow!(
            "{}/bootstrap answered HTTP {status} without a token",
            env.endpoint
        )
    })?;
    let Some(token) = body.token.filter(|t| !t.is_empty()) else {
        bail!(
            "{}/bootstrap answered without a token; the key may no longer be registered{}",
            env.endpoint,
            body.error.map(|e| format!(" ({e})")).unwrap_or_default()
        );
    };
    let expires = body.token_expires.filter(|e| !e.is_empty());
    std::fs::write(
        &env.file,
        with_new_token(&current, &token, expires.as_deref()),
    )
    .with_context(|| format!("could not write the new token to {}", env.file.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&env.file, std::fs::Permissions::from_mode(0o600));
    }
    std::env::set_var("SEKIMORE_TOKEN", &token);
    match &expires {
        Some(e) => std::env::set_var("SEKIMORE_TOKEN_EXPIRES", e),
        None => std::env::remove_var("SEKIMORE_TOKEN_EXPIRES"),
    }
    Ok(expires.unwrap_or_else(|| "unknown".into()))
}

/// Whether the relay is refusing the token we hold: the reasons `tokens::VerifyError` prints.
pub fn is_token_error(error: &str) -> bool {
    error.contains("token expired")
        || error.contains("unknown token")
        || error.contains("token revoked")
}

async fn token_rejected() -> bool {
    let Ok(client) = AgentClient::from_env() else {
        return false;
    };
    match client.call("/whoami", &ApiRequest::default()).await {
        Ok(resp) => !resp.ok && resp.error.as_deref().is_some_and(is_token_error),
        Err(_) => false,
    }
}

/// What the command line asks for: one of the CLI's own commands, or a command sidecar's.
pub enum Parsed {
    Cli(AgentCli),
    Sidecar {
        call: super::sidecars::Call,
        verbose: u8,
    },
}

/// #330: the CLI's own tree with the saved command sidecars grafted on, parsed.
pub fn parse(argv: &[String]) -> Result<Parsed, clap::Error> {
    parse_with(argv, &super::sidecars::load())
}

/// `parse` against a given list of relays.
pub fn parse_with(
    argv: &[String],
    list: &crate::forge::command::RelayList,
) -> Result<Parsed, clap::Error> {
    use clap::{CommandFactory, FromArgMatches};
    let show = argv.iter().any(|a| a == "--show-unavailable");
    // #652: one line when the word typed is one a sidecar took from the CLI
    let first = argv.iter().skip(1).find(|a| !a.starts_with('-'));
    for w in super::sidecars::shadowed(list, show) {
        if first.is_some_and(|f| f == w) {
            eprintln!("{}", super::sidecars::shadow_warning(w));
        }
    }
    let matches = super::sidecars::graft(with_github(AgentCli::command()), list, show)
        .try_get_matches_from(argv)?;
    if let Some(call) = super::sidecars::matched(&matches, list) {
        return Ok(Parsed::Sidecar {
            call,
            verbose: matches.get_count("verbose"),
        });
    }
    if matches.subcommand_name() == Some(GITHUB) {
        // the long form names the same command as the short one: drop the word and parse that
        let mut short = argv.to_vec();
        if let Some(i) = short.iter().skip(1).position(|a| a == GITHUB) {
            short.remove(i + 1);
        }
        return AgentCli::try_parse_from(short).map(Parsed::Cli);
    }
    let mut cli = AgentCli::from_arg_matches(&matches)?;
    cli.top_level_github = matches
        .subcommand_name()
        .filter(|w| !NOT_GITHUB.contains(w))
        .map(str::to_string);
    Ok(Parsed::Cli(cli))
}

/// #330: the forge relay's first word. Its commands are the CLI's own GitHub ones, so `github`
/// is a group of copies of them rather than a variant of its own: the derive cannot hold a
/// command tree that contains itself.
const GITHUB: &str = "github";

/// The CLI's own first words that are not about GitHub.
const NOT_GITHUB: &[&str] = &["setup", "whoami", "guide"];

/// Where the deprecated top-level GitHub commands sit in `--help`: after the sidecars, which
/// take the order they were added in.
const DEPRECATED_ORDER: usize = 1000;

/// The CLI's own GitHub commands under `github`. #834: the same words at the top level stay, as
/// deprecated aliases: listed after everything else and marked so in `--help`.
fn with_github(cli: clap::Command) -> clap::Command {
    let own: Vec<clap::Command> = cli
        .get_subcommands()
        .filter(|c| !NOT_GITHUB.contains(&c.get_name()))
        .cloned()
        .collect();
    // the commands that stay first, in their order, then `github`
    let mut cli = NOT_GITHUB.iter().enumerate().fold(cli, |cli, (i, w)| {
        cli.mut_subcommand(*w, |c| c.display_order(i))
    });
    cli = cli.subcommand(
        clap::Command::new(GITHUB)
            .about(t("agent.github"))
            .display_order(NOT_GITHUB.len())
            .subcommand_required(true)
            .arg_required_else_help(true)
            .subcommands(own.iter().cloned()),
    );
    for (i, c) in own.iter().enumerate() {
        let about = c.get_about().map(|a| a.to_string()).unwrap_or_default();
        let marked = crate::i18n::tf(
            "agent.github.deprecated",
            &[("word", c.get_name()), ("about", &about)],
        );
        cli = cli.mut_subcommand(c.get_name(), |c| {
            c.about(marked).display_order(DEPRECATED_ORDER + i)
        });
    }
    cli
}

/// #834: the line a top-level GitHub command prints on stderr, once, before it runs. stdout is
/// left as it was, so a script that reads it does not break.
pub fn deprecation_notice(word: &str) -> String {
    format!(
        "{NAME}: \"{word} …\"{DEPRECATED} 0.4.0; use \"{NAME} {GITHUB} {word} …\" (the same command)"
    )
}

const DEPRECATED: &str = " at the top level is deprecated and goes away in";

/// Whether a line on stderr is [`deprecation_notice`]'s, for a reader that wants only the error.
pub fn is_deprecation_notice(line: &str) -> bool {
    line.starts_with(&format!("{NAME}: \"")) && line.contains(DEPRECATED)
}

async fn run_once(argv: &[String]) -> i32 {
    let cli = match parse(argv) {
        Ok(Parsed::Cli(c)) => c,
        Ok(Parsed::Sidecar { call, .. }) => {
            return match super::sidecars::run(call).await {
                Ok(code) => code,
                Err(e) => {
                    eprintln!("{NAME}: {e:#}");
                    1
                }
            }
        }
        Err(e) => e.exit(),
    };
    let result = match cli.cmd {
        Top::Setup { gateway } => {
            crate::agent_setup::run(crate::agent_setup::Options { gateway }).await
        }
        Top::Agent(cmd) => super::run(cli.repo.as_deref(), cmd).await,
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{NAME}: {e:#}");
            1
        }
    }
}

/// #730: a bug ends the command with a line and exit 1, as an error does. The release profile
/// has `panic = "abort"`, so without this a panic is SIGABRT and a core file in the agent's
/// working directory. The hook runs before the abort; `exit` keeps it from coming.
fn exit_on_panic() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        use std::io::Write;
        // the default hook's report and backtrace, when one was asked for
        if std::env::var_os("RUST_BACKTRACE").is_some() {
            default(info);
        }
        let at = info
            .location()
            .map(|l| format!(" at {}:{}", l.file(), l.line()))
            .unwrap_or_default();
        let what = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_default();
        // one line: a newline in the message would split it
        let what = what.split_whitespace().collect::<Vec<_>>().join(" ");
        // not eprintln!: it panics when stderr is gone, and a panic in the hook aborts
        let _ = writeln!(
            std::io::stderr(),
            "{NAME}: internal error{at}: {what} (a bug in sgw-agent; please report this line)"
        );
        std::process::exit(1);
    }));
}

pub fn main() -> i32 {
    exit_on_panic();
    let argv: Vec<String> = std::env::args().collect();
    // --help / --version / a parse error: before anything touches the network or the env file
    // #495: the agent's commands print and speak to the relay over TCP, so a reader that goes
    // away (`| head`) ends them as it ends `ls`. A command sidecar's commands take the same path
    // (`sidecars::run`: one request to the relay, then its answer printed). `setup` runs git and
    // ssh tools and keeps the default Rust gives it; see `crate::cli::sigpipe`.
    let (verbose, quiet_on_broken_pipe) = match parse(&argv) {
        Ok(Parsed::Cli(c)) => {
            // here rather than in run_once, which a refreshed token runs a second time
            if let Some(word) = &c.top_level_github {
                eprintln!("{}", deprecation_notice(word));
            }
            (c.verbose, matches!(c.cmd, Top::Agent(_)))
        }
        Ok(Parsed::Sidecar { verbose, .. }) => (verbose, true),
        Err(e) => e.exit(),
    };
    let level = match verbose {
        0 => "warn",
        1 => "info",
        _ => "debug",
    };
    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or(format!("sekimore_relay={level}")),
    )
    .try_init()
    .ok();
    if quiet_on_broken_pipe {
        crate::cli::sigpipe::end_quietly_on_broken_pipe();
    }
    crate::cli::sigpipe::probe();

    let env_file = std::env::var("SEKIMORE_AGENT_ENV_FILE")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_ENV_FILE));
    apply_env_file(&env_file);
    let env = Env::from_process();

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("{NAME}: tokio runtime: {e}");
            return 1;
        }
    };
    rt.block_on(async {
        #[cfg(feature = "test-hooks")]
        if std::env::var_os("SEKIMORE_TEST_AGENT_PANIC").is_some() {
            panic!("the test asked for a panic");
        }
        // a refresh that already failed once is not tried again after the command fails
        let mut refresh_failed = false;
        if let Ok(exp) = std::env::var("SEKIMORE_TOKEN_EXPIRES") {
            if token_expired(&exp, SystemTime::now()) {
                match refresh(&env).await {
                    Ok(until) => eprintln!(
                        "{NAME}: project token was expired; obtained a new one (expires {until})"
                    ),
                    Err(e) => {
                        eprintln!("{NAME}: {e:#}; cannot refresh the token");
                        refresh_failed = true;
                    }
                }
            }
        }
        let code = run_once(&argv).await;
        if code == 0 || refresh_failed || !token_rejected().await {
            return code;
        }
        match refresh(&env).await {
            Ok(until) => {
                eprintln!("{NAME}: the relay rejected the project token; obtained a new one (expires {until})");
                run_once(&argv).await
            }
            Err(e) => {
                eprintln!("{NAME}: {e:#}; cannot refresh the token");
                code
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn the_env_file_is_read_like_a_shell_would_source_it() {
        let text = "# written by agent-setup\nSEKIMORE_ENDPOINT=http://gw:8420\nexport SEKIMORE_TOKEN=\"skm_abc\"\nSEKIMORE_TOKEN_EXPIRES='2026-09-26T19:14:14Z'\n\nnot a line\n1BAD=x\n";
        assert_eq!(
            parse_env(text),
            vec![
                ("SEKIMORE_ENDPOINT".into(), "http://gw:8420".into()),
                ("SEKIMORE_TOKEN".into(), "skm_abc".into()),
                (
                    "SEKIMORE_TOKEN_EXPIRES".into(),
                    "2026-09-26T19:14:14Z".into()
                ),
            ]
        );
    }

    #[test]
    fn an_expiry_in_the_past_is_expired_and_one_that_does_not_parse_is_not() {
        // 2027-01-15
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        assert!(token_expired("2026-09-26T00:00:00Z", now));
        assert!(!token_expired("2030-01-01T00:00:00Z", now));
        assert!(!token_expired("yesterday", now));
        assert!(!token_expired("", now));
    }

    #[test]
    fn the_token_lines_are_replaced_and_the_rest_kept_in_place() {
        let text = "SEKIMORE_ENDPOINT=http://gw:8420\nSEKIMORE_TOKEN=skm_old\nSEKIMORE_TOKEN_EXPIRES=2026-01-01T00:00:00Z\nSEKIMORE_AGENT_KEY=/k\n";
        assert_eq!(
            with_new_token(text, "skm_new", Some("2026-02-01T00:00:00Z")),
            "SEKIMORE_ENDPOINT=http://gw:8420\nSEKIMORE_AGENT_KEY=/k\nSEKIMORE_TOKEN=skm_new\nSEKIMORE_TOKEN_EXPIRES=2026-02-01T00:00:00Z\n"
        );
        // no expiry in the answer: the old one must not survive
        assert_eq!(
            with_new_token(
                "SEKIMORE_TOKEN_EXPIRES=2026-01-01T00:00:00Z\n",
                "skm_new",
                None
            ),
            "SEKIMORE_TOKEN=skm_new\n"
        );
    }

    /// #330: a command sidecar may not take a first word the CLI has. The config refuses the names
    /// in AGENT_COMMANDS, so that list has to be every one of them.
    #[test]
    fn the_names_a_sidecar_may_not_take_are_every_first_word_the_cli_has() {
        use clap::CommandFactory;
        let cli = with_github(AgentCli::command());
        let mut missing: Vec<&str> = cli
            .get_subcommands()
            .map(|c| c.get_name())
            .filter(|n| {
                !crate::config::AGENT_COMMANDS.contains(n)
                    && !crate::config::AGENT_COMMANDS_SINCE_SIDECARS.contains(n)
            })
            .collect();
        missing.sort();
        assert!(
            missing.is_empty(),
            "add to config::AGENT_COMMANDS: {missing:?}"
        );
    }

    /// #330: `github pr …` is the same command as `pr …`, and a saved sidecar parses as its call.
    #[test]
    fn github_is_the_long_form_and_a_saved_sidecar_is_a_command() {
        let list: crate::forge::command::RelayList = serde_json::from_str(
            r#"{"relays":[{"name":"notes","kind":"command","available":true,"guide":"Notes","commands":[{"name":"note list","about":"List","permission":"notes:read","granted":true}]}]}"#,
        )
        .unwrap();
        let argv = |s: &str| -> Vec<String> { s.split(' ').map(String::from).collect() };
        let cli = |s: &str| match parse_with(&argv(s), &list).unwrap() {
            Parsed::Cli(c) => c,
            Parsed::Sidecar { .. } => panic!("{s} is not a sidecar"),
        };
        let long = cli("sgw-agent github pr view --number 3");
        let short = cli("sgw-agent pr view --number 3");
        assert_eq!(format!("{:?}", long.cmd), format!("{:?}", short.cmd));
        let shown = format!("{:?}", long.cmd);
        assert!(
            shown.contains("Pr") && shown.contains("View") && shown.contains("3"),
            "{shown}"
        );
        // #834: only the top-level form is deprecated
        assert_eq!(long.top_level_github, None);
        assert_eq!(short.top_level_github.as_deref(), Some("pr"));
        let flags_first = cli("sgw-agent --repo Org/Repo -v search is:open");
        assert_eq!(flags_first.top_level_github.as_deref(), Some("search"));
        assert_eq!(cli("sgw-agent whoami").top_level_github, None);
        assert_eq!(cli("sgw-agent guide").top_level_github, None);
        match parse_with(&argv("sgw-agent notes note list"), &list).unwrap() {
            Parsed::Sidecar { call, .. } => {
                assert_eq!(call.sidecar, "notes");
                assert_eq!(call.words, ["note", "list"]);
            }
            Parsed::Cli(c) => panic!("parsed as {:?}", c.cmd),
        }
    }
    /// #652: a project whose 0.3.1 configuration has a command sidecar named `milestone` keeps
    /// it: `milestone …` is the sidecar's, and the CLI's own milestone commands are under
    /// `github`.
    #[test]
    fn a_sidecar_named_milestone_keeps_its_name() {
        let list: crate::forge::command::RelayList = serde_json::from_str(
            r#"{"relays":[{"name":"milestone","kind":"command","available":true,"guide":"Milestones","commands":[{"name":"list","about":"List","permission":"milestone:read","granted":true}]}]}"#,
        )
        .unwrap();
        let argv = |s: &str| -> Vec<String> { s.split(' ').map(String::from).collect() };
        match parse_with(&argv("sgw-agent milestone list"), &list).unwrap() {
            Parsed::Sidecar { call, .. } => {
                assert_eq!(call.sidecar, "milestone");
                assert_eq!(call.words, ["list"]);
            }
            Parsed::Cli(c) => panic!("parsed as {:?}", c.cmd),
        }
        match parse_with(&argv("sgw-agent github milestone list --state all"), &list).unwrap() {
            Parsed::Cli(c) => {
                let s = format!("{:?}", c.cmd);
                assert!(s.contains("Milestone") && s.contains("all"), "{s}");
            }
            Parsed::Sidecar { .. } => panic!("github milestone is the CLI's own"),
        }
        // without such a sidecar, milestone is the CLI's own
        let none = crate::forge::command::RelayList::default();
        assert!(matches!(
            parse_with(&argv("sgw-agent milestone list"), &none).unwrap(),
            Parsed::Cli(_)
        ));
    }

    /// #834: every first word is either one of the CLI's own non-GitHub commands or reachable
    /// under `github`, so a command added later cannot be left without its long form.
    #[test]
    fn every_first_word_is_its_own_or_under_github() {
        use clap::CommandFactory;
        let cli = with_github(AgentCli::command());
        let github = cli.find_subcommand(GITHUB).expect("github");
        for c in cli.get_subcommands() {
            let w = c.get_name();
            if w == GITHUB || w == "help" {
                continue;
            }
            assert!(
                NOT_GITHUB.contains(&w) || github.find_subcommand(w).is_some(),
                "{w} is neither in NOT_GITHUB nor under github"
            );
        }
        for w in NOT_GITHUB {
            assert!(cli.find_subcommand(w).is_some(), "{w}");
            assert!(github.find_subcommand(w).is_none(), "{w} is not GitHub's");
        }
        assert!(is_deprecation_notice(&deprecation_notice("pr")));
        assert!(!is_deprecation_notice(
            "sgw-agent: denied: pr:read is not granted"
        ));
    }

    #[test]
    fn only_the_relays_own_token_reasons_trigger_a_refresh() {
        assert!(is_token_error("token expired at 2026-09-26T19:14:14Z"));
        assert!(is_token_error("unknown token"));
        assert!(is_token_error("token revoked"));
        assert!(!is_token_error("denied: pr:merge is not granted"));
        assert!(!is_token_error("the secret store is locked"));
        // #479: the upstream refusing the relay's token is not the agent's token; a refresh
        // would not help and would hide the message
        assert!(!is_token_error(crate::github::TOKEN_REJECTED));
    }
}
