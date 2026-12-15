//! #793: `config.yml` is a request. The gateway runs only the configuration approved on this
//! host, kept in its database (`gateway::config_versions`); this is the host's side.
//!
//! `sgw recreate`, `restart` and `update --apply` read `config.yml` once, show what it changes in
//! the configuration the gateway runs (per key, from both of the gateway's YAML readers; a secret
//! as a tag), and ask. The bytes recorded are the bytes the diff was made from, signed with the
//! host's key (`hostkey::config_mac`, bound to the project's root, the version and the text's
//! sha256), through the same one-shot container on the gateway's data volume as the compose
//! approvals. Without a terminal the command refuses and says how to approve
//! (`--approve-config <sha24>`).
//!
//! What the gateway runs counts as approved only when its signature holds on this host and it is
//! the version this host approved last (the host's record): an older approved version put back,
//! or a row anyone else wrote, is not, and the whole request is shown and asked again.

use anyhow::Context;
use serde_json::Value;

use crate::config_diff;
use crate::i18n::{t, tf};

use super::approvals::{Checked, Files, Gate, NoVolume, TooOld, APPROVE_LEN};
use super::docker::Docker;
use super::hostkey;
use super::project::Project;

/// What the gate decided.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing to record: the gateway runs what config.yml says (or cannot store approvals)
    Same,
    /// A new version was recorded: the gateway runs it once restarted
    Recorded,
    /// Stop with this status: nothing was done
    Stop(i32),
}

/// The newest row of the gateway's database, as `config-approvals current --json` gives it.
#[derive(Debug, Clone)]
pub struct Current {
    pub version: i64,
    pub sha256: String,
    pub mac: String,
    pub text: String,
    pub approved_at: String,
    pub approved_by: String,
}

/// Whether the newest row is one this host approved, and why not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trust {
    /// Its signature holds, and it is the version this host approved last
    Approved,
    /// No row at all
    None,
    /// A row this host did not approve as the newest: the reason
    NotHere(String),
}

/// `config.yml` as sgw reads it on the host: the project's request. A file that is not there is
/// an empty configuration, as it is to the gateway.
pub fn request_path(project: &Project) -> std::path::PathBuf {
    project.compose_dir.join("config").join("config.yml")
}

pub fn read_request(project: &Project) -> anyhow::Result<String> {
    let p = request_path(project);
    match std::fs::read(&p) {
        Ok(b) => String::from_utf8(b).with_context(|| format!("{} is not UTF-8", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e).with_context(|| format!("read {}", p.display())),
    }
}

/// The newest row, through the one-shot container. `Err` with [`TooOld`] for a gateway image
/// without `config-approvals`.
pub fn current(c: &Checked, docker: &Docker) -> anyhow::Result<Option<Current>> {
    let out =
        super::approvals::oneshot_sub(c, docker, "config-approvals", &["current", "--json"], None)?;
    let v: Value =
        serde_json::from_str(out.trim()).context("config-approvals current: not JSON")?;
    if v.is_null() {
        return Ok(None);
    }
    let s = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    Ok(Some(Current {
        version: v
            .get("version")
            .and_then(Value::as_i64)
            .context("config-approvals current: no version")?,
        sha256: s("sha256"),
        mac: s("mac"),
        text: s("text"),
        approved_at: s("approved_at"),
        approved_by: s("approved_by"),
    }))
}

/// Whether `cur` is what this host approved last for the project at `c.root`.
pub fn trust(c: &Checked, cur: Option<&Current>) -> anyhow::Result<Trust> {
    let Some(cur) = cur else {
        return Ok(Trust::None);
    };
    let key = hostkey::key(&c.root, false)?;
    let holds = key.as_ref().is_some_and(|k| {
        config_diff::sha256(&cur.text) == cur.sha256
            && hostkey::config_holds(k, &c.root, cur.version, &cur.sha256, &cur.mac)
    });
    if !holds {
        return Ok(Trust::NotHere(t("sgw.config.not_signed_here")));
    }
    // a record that does not hold, or that the key could not check, says nothing of the last
    // version: not approved, rather than the last-version check skipped
    let last = match hostkey::record_state(&c.root) {
        hostkey::RecordState::Good(r) => r.config,
        hostkey::RecordState::None => None,
        hostkey::RecordState::Bad => return Ok(Trust::NotHere(t("sgw.config.record_bad"))),
        hostkey::RecordState::Unread(e) => return Ok(Trust::NotHere(e)),
    };
    if let Some(last) = last {
        if last.version != cur.version || last.sha256 != cur.sha256 {
            return Ok(Trust::NotHere(tf(
                "sgw.config.not_last",
                &[
                    ("version", &cur.version.to_string()),
                    ("last", &last.version.to_string()),
                ],
            )));
        }
    }
    Ok(Trust::Approved)
}

/// The host's record has no version approved last (a record from before #793, or none): the
/// newest row is believed on its signature alone, so an older one put back would be too. dev
/// cannot bring this about: the record is the host's.
pub fn record_note(c: &Checked) -> Option<String> {
    match hostkey::record_state(&c.root) {
        hostkey::RecordState::Good(r) if r.config.is_some() => None,
        _ => Some(t("sgw.config.no_record")),
    }
}

/// The diff of `request` against what the gateway runs when it holds (else against nothing),
/// secrets as tags of the host's key.
fn changes(
    c: &Checked,
    cur: Option<&Current>,
    approved: bool,
    request: &str,
    create_key: bool,
) -> anyhow::Result<Vec<String>> {
    let key = hostkey::key(&c.root, create_key)?;
    let hide = |v: &str| match &key {
        Some(k) => format!("(hidden {})", k.tag(v)),
        None => "(hidden)".to_string(),
    };
    let effective = cur.filter(|_| approved).map(|c| c.text.as_str());
    Ok(config_diff::diff(effective, request, &hide)?)
}

fn approve_arg(sha: &str) -> &str {
    sha.get(..APPROVE_LEN).unwrap_or(sha)
}

fn print(lines: &[String], err: bool) {
    for l in lines {
        if err {
            eprintln!("{l}");
        } else {
            println!("{l}");
        }
    }
}

/// Before `recreate`, `restart` or `update --apply` acts, after the compose settings were
/// approved: config.yml against the configuration the gateway runs.
pub fn before(gate: &Gate, c: &Checked) -> anyhow::Result<Outcome> {
    let cur = match current(c, gate.docker) {
        Ok(cur) => cur,
        // #899: no data volume before the first start: no configuration yet. `record` makes it
        Err(e) if c.next && e.downcast_ref::<NoVolume>().is_some() => None,
        Err(e) if e.downcast_ref::<TooOld>().is_some() => {
            println!("{}", t("sgw.config.too_old"));
            return Ok(Outcome::Same);
        }
        Err(e) => {
            eprintln!(
                "{}",
                tf("sgw.config.unread", &[("error", &format!("{e:#}"))])
            );
            // nothing could be recorded either: the gateway goes on with what it has
            return Ok(Outcome::Same);
        }
    };
    let trust = trust(c, cur.as_ref())?;
    let approved = trust == Trust::Approved;
    if approved {
        if let Some(n) = record_note(c) {
            println!("{n}");
        }
    }
    // dev writes config.yml: a broken or declined one must not keep the operator from restarting
    // what was approved. `update --apply` stops, as it does for anything it cannot take
    // #804: one message either way: what goes on, or that nothing was done (`stopped`). A
    // gateway on a configuration not approved here says so instead, after `first` (what the
    // person decided, when that is not said already)
    let go_on = |why: &str, stopped: &str, first: Option<&str>| -> Outcome {
        if approved && !matches!(gate.files, Files::Next { .. }) {
            let v = cur.as_ref().map_or(0, |c| c.version);
            println!(
                "{}",
                tf(
                    "sgw.config.keeps_approved",
                    &[("version", &v.to_string()), ("why", why)]
                )
            );
            Outcome::Same
        } else {
            if let (Some(_), Trust::NotHere(_)) = (&cur, &trust) {
                if let Some(f) = first {
                    eprintln!("{f}");
                }
                eprintln!("{}", t("sgw.config.runs_unapproved"));
            } else {
                eprintln!("{stopped}");
            }
            Outcome::Stop(1)
        }
    };
    let request = read_request(gate.project)?;
    if let Err(e) = config_diff::validate(&request) {
        eprintln!(
            "{}",
            tf(
                "sgw.config.refused",
                &[
                    ("file", &request_path(gate.project).display().to_string()),
                    ("error", &e.0)
                ]
            )
        );
        return Ok(go_on(
            &t("sgw.config.why_refused"),
            &t("sgw.config.nothing_done"),
            None,
        ));
    }
    let lines = changes(c, cur.as_ref(), approved, &request, true)?;
    if lines.is_empty() && (approved || cur.is_none()) {
        return Ok(Outcome::Same);
    }
    let sha = config_diff::sha256(&request);
    let mut shown = vec![tf(
        "sgw.config.header",
        &[("sha", sha.get(..12).unwrap_or(&sha))],
    )];
    if let Trust::NotHere(why) = &trust {
        shown.push(format!("  ({why})"));
    }
    if cur.is_none() {
        shown.push(format!("  ({})", t("sgw.config.first")));
    }
    shown.extend(lines.iter().map(|l| format!("  {l}")));
    let how = tf(
        "sgw.config.how",
        &[(
            "cmd",
            &format!("{} --approve-config {}", gate.cmd, approve_arg(&sha)),
        )],
    );
    if let Some(given) = gate.approve_config {
        if !super::approvals::approves(given, &sha) {
            print(&shown, true);
            eprintln!(
                "{}",
                tf(
                    "sgw.config.mismatch",
                    &[("given", given), ("sha", sha.get(..12).unwrap_or(&sha))]
                )
            );
            eprintln!("{how}");
            return Ok(Outcome::Stop(1));
        }
        print(&shown, false);
    } else if !gate.no_tty
        && std::io::IsTerminal::is_terminal(&std::io::stdin())
        && std::io::IsTerminal::is_terminal(&std::io::stdout())
    {
        print(&shown, false);
        if !super::approvals::ask(&tf("sgw.config.ask", &[("project", &gate.project.name())])) {
            return Ok(go_on(
                &t("sgw.config.why_declined"),
                &t("sgw.config.declined"),
                Some(&t("sgw.config.not_approved")),
            ));
        }
    } else {
        print(&shown, true);
        eprintln!("{how}");
        if let (Some(_), Trust::NotHere(_)) = (&cur, &trust) {
            eprintln!("{}", t("sgw.config.runs_unapproved"));
        }
        return Ok(Outcome::Stop(1));
    }
    match record(gate, c, cur.as_ref(), &request, &sha) {
        Ok((version, warning)) => {
            println!(
                "{}",
                tf("sgw.config.recorded", &[("version", &version.to_string())])
            );
            // written, so the gateway's next start runs it: it is restarted all the same
            if let Some(w) = warning {
                eprintln!("{}", tf("sgw.config.recorded_unsure", &[("error", &w)]));
            }
            // what the person read is what was recorded; a later edit is the next run's
            if read_request(gate.project)
                .ok()
                .map(|t| config_diff::sha256(&t))
                != Some(sha)
            {
                eprintln!("{}", t("sgw.config.changed_while"));
            }
            Ok(Outcome::Recorded)
        }
        // not written: the command goes on, the gateway runs what it ran, the next run asks again
        Err(e) => {
            gate.note_refused(&e);
            eprintln!(
                "{}",
                tf("sgw.config.record_failed", &[("error", &format!("{e:#}"))])
            );
            Ok(Outcome::Same)
        }
    }
}

/// Records `text` as the next version, signed, keeps it in the host's record and reads it back.
/// `Err` only when nothing was written; once written, what went wrong after is the warning.
fn record(
    gate: &Gate,
    c: &Checked,
    cur: Option<&Current>,
    text: &str,
    sha: &str,
) -> anyhow::Result<(i64, Option<String>)> {
    let key = hostkey::key(&c.root, true)?.context("no key")?;
    let version = match cur {
        None => 1,
        Some(c) => c.version.checked_add(1).ok_or_else(|| {
            anyhow::anyhow!(crate::gateway::config_versions::too_large(c.version))
        })?,
    };
    let mac = hostkey::config_mac(&key, &c.root, version, sha);
    super::approvals::ensure_volume(c, gate.docker)?;
    let by = super::approvals::who();
    let project = gate.project.name();
    super::approvals::oneshot_sub(
        c,
        gate.docker,
        "config-approvals",
        &[
            "add",
            "--version",
            &version.to_string(),
            "--sha256",
            sha,
            "--mac",
            &mac,
            "--by",
            &by,
            "--project",
            &project,
            "--audit",
            "/data/relay/audit.jsonl",
        ],
        Some(text.as_bytes()),
    )?;
    let after = || -> anyhow::Result<()> {
        hostkey::update_record(&c.root, |r| {
            r.config = Some(hostkey::ApprovedConfig {
                version,
                sha256: sha.to_string(),
            })
        })?;
        let back = current(c, gate.docker)?;
        let ok = back.as_ref().is_some_and(|b| {
            b.version == version
                && b.sha256 == sha
                && hostkey::config_holds(&key, &c.root, b.version, &b.sha256, &b.mac)
        });
        if !ok {
            anyhow::bail!(t("sgw.config.not_found_after"));
        }
        Ok(())
    };
    Ok((version, after().err().map(|e| format!("{e:#}"))))
}

/// What `sgw verify` and `sgw check` say of the configuration.
#[derive(Debug, PartialEq, Eq)]
pub enum Said {
    /// A gateway that cannot store one: it reads config.yml as before
    TooOld,
    /// Approved here, config.yml changes nothing, and the gateway runs it
    Ok {
        version: i64,
        at: String,
        by: String,
    },
    /// Approved here, and config.yml changes these (not applied)
    Pending { version: i64, lines: Vec<String> },
    /// Approved here, a newer version than the one the gateway runs, which is an older one
    /// approved here
    Restart { version: i64, running: i64 },
    /// The gateway runs something that is not a version approved here (its state: version, sha)
    Runs {
        version: Option<i64>,
        sha256: Option<String>,
    },
    /// Nothing approved here: why, and what config.yml would be
    Unapproved { why: String, lines: Vec<String> },
}

/// What the gateway says it runs: the version and sha256 it wrote at start (both None: nothing
/// approved), or None when that cannot be read.
pub type Running = Option<(Option<i64>, Option<String>)>;

/// The configuration of the running stack, for `verify` (`c` read with `Files::Running`).
pub fn said(
    docker: &Docker,
    project: &Project,
    c: &Checked,
    running: Running,
) -> anyhow::Result<Said> {
    let request = read_request(project)?;
    let cur = match current(c, docker) {
        Ok(cur) => cur,
        Err(e) if e.downcast_ref::<TooOld>().is_some() => return Ok(Said::TooOld),
        Err(e) => return Err(e),
    };
    let trust = trust(c, cur.as_ref())?;
    let approved = trust == Trust::Approved;
    // verify and check make no key: without one, a secret is `(hidden)`
    let lines = changes(c, cur.as_ref(), approved, &request, false)
        .unwrap_or_else(|e| vec![format!("config.yml: {e:#}")]);
    let Some(cur) = cur.filter(|_| approved) else {
        let why = match trust {
            Trust::NotHere(w) => w,
            _ => t("sgw.config.none"),
        };
        return Ok(Said::Unapproved { why, lines });
    };
    // what runs, by its version and its text's sha256: the newest approved, or an older version
    // whose row's signature holds here (approved, not restarted since). Anything else ran from a
    // row that was there at start and is not now, or is not what it was
    let Some((run_v, run_sha)) = running else {
        return Ok(Said::Runs {
            version: None,
            sha256: None,
        });
    };
    let runs_newest = run_v == Some(cur.version) && run_sha.as_deref() == Some(cur.sha256.as_str());
    if !runs_newest {
        let older_here = match (run_v, run_sha.as_deref()) {
            (Some(v), Some(sha)) if v < cur.version => {
                let key = hostkey::key(&c.root, false)?;
                list(c, docker)?.iter().any(|r| {
                    r.0 == v
                        && r.1 == sha
                        && key
                            .as_ref()
                            .is_some_and(|k| hostkey::config_holds(k, &c.root, r.0, &r.1, &r.2))
                })
            }
            _ => false,
        };
        if !older_here {
            return Ok(Said::Runs {
                version: run_v,
                sha256: run_sha,
            });
        }
        if lines.is_empty() {
            return Ok(Said::Restart {
                version: cur.version,
                running: run_v.unwrap_or_default(),
            });
        }
    }
    if !lines.is_empty() {
        return Ok(Said::Pending {
            version: cur.version,
            lines,
        });
    }
    Ok(Said::Ok {
        version: cur.version,
        at: cur.approved_at,
        by: cur.approved_by,
    })
}

/// Every row's (version, sha256, mac), through the one-shot container.
fn list(c: &Checked, docker: &Docker) -> anyhow::Result<Vec<(i64, String, String)>> {
    let out =
        super::approvals::oneshot_sub(c, docker, "config-approvals", &["list", "--json"], None)?;
    let rows: Vec<Value> =
        serde_json::from_str(out.trim()).context("config-approvals list: not JSON")?;
    Ok(rows
        .iter()
        .filter_map(|r| {
            Some((
                r.get("version")?.as_i64()?,
                r.get("sha256")?.as_str()?.to_string(),
                r.get("mac")?.as_str()?.to_string(),
            ))
        })
        .collect())
}

/// What the running gateway says it runs (its state file), or None when that cannot be read.
pub fn running_version(docker: &Docker, gateway: &str) -> Running {
    let out = docker
        .exec_capture(
            gateway,
            None,
            &[
                "cat".to_string(),
                crate::gateway::config_versions::STATE.to_string(),
            ],
        )
        .ok()
        .filter(|o| o.code == 0)?;
    let v: Value = serde_json::from_str(out.stdout.trim()).ok()?;
    Some((
        v.get("version").and_then(Value::as_i64),
        v.get("sha256").and_then(Value::as_str).map(str::to_string),
    ))
}

/// The lines `verify` and `check` print for `said`: (level, text) with level ok, warn or fail.
pub fn verdict(s: &Said) -> (&'static str, Vec<String>) {
    match s {
        Said::TooOld => ("warn", vec![t("sgw.config.too_old")]),
        Said::Ok { version, at, by } => (
            "ok",
            vec![tf(
                "sgw.config.ok",
                &[("version", &version.to_string()), ("at", at), ("by", by)],
            )],
        ),
        Said::Pending { version, lines } => {
            let mut out: Vec<String> = lines.iter().map(|l| format!("  {l}")).collect();
            out.push(tf(
                "sgw.config.pending",
                &[("version", &version.to_string())],
            ));
            ("warn", out)
        }
        Said::Restart { version, running } => (
            "warn",
            vec![tf(
                "sgw.config.restart",
                &[
                    ("version", &version.to_string()),
                    ("running", &running.to_string()),
                ],
            )],
        ),
        Said::Runs { version, sha256 } => (
            "fail",
            vec![tf(
                "sgw.config.runs",
                &[
                    (
                        "version",
                        &version.map_or_else(|| t("sgw.config.running_none"), |v| v.to_string()),
                    ),
                    (
                        "sha",
                        sha256.as_deref().and_then(|s| s.get(..12)).unwrap_or("?"),
                    ),
                ],
            )],
        ),
        Said::Unapproved { why, lines } => {
            let mut out: Vec<String> = lines.iter().map(|l| format!("  {l}")).collect();
            out.push(tf("sgw.config.unapproved", &[("why", why)]));
            ("fail", out)
        }
    }
}

/// `sgw check`: the configuration's state before the relay's own check. Says why when it cannot.
pub fn check_lines(docker: &Docker, project: &Project) {
    let said = (|| {
        let gateway = docker.find_container(super::docker::GATEWAY)?;
        let c =
            super::approvals::check(docker, project, super::approvals::Files::Running(&gateway))?;
        said(docker, project, &c, running_version(docker, &gateway))
    })();
    match said {
        Ok(s) => {
            let (_, lines) = verdict(&s);
            println!("{}", t("sgw.config.check_title"));
            for l in lines {
                println!("  {l}");
            }
            println!();
        }
        Err(e) => eprintln!(
            "{}",
            tf("sgw.config.check_unread", &[("error", &format!("{e:#}"))])
        ),
    }
}
