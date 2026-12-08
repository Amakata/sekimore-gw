//! #793: the effective configuration, in the gateway's database. `config.yml` is only a request.
//!
//! Each configuration the host approved is a row of `config_versions`: its version (1, 2, …),
//! its exact text and that text's sha256, and the host's signature (`mac`) of the project's
//! root, the version and the sha256. The newest row is the configuration in effect. `sgw` on the
//! host writes a row after the person approved what `config.yml` changes, through a one-shot
//! container of its own on the gateway's data volume (`sekimore-relay config-approvals add`), as
//! it writes compose approvals (#741).
//!
//! The signature is made and checked on the host only. This side cannot check it and does not
//! try: what it guarantees is that the gateway runs only what is in this table, never the file
//! dev can write. A row put here by anything else than sgw (a compose.local.yml that mounts the
//! volume elsewhere) is found by sgw on the host, which checks the signature and its own record
//! of the version it approved last.
//!
//! At start, before anything reads the configuration, the entrypoint writes the newest row's text
//! to [`EFFECTIVE`] (`config-approvals materialize`), the file every reader in the gateway reads.
//! With no row (a first start, or a volume from a gateway before this one), that file is empty:
//! an empty configuration allows no domain and runs no relay, and the gateway says how to approve
//! one.

use std::io::Read;
use std::path::Path;

use anyhow::{bail, Context};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::audit::Actor;
use crate::config_diff::sha256;

pub use crate::config::{EFFECTIVE_CONFIG_PATH as EFFECTIVE, REQUEST_CONFIG_PATH as REQUEST};

/// What [`EFFECTIVE`] was made from, beside it: the version and sha256, or none.
pub const STATE: &str = "/var/lib/sekimore/config.state.json";

/// One approved configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Version {
    pub version: i64,
    pub sha256: String,
    /// The host's signature (hex); checked on the host, never here
    pub mac: String,
    pub text: String,
    pub approved_at: String,
    pub approved_by: String,
    pub project: String,
}

/// What the entrypoint made [`EFFECTIVE`] from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// None: no approved configuration; the gateway runs an empty one
    pub version: Option<i64>,
    pub sha256: Option<String>,
    /// Why there is none, in a word: `none` (no row), `mismatch` (a row whose text is not its
    /// sha256), `unreadable` (the database)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

pub fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS config_versions (
                version INTEGER PRIMARY KEY,
                sha256 TEXT NOT NULL,
                mac TEXT NOT NULL,
                text TEXT NOT NULL,
                approved_at TEXT NOT NULL,
                approved_by TEXT NOT NULL,
                project TEXT NOT NULL
            );",
    )
}

fn now() -> String {
    humantime::format_rfc3339_seconds(std::time::SystemTime::now()).to_string()
}

fn row(r: &rusqlite::Row) -> rusqlite::Result<Version> {
    Ok(Version {
        version: r.get(0)?,
        sha256: r.get(1)?,
        mac: r.get(2)?,
        text: r.get(3)?,
        approved_at: r.get(4)?,
        approved_by: r.get(5)?,
        project: r.get(6)?,
    })
}

const COLUMNS: &str = "version, sha256, mac, text, approved_at, approved_by, project";

/// The newest approved configuration, if any.
pub fn current(conn: &Connection) -> anyhow::Result<Option<Version>> {
    Ok(conn
        .query_row(
            &format!("SELECT {COLUMNS} FROM config_versions ORDER BY version DESC LIMIT 1"),
            [],
            row,
        )
        .optional()?)
}

/// Every approved configuration, oldest first.
pub fn list(conn: &Connection) -> anyhow::Result<Vec<Version>> {
    let mut st = conn.prepare(&format!(
        "SELECT {COLUMNS} FROM config_versions ORDER BY version"
    ))?;
    let rows = st.query_map([], row)?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Records `text` as `version`, which must be the next one: the host signed that number, and a
/// version approved meanwhile by another run is not overwritten.
pub fn add(
    conn: &mut Connection,
    version: i64,
    sha: &str,
    mac: &str,
    text: &str,
    by: &str,
    project: &str,
) -> anyhow::Result<()> {
    if sha256(text) != sha {
        bail!(
            "the sha256 {sha} is not that of the text given (its is {})",
            sha256(text)
        );
    }
    if mac.len() != 64 || !mac.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("the signature is not 64 hex digits");
    }
    let tx = conn.transaction()?;
    let newest: Option<i64> =
        tx.query_row("SELECT MAX(version) FROM config_versions", [], |r| r.get(0))?;
    let Some(next) = newest.unwrap_or(0).checked_add(1) else {
        bail!("{}", too_large(newest.unwrap_or(0)));
    };
    if version != next {
        bail!("version {version} is not the next one ({next}): another approval was recorded meanwhile; run the command again");
    }
    tx.execute(
        &format!("INSERT INTO config_versions ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"),
        params![version, sha, mac, text, now(), by, project],
    )?;
    tx.commit()?;
    Ok(())
}

/// The newest version is the largest there is: no row sgw wrote (sgw counts from 1).
pub fn too_large(version: i64) -> String {
    format!(
        "the newest configuration in the gateway's database is version {version}, which no sgw \
         wrote and after which there is none. On the host: sgw gw shell, then \
         `sekimore-relay config-approvals remove --version {version}`; then sgw restart"
    )
}

fn open(db: &Path) -> anyhow::Result<Connection> {
    let conn =
        super::logdb::open(db).with_context(|| format!("open the database {}", db.display()))?;
    init(&conn)?;
    Ok(conn)
}

/// `config-approvals remove --version N`: the operator's way out of a row no sgw wrote (run in the
/// gateway from the host, `sgw gw shell`). What is left is checked by sgw as any row is.
pub fn cmd_remove(db: &Path, version: i64) -> anyhow::Result<i32> {
    if !db.exists() {
        bail!("{} is not there", db.display());
    }
    let n = open(db)?.execute(
        "DELETE FROM config_versions WHERE version = ?1",
        params![version],
    )?;
    if n == 0 {
        bail!("no version {version}");
    }
    println!("removed version {version}");
    Ok(0)
}

/// `config-approvals current [--json]`: the newest, or `null` / nothing. A database that is not
/// there holds none and is not created.
pub fn cmd_current(db: &Path, json: bool) -> anyhow::Result<i32> {
    let cur = if db.exists() {
        current(&open(db)?)?
    } else {
        None
    };
    if json {
        println!("{}", serde_json::to_string(&cur)?);
        return Ok(0);
    }
    match cur {
        Some(v) => println!(
            "version {}  {}  {}  {}  {}",
            v.version,
            v.sha256.get(..12).unwrap_or(&v.sha256),
            v.approved_at,
            v.approved_by,
            v.project
        ),
        None => println!("no approved configuration"),
    }
    Ok(0)
}

/// `config-approvals list [--json]`: every version, without its text.
pub fn cmd_list(db: &Path, json: bool) -> anyhow::Result<i32> {
    let all = if db.exists() {
        list(&open(db)?)?
    } else {
        Vec::new()
    };
    if json {
        let rows: Vec<serde_json::Value> = all
            .iter()
            .map(|v| {
                serde_json::json!({
                    "version": v.version, "sha256": v.sha256, "mac": v.mac,
                    "approved_at": v.approved_at, "approved_by": v.approved_by,
                    "project": v.project,
                })
            })
            .collect();
        println!("{}", serde_json::to_string(&rows)?);
        return Ok(0);
    }
    for v in &all {
        println!(
            "version {}  {}  {}  {}  {}",
            v.version,
            v.sha256.get(..12).unwrap_or(&v.sha256),
            v.approved_at,
            v.approved_by,
            v.project
        );
    }
    Ok(0)
}

/// `config-approvals add --version N --sha256 S --mac M --by WHO --project P`, the text on
/// stdin. The audit log is opened first: when it cannot be, nothing is recorded. The line is
/// written once the row is, and a line that could not be written fails the command (the row is
/// kept; sgw says so). It names the keys that changed, never their values.
#[allow(clippy::too_many_arguments)]
pub fn cmd_add(
    db: &Path,
    audit: &Path,
    version: i64,
    sha: &str,
    mac: &str,
    by: &str,
    project: &str,
    mut input: impl Read,
) -> anyhow::Result<i32> {
    let mut text = String::new();
    input
        .read_to_string(&mut text)
        .context("the configuration on stdin is not UTF-8 text")?;
    crate::config_diff::validate(&text)?;
    if let Some(dir) = audit.parent() {
        crate::fsutil::ensure_dir_0700(dir)
            .with_context(|| format!("audit directory {}", dir.display()))?;
    }
    let mut log = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(audit)
            .with_context(|| format!("open the audit log {}", audit.display()))?
    };
    let mut conn = open(db)?;
    let before = current(&conn)?;
    let keys: std::collections::BTreeSet<String> =
        crate::config_diff::diff(before.as_ref().map(|v| v.text.as_str()), &text, &|_| {
            String::new()
        })?
        .iter()
        .filter_map(|l| l.get(2..)?.split(": ").next().map(str::to_string))
        .collect();
    add(&mut conn, version, sha, mac, &text, by, project)?;
    let line = serde_json::json!({
        "ts": humantime::format_rfc3339_seconds(std::time::SystemTime::now()).to_string(),
        "event": "config_approval",
        "via": "sekimore-gateway",
        "actor": Actor::Operator.as_str(),
        "version": version.to_string(),
        "sha256": sha,
        "by": by,
        "project": project,
        "keys": serde_json::to_string(&keys.into_iter().collect::<Vec<_>>())?,
    });
    {
        use std::io::Write;
        writeln!(log, "{line}").with_context(|| {
            format!(
                "version {version} was recorded, but its audit line could not be written to {}",
                audit.display()
            )
        })?;
    }
    println!("approved version {version}");
    Ok(0)
}

/// Writes `path` by a file beside it renamed over it, readable by every process of the gateway.
fn write_file(path: &Path, content: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().context("a path with no directory")?;
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let tmp = dir.join(format!(
        ".{}.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config"),
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp)
        .with_context(|| format!("create {}", tmp.display()))?;
    f.write_all(content)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path).with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

/// What [`EFFECTIVE`] is made from: the newest row, when its text is its sha256.
pub fn effective(db: &Path) -> (Option<Version>, State) {
    let none = |reason: &str| State {
        version: None,
        sha256: None,
        reason: Some(reason.to_string()),
    };
    if !db.exists() {
        return (None, none("none"));
    }
    match open(db).and_then(|c| current(&c)) {
        Ok(Some(v)) if sha256(&v.text) == v.sha256 => {
            let state = State {
                version: Some(v.version),
                sha256: Some(v.sha256.clone()),
                reason: None,
            };
            (Some(v), state)
        }
        Ok(Some(_)) => (None, none("mismatch")),
        Ok(None) => (None, none("none")),
        Err(_) => (None, none("unreadable")),
    }
}

/// `config-approvals materialize`: [`EFFECTIVE`] from the newest approved configuration, or empty
/// when there is none. Run by the entrypoint before anything reads the configuration; the
/// request (`config.yml`) is never read here.
pub fn cmd_materialize(db: &Path, out: &Path, state: &Path) -> anyhow::Result<i32> {
    let (v, st) = effective(db);
    let text = v.as_ref().map(|v| v.text.as_str()).unwrap_or("");
    write_file(out, text.as_bytes())?;
    write_file(state, serde_json::to_string(&st)?.as_bytes())?;
    match &v {
        Some(v) => println!(
            "[config] the approved configuration, version {} ({}), approved {} by {}",
            v.version,
            v.sha256.get(..12).unwrap_or(&v.sha256),
            v.approved_at,
            v.approved_by
        ),
        None => eprintln!(
            "[config] no approved configuration ({}): the gateway allows no domain and runs no relay. \
             config.yml is a request: on the host, run `sgw restart` and approve it (sgw 0.3.2-beta.9 or later)",
            st.reason.as_deref().unwrap_or("none")
        ),
    }
    Ok(0)
}

/// The state file the entrypoint wrote, if it is readable.
pub fn read_state(path: &Path) -> Option<State> {
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const MAC: &str = "abababababababababababababababababababababababababababababababab";

    fn db() -> (tempfile::TempDir, std::path::PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("security_gateway.db");
        (d, p)
    }

    #[test]
    fn versions_follow_one_another_and_the_newest_is_in_effect() {
        let (_d, p) = db();
        let mut c = open(&p).unwrap();
        assert!(current(&c).unwrap().is_none());
        let a = "allow_domains: [a.example.com]\n";
        let b = "allow_domains: [b.example.com]\n";
        add(&mut c, 1, &sha256(a), MAC, a, "alice", "proj").unwrap();
        // not the next one: refused, nothing written
        assert!(add(&mut c, 1, &sha256(b), MAC, b, "alice", "proj").is_err());
        assert!(add(&mut c, 3, &sha256(b), MAC, b, "alice", "proj").is_err());
        add(&mut c, 2, &sha256(b), MAC, b, "bob", "proj").unwrap();
        let cur = current(&c).unwrap().unwrap();
        assert_eq!(
            (cur.version, cur.text.as_str(), cur.approved_by.as_str()),
            (2, b, "bob")
        );
        assert_eq!(list(&c).unwrap().len(), 2);
    }

    #[test]
    fn a_newest_version_that_cannot_be_followed_is_refused_and_said() {
        let (_d, p) = db();
        let mut c = open(&p).unwrap();
        c.execute(
            "INSERT INTO config_versions VALUES (?1, 'x', 'ab', 'y', 't', 'dev', 'p')",
            [i64::MAX],
        )
        .unwrap();
        let a = "allow_domains: []\n";
        let e = add(&mut c, 1, &sha256(a), MAC, a, "alice", "proj").unwrap_err();
        assert!(e.to_string().contains("no sgw wrote"), "{e}");
    }

    #[test]
    fn a_sha_that_is_not_the_text_or_a_bad_signature_is_refused() {
        let (_d, p) = db();
        let mut c = open(&p).unwrap();
        let a = "allow_domains: [a.example.com]\n";
        assert!(add(&mut c, 1, &sha256("other"), MAC, a, "x", "p").is_err());
        assert!(add(&mut c, 1, &sha256(a), "nothex", a, "x", "p").is_err());
        assert!(current(&c).unwrap().is_none());
    }

    #[test]
    fn the_command_refuses_a_configuration_a_reader_refuses_and_audits_the_keys() {
        let (d, p) = db();
        let audit = d.path().join("relay/audit.jsonl");
        let bad = "allow_domains: 3\n";
        assert!(cmd_add(&p, &audit, 1, &sha256(bad), MAC, "a", "p", bad.as_bytes()).is_err());
        let good = "allow_domains: [a.example.com]\nproxy:\n  upstream_proxy_password: hunter2\n";
        assert_eq!(
            cmd_add(
                &p,
                &audit,
                1,
                &sha256(good),
                MAC,
                "alice",
                "proj",
                good.as_bytes()
            )
            .unwrap(),
            0
        );
        let log = std::fs::read_to_string(&audit).unwrap();
        assert!(!log.contains("hunter2"), "{log}");
        let e: serde_json::Value = serde_json::from_str(log.trim()).unwrap();
        assert_eq!(e["event"], "config_approval");
        assert_eq!(e["version"], "1");
        assert_eq!(
            e["keys"],
            "[\"allow_domains\",\"proxy.upstream_proxy_password\"]"
        );
    }

    #[test]
    fn materialize_writes_the_newest_approved_text_and_never_the_request() {
        let (d, p) = db();
        let out = d.path().join("effective/config.yml");
        let state = d.path().join("effective/config.state.json");
        // nothing approved: an empty configuration, and the state says so
        cmd_materialize(&p, &out, &state).unwrap();
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "");
        let st = read_state(&state).unwrap();
        assert_eq!((st.version, st.reason.as_deref()), (None, Some("none")));
        assert!(!p.exists(), "no database is made by reading");
        let a = "allow_domains: [a.example.com]\n";
        let mut c = open(&p).unwrap();
        add(&mut c, 1, &sha256(a), MAC, a, "alice", "proj").unwrap();
        cmd_materialize(&p, &out, &state).unwrap();
        assert_eq!(std::fs::read_to_string(&out).unwrap(), a);
        assert_eq!(read_state(&state).unwrap().version, Some(1));
        // a row whose text was changed under its sha256: none
        c.execute(
            "UPDATE config_versions SET text = 'allow_domains: [evil.example.com]'",
            [],
        )
        .unwrap();
        cmd_materialize(&p, &out, &state).unwrap();
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "");
        assert_eq!(
            read_state(&state).unwrap().reason.as_deref(),
            Some("mismatch")
        );
    }
}
