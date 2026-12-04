//! #741: the operator's approvals of compose settings that weaken isolation, in the gateway's
//! database beside its other tables.
//!
//! `sgw` on the host decides what is unsafe and asks the person; this module only keeps what was
//! approved (`compose_approvals`: the hash of the settings and the host's signature of it) and
//! what `sgw` last saw for the project (`compose_observed`, for the Web UI to compare). The
//! signature is made and checked on the host only, with a key this side never has: dev can
//! reach this database (a Rebuild runs compose.local.yml without sgw), so a row here is a claim,
//! and only a row whose signature holds on the host is an approval. `sgw` reaches it through a
//! one-shot container of its own on the gateway's data volume (`sekimore-relay approvals …`),
//! never through the running gateway, and nothing here needs the secret store or config.yml.

use std::io::Read;
use std::path::Path;

use anyhow::{bail, Context};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

use crate::audit::{Actor, Audit};

/// The database `sgw` names explicitly (`--db`); the gateway's default `SEKIMORE_DB_PATH`.
pub const DEFAULT_DB: &str = "/data/security_gateway.db";
/// The audit log at the relay's default `state_dir` (`--audit`).
pub const DEFAULT_AUDIT: &str = "/data/relay/audit.jsonl";

/// One approval, as `approvals list --json` prints it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Approval {
    pub hash: String,
    /// The host's signature (hex); checked on the host, never here
    pub mac: String,
    pub settings: Vec<String>,
    pub approved_at: String,
    pub approved_by: String,
    pub project: String,
}

/// The two tables.
pub fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        // a row is keyed by the hash and its signature: one that dev put there first under the
        // same hash does not keep the host's out
        "CREATE TABLE IF NOT EXISTS compose_approvals (
                hash TEXT NOT NULL,
                mac TEXT NOT NULL,
                settings TEXT NOT NULL,
                approved_at TEXT NOT NULL,
                approved_by TEXT NOT NULL,
                project TEXT NOT NULL,
                PRIMARY KEY (hash, mac)
            );
         CREATE TABLE IF NOT EXISTS compose_observed (
                project TEXT PRIMARY KEY,
                hash TEXT NOT NULL,
                settings TEXT NOT NULL,
                observed_at TEXT NOT NULL
            );",
    )
}

/// The hash `sgw` keys an approval by: sha256 over the sorted lines, each ended by a newline.
pub fn hash_of(settings: &[String]) -> String {
    use sha2::{Digest, Sha256};
    let mut sorted: Vec<&String> = settings.iter().collect();
    sorted.sort();
    sorted.dedup();
    let mut h = Sha256::new();
    for s in sorted {
        h.update(s.as_bytes());
        h.update(b"\n");
    }
    hex::encode(h.finalize())
}

fn now() -> String {
    humantime::format_rfc3339_seconds(std::time::SystemTime::now()).to_string()
}

/// Every approval, oldest first.
pub fn list(conn: &Connection) -> anyhow::Result<Vec<Approval>> {
    let mut st = conn.prepare(
        "SELECT hash, mac, settings, approved_at, approved_by, project
           FROM compose_approvals ORDER BY approved_at, hash, mac",
    )?;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (hash, mac, settings, approved_at, approved_by, project) = row?;
        out.push(Approval {
            hash,
            mac,
            settings: serde_json::from_str(&settings).unwrap_or_default(),
            approved_at,
            approved_by,
            project,
        });
    }
    Ok(out)
}

/// Records an approval of `settings` under `hash`, which must be theirs, with the host's
/// signature `mac`. True when it is new; the same approval already there is kept as it was
/// (when and by whom it was first approved).
pub fn add(
    conn: &Connection,
    hash: &str,
    mac: &str,
    settings: &[String],
    by: &str,
    project: &str,
) -> anyhow::Result<bool> {
    check_hash(hash, settings)?;
    if mac.len() != 64 || !mac.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("the signature is not 64 hex digits");
    }
    let n = conn.execute(
        "INSERT OR IGNORE INTO compose_approvals
            (hash, mac, settings, approved_at, approved_by, project)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            hash,
            mac,
            serde_json::to_string(settings)?,
            now(),
            by,
            project
        ],
    )?;
    Ok(n == 1)
}

/// What `sgw` last saw for `project`, replacing what it saw before.
pub fn observe(
    conn: &Connection,
    project: &str,
    hash: &str,
    settings: &[String],
) -> anyhow::Result<()> {
    check_hash(hash, settings)?;
    conn.execute(
        "INSERT INTO compose_observed (project, hash, settings, observed_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(project) DO UPDATE SET
            hash = excluded.hash, settings = excluded.settings, observed_at = excluded.observed_at",
        params![project, hash, serde_json::to_string(settings)?, now()],
    )?;
    Ok(())
}

/// The observed row of `project`: (hash, settings, observed_at).
pub fn observed(
    conn: &Connection,
    project: &str,
) -> anyhow::Result<Option<(String, Vec<String>, String)>> {
    let row = conn
        .query_row(
            "SELECT hash, settings, observed_at FROM compose_observed WHERE project = ?1",
            params![project],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?;
    Ok(row.map(|(h, s, at)| (h, serde_json::from_str(&s).unwrap_or_default(), at)))
}

fn check_hash(hash: &str, settings: &[String]) -> anyhow::Result<()> {
    let want = hash_of(settings);
    if hash != want {
        bail!("the hash {hash} is not that of the settings given (theirs is {want})");
    }
    Ok(())
}

/// The settings `sgw` hands over on stdin: a JSON array of strings.
fn settings_from(input: &str) -> anyhow::Result<Vec<String>> {
    serde_json::from_str(input).context("the settings on stdin are not a JSON array of strings")
}

fn open(db: &Path) -> anyhow::Result<Connection> {
    let conn =
        super::logdb::open(db).with_context(|| format!("open the database {}", db.display()))?;
    init(&conn)?;
    Ok(conn)
}

/// `sekimore-relay approvals list [--json]`. A database that is not there holds no approval and
/// is not created.
pub fn cmd_list(db: &Path, json: bool) -> anyhow::Result<i32> {
    let all = if db.exists() {
        list(&open(db)?)?
    } else {
        Vec::new()
    };
    if json {
        println!("{}", serde_json::to_string(&all)?);
        return Ok(0);
    }
    for a in &all {
        println!(
            "{}  {}  {}  {}",
            &a.hash.get(..12).unwrap_or(&a.hash),
            a.approved_at,
            a.approved_by,
            a.project
        );
        for s in &a.settings {
            println!("    {s}");
        }
    }
    Ok(0)
}

/// `sekimore-relay approvals add --hash H --mac M --by WHO --project P` with the settings on
/// stdin; the approval also goes to the audit log, which is opened first: an approval that could
/// not be audited is not recorded.
#[allow(clippy::too_many_arguments)]
pub fn cmd_add(
    db: &Path,
    audit: &Path,
    hash: &str,
    mac: &str,
    by: &str,
    project: &str,
    mut input: impl Read,
) -> anyhow::Result<i32> {
    let mut text = String::new();
    input.read_to_string(&mut text)?;
    let settings = settings_from(&text)?;
    if let Some(dir) = audit.parent() {
        crate::fsutil::ensure_dir_0700(dir)
            .with_context(|| format!("audit directory {}", dir.display()))?;
    }
    let log = Audit::new(Some(audit), false)
        .with_context(|| format!("open the audit log {}", audit.display()))?;
    let conn = open(db)?;
    let new = add(&conn, hash, mac, &settings, by, project)?;
    log.log(
        "compose_approval",
        Actor::Operator,
        &[
            ("hash", hash),
            ("by", by),
            ("project", project),
            ("settings", &serde_json::to_string(&settings)?),
        ],
    );
    println!("{}", if new { "approved" } else { "already approved" });
    Ok(0)
}

/// `sekimore-relay approvals observe --project P --hash H` with the settings on stdin.
pub fn cmd_observe(
    db: &Path,
    project: &str,
    hash: &str,
    mut input: impl Read,
) -> anyhow::Result<i32> {
    let mut text = String::new();
    input.read_to_string(&mut text)?;
    let settings = settings_from(&text)?;
    observe(&open(db)?, project, hash, &settings)?;
    Ok(0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn lines(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_hash_is_over_the_sorted_lines_whatever_their_order() {
        let a = lines(&[
            "sekimore-gw ports 0.0.0.0:8080->8080/tcp",
            "dev privileged true",
        ]);
        let b = lines(&[
            "dev privileged true",
            "sekimore-gw ports 0.0.0.0:8080->8080/tcp",
        ]);
        assert_eq!(hash_of(&a), hash_of(&b));
        assert_eq!(hash_of(&a).len(), 64);
        // each line ended by a newline: the sorted text, hashed
        use sha2::{Digest, Sha256};
        let text = "dev privileged true\nsekimore-gw ports 0.0.0.0:8080->8080/tcp\n";
        assert_eq!(hash_of(&a), hex::encode(Sha256::digest(text.as_bytes())));
    }

    #[test]
    fn an_approval_is_added_once_listed_and_kept_as_first_approved() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("security_gateway.db");
        let conn = open(&db).unwrap();
        let s = lines(&["dev volumes /home/user/.ssh:/home/vscode/.ssh:ro"]);
        let h = hash_of(&s);
        let mac = "ab".repeat(32);
        assert!(add(&conn, &h, &mac, &s, "alice", "proj").unwrap());
        let first = list(&conn).unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].hash, h);
        assert_eq!(first[0].mac, mac);
        assert_eq!(first[0].settings, s);
        assert_eq!(first[0].approved_by, "alice");
        assert_eq!(first[0].project, "proj");
        // the same set again: no second row, and the first approval stays as it was
        assert!(!add(&conn, &h, &mac, &s, "bob", "proj").unwrap());
        assert_eq!(list(&conn).unwrap(), first);
        // a row dev put there under the same hash keeps no other signature out
        assert!(add(&conn, &h, &"cd".repeat(32), &s, "dev", "proj").unwrap());
        assert_eq!(list(&conn).unwrap().len(), 2);
        assert!(add(&conn, &h, "not hex", &s, "dev", "proj").is_err());
    }

    #[test]
    fn a_hash_that_is_not_the_settings_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let conn = open(&dir.path().join("db")).unwrap();
        let s = lines(&["dev privileged true"]);
        let other = hash_of(&lines(&["dev privileged false"]));
        assert!(add(&conn, &other, &"ab".repeat(32), &s, "alice", "proj").is_err());
        assert!(observe(&conn, "proj", &other, &s).is_err());
        assert!(list(&conn).unwrap().is_empty());
    }

    #[test]
    fn what_was_observed_is_replaced_per_project() {
        let dir = tempfile::tempdir().unwrap();
        let conn = open(&dir.path().join("db")).unwrap();
        let a = lines(&["dev privileged true"]);
        observe(&conn, "proj", &hash_of(&a), &a).unwrap();
        let none: Vec<String> = Vec::new();
        observe(&conn, "proj", &hash_of(&none), &none).unwrap();
        observe(&conn, "other", &hash_of(&a), &a).unwrap();
        let (h, s, _) = observed(&conn, "proj").unwrap().unwrap();
        assert_eq!(h, hash_of(&none));
        assert!(s.is_empty());
        assert_eq!(observed(&conn, "other").unwrap().unwrap().1, a);
        assert!(observed(&conn, "absent").unwrap().is_none());
    }

    #[test]
    fn the_command_records_and_audits_the_approval() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("security_gateway.db");
        // the relay's state directory may not be there yet in a fresh volume
        let audit = dir.path().join("relay").join("audit.jsonl");
        let s = lines(&["sekimore-gw cap_add SYS_PTRACE"]);
        let h = hash_of(&s);
        let input = serde_json::to_string(&s).unwrap();
        assert_eq!(
            cmd_add(
                &db,
                &audit,
                &h,
                &"ab".repeat(32),
                "alice",
                "proj",
                input.as_bytes()
            )
            .unwrap(),
            0
        );
        let log = std::fs::read_to_string(&audit).unwrap();
        let entry: serde_json::Value = serde_json::from_str(log.trim()).unwrap();
        assert_eq!(entry["event"], "compose_approval");
        assert_eq!(entry["actor"], "operator");
        assert_eq!(entry["hash"], h.as_str());
        assert_eq!(entry["by"], "alice");
        assert_eq!(entry["project"], "proj");
        assert_eq!(entry["settings"], input.as_str());
        let conn = open(&db).unwrap();
        assert_eq!(list(&conn).unwrap()[0].settings, s);
    }

    #[test]
    fn listing_a_database_that_is_not_there_creates_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("security_gateway.db");
        assert_eq!(cmd_list(&db, true).unwrap(), 0);
        assert!(!db.exists());
    }

    #[test]
    fn the_settings_on_stdin_must_be_strings() {
        assert!(settings_from("[\"a\", \"b\"]").is_ok());
        assert!(settings_from("{\"a\": 1}").is_err());
        assert!(settings_from("not json").is_err());
    }
}
