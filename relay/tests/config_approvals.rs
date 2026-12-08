//! #793: `sekimore-relay config-approvals`, as sgw's one-shot container and the entrypoint run
//! it: the binary as a process, its exit code and output, and the files it writes.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn relay() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sekimore-relay"))
}

fn sha256(text: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(text.as_bytes()))
}

const MAC: &str = "abababababababababababababababababababababababababababababababab";

/// `config-approvals add` with `text` on stdin: (exit code, stdout, stderr).
fn add(dir: &Path, version: i64, text: &str) -> (i32, String, String) {
    let mut child = relay()
        .args(["config-approvals", "add", "--version", &version.to_string()])
        .args(["--sha256", &sha256(text), "--mac", MAC, "--by", "alice"])
        .args(["--project", "proj"])
        .arg("--db")
        .arg(dir.join("security_gateway.db"))
        .arg("--audit")
        .arg(dir.join("relay/audit.jsonl"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn materialize(dir: &Path) -> (String, String) {
    let out = relay()
        .args(["config-approvals", "materialize"])
        .arg("--db")
        .arg(dir.join("security_gateway.db"))
        .arg("--out")
        .arg(dir.join("lib/config.yml"))
        .arg("--state")
        .arg(dir.join("lib/config.state.json"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    (
        std::fs::read_to_string(dir.join("lib/config.yml")).unwrap(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A first start: nothing approved, the gateway runs an empty configuration and says how to
/// approve one. Approved: it runs exactly the approved text. The request (config.yml) swapped by a
/// Rebuild that did not go through sgw changes nothing: it is never read.
#[test]
fn the_gateway_runs_only_what_was_approved() {
    let dir = tempfile::tempdir().unwrap();
    let (text, err) = materialize(dir.path());
    assert_eq!(text, "");
    assert!(err.contains("no approved configuration"), "{err}");
    assert!(err.contains("sgw restart"), "{err}");

    let approved = "allow_domains: [a.example.com]\n";
    let (code, out, err) = add(dir.path(), 1, approved);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.trim(), "approved version 1");

    // dev rewrites config.yml (the request) and Rebuilds
    let request = dir.path().join("config.yml");
    std::fs::write(&request, "allow_domains: [evil.example.com]\n").unwrap();
    let (text, _) = materialize(dir.path());
    assert_eq!(text, approved);

    let cur = relay()
        .args(["config-approvals", "current", "--json", "--db"])
        .arg(dir.path().join("security_gateway.db"))
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&cur.stdout).unwrap();
    assert_eq!(v["version"], 1);
    assert_eq!(v["text"], approved);
    assert_eq!(v["mac"], MAC);
}

/// A version that is not the next one, and a text a reader of the gateway refuses, are refused
/// with nothing recorded.
#[test]
fn a_stale_version_or_a_bad_configuration_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (code, _, err) = add(dir.path(), 2, "allow_domains: []\n");
    assert_eq!(code, 1);
    assert!(err.contains("not the next one"), "{err}");
    let (code, _, err) = add(dir.path(), 1, "relay:\n  no_such_key: 1\n");
    assert_eq!(code, 1);
    assert!(err.contains("the relay refuses it"), "{err}");
    let (text, _) = materialize(dir.path());
    assert_eq!(text, "");
}

/// A row no sgw wrote with the largest version there is: the next approval is refused and says
/// how to take the row away, which `remove` does.
#[test]
fn a_version_that_cannot_be_followed_is_refused_with_the_way_out() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("security_gateway.db");
    let (code, _, err) = add(dir.path(), 1, "allow_domains: []\n");
    assert_eq!(code, 0, "{err}");
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute(
            "INSERT INTO config_versions VALUES (?1, 'x', 'ab', 'y', 't', 'dev', 'p')",
            [i64::MAX],
        )
        .unwrap();
    let (code, _, err) = add(dir.path(), 2, "allow_domains: [a.example.com]\n");
    assert_eq!(code, 1);
    assert!(
        err.contains(&format!(
            "sekimore-relay config-approvals remove --version {}",
            i64::MAX
        )),
        "{err}"
    );
    let out = relay()
        .args([
            "config-approvals",
            "remove",
            "--version",
            &i64::MAX.to_string(),
            "--db",
        ])
        .arg(&db)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let (code, _, err) = add(dir.path(), 2, "allow_domains: [a.example.com]\n");
    assert_eq!(code, 0, "{err}");
}

/// An audit log that cannot be opened records nothing.
#[test]
fn an_audit_log_that_cannot_be_opened_records_nothing() {
    let dir = tempfile::tempdir().unwrap();
    // the audit log's path is a directory
    std::fs::create_dir_all(dir.path().join("relay/audit.jsonl")).unwrap();
    let (code, _, err) = add(dir.path(), 1, "allow_domains: []\n");
    assert_eq!(code, 1);
    assert!(err.contains("open the audit log"), "{err}");
    let (text, _) = materialize(dir.path());
    assert_eq!(text, "");
}
