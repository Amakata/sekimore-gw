//! `GET /api/config-approval` (#793): the configuration the gateway runs (the one the host
//! approved, written from the database at start), the versions recorded in the database, and
//! what `config.yml` (the request) would change. Viewing only: approving is a step of `sgw` on
//! the host, because dev reaches this page.
//!
//! The rows are in reach of dev through a compose change (#741), so a version is "recorded", and
//! only `sgw` on the host, which holds the key its signature is made with, tells an approval from
//! a claim. The request is dev's file. A value under a key that names a secret is never served.

use std::path::{Path, PathBuf};

use super::cfg::Py;
use super::db::{Db, SqlVal};
use super::json::{obj, Json};
use super::UiView;

/// `config.state.json` beside the configuration the gateway runs: what it was made from.
pub fn state_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("config.state.json")
}

fn text(v: Option<&SqlVal>) -> String {
    match v {
        None | Some(SqlVal::Null) => String::new(),
        Some(SqlVal::Text(s)) => s.clone(),
        Some(SqlVal::Blob(b)) => String::from_utf8_lossy(b).into_owned(),
        Some(v) => v.py_str(),
    }
}

fn int(v: Option<&SqlVal>) -> Option<i128> {
    match v {
        Some(SqlVal::Int(i)) => Some(i128::from(*i)),
        _ => None,
    }
}

/// `running`: the version the gateway runs (from its state file; null when none was approved),
/// `versions`: the rows, newest first, each with whether its text is its sha256, `pending`: the
/// request's changes against what runs (null when the request cannot be read, with `error`),
/// `restart`: a newer version is recorded than the one running.
pub fn config_approval(view: &UiView) -> Py<Json> {
    let state: Option<serde_json::Value> = std::fs::read_to_string(state_path(&view.config_path))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok());
    let running_version = state
        .as_ref()
        .and_then(|s| s.get("version"))
        .and_then(serde_json::Value::as_i64)
        .map(i128::from);
    let running_sha = state
        .as_ref()
        .and_then(|s| s.get("sha256"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    let reason = state
        .as_ref()
        .and_then(|s| s.get("reason"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    let db = Db::open(&view.db_path)?;
    let rows = db
        .rows(
            "SELECT version, sha256, text, approved_at, approved_by, project \
             FROM config_versions ORDER BY version DESC",
            &[],
        )
        .unwrap_or_default();
    let newest = rows.first().and_then(|r| int(r.0.first()));
    let versions: Vec<Json> = rows
        .iter()
        .map(|r| {
            let sha = text(r.0.get(1));
            let consistent = crate::config_diff::sha256(&text(r.0.get(2))) == sha;
            obj([
                ("version", Json::opt_int(int(r.0.first()))),
                ("sha256", Json::str(sha)),
                ("consistent", Json::Bool(consistent)),
                ("recorded_at", Json::str(text(r.0.get(3)))),
                ("recorded_by", Json::str(text(r.0.get(4)))),
                ("project", Json::str(text(r.0.get(5)))),
                (
                    "running",
                    Json::Bool(running_version.is_some() && int(r.0.first()) == running_version),
                ),
            ])
        })
        .collect();
    let effective = std::fs::read_to_string(&view.config_path).ok();
    let (pending, error) = match std::fs::read_to_string(&view.request_path) {
        Err(e) => (Json::Null, Json::str(e.to_string())),
        Ok(request) => match crate::config_diff::diff(
            running_version.and(effective.as_deref()),
            &request,
            &crate::config_diff::hidden,
        ) {
            Ok(lines) => (Json::strs(&lines), Json::Null),
            Err(e) => (Json::Null, Json::str(e.0)),
        },
    };
    Ok(obj([
        (
            "running",
            running_version.map_or(Json::Null, |v| {
                obj([
                    ("version", Json::Int(v)),
                    ("sha256", Json::opt_str(running_sha.clone())),
                ])
            }),
        ),
        ("reason", Json::opt_str(reason)),
        (
            "restart",
            Json::Bool(newest.is_some() && newest != running_version),
        ),
        ("versions", Json::Arr(versions)),
        ("pending", pending),
        ("error", error),
    ]))
}
