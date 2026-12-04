//! `GET /api/compose-approvals` (#741): the compose settings that weaken isolation, as `sgw` on the
//! host last saw them for each project, beside the approvals recorded for them. Viewing only:
//! approving is a step of `sgw` on the host, because dev reaches this page.
//!
//! Both tables are in reach of dev (a Rebuild runs compose.local.yml without sgw), so nothing here
//! is a verified fact: a row is "recorded", and only `sgw` on the host, which holds the key its
//! signature is made with, tells an approval from a claim. A value the page shows is text dev may
//! have written; a field of the wrong type is shown as text rather than failing the answer.

use std::collections::BTreeMap;

use super::cfg::Py;
use super::db::{Db, Row, SqlVal};
use super::json::{obj, Json};
use super::UiView;
use crate::gateway::approvals::hash_of;

/// A column as text, whatever type it was stored as.
fn text(v: Option<&SqlVal>) -> String {
    match v {
        None | Some(SqlVal::Null) => String::new(),
        Some(SqlVal::Text(s)) => s.clone(),
        Some(SqlVal::Blob(b)) => String::from_utf8_lossy(b).into_owned(),
        Some(v) => v.py_str(),
    }
}

/// A settings column: the JSON list `sgw` writes, one line a setting. Anything else is shown as
/// the one line it is, and marked unreadable.
fn settings(v: Option<&SqlVal>) -> (Vec<String>, bool) {
    let raw = text(v);
    match serde_json::from_str::<Vec<serde_json::Value>>(&raw) {
        Ok(items) => (
            items
                .into_iter()
                .map(|i| match i {
                    serde_json::Value::String(s) => s,
                    other => other.to_string(),
                })
                .collect(),
            true,
        ),
        Err(_) => (vec![raw], false),
    }
}

/// The rows of `sql`, or none when the table is not there (a gateway `sgw` never wrote to).
fn rows(db: &Db, sql: &str) -> Vec<Row> {
    db.rows(sql, &[]).unwrap_or_default()
}

struct Observed {
    hash: String,
    settings: Vec<String>,
    readable: bool,
    at: String,
}

struct Recorded {
    hash: String,
    mac: String,
    settings: Vec<String>,
    readable: bool,
    at: String,
    by: String,
}

/// Whether `hash` is that of `settings`, as `sgw` computes it. A row that fails this was not
/// written by `sgw`.
fn consistent(hash: &str, settings: &[String], readable: bool) -> bool {
    readable && hash == hash_of(settings)
}

/// Every project with an observed set or a recorded approval, by name. A project's `state`:
/// `none` (nothing beyond sgw's files), `in_use` (a recorded approval for what is there now),
/// `waiting` (settings with no recorded approval: `sgw` on the host asks), or `not_observed`
/// (approvals recorded, but `sgw` has not written what it saw). An approval's `state`: `in_use`,
/// `gone` (not what `sgw` last saw) or `unknown` (nothing observed to compare with).
pub fn compose_approvals(view: &UiView) -> Py<Json> {
    let db = Db::open(&view.db_path)?;
    let mut observed: BTreeMap<String, Observed> = BTreeMap::new();
    for r in rows(
        &db,
        "SELECT project, hash, settings, observed_at FROM compose_observed",
    ) {
        let (settings, readable) = settings(r.0.get(2));
        observed.insert(
            text(r.0.first()),
            Observed {
                hash: text(r.0.get(1)),
                settings,
                readable,
                at: text(r.0.get(3)),
            },
        );
    }
    let mut recorded: BTreeMap<String, Vec<Recorded>> = BTreeMap::new();
    for r in rows(
        &db,
        "SELECT project, hash, mac, settings, approved_at, approved_by FROM compose_approvals \
         ORDER BY approved_at, hash, mac",
    ) {
        let (settings, readable) = settings(r.0.get(3));
        recorded
            .entry(text(r.0.first()))
            .or_default()
            .push(Recorded {
                hash: text(r.0.get(1)),
                mac: text(r.0.get(2)),
                settings,
                readable,
                at: text(r.0.get(4)),
                by: text(r.0.get(5)),
            });
    }
    let mut names: Vec<&String> = observed.keys().chain(recorded.keys()).collect();
    names.sort();
    names.dedup();
    let none = Vec::new();
    let out = names
        .into_iter()
        .map(|name| {
            let seen = observed.get(name);
            let approvals = recorded.get(name).unwrap_or(&none);
            let state = match seen {
                None => "not_observed",
                Some(o) if o.readable && o.settings.is_empty() => "none",
                Some(o) if approvals.iter().any(|a| a.hash == o.hash) => "in_use",
                Some(_) => "waiting",
            };
            let approvals = approvals
                .iter()
                .map(|a| {
                    let state = match seen {
                        None => "unknown",
                        Some(o) if o.hash == a.hash && !o.settings.is_empty() => "in_use",
                        Some(_) => "gone",
                    };
                    obj([
                        ("hash", Json::str(&a.hash)),
                        ("signature", Json::str(&a.mac)),
                        ("settings", Json::strs(&a.settings)),
                        (
                            "consistent",
                            Json::Bool(consistent(&a.hash, &a.settings, a.readable)),
                        ),
                        ("recorded_at", Json::str(&a.at)),
                        ("recorded_by", Json::str(&a.by)),
                        ("state", Json::str(state)),
                    ])
                })
                .collect();
            obj([
                ("project", Json::str(name.as_str())),
                ("state", Json::str(state)),
                (
                    "observed",
                    seen.map_or(Json::Null, |o| {
                        obj([
                            ("hash", Json::str(&o.hash)),
                            ("settings", Json::strs(&o.settings)),
                            (
                                "consistent",
                                Json::Bool(consistent(&o.hash, &o.settings, o.readable)),
                            ),
                            ("observed_at", Json::str(&o.at)),
                        ])
                    }),
                ),
                ("approvals", Json::Arr(approvals)),
            ])
        })
        .collect();
    Ok(Json::Arr(out))
}
