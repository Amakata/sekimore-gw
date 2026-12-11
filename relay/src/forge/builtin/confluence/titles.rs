//! #717: page trees written by title — resolved to page ids for the gateway's rules.
//!
//! A string in `trees` / `exclude.trees` is a title path: titles separated by `/`, the first a
//! page in the space, each next one a child of the one before, the last the page. One title is a
//! path of one. `/` always separates: a title holding `/` is written with `\/` (and `\` with
//! `\\`), as `page tree --json` gives its `path`. A title is matched exactly as written; a title
//! the space has twice, at the same place, does not resolve.
//!
//! The gateway asks ([`super::super::Builtin::resolve`]) and holds the answer to the ids it got
//! before (`forge::command::resolve`).

use serde_json::{Map, Value};

use super::api::{Api, TITLE_IDS};
use super::{valid_id, Settings, TITLE_MAX};
use crate::forge::builtin::{Named, Resolved};
use crate::forge::sidecar::WireError;

/// The most parts a title path may have
pub const PATH_PARTS: usize = 16;

/// Where a target names trees, and whether what is named there excludes.
const KEYS: [(&[&str], bool); 4] = [
    (&["read", "trees"], false),
    (&["read", "exclude", "trees"], true),
    (&["write", "trees"], false),
    (&["write", "exclude", "trees"], true),
];

/// A title path as written: its titles. `\/` is a `/` in a title, `\\` a `\`.
pub fn split(text: &str) -> Result<Vec<String>, String> {
    // a tab is a title's own; another control character is not one a title holds
    if text.chars().any(|c| c.is_control() && c != '\t') {
        return Err("is not a title: it has a control character".into());
    }
    let mut parts = Vec::new();
    let mut part = String::new();
    let mut cs = text.chars();
    while let Some(c) = cs.next() {
        match c {
            '\\' => match cs.next() {
                Some(e @ ('/' | '\\')) => part.push(e),
                _ => {
                    return Err(
                        "is not a title path: write a / in a title as \\/ and a \\ as \\\\".into(),
                    )
                }
            },
            '/' => parts.push(std::mem::take(&mut part)),
            c => part.push(c),
        }
    }
    parts.push(part);
    // a title is matched as written, spaces too: what `page tree` gives is copied as it is
    if text.trim().is_empty() {
        return Err("is not a title: it is empty".into());
    }
    if parts.iter().any(String::is_empty) {
        return Err(if parts.len() == 1 {
            "is not a title: it is empty".into()
        } else {
            "is not a title path: a part between / is empty".into()
        });
    }
    if parts.len() > PATH_PARTS {
        return Err(format!("is not a title path: more than {PATH_PARTS} parts"));
    }
    if parts.iter().any(|p| p.chars().count() > TITLE_MAX) {
        return Err(format!(
            "is not a title: longer than {TITLE_MAX} characters"
        ));
    }
    Ok(parts)
}

/// A title as one part of a path: `/` and `\` escaped.
pub fn escape(title: &str) -> String {
    title.replace('\\', "\\\\").replace('/', "\\/")
}

/// A title or a title path as a target may write one: what follows `"…"` when it is not.
pub fn check(t: &str) -> Result<(), String> {
    split(t).map(|_| ())
}

/// What a title path names: the page id, or why none.
async fn one(
    api: &Api<'_>,
    space: &str,
    parts: &[String],
) -> Result<Result<String, String>, WireError> {
    let mut parent: Option<String> = None;
    for part in parts {
        let ids: Vec<String> = api
            .page_ids_by_title_once(space, part)
            .await?
            .into_iter()
            .filter(|id| valid_id(id))
            .collect();
        // #827: a safety on the reads back, said as such; name the page by its id
        if ids.len() > TITLE_IDS {
            return Ok(Err(format!(
                "more than {TITLE_IDS} pages in {space} are titled {part:?}, more than are read back to tell them apart; name it by its page id"
            )));
        }
        // what the service matched is read back: the title exactly, the space, the parent
        let mut hits = Vec::new();
        for id in ids {
            let Some(p) = api.page_once(&id).await? else {
                continue;
            };
            if p.title == *part
                && p.space.as_deref() == Some(space)
                && (parent.is_none() || p.parent() == parent.as_deref())
            {
                hits.push(id);
            }
        }
        let place = match &parent {
            Some(p) => format!("directly under page {p}"),
            None => format!("in {space}"),
        };
        match hits.as_slice() {
            [] => return Ok(Err(format!("no page {place} is titled {part:?}"))),
            [id] => parent = Some(id.clone()),
            _ => {
                return Ok(Err(format!(
                    "more than one page {place} is titled {part:?}"
                )))
            }
        }
    }
    Ok(parent.ok_or_else(|| "an empty path".to_string()))
}

/// `settings` with each title it resolves replaced by the page id, and what each resolved to.
/// One that does not resolve is left as written, and the rules made from it close or narrow the
/// target ([`Settings::read_rule`]). An error is a call that failed: nothing is known.
pub async fn resolve(api: &Api<'_>, settings: &Map<String, Value>) -> Result<Resolved, WireError> {
    let s = Settings::parse(settings).map_err(|e| {
        super::api::fail(
            hyper::StatusCode::INTERNAL_SERVER_ERROR,
            format!("the target's settings: {e}"),
        )
    })?;
    let mut out = Resolved {
        settings: settings.clone(),
        ..Resolved::default()
    };
    for (keys, excludes) in KEYS {
        let Some(v) = at(&mut out.settings, keys) else {
            continue;
        };
        let name = keys.join(".");
        let slots: Vec<(Option<usize>, &mut Value)> = match v {
            Value::Array(xs) => xs
                .iter_mut()
                .enumerate()
                .map(|(i, x)| (Some(i), x))
                .collect(),
            v => vec![(None, v)],
        };
        for (index, slot) in slots {
            let Value::String(text) = slot else {
                continue;
            };
            let text = text.clone();
            let mut named = Named {
                key: keys.iter().map(|k| k.to_string()).collect(),
                index,
                text: text.clone(),
                id: None,
                excludes,
                // what writing may reach, and what is excluded, is held to what it named before
                remember: excludes || keys[0] == "write" || s.write.trees.is_empty(),
            };
            let found = match split(&text) {
                Ok(parts) => one(api, &s.space, &parts).await?,
                Err(e) => Err(e),
            };
            let why = match found {
                Ok(id) => match id.parse::<u64>() {
                    Ok(n) => {
                        out.said.push(format!("{name} {text:?} → {id}"));
                        *slot = Value::from(n);
                        named.id = Some(id);
                        out.names.push(named);
                        continue;
                    }
                    Err(_) => format!("page id {id} is too large"),
                },
                Err(why) => why,
            };
            out.names.push(named);
            out.unresolved.push(format!(
                "{name} {text:?} is not resolved ({why}): {}",
                effect(keys, excludes)
            ));
        }
    }
    Ok(out)
}

/// What a name left unresolved does to the target.
pub fn effect(keys: &[&str], excludes: bool) -> &'static str {
    match (excludes, keys.first()) {
        (true, Some(&"read")) => "nothing on the target is read or written until it is fixed",
        (true, _) => "nothing on the target is written until it is fixed",
        _ => "the target is narrowed without it (and closed if it names no other tree)",
    }
}

/// `settings[keys…]`, where it is there.
fn at<'a>(m: &'a mut Map<String, Value>, keys: &[&str]) -> Option<&'a mut Value> {
    let (first, rest) = keys.split_first()?;
    let mut v = m.get_mut(*first)?;
    for k in rest {
        v = v.as_object_mut()?.get_mut(*k)?;
    }
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_title_path_is_split_at_each_slash_and_an_escaped_one_is_a_title_s() {
        let ok = |t: &str| split(t).unwrap();
        assert_eq!(ok("Guide"), ["Guide"]);
        assert_eq!(ok("2026"), ["2026"]);
        assert_eq!(ok("Guides/Onboarding"), ["Guides", "Onboarding"]);
        // spaces are the title's: a path is written without spaces around `/`
        assert_eq!(ok("Q1 / Q2"), ["Q1 ", " Q2"]);
        assert_eq!(ok(" pad \ttab"), [" pad \ttab"]);
        assert_eq!(ok(r"Q1\/Q2"), [r"Q1/Q2"]);
        assert_eq!(ok(r"Guide/a\\b"), ["Guide", r"a\b"]);
        for title in ["Q1/Q2", r"a\b", r"\/", "plain"] {
            assert_eq!(ok(&escape(title)), [title], "{title}");
        }
        assert_eq!(
            split(&vec!["a"; PATH_PARTS].join("/")).unwrap().len(),
            PATH_PARTS
        );
        for (bad, says) in [
            ("", "empty"),
            ("  ", "empty"),
            ("a//b", "a part between / is empty"),
            ("/a", "a part between / is empty"),
            ("a/", "a part between / is empty"),
            ("a\nb", "control character"),
            (r"a\b", r"as \/"),
            (r"a\", r"as \/"),
        ] {
            let e = split(bad).unwrap_err();
            assert!(e.contains(says), "{bad:?}: {e}");
        }
        let deep = vec!["a"; PATH_PARTS + 1].join("/");
        assert!(split(&deep).unwrap_err().contains("more than 16 parts"));
        let long = "x".repeat(TITLE_MAX + 1);
        assert!(split(&long).unwrap_err().contains("longer than"));
        assert!(split(&"x".repeat(TITLE_MAX)).is_ok());
    }
}
