//! #717: page trees written by title — resolved to page ids for the gateway's rules.
//!
//! A string in `trees` / `exclude.trees` is a title, or a title path `Parent/Child`: each part a
//! title in the space, each the parent of the next, the last the page. A title holding `/` is
//! read both ways; when both name a page, and not the same one, it is ambiguous and not resolved.
//!
//! The gateway asks on a target's first use after it starts, and keeps an answer only when every
//! title resolved: a target with one left unresolved is asked again on its next call. `sgw check`
//! asks each time. A page renamed or moved after that keeps its id, which is what the rules hold.

use serde_json::{Map, Value};

use super::api::Api;
use super::{valid_id, Settings, TITLE_MAX};

/// The most parts a title path may have
const PATH_PARTS: usize = 16;
use crate::forge::builtin::Resolved;
use crate::forge::sidecar::WireError;

/// Where a target names trees: the key under the settings, and the key under that.
const KEYS: [(&str, &[&str]); 4] = [
    ("read", &["trees"]),
    ("read", &["exclude", "trees"]),
    ("write", &["trees"]),
    ("write", &["exclude", "trees"]),
];

/// A title or a title path as a target may write one: what follows `"…"` when it is not.
pub fn check(t: &str) -> Result<(), String> {
    if t.chars().any(char::is_control) {
        return Err("is not a title: it has a control character".into());
    }
    if t.chars().count() > (TITLE_MAX + 1) * PATH_PARTS {
        return Err("is not a title: it is too long".into());
    }
    if t.trim().is_empty() {
        return Err("is not a title: it is empty".into());
    }
    if t.split('/').any(|p| p.trim().is_empty()) {
        return Err("is not a title path: a part between / is empty".into());
    }
    Ok(())
}

/// What a title names.
enum Found {
    One(String),
    /// Why none
    None(String),
    /// Why more than one
    Many(String),
}

async fn by_title(api: &Api<'_>, space: &str, title: &str) -> Result<Found, WireError> {
    let ids: Vec<String> = api
        .page_ids_by_title(space, title)
        .await?
        .into_iter()
        .filter(|id| valid_id(id))
        .collect();
    Ok(match ids.as_slice() {
        [] => Found::None(format!("no page in {space} is titled {title:?}")),
        [id] => Found::One(id.clone()),
        _ => Found::Many(format!("more than one page in {space} is titled {title:?}")),
    })
}

/// `Parent/Child`: each part one page, each the parent of the next.
async fn by_path(api: &Api<'_>, space: &str, parts: &[&str]) -> Result<Found, WireError> {
    let mut ids = Vec::new();
    for p in parts {
        match by_title(api, space, p).await? {
            Found::One(id) => ids.push(id),
            other => return Ok(other),
        }
    }
    let Some((leaf, above)) = ids.split_last() else {
        return Ok(Found::None("an empty path".into()));
    };
    let Some(page) = api.page(leaf, false).await? else {
        return Ok(Found::None(format!("page {leaf} could not be read")));
    };
    let Some(ancestors) = page.ancestors else {
        return Ok(Found::None(format!(
            "the pages above {leaf} could not be read whole"
        )));
    };
    if page.space.as_deref() != Some(space) || !ancestors.ends_with(above) {
        let (last, before) = parts.split_last().unwrap_or((&"", &[]));
        return Ok(Found::None(format!(
            "{last:?} ({leaf}) is not directly under {:?}",
            before.join("/")
        )));
    }
    Ok(Found::One(leaf.clone()))
}

/// What `text` names: as one title and, holding `/`, as a path.
async fn one(api: &Api<'_>, space: &str, text: &str) -> Result<Found, WireError> {
    let whole = by_title(api, space, text.trim()).await?;
    let parts: Vec<&str> = text.split('/').map(str::trim).collect();
    if parts.len() < 2 {
        return Ok(whole);
    }
    let path = by_path(api, space, &parts).await?;
    Ok(match (whole, path) {
        (Found::Many(why), _) | (_, Found::Many(why)) => Found::Many(why),
        (Found::One(a), Found::One(b)) if a != b => Found::Many(format!(
            "it is the title of page {a} and the path of page {b}"
        )),
        (Found::One(id), _) | (_, Found::One(id)) => Found::One(id),
        (Found::None(a), Found::None(b)) => Found::None(format!("{a}; as a path, {b}")),
    })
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
    for (top, keys) in KEYS {
        let Some(v) = at(&mut out.settings, top, keys) else {
            continue;
        };
        let name = format!("{top}.{}", keys.join("."));
        let slots: Vec<&mut Value> = match v {
            Value::Array(xs) => xs.iter_mut().collect(),
            v => vec![v],
        };
        for slot in slots {
            let Value::String(text) = slot else {
                continue;
            };
            let said = match one(api, &s.space, text).await? {
                Found::One(id) => match id.parse::<u64>() {
                    Ok(n) => {
                        out.said.push(format!("{name} {text:?} → {id}"));
                        *slot = Value::from(n);
                        continue;
                    }
                    Err(_) => format!("page id {id} is too large"),
                },
                Found::None(why) | Found::Many(why) => why,
            };
            let effect = if keys.first() == Some(&"exclude") {
                if top == "read" {
                    "nothing on the target is read or written until it is fixed"
                } else {
                    "nothing on the target is written until it is fixed"
                }
            } else {
                "the target is narrowed without it (and closed if it names no other tree)"
            };
            out.unresolved.push(format!(
                "{name} {text:?} is not resolved ({said}): {effect}"
            ));
        }
    }
    Ok(out)
}

/// `settings[top][keys…]`, where it is there.
fn at<'a>(m: &'a mut Map<String, Value>, top: &str, keys: &[&str]) -> Option<&'a mut Value> {
    let mut v = m.get_mut(top)?;
    for k in keys {
        v = v.as_object_mut()?.get_mut(*k)?;
    }
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_title_is_checked_as_written() {
        assert!(check("Guide").is_ok());
        assert!(check("2026").is_ok());
        assert!(check("Guides/Onboarding").is_ok());
        assert!(check("Q1 / Q2").is_ok());
        for bad in ["", "  ", "a//b", "/a", "a/", "a\nb"] {
            assert!(check(bad).is_err(), "{bad:?}");
        }
    }
}
