//! #679: a listing's next-page cursor as the agent sees it. Data Center's is a number (`start`)
//! and goes as it is. Any other — Cloud's, which is long and can carry a title — stays in the
//! sidecar behind an opaque id, kept for the same target and the same options only, so that a
//! listing with more always says so and nothing of the service's cursor reaches the agent.
//!
//! #673: with it, the query it was given for: `--since` is minutes back from now, and the next
//! page asks with the query of the first, not one a minute older.

use std::collections::VecDeque;
use std::sync::Mutex;

/// The most cursors kept; the oldest goes first
const KEPT: usize = 1024;
/// An opaque id: `c` and this many hex digits
const ID_HEX: usize = 24;

struct Kept {
    id: String,
    key: String,
    cursor: String,
    query: String,
}

static STORE: Mutex<VecDeque<Kept>> = Mutex::new(VecDeque::new());

fn passes(c: &str) -> bool {
    !c.is_empty() && c.len() <= 12 && c.bytes().all(|b| b.is_ascii_digit())
}

/// What the agent is given for the service's cursor `c` of the listing `key` (its target and
/// options), asked with `query`. `None` when there is no randomness to make an id with.
pub fn give(key: &str, c: String, query: &str) -> Option<String> {
    if passes(&c) {
        return Some(c);
    }
    let mut buf = [0u8; ID_HEX / 2];
    getrandom::fill(&mut buf).ok()?;
    let id = format!(
        "c{}",
        buf.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    let mut s = STORE.lock().unwrap_or_else(|e| e.into_inner());
    if s.len() >= KEPT {
        s.pop_front();
    }
    s.push_back(Kept {
        id: id.clone(),
        key: key.to_string(),
        cursor: c,
        query: query.to_string(),
    });
    Some(id)
}

/// The service's cursor for what the agent gave, for the listing `key`, and the query it goes
/// with when it was kept here (`None`: a number, for the query as it is now). `Err`: not one this
/// listing gave (another target's or options', too old, or made up).
pub fn take(key: &str, given: &str) -> Result<(String, Option<String>), String> {
    if passes(given) {
        return Ok((given.to_string(), None));
    }
    let s = STORE.lock().unwrap_or_else(|e| e.into_inner());
    s.iter()
        .find(|k| k.id == given && k.key == key)
        .map(|k| (k.cursor.clone(), Some(k.query.clone())))
        .ok_or_else(|| {
            "--cursor: not one this list gave for these arguments (or it is too old); list again without it"
                .to_string()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cursor_is_kept_for_its_own_listing_only() {
        assert_eq!(give("k", "25".into(), "q").as_deref(), Some("25"));
        assert_eq!(take("other", "25"), Ok(("25".into(), None)));
        let long = format!("{}|Secret title|", "x".repeat(600));
        let id = give("hb\nq", long.clone(), "the query").unwrap();
        assert!(id.starts_with('c') && id.len() == 1 + ID_HEX, "{id}");
        assert!(!id.contains("Secret"));
        assert_eq!(take("hb\nq", &id), Ok((long, Some("the query".into()))));
        // another target or options, or an id never given
        assert!(take("guide\nq", &id).is_err());
        assert!(take("hb\nq2", &id).is_err());
        assert!(take("hb\nq", "c000000000000000000000000").is_err());
        assert!(take("hb\nq", "cursor=1&x").is_err());
    }
}
