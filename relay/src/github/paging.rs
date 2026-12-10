//! #827: following a listing past its first page without making one request unbounded.
//!
//! The relay sets no count on a listing of its own. A listing an agent reads (issues, releases,
//! alerts …) comes back a page at a time with a cursor for the next one, and the agent asks again.
//! A listing the relay reads to answer something else (the checks behind `pr status`, a
//! milestone by title …) is read to its end — but one agent request spends at most a
//! [`Budget`] of upstream requests and time on it, because the agent can repeat the request as
//! often as it likes. Past the budget the answer says so; it is never a shorter list passed off as
//! the whole one.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

/// Upstream pages one agent request may read while walking listings.
pub const WALK_PAGES: u32 = 30;
/// And for how long it may keep asking for more. The agent CLI gives up on the gateway after 60 s
/// and one upstream request may take 30 s, so the last page still has time to arrive.
pub const WALK_TIME: Duration = Duration::from_secs(20);
/// #827: `pr diff --path` looks for its file through the whole pull request. GitHub lists at most
/// 3000 files, 30 a page here ([`super::PR_FILES_PER_PAGE`]), so this covers all of them; the
/// clock still stops it.
pub const DIFF_PAGES: u32 = 100;

/// What one agent request may still spend on upstream pages: a count and a deadline, shared by
/// every listing that request walks (`ci jobs` reads the runs and then each run's jobs).
#[derive(Debug)]
pub struct Budget {
    pages: AtomicU32,
    total: u32,
    deadline: Instant,
    time: Duration,
}

impl Budget {
    pub fn new(pages: u32, time: Duration) -> Self {
        Budget {
            pages: AtomicU32::new(pages),
            total: pages,
            deadline: Instant::now() + time,
            time,
        }
    }

    /// [`WALK_PAGES`] pages within [`WALK_TIME`].
    pub fn standard() -> Self {
        Budget::new(WALK_PAGES, WALK_TIME)
    }

    /// One more upstream page, or false when the count or the time is spent.
    pub fn take(&self) -> bool {
        if Instant::now() >= self.deadline {
            return false;
        }
        self.pages
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |p| p.checked_sub(1))
            .is_ok()
    }

    /// The budget in words, for the message that says it was spent.
    pub fn describe(&self) -> String {
        format!(
            "{} pages or {} s per request",
            self.total,
            self.time.as_secs()
        )
    }
}

/// Where a page-numbered REST listing continues: GitHub's page number at a fixed page size, and
/// how many items of that page were already handed out. The agent holds it as text
/// (`page.skip.per_page`, e.g. `4.10.30`) and passes it back with `--after`.
///
/// The skip is what lets a page end anywhere: `issue list` drops the pull requests GitHub mixes
/// in, so its page fills up somewhere in the middle of an upstream page, and the next one starts
/// right after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageCursor {
    pub page: u32,
    pub skip: u32,
    pub per_page: u32,
}

/// The largest page number a cursor may name. GitHub serves nothing that far, and it keeps the
/// arithmetic on a cursor the agent wrote far from overflowing.
const PAGE_MAX: u32 = 1_000_000;

impl PageCursor {
    /// A cursor as the relay wrote it, or None for anything else.
    pub fn parse(s: &str) -> Option<Self> {
        let mut it = s.trim().split('.');
        let num = |x: Option<&str>| -> Option<u32> {
            let x = x?;
            if x.is_empty() || x.len() > 7 || !x.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            x.parse().ok()
        };
        let c = PageCursor {
            page: num(it.next())?,
            skip: num(it.next())?,
            per_page: num(it.next())?,
        };
        let ok = it.next().is_none()
            && (1..=PAGE_MAX).contains(&c.page)
            && (1..=100).contains(&c.per_page)
            && c.skip < c.per_page;
        ok.then_some(c)
    }
}

impl std::fmt::Display for PageCursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.page, self.skip, self.per_page)
    }
}

/// #827: the line that ends a page GitHub holds more after. One string, because the agent CLI
/// takes it off each page when `--all` joins them.
pub fn more_line(next: &str) -> String {
    format!("(more on GitHub: --after {next} for the next page, or --all for every page)")
}

/// #827: the same for a listing that has no `--all` (`pr files`, whose pages each end in a count).
pub fn more_line_paged(next: &str) -> String {
    format!("(more on GitHub: --after {next} for the next page)")
}

/// The refusal for a cursor the relay did not write.
pub const BAD_CURSOR: &str =
    "--after takes the cursor a previous page printed (for example 2.0.30), unchanged";

/// What a `Link` header's `rel="next"` target says to ask for next: its `page=` or `after=`
/// parameter, as `page=N` / `after=…`, to be put on the relay's own path. The URL itself is never
/// requested: it is the upstream's text, and the relay's path is what was authorized.
///
/// Only a value of URL-safe characters is taken, so the parameter cannot carry another one with
/// it. A next page with neither parameter is None — the caller stops there and says so.
pub fn next_param(link: &str) -> Option<String> {
    let target = link.split(',').find_map(|part| {
        let (target, rel) = part.split_once(';')?;
        rel.split(';')
            .any(|r| r.trim() == "rel=\"next\"")
            .then_some(target)
    })?;
    let url = target.trim().strip_prefix('<')?.strip_suffix('>')?;
    let query = url.split_once('?')?.1;
    let pick = |key: &str| {
        query.split('&').find_map(|kv| {
            let v = kv.strip_prefix(key)?.strip_prefix('=')?;
            (!v.is_empty() && v.len() <= 512 && v.bytes().all(url_safe)).then(|| v.to_string())
        })
    };
    // A cursor-paged listing (Dependabot alerts) may still carry a page number; its cursor wins
    if let Some(a) = pick("after") {
        return Some(format!("after={a}"));
    }
    let page = pick("page")?;
    page.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| format!("page={page}"))
}

/// A character a query value may hold as GitHub writes one (already percent-encoded).
fn url_safe(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'%' | b'-' | b'_' | b'.' | b'~' | b'+' | b'=' | b'/')
}

/// #827: a `--after` value for a cursor-paged listing, as [`next_param`] wrote it: `after=…` or
/// `page=N`. None for anything else.
pub fn parse_param(s: &str) -> Option<String> {
    let s = s.trim();
    let ok = match s.split_once('=') {
        Some(("after", v)) => !v.is_empty() && v.len() <= 512 && v.bytes().all(url_safe),
        Some(("page", v)) => {
            !v.is_empty() && v.len() <= 7 && v.bytes().all(|b| b.is_ascii_digit()) && v != "0"
        }
        _ => false,
    };
    ok.then(|| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cursor_reads_back_as_it_was_written() {
        let c = PageCursor {
            page: 4,
            skip: 10,
            per_page: 30,
        };
        assert_eq!(c.to_string(), "4.10.30");
        assert_eq!(PageCursor::parse("4.10.30"), Some(c));
    }

    #[test]
    fn a_cursor_the_relay_did_not_write_is_none() {
        for bad in [
            "",
            "4",
            "4.10",
            "4.10.30.1",
            "0.0.30",
            "4.30.30",
            "4.0.0",
            "4.0.101",
            "a.0.30",
            "-1.0.30",
            "99999999.0.30",
            "4..30",
            "+4.0.30",
        ] {
            assert_eq!(PageCursor::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_next_link_gives_its_page_or_cursor_and_nothing_else() {
        let page = "<https://api.github.com/repositories/1/issues?state=open&per_page=30&page=2>; rel=\"next\", \
                    <https://api.github.com/repositories/1/issues?state=open&per_page=30&page=5>; rel=\"last\"";
        assert_eq!(next_param(page).as_deref(), Some("page=2"));
        let after = "<https://api.github.com/repositories/1/dependabot/alerts?per_page=100&after=Y3Vyc29yOnYyOpHOAAAAAQ%3D%3D>; rel=\"next\"";
        assert_eq!(
            next_param(after).as_deref(),
            Some("after=Y3Vyc29yOnYyOpHOAAAAAQ%3D%3D")
        );
        // The last page has prev and first only
        let last = "<https://api.github.com/x?page=4>; rel=\"prev\", <https://api.github.com/x?page=1>; rel=\"first\"";
        assert_eq!(next_param(last), None);
        // A value that would smuggle in another parameter is not taken
        let smuggle = "<https://api.github.com/x?per_page=30&after=a#b>; rel=\"next\"";
        assert_eq!(next_param(smuggle), None);
        let page_word = "<https://api.github.com/x?page=two>; rel=\"next\"";
        assert_eq!(next_param(page_word), None);
    }

    #[test]
    fn a_param_cursor_is_taken_only_in_the_form_the_relay_wrote() {
        assert_eq!(parse_param("after=abc%3D").as_deref(), Some("after=abc%3D"));
        assert_eq!(parse_param("page=3").as_deref(), Some("page=3"));
        for bad in [
            "",
            "after=",
            "page=0",
            "page=x",
            "after=a&state=all",
            "before=x",
            "abc",
        ] {
            assert_eq!(parse_param(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_budget_runs_out_by_count() {
        let b = Budget::new(2, Duration::from_secs(60));
        assert!(b.take());
        assert!(b.take());
        assert!(!b.take());
        assert!(!b.take());
    }

    #[test]
    fn the_budget_runs_out_by_time() {
        let b = Budget::new(100, Duration::ZERO);
        assert!(!b.take());
    }
}
