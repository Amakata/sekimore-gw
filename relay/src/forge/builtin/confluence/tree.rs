//! #670: a target's pages as a tree — `page children`, `page tree`.
//!
//! Read level by level: the pages whose parent is one of the level above (Cloud: `parent in (…)`
//! with the target's CQL; Data Center: each page's children call, #691), each placed as a
//! listing's are (#669) — with its ancestors always, since the tree is drawn from them — and held
//! to the read rule here. A page outside the target is not shown, not counted and not followed.
//! The level below the deepest shown is read for its counts only. One call makes at most
//! [`reads`] reads upstream; a tree larger than that is cut short, and says which branch to show
//! with `--under`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};

use super::api::{Api, Deployment, Page};
use crate::forge::sidecar::WireError;
use crate::forge::target::ScopeRule;

/// Levels shown by default, and at most
pub const DEPTH: i64 = 3;
pub const DEPTH_MAX: i64 = 6;
/// The most reads upstream (a search's page, a page by id) one call makes: Cloud's read many
/// pages' children at once; Data Center's one page's (#691), so it has more
pub const READS: usize = 50;
pub const READS_DC: usize = 150;

pub fn reads(d: Deployment) -> usize {
    match d {
        Deployment::Cloud => READS,
        Deployment::DataCenter => READS_DC,
    }
}
/// The most ids in one `parent in (…)`
const BATCH: usize = 50;
/// A search's page size here
const PAGE: u64 = 100;

/// Where a tree starts.
pub enum Start {
    /// These pages, each shown when it is in the target: `--under`, or the target's trees
    Pages(Vec<String>),
    /// The space's top-level pages
    Top,
    /// What is under this page, the page itself not shown (nor read)
    Below(String),
}

/// One page shown.
pub struct Node {
    pub page: Page,
    /// 0 at the top of what is shown
    pub depth: usize,
    /// Its children in the target; `None`: not read (the tree was cut short)
    pub children: Option<usize>,
    /// Its children are not shown: deeper than asked
    pub folded: bool,
}

pub struct Tree {
    pub nodes: Vec<Node>,
    /// The first page shown whose children were not read, when the tree was cut short
    pub cut_at: Option<String>,
    /// Pages could not be read whole within the reads, and were not shown
    pub cut: bool,
    /// The reads one call makes at most
    pub reads: usize,
}

struct Reader<'a> {
    api: &'a Api<'a>,
    rule: &'a ScopeRule,
    cql: String,
    left: usize,
    cut: bool,
}

impl Reader<'_> {
    fn take(&mut self) -> bool {
        if self.left == 0 {
            self.cut = true;
            return false;
        }
        self.left -= 1;
        true
    }

    /// Read whole as the tree needs it: its space and ancestors, its labels where the rule
    /// looks at them.
    fn whole(&self, p: &Page) -> bool {
        p.space.is_some()
            && p.ancestors.is_some()
            && (p.labels.is_some() || !self.rule.needs_labels())
    }

    /// `p` placed and in the target, read by id when a search did not bring what is needed.
    async fn place(&mut self, p: Page) -> Option<Page> {
        let p = if self.whole(&p) {
            p
        } else {
            if !self.take() {
                return None;
            }
            match self.api.page(&p.id, false).await {
                Ok(Some(q)) if q.id == p.id && self.whole(&q) => q,
                _ => return None,
            }
        };
        let scope = p.scope()?;
        self.rule.admits(&scope).ok()?;
        Some(p)
    }

    /// The page `id` by id, placed and in the target.
    async fn page(&mut self, id: &str) -> Result<Option<Page>, WireError> {
        if !self.take() {
            return Ok(None);
        }
        Ok(match self.api.page(id, false).await? {
            Some(p) if p.id == id && self.whole(&p) => {
                let inside = p.scope().is_some_and(|s| self.rule.admits(&s).is_ok());
                inside.then_some(p)
            }
            _ => None,
        })
    }

    /// The space's top-level pages: each id, and the page when it is in the target. One that is
    /// not (a label it lacks) is still where the tree starts: what is under it may be in.
    async fn top(&mut self, key: &str) -> Result<Vec<(Option<Page>, String)>, WireError> {
        let mut out = Vec::new();
        let mut start: Option<String> = None;
        loop {
            if !self.take() {
                return Ok(out);
            }
            let found = self.api.space_top(key, start.as_deref()).await?;
            for p in found.pages {
                let id = p.id.clone();
                out.push((self.place(p).await, id));
            }
            match found.next {
                Some(n) if start.as_deref() != Some(n.as_str()) => start = Some(n),
                _ => return Ok(out),
            }
        }
    }

    /// The children in the target of each of `ids`, and the ids whose children were read whole.
    async fn children(
        &mut self,
        ids: &[String],
    ) -> Result<(BTreeMap<String, Vec<Page>>, BTreeSet<String>), WireError> {
        let mut kids: BTreeMap<String, Vec<Page>> = BTreeMap::new();
        let mut done = BTreeSet::new();
        // #691: Data Center a page at a time by its children call, which takes no CQL; Cloud
        // many at a time by `parent in (…)` with the target's CQL. Either way each child is held
        // to the rule below
        let dc = self.api.deployment == Deployment::DataCenter;
        for batch in ids.chunks(if dc { 1 } else { BATCH }) {
            let cql = format!("{} and parent in ({})", self.cql, batch.join(", "));
            let mut cursor: Option<String> = None;
            let mut whole = true;
            loop {
                if !self.take() {
                    whole = false;
                    break;
                }
                let found = if dc {
                    self.api.dc_children(&batch[0], cursor.as_deref()).await?
                } else {
                    self.api.search(&cql, PAGE, cursor.as_deref()).await?
                };
                for p in found.pages {
                    // a page that cannot be read for want of reads: the batch is not whole
                    if !self.whole(&p) && self.left == 0 {
                        self.cut = true;
                        whole = false;
                        continue;
                    }
                    let Some(p) = self.place(p).await else {
                        continue;
                    };
                    // its parent as the service places it, one of those asked for
                    if let Some(parent) = p.parent().filter(|x| batch.iter().any(|b| b == x)) {
                        kids.entry(parent.to_string()).or_default().push(p);
                    }
                }
                match found.next {
                    Some(n) if cursor.as_deref() != Some(n.as_str()) => cursor = Some(n),
                    _ => break,
                }
            }
            if whole {
                done.extend(batch.iter().cloned());
            }
        }
        for v in kids.values_mut() {
            v.sort_by(|a, b| a.title.cmp(&b.title).then_with(|| a.id.cmp(&b.id)));
        }
        Ok((kids, done))
    }
}

/// The tree from `start`, `depth` levels shown. `space`: the target's space; `cql`: its CQL.
pub async fn read(
    api: &Api<'_>,
    rule: &ScopeRule,
    space: &str,
    cql: String,
    start: Start,
    depth: usize,
) -> Result<Tree, WireError> {
    let budget = reads(api.deployment);
    let mut r = Reader {
        api,
        rule,
        cql,
        left: budget,
        cut: false,
    };
    // the first level: (page, shown); a start page outside the target is not shown, and what is
    // under it is shown from the top
    let mut first: Vec<(Option<Page>, String)> = Vec::new();
    match start {
        Start::Pages(ids) => {
            for id in ids {
                let p = r.page(&id).await?;
                first.push((p, id));
            }
        }
        Start::Below(id) => first.push((None, id)),
        Start::Top => first = r.top(space).await?,
    }
    first.sort_by(|a, b| {
        let t = |x: &(Option<Page>, String)| x.0.as_ref().map(|p| p.title.clone());
        t(a).cmp(&t(b)).then_with(|| a.1.cmp(&b.1))
    });
    // level by level: each id with the level it is shown at, from 1; 0: a start not shown
    let mut kids: BTreeMap<String, Vec<Page>> = BTreeMap::new();
    let mut read: BTreeSet<String> = BTreeSet::new();
    let mut level: Vec<(String, usize)> = first
        .iter()
        .map(|(p, id)| (id.clone(), usize::from(p.is_some())))
        .collect();
    while !level.is_empty() {
        let ids: Vec<String> = level.iter().map(|(id, _)| id.clone()).collect();
        let (found, done) = r.children(&ids).await?;
        let mut next = Vec::new();
        for (id, at) in &level {
            if !done.contains(id) {
                continue;
            }
            read.insert(id.clone());
            // shown at `at`; their own children are read while they are shown, and once more
            // for the counts
            if *at < depth {
                for k in found.get(id).into_iter().flatten() {
                    next.push((k.id.clone(), at + 1));
                }
            }
        }
        kids.extend(found);
        level = next;
    }
    // drawn depth first
    let mut nodes = Vec::new();
    let mut stack: Vec<(Page, usize)> = Vec::new();
    for (p, id) in first.into_iter().rev() {
        match p {
            Some(p) => stack.push((p, 0)),
            // a start not shown: what was read under it, in part when the tree was cut short
            // (the message says so; no count of its own would be wrong)
            None => {
                for k in kids.get(&id).into_iter().flatten().rev() {
                    stack.push((k.clone(), 0));
                }
            }
        }
    }
    let mut cut_at = None;
    while let Some((p, d)) = stack.pop() {
        let mine = kids.get(&p.id);
        let children = read.contains(&p.id).then(|| mine.map_or(0, Vec::len));
        let folded = d + 1 >= depth && children.unwrap_or(0) > 0;
        if children.is_none() && cut_at.is_none() {
            cut_at = Some(p.id.clone());
        }
        // children read in part are not drawn: the count would not match what is shown
        if !folded && children.is_some() {
            for k in mine.into_iter().flatten().rev() {
                stack.push((k.clone(), d + 1));
            }
        }
        nodes.push(Node {
            page: p,
            depth: d,
            children,
            folded,
        });
    }
    Ok(Tree {
        nodes,
        cut_at,
        cut: r.cut,
        reads: budget,
    })
}

/// A node as an item's data: its own id and title only, and one line of the drawn tree.
pub fn data(n: &Node) -> Value {
    let mut line = format!("{}{} {}", "  ".repeat(n.depth), n.page.id, n.page.title);
    match n.children {
        Some(c) if n.folded => line.push_str(&format!(" … ({c} {})", plural(c))),
        None => line.push_str(" … (not read)"),
        _ => {}
    }
    json!({
        "id": n.page.id,
        "title": n.page.title,
        "depth": n.depth,
        "children": n.children,
        "line": line,
    })
}

fn plural(n: usize) -> &'static str {
    if n == 1 {
        "child"
    } else {
        "children"
    }
}

/// The message of a tree cut short: an id shown, numbers, nothing else. None when nothing is
/// shown: reads spent on pages that were all left out (under an excluded page, say) would
/// otherwise tell such a page from one that is not there.
pub fn cut_message(t: &Tree) -> Option<String> {
    if !t.cut || t.nodes.is_empty() {
        return None;
    }
    let n = t.reads;
    Some(match &t.cut_at {
        Some(id) => format!(
            "The tree is larger than one call reads ({n} reads); show the rest a branch at a time with --under, from {id}"
        ),
        None => format!(
            "The tree is larger than one call reads ({n} reads): some pages were not read; show a branch with --under"
        ),
    })
}
