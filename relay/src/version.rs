//! SemVer versions as the project's tags carry them: `sgw update` compares pins with them (#325),
//! and `sgw-agent setup` compares the gateway's version with its own (#521). Outside the `host`
//! feature, since `sgw-agent` is built without it.

/// A SemVer version: `X.Y.Z`, or a prerelease `X.Y.Z-alpha.1` (#325, the 0.3 line on `next`).
/// Build metadata (`+…`) is not a tag GHCR or git can carry, so it is not a version here.
#[derive(Debug, PartialEq, Eq)]
pub struct Ver {
    pub core: (u64, u64, u64),
    pub pre: Vec<Ident>,
}

/// A prerelease identifier. SemVer orders numeric ones numerically and below alphanumeric ones;
/// the derived order does both, since `Num` comes first.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Ident {
    Num(u64),
    Alnum(String),
}

impl Ord for Ver {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // A prerelease sorts below its release: 0.3.0-alpha.1 < 0.3.0
        self.core
            .cmp(&other.core)
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => std::cmp::Ordering::Equal,
                (true, false) => std::cmp::Ordering::Greater,
                (false, true) => std::cmp::Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for Ver {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn num(p: &str) -> Option<u64> {
    // SemVer forbids leading zeros; `01` is not the same version as `1`
    if p.is_empty() || !p.bytes().all(|c| c.is_ascii_digit()) || (p.len() > 1 && p.starts_with('0'))
    {
        return None;
    }
    p.parse().ok()
}

pub fn ver_key(v: &str) -> Option<Ver> {
    let (core, pre) = match v.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (v, None),
    };
    let mut it = core.split('.').map(num);
    let core = match (it.next(), it.next(), it.next(), it.next()) {
        (Some(Some(a)), Some(Some(b)), Some(Some(c)), None) => (a, b, c),
        _ => return None,
    };
    let pre = match pre {
        None => Vec::new(),
        Some(p) => p
            .split('.')
            .map(|id| {
                if id.is_empty() || !id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
                    None
                } else if id.bytes().all(|c| c.is_ascii_digit()) {
                    num(id).map(Ident::Num)
                } else {
                    Some(Ident::Alnum(id.to_string()))
                }
            })
            .collect::<Option<Vec<_>>>()?,
    };
    Some(Ver { core, pre })
}

/// `v` is a prerelease (`0.3.0-alpha.1`), not a release.
pub fn is_prerelease(v: &str) -> bool {
    ver_key(v).is_some_and(|k| !k.pre.is_empty())
}

/// `a` is an older version than `b`.
pub fn ver_lt(a: &str, b: &str) -> bool {
    match (ver_key(a), ver_key(b)) {
        (Some(x), Some(y)) => x < y,
        _ => false,
    }
}
