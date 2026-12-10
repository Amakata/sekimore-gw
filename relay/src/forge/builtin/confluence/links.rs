//! #714: where a page's links point, as `page show` says it in Markdown and text — and what it
//! does not say. A page is named (its title and id) only when it was looked up and is inside the
//! target; any other — outside it, not there, in another space, a blog post, its lookup failed —
//! is "a page outside the target", with nothing of its title, id or address. Fail closed: what is
//! not known to be inside is outside. #827: every page is looked up, but one that a call has no
//! time left for (or that the service's rate turned away) is "a page not looked up", nothing of
//! it said either; never "outside".
//!
//! Also the macros `page show` describes by an allowlist of their parameters, for both formats:
//! [`macro_label`].

use std::collections::HashMap;

use super::storage::{one_line, tokens, Token};

/// #827: how long a `page show` looks the pages up, in the order the body names them; the rest
/// are said to be not looked up. A safety on the call's time (the gateway gives up at 120 s),
/// not a count.
pub const LOOKUP_TIME: std::time::Duration = std::time::Duration::from_secs(30);
/// #827: and how many pages one `page show` looks up at most, a safety on its requests (each
/// lookup is one or two): the rest are said to be not looked up
pub const LOOKUP_PAGES: usize = 200;

/// What a page reference names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Ref {
    /// A title in a space
    Title { space: String, title: String },
    /// A page id
    Id(String),
}

/// What `page show` knows of the pages its body names, and of itself.
#[derive(Debug, Default)]
pub struct Ctx {
    /// The page shown
    pub page: String,
    /// The target's logical name, for the commands a macro is described with
    pub target: String,
    /// The target's space
    pub space: String,
    /// The service's host, to tell a link to a page of its own from one out
    pub host: Option<String>,
    /// The pages looked up and found inside the target: id and title
    pub inside: HashMap<Ref, (String, String)>,
    /// #827: the pages not looked up: no time was left, or the service's rate turned it away
    pub unread: std::collections::HashSet<Ref>,
}

/// How a reference reads.
pub enum Named<'a> {
    /// Inside the target: its id and title
    Inside(&'a str, &'a str),
    /// Not named, and the words said for it: [`OUTSIDE`] or [`UNREAD`]
    Unnamed(&'static str),
}

pub const OUTSIDE: &str = "page outside the target";
/// #827
pub const UNREAD: &str = "page not looked up";

impl Ctx {
    pub fn named(&self, r: Option<&Ref>) -> Named<'_> {
        match r.and_then(|r| self.inside.get(r)) {
            Some((id, title)) => Named::Inside(id, title),
            None if r.is_some_and(|r| self.unread.contains(r)) => Named::Unnamed(UNREAD),
            None => Named::Unnamed(OUTSIDE),
        }
    }

    /// The reference an `ri:page` element makes: a title in its space (this one by default).
    /// `ri:blog-post` and `ri:content-entity` make none: never named.
    pub fn page_ref(&self, t: &Token) -> Option<Ref> {
        let title = t.attr("ri:content-title")?;
        let space = t.attr("ri:space-key").unwrap_or(&self.space);
        Some(Ref::Title {
            space: space.to_string(),
            title: title.to_string(),
        })
    }

    /// An address that is a page of this site: `/pages/<id>`, `pageId=<id>`, or Data Center's
    /// `/display/<space>/<title>`. `Some(None)`: of this site, but no page this can tell.
    pub fn same_site(&self, href: &str) -> Option<Option<Ref>> {
        let host = self.host.as_deref()?;
        let u = if href.starts_with("//") {
            url::Url::parse(&format!("https:{href}")).ok()?
        } else if href.starts_with('/') {
            url::Url::parse(&format!("https://{host}{href}")).ok()?
        } else {
            url::Url::parse(href).ok()?
        };
        let h = u.host_str()?;
        let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
        if !format!("{h}{port}").eq_ignore_ascii_case(host) {
            return None;
        }
        let path: Vec<String> = u
            .path_segments()
            .map(|s| {
                s.map(|x| {
                    url::form_urlencoded::parse(format!("x={x}").as_bytes())
                        .next()
                        .map(|(_, v)| v.into_owned())
                        .unwrap_or_default()
                })
                .collect()
            })
            .unwrap_or_default();
        if let Some(i) = path.iter().position(|s| s == "pages") {
            if let Some(id) = path.get(i + 1).filter(|x| super::valid_id(x)) {
                return Some(Some(Ref::Id(id.clone())));
            }
        }
        if let Some((_, v)) = u.query_pairs().find(|(k, _)| k == "pageId") {
            if super::valid_id(&v) {
                return Some(Some(Ref::Id(v.into_owned())));
            }
        }
        if let Some(i) = path.iter().position(|s| s == "display") {
            if let (Some(space), Some(title)) = (path.get(i + 1), path.get(i + 2)) {
                return Some(Some(Ref::Title {
                    space: space.clone(),
                    title: title.replace('+', " "),
                }));
            }
        }
        Some(None)
    }
}

/// The pages a body names, in its order, each once: `ri:page` (in a link, an image, a macro's
/// parameters) and links to pages of this site.
pub fn refs(src: &str, ctx: &Ctx) -> Vec<Ref> {
    let Ok(toks) = tokens(src) else {
        return Vec::new();
    };
    let mut out: Vec<Ref> = Vec::new();
    for t in &toks {
        if let Token::Start { name, .. } = t {
            let r = match name.as_str() {
                "ri:page" => ctx.page_ref(t),
                "a" => t.attr("href").and_then(|h| ctx.same_site(h)).flatten(),
                _ => None,
            };
            if let Some(r) = r.filter(|r| !out.contains(r)) {
                out.push(r);
            }
        }
    }
    out
}

/// The macros described by their parameters, and those parameters.
fn described(name: &str) -> Option<&'static [&'static str]> {
    Some(match name {
        "jira" => &["key", "jqlQuery"],
        "status" => &["title", "colour"],
        "children" | "subpage_list" => &["page"],
        "pagetree" => &["root"],
        "recently-updated" => &[],
        "view-file" | "viewfile" | "image" => &["name"],
        "drawio" | "drawio-sketch" => &["diagramName"],
        "mermaid" | "mermaid-cloud" | "mermaid-macro" | "mermaid-diagram" => {
            &["filename", "attachment", "name"]
        }
        _ => return None,
    })
}

/// Whether `param` of `macro_name` is read (its text, or the page or file it names).
pub fn reads_param(macro_name: &str, param: &str) -> bool {
    described(macro_name).is_some_and(|ps| ps.contains(&param))
}

/// A parameter as it was read: its text, and the page and file it names.
#[derive(Debug, Default, Clone)]
pub struct Param {
    pub name: String,
    pub text: String,
    /// A page it names (`ri:page`); `Some(None)`: one that makes no reference (a blog post)
    pub page: Option<Option<Ref>>,
    pub file: Option<String>,
}

/// One line of a value: no `[` `]`, at most 200 characters.
fn value(s: &str) -> String {
    one_line(s)
        .chars()
        .filter(|c| !"[]".contains(*c))
        .take(200)
        .collect()
}

/// How a described macro reads, `[...]`: what it is and, from its allowlisted parameters, what it
/// shows or how to see it. `None`: a macro not described here.
pub fn macro_label(name: &str, params: &[Param], ctx: &Ctx) -> Option<String> {
    described(name)?;
    let p = |k: &str| params.iter().find(|x| x.name == k);
    let text = |k: &str| p(k).map(|x| value(&x.text)).filter(|v| !v.is_empty());
    let t = &ctx.target;
    // a page a parameter names: under its id when inside the target
    let under = |k: &str| -> Result<Option<String>, &'static str> {
        match p(k).and_then(|x| x.page.clone()) {
            None => Ok(None),
            Some(r) => match ctx.named(r.as_ref()) {
                Named::Inside(id, _) => Ok(Some(id.to_string())),
                Named::Unnamed(w) => Err(w),
            },
        }
    };
    Some(match name {
        "jira" => match (text("key"), text("jqlQuery")) {
            (Some(k), _) => format!("[jira: {k}]"),
            (None, Some(q)) => format!("[jira: jql={q}]"),
            _ => "[jira]".into(),
        },
        "status" => match (text("title"), text("colour")) {
            (Some(s), Some(c)) => format!("[status: {s} ({c})]"),
            (Some(s), None) => format!("[status: {s}]"),
            _ => "[status]".into(),
        },
        "children" | "subpage_list" => match under("page") {
            Ok(Some(id)) => format!("[child pages: page children --target {t} --under {id}]"),
            Ok(None) => format!(
                "[child pages: page children --target {t} --under {}]",
                ctx.page
            ),
            Err(w) => format!("[child pages of a {w}]"),
        },
        "pagetree" => {
            let root = text("root").unwrap_or_default();
            match under("root") {
                Ok(Some(id)) => format!("[page tree: page tree --target {t} --under {id}]"),
                Err(w) => format!("[page tree of a {w}]"),
                Ok(None) if root == "@self" => {
                    format!("[page tree: page tree --target {t} --under {}]", ctx.page)
                }
                Ok(None) => format!("[page tree: page tree --target {t}]"),
            }
        }
        "recently-updated" => {
            format!("[recently updated pages: page list --target {t} --sort updated]")
        }
        "view-file" | "viewfile" | "image" => {
            let file = p("name").and_then(|x| x.file.clone()).map(|f| value(&f));
            match (file, p("name").and_then(|x| x.page.clone())) {
                (Some(f), None) => format!("[{name}: {f}]"),
                (Some(f), Some(r)) => match ctx.named(r.as_ref()) {
                    Named::Inside(id, title) => {
                        format!("[{name}: {f} on page: {}, id {id}]", value(title))
                    }
                    Named::Unnamed(w) => format!("[{name}: a file of a {w}]"),
                },
                (None, _) => format!("[{name}]"),
            }
        }
        "drawio" | "drawio-sketch" => match text("diagramName") {
            Some(d) => format!("[drawio: {d}]"),
            None => "[drawio]".into(),
        },
        _ => {
            // a Mermaid app's: the file it names
            let ps: Vec<String> = ["filename", "attachment", "name"]
                .iter()
                .filter_map(|k| {
                    let v = p(k).and_then(|x| x.file.clone().or(Some(x.text.clone())))?;
                    let v = value(&v);
                    (!v.is_empty()).then(|| format!("{k}={v}"))
                })
                .collect();
            if ps.is_empty() {
                format!("[{name}]")
            } else {
                format!("[{name}: {}]", ps.join(", "))
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> Ctx {
        let mut c = Ctx {
            page: "12".into(),
            target: "hb".into(),
            space: "HB".into(),
            host: Some("wiki.example.com".into()),
            ..Ctx::default()
        };
        c.inside.insert(
            Ref::Title {
                space: "HB".into(),
                title: "Inside".into(),
            },
            ("40".into(), "Inside".into()),
        );
        c
    }

    #[test]
    fn a_page_of_this_site_is_known_by_its_address() {
        let c = ctx();
        let id = |s: &str| Some(Some(Ref::Id(s.into())));
        assert_eq!(
            c.same_site("https://wiki.example.com/wiki/spaces/HB/pages/123/Some+Title"),
            id("123")
        );
        assert_eq!(c.same_site("/pages/viewpage.action?pageId=77"), id("77"));
        assert_eq!(
            c.same_site("https://wiki.example.com/display/HB/A+Page"),
            Some(Some(Ref::Title {
                space: "HB".into(),
                title: "A Page".into()
            }))
        );
        assert_eq!(c.same_site("https://wiki.example.com/x"), Some(None));
        assert_eq!(c.same_site("https://other.example.com/pages/1"), None);
        assert_eq!(c.same_site("https://wiki.example.com.evil/pages/1"), None);
        assert_eq!(c.same_site("//wiki.example.com/pages/1"), id("1"));
    }

    #[test]
    fn described_macros_say_what_they_show_and_nothing_of_a_page_outside() {
        let c = ctx();
        let par = |n: &str, t: &str| Param {
            name: n.into(),
            text: t.into(),
            ..Param::default()
        };
        let page = |n: &str, title: &str| Param {
            name: n.into(),
            page: Some(Some(Ref::Title {
                space: "HB".into(),
                title: title.into(),
            })),
            ..Param::default()
        };
        let l = |n: &str, ps: &[Param]| macro_label(n, ps, &c).unwrap();
        assert_eq!(
            l("jira", &[par("key", "OPS-1"), par("server", "x")]),
            "[jira: OPS-1]"
        );
        assert_eq!(
            l("jira", &[par("jqlQuery", "project = OPS")]),
            "[jira: jql=project = OPS]"
        );
        assert_eq!(
            l("status", &[par("title", "Done"), par("colour", "Green")]),
            "[status: Done (Green)]"
        );
        assert_eq!(
            l("children", &[]),
            "[child pages: page children --target hb --under 12]"
        );
        assert_eq!(
            l("children", &[page("page", "Inside")]),
            "[child pages: page children --target hb --under 40]"
        );
        assert_eq!(
            l("children", &[page("page", "Secret")]),
            "[child pages of a page outside the target]"
        );
        assert_eq!(
            l("pagetree", &[par("root", "@self")]),
            "[page tree: page tree --target hb --under 12]"
        );
        assert_eq!(
            l("recently-updated", &[]),
            "[recently updated pages: page list --target hb --sort updated]"
        );
        let file = |f: &str, p: Option<&str>| Param {
            name: "name".into(),
            file: Some(f.into()),
            page: p.map(|t| {
                Some(Ref::Title {
                    space: "HB".into(),
                    title: t.into(),
                })
            }),
            ..Param::default()
        };
        assert_eq!(l("view-file", &[file("a.pdf", None)]), "[view-file: a.pdf]");
        assert_eq!(
            l("view-file", &[file("a.pdf", Some("Inside"))]),
            "[view-file: a.pdf on page: Inside, id 40]"
        );
        assert_eq!(
            l("view-file", &[file("a.pdf", Some("Secret"))]),
            "[view-file: a file of a page outside the target]"
        );
        assert_eq!(
            l("drawio", &[par("diagramName", "Flow"), par("pageId", "21")]),
            "[drawio: Flow]"
        );
        assert_eq!(
            l(
                "mermaid-cloud",
                &[par("filename", "s.mmd"), par("theme", "x")]
            ),
            "[mermaid-cloud: filename=s.mmd]"
        );
        assert!(macro_label("inc-drawio", &[par("diagramName", "x")], &c).is_none());
        assert!(macro_label("code", &[], &c).is_none());
    }
}
