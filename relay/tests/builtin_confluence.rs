//! #596: the Confluence built-in, end to end, on both deployments: the agent's call to the
//! gateway, the decision on the target, `/locate`, the built-in sidecar, a local mock of
//! Confluence (Cloud's v2 and v1 API, Data Center's), and what comes back held to the target.
//!
//! The mock answers every search with each page of the space that matches the text: it applies
//! none of the target's narrowing, so what the agent gets shows what the gateway and the sidecar
//! hold back on their own.
#![cfg(feature = "test-hooks")]

mod common;

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use common::*;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use sekimore_relay::api::types::{ApiRequest, ApiResponse};
use sekimore_relay::cli::agent::sidecars::render_target_reply;
use sekimore_relay::config::BootstrapMode;
use sekimore_relay::forge::builtin::{self, since, Server};
use sekimore_relay::forge::command::CommandSidecar;
use sekimore_relay::vars::{State, Vars};
use serde_json::{json, Value};

const HOST: &str = "wiki.test";
const SECRET: &str = "TOPSECRET-TEXT";

#[derive(Clone, Copy, PartialEq, Debug)]
enum Dep {
    Cloud,
    DataCenter,
}

impl Dep {
    fn word(self) -> &'static str {
        match self {
            Dep::Cloud => "cloud",
            Dep::DataCenter => "datacenter",
        }
    }
}

#[derive(Clone)]
struct MockPage {
    space: &'static str,
    parent: Option<String>,
    title: String,
    body: String,
    labels: Vec<String>,
    status: &'static str,
    author: &'static str,
    version: u64,
    /// #673: when it last changed (Unix seconds) and by whom
    modified: i64,
    modifier: &'static str,
}

#[derive(Default)]
struct Mock {
    pages: BTreeMap<String, MockPage>,
    /// Every request: `METHOD path` (no query)
    log: Vec<String>,
    /// The same, with the query
    full: Vec<String>,
    /// #718: answer every request 429 with this Retry-After (an HTTP date)
    limited: Option<String>,
    /// #827: answer 429 (Retry-After: 1) to each request whose query holds this, once
    limited_on: Option<String>,
    /// After this many requests to this path, move the page under the parent
    move_after: Option<(String, usize, String, String)>,
    comments: Vec<(String, String)>,
    /// Every create and update: method, path, the request's body
    sent: Vec<(String, String, Value)>,
    /// #666: the context path it is served under; anything outside it is a 404
    prefix: String,
    /// #669: a search answers without the pages above each result and its labels, as
    /// `_expandable` only
    bare_search: bool,
    /// #669: reading a page by id does not bring them whole either
    bare_by_id: bool,
    /// #679: a create answers 200 without an id
    no_id: bool,
    /// #679: Cloud puts a page created without a parent under this one
    home: Option<String>,
    /// Data Center's shapes, where they differ
    dc: bool,
    /// #673: every search's CQL
    cqls: Vec<String>,
    /// #691: Data Center's children call gives at most this many a page, whatever is asked
    child_cap: Option<usize>,
    /// #685: every page's attachments
    atts: Vec<MockAtt>,
    /// #685: Cloud sends a download to its media host
    redirect: bool,
    /// #685: listing attachments is refused (403)
    atts_refused: bool,
    /// #685: a listing also carries what is not the page's own: another page's (by its
    /// `pageId` / `container`) and one not current
    stray: bool,
    /// #685: a download is sent to the sign-in page
    login: bool,
    /// #827: a listing of attachments gives at most this many a page, whatever is asked
    att_cap: Option<usize>,
}

/// #685: an attachment
#[derive(Clone)]
struct MockAtt {
    id: String,
    page: String,
    name: String,
    media: &'static str,
    bytes: Vec<u8>,
    /// The size the listing says, when not the bytes'
    said: Option<usize>,
}

/// #685: a percent-encoded path segment, decoded
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

impl Mock {
    /// #685: add an attachment to `page`; its id
    fn attach(&mut self, page: &str, name: &str, media: &'static str, bytes: &[u8]) -> String {
        let id = match self.dc {
            true => format!("{}", 9000 + self.atts.len()),
            false => format!("att{}", 9000 + self.atts.len()),
        };
        self.atts.push(MockAtt {
            id: id.clone(),
            page: page.into(),
            name: name.into(),
            media,
            bytes: bytes.to_vec(),
            said: None,
        });
        id
    }

    /// #685: one page of `page`'s attachments as each deployment lists them
    fn att_list(&self, dep: Dep, page: &str, q: &HashMap<String, String>) -> (u16, Value) {
        if self.atts_refused {
            return (403, json!({"message": "forbidden"}));
        }
        if self.pages.get(page).is_none_or(|p| p.status != "current") {
            return (404, json!({"message": "no page"}));
        }
        let all: Vec<&MockAtt> = self.atts.iter().filter(|a| a.page == page).collect();
        let limit: usize = q.get("limit").and_then(|l| l.parse().ok()).unwrap_or(25);
        let limit = self.att_cap.map_or(limit, |c| limit.min(c));
        let key = if dep == Dep::Cloud { "cursor" } else { "start" };
        let start: usize = q.get(key).and_then(|c| c.parse().ok()).unwrap_or(0);
        let stray: Vec<MockAtt> = if self.stray {
            vec![
                MockAtt {
                    id: "att777".into(),
                    page: "21".into(),
                    name: "stray-secret.txt".into(),
                    media: "text/plain",
                    bytes: SECRET.as_bytes().to_vec(),
                    said: None,
                },
                MockAtt {
                    id: "att778".into(),
                    page: page.into(),
                    name: "old.txt".into(),
                    media: "text/plain",
                    bytes: b"old".to_vec(),
                    said: None,
                },
            ]
        } else {
            Vec::new()
        };
        let results: Vec<Value> = all
            .iter()
            .copied()
            .chain(stray.iter())
            .skip(start)
            .take(limit)
            .map(|a| self.att_json(dep, a))
            .collect();
        let mut links = json!({});
        if start + limit < all.len() {
            links["next"] = json!(match dep {
                Dep::Cloud => format!(
                    "/wiki/api/v2/pages/{page}/attachments?cursor={}&limit={limit}",
                    start + limit
                ),
                Dep::DataCenter => format!(
                    "/rest/api/content/{page}/child/attachment?limit={limit}&start={}",
                    start + limit
                ),
            });
        }
        (
            200,
            json!({"results": results, "start": start, "limit": limit, "size": results.len(), "_links": links}),
        )
    }

    /// #685: an attachment as each deployment gives it
    fn att_json(&self, dep: Dep, a: &MockAtt) -> Value {
        let status = if a.name == "old.txt" {
            "archived"
        } else {
            "current"
        };
        let size = a.said.unwrap_or(a.bytes.len());
        match dep {
            Dep::Cloud => json!({
                "id": a.id, "status": status, "title": a.name, "mediaType": a.media,
                "fileSize": size, "pageId": a.page,
                "version": {"createdAt": "2026-12-01T00:00:00.000Z", "authorId": "someone"},
                "downloadLink": format!("/download/attachments/{}/{}?version=1&api=v2", a.page, a.name)
            }),
            Dep::DataCenter => json!({
                "id": a.id, "type": "attachment", "status": status, "title": a.name,
                "metadata": {"mediaType": a.media},
                "extensions": {"mediaType": a.media, "fileSize": size},
                "version": {"when": "2026-12-01T00:00:00.000Z", "by": self.user("someone")},
                "container": {"id": a.page, "type": "page"},
                "_links": {"download": format!("/download/attachments/{}/{}?version=1", a.page, a.name)}
            }),
        }
    }

    /// #685: a download: the bytes, a redirect, or a 404
    fn download(&self, dep: Dep, path: &str) -> Option<Response<Full<Bytes>>> {
        let rest = match dep {
            Dep::Cloud => path.strip_prefix("/wiki/download/attachments/")?,
            Dep::DataCenter => path.strip_prefix("/download/attachments/")?,
        };
        let (page, name) = rest.split_once('/')?;
        let name = unescape(name);
        let r = Response::builder();
        Some(
            match self.atts.iter().find(|a| a.page == page && a.name == name) {
                Some(_) if self.login => r
                    .status(302)
                    .header("location", "/login.action?os_destination=%2Fdownload")
                    .body(Full::new(Bytes::new())),
                Some(_) if self.redirect => r
                    .status(302)
                    .header(
                        "location",
                        "https://media.example.net/file/abc/binary?token=SECRET-TOKEN",
                    )
                    .body(Full::new(Bytes::new())),
                Some(a) => r
                    .header("content-type", a.media)
                    .body(Full::new(Bytes::from(a.bytes.clone()))),
                None => r.status(404).body(Full::new(Bytes::new())),
            }
            .unwrap(),
        )
    }
}

fn space_id(key: &str) -> &'static str {
    match key {
        "HB" => "100",
        _ => "200",
    }
}

impl Mock {
    fn ancestors(&self, id: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut at = self.pages.get(id).and_then(|p| p.parent.clone());
        while let Some(p) = at {
            at = self.pages.get(&p).and_then(|x| x.parent.clone());
            out.push(p);
        }
        out.reverse();
        out
    }

    /// A user as each deployment writes one: Cloud's `accountId`, Data Center's `username` and
    /// `userKey`
    fn user(&self, who: &str) -> Value {
        // #692: a name holding the line's separator
        let name = match who {
            "piper" => "Pi | per".to_string(),
            _ => format!("Name of {who}"),
        };
        if self.dc {
            json!({"type": "known", "username": who, "userKey": who, "displayName": name})
        } else {
            json!({"type": "known", "accountId": who, "accountType": "atlassian", "displayName": name})
        }
    }

    fn v1(&self, id: &str, body: bool) -> Value {
        let p = &self.pages[id];
        let mut v = json!({
            "id": id, "type": "page", "status": p.status, "title": p.title,
            "space": {"key": p.space},
            "ancestors": self.ancestors(id).iter().map(|a| json!({"id": a})).collect::<Vec<_>>(),
            "metadata": {"labels": {
                "results": p.labels.iter().map(|l| json!({"prefix": "global", "name": l})).collect::<Vec<_>>(),
                "start": 0, "limit": 200, "size": p.labels.len()
            }},
            "version": {
                "number": p.version,
                "when": since::rfc3339(p.modified).replace('Z', ".000Z"),
                "by": self.user(p.modifier)
            },
            "history": {"createdBy": self.user(p.author)}
        });
        if body {
            v["body"] = json!({"storage": {"value": p.body, "representation": "storage"}});
        }
        v
    }

    /// [`Self::v1`] without the pages above it and its labels
    fn bare(mut v: Value) -> Value {
        let o = v.as_object_mut().unwrap();
        o.remove("ancestors");
        o.remove("metadata");
        o.insert(
            "_expandable".into(),
            json!({"ancestors": "", "metadata": "", "children": "/rest/api/content/1/child"}),
        );
        v
    }

    /// The search: the space and the text, and the agent's `--under`, nothing else
    fn search(&self, cql: &str) -> Vec<Value> {
        let quoted = |after: &str| -> Option<String> {
            let at = cql.find(after)? + after.len();
            let rest = &cql[at..];
            let end = rest.find('"')?;
            Some(rest[..end].to_string())
        };
        let space = quoted("space = \"").unwrap_or_default();
        let text = cql_string(cql, "text ~ ");
        let under = cql.find(" and (id = ").map(|i| {
            cql[i + 11..]
                .split(' ')
                .next()
                .unwrap_or_default()
                .to_string()
        });
        // #670: `parent in (1, 2)`
        let parents: Option<Vec<String>> = cql.find(" and parent in (").map(|i| {
            let rest = &cql[i + 16..];
            rest[..rest.find(')').unwrap()]
                .split(", ")
                .map(String::from)
                .collect()
        });
        // #673: `creator = "…"` read as CQL reads a string (a backslash escapes), or
        // `currentUser()`; `lastmodified >= now("-Nm")`; `order by lastmodified desc`
        let person = |field: &str| -> Option<String> {
            let at = format!(" and {field} = ");
            let i = cql.find(&at)?;
            let rest = &cql[i + at.len()..];
            if rest.starts_with("currentUser()") {
                return Some("agent".to_string());
            }
            let mut out = String::new();
            let mut cs = rest.strip_prefix('"').expect("a quoted person").chars();
            while let Some(c) = cs.next() {
                match c {
                    '\\' => out.push(cs.next().unwrap()),
                    '"' => return Some(out),
                    c => out.push(c),
                }
            }
            panic!("an unterminated string in {cql}")
        };
        let creator = person("creator");
        // `contributor`: who created or edited it; here its author and its last editor
        let contributor = person("contributor");
        let cutoff: Option<i64> = cql.find("lastmodified >= now(\"-").map(|i| {
            let rest = &cql[i + 22..];
            let m: i64 = rest[..rest.find("m\")").unwrap()].parse().unwrap();
            since::now() - m * 60
        });
        let newest_first = cql.ends_with(" order by lastmodified desc");
        let mut found: Vec<(&String, &MockPage)> = self
            .pages
            .iter()
            .filter(|(_, p)| p.space == space)
            .filter(|(_, p)| creator.as_ref().is_none_or(|c| p.author == c))
            .filter(|(_, p)| {
                contributor
                    .as_ref()
                    .is_none_or(|c| p.author == c || p.modifier == c)
            })
            .filter(|(_, p)| cutoff.is_none_or(|c| p.modified >= c))
            .filter(|(_, p)| {
                parents
                    .as_ref()
                    .is_none_or(|ps| p.parent.as_ref().is_some_and(|x| ps.contains(x)))
            })
            .collect();
        if newest_first {
            found.sort_by_key(|(_, p)| std::cmp::Reverse(p.modified));
        }
        found
            .into_iter()
            .filter(|(_, p)| {
                text.as_ref()
                    .is_none_or(|t| lucene_terms(t).iter().all(|w| w.matches(p)))
            })
            .filter(|(id, _)| {
                under
                    .as_ref()
                    .is_none_or(|u| *id == u || self.ancestors(id).contains(u))
            })
            .map(|(id, _)| {
                if self.bare_search {
                    Self::bare(self.v1(id, false))
                } else {
                    self.v1(id, false)
                }
            })
            .collect()
    }
}

fn page(space: &'static str, parent: Option<&str>, title: &str, labels: &[&str]) -> MockPage {
    MockPage {
        space,
        parent: parent.map(String::from),
        title: title.into(),
        body: format!("<p>{title} text</p>"),
        labels: labels.iter().map(|s| s.to_string()).collect(),
        status: "current",
        author: "someone",
        version: 1,
        modified: since::now() - 30 * 86_400,
        modifier: "someone",
    }
}

fn site() -> Mock {
    let mut m = Mock::default();
    let mut add = |id: &str, p: MockPage| {
        m.pages.insert(id.into(), p);
    };
    add("1", page("HB", None, "Home", &[]));
    let mut guide = page("HB", Some("1"), "Guide", &["public"]);
    guide.body = r#"<h1>Guide</h1><p>Read this.</p><ac:structured-macro ac:name="include"><ac:parameter ac:name=""><ac:link><ri:page ri:content-title="Secret child"/></ac:link></ac:parameter></ac:structured-macro>"#.into();
    add("10", guide);
    add("11", page("HB", Some("10"), "Guide child", &["public"]));
    add("20", page("HB", Some("1"), "Secret tree", &["public"]));
    let mut secret = page("HB", Some("20"), "Secret child", &["public"]);
    secret.body = format!("<p>{SECRET}</p>");
    add("21", secret);
    let mut labelled = page("HB", Some("10"), "Labelled secret", &["public", "secret"]);
    labelled.body = format!("<p>{SECRET} by label</p>");
    add("30", labelled);
    add("40", page("HB", Some("10"), "Writable", &["public"]));
    add("41", page("HB", Some("40"), "Writable child", &["public"]));
    let mut other = page("XX", None, "Other space", &["public"]);
    other.body = format!("<p>{SECRET} elsewhere</p>");
    add("50", other);
    let mut draft = page("HB", Some("10"), "Draft", &["public"]);
    draft.status = "draft";
    add("60", draft);
    add("70", page("HB", Some("10"), "Moving", &["public"]));
    let mut mine = page("HB", Some("40"), "Agent's own", &["public"]);
    mine.author = "agent";
    add("42", mine);
    m
}

fn reply(status: u16, v: Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(v.to_string())))
        .unwrap()
}

/// The value of the CQL string after `at`, read as CQL reads one: a backslash escapes
fn cql_string(cql: &str, at: &str) -> Option<String> {
    let i = cql.find(at)? + at.len();
    let mut cs = cql[i..].strip_prefix('"')?.chars();
    let mut out = String::new();
    while let Some(c) = cs.next() {
        match c {
            '\\' => out.push(cs.next()?),
            '"' => return Some(out),
            c => out.push(c),
        }
    }
    panic!("an unterminated string in {cql}")
}

/// #696: a full-text query's terms, as the mock matches them: each `"phrase"` and word
enum Term {
    Phrase(String),
    Word(String),
}

impl Term {
    /// a phrase as it is written, a word up to its first wildcard
    fn matches(&self, p: &MockPage) -> bool {
        let t = match self {
            Term::Phrase(t) => t.as_str(),
            Term::Word(w) => &w[..w.find(['*', '?']).unwrap_or(w.len())],
        };
        p.body.contains(t) || p.title.contains(t)
    }
}

fn lucene_terms(v: &str) -> Vec<Term> {
    let mut out = Vec::new();
    for (i, part) in v.split('"').enumerate() {
        if i % 2 == 1 {
            out.push(Term::Phrase(part.to_string()));
        } else {
            out.extend(part.split_whitespace().map(|w| Term::Word(w.to_string())));
        }
    }
    out
}

/// #696: whether the full-text value of a CQL query, read as CQL reads a string, holds what
/// Lucene's parser chokes on: a backslash, a quote without its pair, a leading wildcard, its
/// grouping, fuzzy, boost and field syntax, or an operator at an end
fn lucene_breaks(cql: &str) -> bool {
    let Some(v) = cql_string(cql, "text ~ ") else {
        return false;
    };
    let v = v.trim();
    let words: Vec<&str> = v.split([' ', '"']).filter(|w| !w.is_empty()).collect();
    v.contains('\\')
        || v.matches('"').count() % 2 == 1
        || words.iter().any(|w| w.starts_with(['*', '?']))
        || ["(", ")", "[", "]", "{", "}", "~", "^", ":", "!"]
            .iter()
            .any(|x| v.contains(x))
        || ["AND", "OR", "NOT"]
            .iter()
            .any(|x| words.first() == Some(x) || words.last() == Some(x))
}

fn answer(
    m: &mut Mock,
    dep: Dep,
    method: &str,
    path: &str,
    query: &str,
    body: Value,
) -> (u16, Value) {
    let q: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    let seg: Vec<&str> = path.trim_matches('/').split('/').collect();
    let page_of = |m: &Mock, id: &str| m.pages.get(id).cloned();
    match (dep, method, seg.as_slice()) {
        (Dep::Cloud, "GET", ["wiki", "api", "v2", "pages", id]) => match page_of(m, id) {
            Some(p) => {
                let mut v = json!({
                    "id": id, "status": p.status, "title": p.title,
                    "spaceId": space_id(p.space), "parentId": p.parent,
                    "authorId": p.author, "version": {"number": p.version}
                });
                if q.get("body-format").map(String::as_str) == Some("storage") {
                    v["body"] = json!({"storage": {"representation": "storage", "value": p.body}});
                }
                (200, v)
            }
            None => (404, json!({"errors": [{"status": 404}]})),
        },
        // bare_by_id: a next page of each, which the sidecar does not follow
        // #685
        (Dep::Cloud, "GET", ["wiki", "api", "v2", "pages", id, "attachments"])
        | (Dep::DataCenter, "GET", ["rest", "api", "content", id, "child", "attachment"]) => {
            m.att_list(dep, id, &q)
        }
        // #827: as remembered: the nearest `limit` (25 when not asked), the topmost first, and no
        // link to the rest: those are the topmost one's ancestors
        // #827: an attachment by its id
        (Dep::Cloud, "GET", ["wiki", "api", "v2", "attachments", id]) => {
            match m.atts.iter().find(|a| a.id == *id) {
                Some(a) => (200, m.att_json(dep, a)),
                None => (404, json!({"errors": [{"status": 404}]})),
            }
        }
        (Dep::DataCenter, "GET", ["rest", "api", "content", id])
            if m.atts.iter().any(|a| a.id == *id) =>
        {
            let a = m.atts.iter().find(|a| a.id == *id).unwrap();
            (200, m.att_json(dep, a))
        }
        (Dep::Cloud, "GET", ["wiki", "api", "v2", "pages", id, "ancestors"]) => {
            let all = m.ancestors(id);
            let limit: usize = q.get("limit").and_then(|l| l.parse().ok()).unwrap_or(25);
            let near = &all[all.len().saturating_sub(limit)..];
            (
                200,
                json!({"results": near.iter().map(|a| json!({"id": a, "type": "page"})).collect::<Vec<_>>(),
                       "_links": if m.bare_by_id { json!({"next": "/wiki/api/v2/pages/x/ancestors?cursor=n"}) } else { json!({}) }}),
            )
        }
        // #827: paged by a cursor, `limit` at a time (25 when not asked)
        (Dep::Cloud, "GET", ["wiki", "api", "v2", "pages", id, "labels"]) => {
            let all = &m.pages[*id].labels;
            let limit: usize = q.get("limit").and_then(|l| l.parse().ok()).unwrap_or(25);
            let start: usize = q.get("cursor").and_then(|c| c.parse().ok()).unwrap_or(0);
            let links = if m.bare_by_id {
                json!({"next": "https://elsewhere.example.com/x"})
            } else if start + limit < all.len() {
                json!({"next": format!("/wiki/api/v2/pages/{id}/labels?limit={limit}&cursor={}", start + limit)})
            } else {
                json!({})
            };
            (
                200,
                json!({"results": all.iter().skip(start).take(limit).map(|l| json!({"id": "9", "name": l, "prefix": "global"})).collect::<Vec<_>>(),
                       "_links": links}),
            )
        }
        (Dep::Cloud, "GET", ["wiki", "api", "v2", "spaces", sid]) => {
            let key = if *sid == "100" { "HB" } else { "XX" };
            (200, json!({"id": sid, "key": key}))
        }
        // #691: Data Center answers a CQL `parent` query with a 500, its text the server's
        // #696: and a full-text value its query parser cannot read: a quote or a backslash in it
        (Dep::DataCenter, "GET", ["rest", "api", "content", "search"])
            if q["cql"].contains(" parent ") || lucene_breaks(&q["cql"]) =>
        {
            m.cqls.push(q["cql"].clone());
            (
                500,
                json!({"statusCode": 500, "message": format!("java.lang.NullPointerException at {SECRET}")}),
            )
        }
        // #691: Data Center's child pages of a page, expanded and paged by `start`
        // an id that is not a current page: a 404, as reading it by id is
        (Dep::DataCenter, "GET", ["rest", "api", "content", id, "child", "page"])
            if m.pages.get(*id).is_none_or(|p| p.status != "current") =>
        {
            (
                404,
                json!({"statusCode": 404, "message": format!("No content with id {id}")}),
            )
        }
        (Dep::DataCenter, "GET", ["rest", "api", "content", id, "child", "page"]) => {
            let ids: Vec<String> = m
                .pages
                .iter()
                .filter(|(_, p)| p.parent.as_deref() == Some(*id))
                .map(|(k, _)| k.clone())
                .collect();
            let limit: usize = q.get("limit").and_then(|l| l.parse().ok()).unwrap_or(25);
            let limit = m.child_cap.map_or(limit, |c| limit.min(c));
            let start: usize = q.get("start").and_then(|s| s.parse().ok()).unwrap_or(0);
            let results: Vec<Value> = ids
                .iter()
                .skip(start)
                .take(limit)
                .map(|k| {
                    let v = m.v1(k, false);
                    if m.bare_search {
                        Mock::bare(v)
                    } else {
                        v
                    }
                })
                .collect();
            let mut links = json!({"self": path});
            if start + limit < ids.len() {
                links["next"] = json!(format!(
                    "/rest/api/content/{id}/child/page?limit={limit}&start={}",
                    start + limit
                ));
            }
            (
                200,
                json!({"results": results, "start": start, "limit": limit, "size": results.len(), "_links": links}),
            )
        }
        (Dep::Cloud, "GET", ["wiki", "rest", "api", "content", "search"])
        | (Dep::DataCenter, "GET", ["rest", "api", "content", "search"]) => {
            // paged as each deployment pages: Data Center by `start`, Cloud by its `cursor`
            m.cqls.push(q["cql"].clone());
            let all = m.search(&q["cql"]);
            let limit: usize = q.get("limit").and_then(|l| l.parse().ok()).unwrap_or(25);
            let from = match dep {
                Dep::DataCenter => q.get("start"),
                Dep::Cloud => q.get("cursor"),
            };
            // a Cloud cursor: long, and carrying the next result's title (#679); its offset first
            let start: usize = from
                .map(|s| {
                    s.chars()
                        .take_while(char::is_ascii_digit)
                        .collect::<String>()
                })
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let results: Vec<Value> = all.iter().skip(start).take(limit).cloned().collect();
            let mut links = json!({"base": format!("https://{HOST}"), "self": path});
            if start + limit < all.len() {
                let at = start + limit;
                let title = all[at]["title"].as_str().unwrap_or_default().to_string();
                links["next"] = json!(match dep {
                    Dep::DataCenter => format!(
                        "/rest/api/content/search?next=true&cursor=_sa_WyJ4Il0%3D&limit={limit}&start={at}&cql=x"
                    ),
                    Dep::Cloud => format!(
                        "/rest/api/content/search?next=true&cursor={}&limit={limit}&cql=x",
                        url::form_urlencoded::byte_serialize(
                            format!("{at}|{title}|{}", "p".repeat(600)).as_bytes()
                        )
                        .collect::<String>()
                    ),
                });
            }
            (
                200,
                json!({"results": results, "start": start, "limit": limit, "size": results.len(), "_links": links}),
            )
        }
        // #670: the space's top-level pages: Cloud's v2, paged by a cursor, no expansions
        (Dep::Cloud, "GET", ["wiki", "api", "v2", "spaces", sid, "pages"]) => {
            assert_eq!(q.get("depth").map(String::as_str), Some("root"));
            let key = if *sid == "100" { "HB" } else { "XX" };
            let all: Vec<Value> = m
                .pages
                .iter()
                .filter(|(_, p)| p.space == key && p.parent.is_none())
                .map(|(id, p)| {
                    json!({"id": id, "status": p.status, "title": p.title,
                           "spaceId": sid, "parentId": null, "parentType": null})
                })
                .collect();
            let start: usize = q.get("cursor").and_then(|s| s.parse().ok()).unwrap_or(0);
            let results: Vec<Value> = all.iter().skip(start).take(1).cloned().collect();
            let mut links = json!({});
            if start + 1 < all.len() {
                links["next"] = json!(format!(
                    "/wiki/api/v2/spaces/{sid}/pages?depth=root&cursor={}",
                    start + 1
                ));
            }
            (200, json!({"results": results, "_links": links}))
        }
        // #670: Data Center's, paged by `start`
        (Dep::DataCenter, "GET", ["rest", "api", "space", key, "content", "page"]) => {
            assert_eq!(q.get("depth").map(String::as_str), Some("root"));
            let all: Vec<Value> = m
                .pages
                .iter()
                .filter(|(_, p)| p.space == *key && p.parent.is_none())
                .map(|(id, _)| {
                    let v = m.v1(id, false);
                    if m.bare_search {
                        Mock::bare(v)
                    } else {
                        v
                    }
                })
                .collect();
            let limit: usize = q.get("limit").and_then(|l| l.parse().ok()).unwrap_or(25);
            let start: usize = q.get("start").and_then(|s| s.parse().ok()).unwrap_or(0);
            let results: Vec<Value> = all.iter().skip(start).take(limit).cloned().collect();
            let mut links = json!({});
            if start + limit < all.len() {
                links["next"] = json!(format!(
                    "/rest/api/space/{key}/content/page?depth=root&limit={limit}&start={}",
                    start + limit
                ));
            }
            (
                200,
                json!({"results": results, "start": start, "limit": limit, "size": results.len(), "_links": links}),
            )
        }
        (Dep::Cloud, "GET", ["wiki", "rest", "api", "user", "current"]) => (
            200,
            json!({"type": "known", "accountId": "agent", "displayName": "AI agent"}),
        ),
        (Dep::DataCenter, "GET", ["rest", "api", "user", "current"]) => (
            200,
            json!({"type": "known", "userKey": "agent", "username": "ai", "displayName": "AI agent"}),
        ),
        (Dep::DataCenter, "GET", ["rest", "api", "content", id]) => match page_of(m, id) {
            Some(p) if p.status == "current" => {
                let expand = q.get("expand").cloned().unwrap_or_default();
                let v = m.v1(id, expand.contains("body.storage"));
                (200, if m.bare_by_id { Mock::bare(v) } else { v })
            }
            _ => (404, json!({"statusCode": 404})),
        },
        (Dep::Cloud, "POST", ["wiki", "api", "v2", "footer-comments"]) => {
            let page = body["pageId"].as_str().unwrap_or_default().to_string();
            let text = body["body"]["value"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            m.comments.push((page, text));
            (200, json!({"id": "9001"}))
        }
        (Dep::DataCenter, "POST", ["rest", "api", "content"]) if body["type"] == "comment" => {
            let page = body["container"]["id"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let text = body["body"]["storage"]["value"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            m.comments.push((page, text));
            (200, json!({"id": "9002", "type": "comment"}))
        }
        (Dep::Cloud, "GET", ["wiki", "api", "v2", "spaces"]) => {
            let key = q.get("keys").cloned().unwrap_or_default();
            (
                200,
                json!({"results": [{"id": space_id(&key), "key": key}]}),
            )
        }
        (Dep::Cloud, "GET", ["wiki", "api", "v2", "pages"])
        | (Dep::DataCenter, "GET", ["rest", "api", "content"]) => {
            let space = match dep {
                Dep::Cloud => {
                    if q["space-id"] == "100" {
                        "HB"
                    } else {
                        "XX"
                    }
                }
                Dep::DataCenter => {
                    if q["spaceKey"] == "HB" {
                        "HB"
                    } else {
                        "XX"
                    }
                }
            };
            let found: Vec<Value> = m
                .pages
                .iter()
                // #717: matched without regard to case, as a service may: the sidecar reads back
                .filter(|(_, p)| {
                    p.space == space
                        && p.title.to_lowercase() == q["title"].to_lowercase()
                        && p.status == "current"
                })
                .map(|(id, _)| json!({"id": id}))
                .collect();
            // #827: paged as each deployment pages, `limit` at a time (25 when not asked)
            let limit: usize = q.get("limit").and_then(|l| l.parse().ok()).unwrap_or(25);
            let key = if dep == Dep::Cloud { "cursor" } else { "start" };
            let start: usize = q.get(key).and_then(|c| c.parse().ok()).unwrap_or(0);
            let results: Vec<Value> = found.iter().skip(start).take(limit).cloned().collect();
            let mut links = json!({});
            if start + limit < found.len() {
                let rest: Vec<&str> = query
                    .split('&')
                    .filter(|kv| !kv.starts_with(&format!("{key}=")))
                    .collect();
                links["next"] = json!(format!("{path}?{}&{key}={}", rest.join("&"), start + limit));
            }
            (
                200,
                json!({"results": results, "start": start, "limit": limit, "size": results.len(), "_links": links}),
            )
        }
        (Dep::Cloud, "POST", ["wiki", "api", "v2", "pages"])
        | (Dep::DataCenter, "POST", ["rest", "api", "content"]) => {
            m.sent.push((method.into(), path.into(), body.clone()));
            let id = (1000 + m.sent.len()).to_string();
            let (title, parent, value) = match dep {
                Dep::Cloud => (
                    &body["title"],
                    body["parentId"].as_str().map(String::from),
                    &body["body"]["value"],
                ),
                Dep::DataCenter => (
                    &body["title"],
                    body["ancestors"][0]["id"].as_str().map(String::from),
                    &body["body"]["storage"]["value"],
                ),
            };
            if m.no_id {
                return (200, json!({"title": title}));
            }
            let mut p = page("HB", None, title.as_str().unwrap_or_default(), &[]);
            // #679: Cloud may put a page without a parent under the space's home page
            p.parent = parent.or_else(|| m.home.clone().filter(|_| dep == Dep::Cloud));
            p.body = value.as_str().unwrap_or_default().to_string();
            p.author = "agent";
            m.pages.insert(id.clone(), p);
            (200, json!({"id": id}))
        }
        (Dep::Cloud, "PUT", ["wiki", "api", "v2", "pages", id])
        | (Dep::DataCenter, "PUT", ["rest", "api", "content", id]) => {
            m.sent.push((method.into(), path.into(), body.clone()));
            let value = match dep {
                Dep::Cloud => &body["body"]["value"],
                Dep::DataCenter => &body["body"]["storage"]["value"],
            };
            let want = m.pages[*id].version + 1;
            if body["version"]["number"].as_u64() != Some(want) {
                return (409, json!({"message": "version"}));
            }
            let p = m.pages.get_mut(*id).unwrap();
            p.version = want;
            p.body = value.as_str().unwrap_or_default().to_string();
            (200, json!({"id": id}))
        }
        _ => (404, json!({"message": format!("mock: no {method} {path}")})),
    }
}

/// The mock Confluence on a local port.
async fn mock_confluence(dep: Dep, state: Arc<Mutex<Mock>>) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let state = state.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    let state = state.clone();
                    async move {
                        let method = req.method().to_string();
                        let path = req.uri().path().to_string();
                        let query = req.uri().query().unwrap_or_default().to_string();
                        let auth = req
                            .headers()
                            .get("authorization")
                            .and_then(|h| h.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        let bytes = req.into_body().collect().await.unwrap().to_bytes();
                        let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                        let want = match dep {
                            Dep::Cloud => {
                                use base64::Engine;
                                format!(
                                    "Basic {}",
                                    base64::engine::general_purpose::STANDARD
                                        .encode("me@example.com:cloud-token")
                                )
                            }
                            Dep::DataCenter => "Bearer dc-pat".to_string(),
                        };
                        let mut m = state.lock().unwrap();
                        m.log.push(format!("{method} {path}"));
                        m.full.push(format!("{method} {path}?{query}"));
                        let under = path
                            .strip_prefix(m.prefix.as_str())
                            .filter(|p| p.starts_with('/'))
                            .map(String::from);
                        let once = m.limited_on.as_deref().is_some_and(|q| query.contains(q));
                        if once {
                            m.limited_on = None;
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(429)
                                    .header("retry-after", "1")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            );
                        }
                        if let Some(at) = m.limited.clone() {
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(429)
                                    .header("retry-after", at)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            );
                        }
                        // #685: a download is bytes, not JSON
                        if auth == want {
                            if let Some(r) = under.as_deref().and_then(|p| m.download(dep, p)) {
                                return Ok::<_, std::convert::Infallible>(r);
                            }
                        }
                        let (status, v) = match under {
                            None => (404, json!({"message": "not under the context path"})),
                            Some(_) if auth != want => (401, json!({"message": "unauthorized"})),
                            Some(p) => answer(&mut m, dep, &method, &p, &query, body),
                        };
                        if let Some((at, n, id, parent)) = m.move_after.clone() {
                            let seen = m.log.iter().filter(|l| l.ends_with(&at)).count();
                            if seen >= n {
                                m.pages.get_mut(&id).unwrap().parent = Some(parent);
                                m.move_after = None;
                            }
                        }
                        Ok::<_, std::convert::Infallible>(reply(status, v))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

const TARGETS: &str = r#"
      confluence:
        hb:
          space: HB
          read:
            exclude: { trees: [20], labels: [secret] }
          write:
            trees: [40]
          body:
            allow: [info, include, mermaid]
            mermaid: { macro: mermaid-cloud }
          allow: [read, comment, create, update]
        mine:
          space: HB
          write: { trees: [40], own_pages_only: true }
          allow: [update]
        creator:
          space: HB
          write: { trees: [40] }
          allow: [create]
        guide:
          space: HB
          read: { trees: [10] }
          allow: [read]
        public:
          space: HB
          read: { labels: [public] }
          allow: [read]
        commentonly:
          space: HB
          allow: [comment]
        plain:
          space: HB
          allow: [read]
"#;

fn config(sock: &Path, dep: Dep, targets: &str) -> String {
    config_at(sock, dep, targets, None, None, None)
}

/// `path` and #698 `timezone` of the sidecar, where given
fn config_at(
    sock: &Path,
    dep: Dep,
    targets: &str,
    path: Option<&str>,
    tz: Option<&str>,
    att_max: Option<u64>,
) -> String {
    let mut path = path.map(|p| format!("path: {p}")).unwrap_or_default();
    if let Some(z) = tz {
        path.push_str(&format!("\n      timezone: {z}"));
    }
    // #685
    if let Some(n) = att_max {
        path.push_str(&format!("\n      attachment_max: {n}"));
    }
    let credentials = match dep {
        Dep::Cloud => r#"{ email: "{confluence/email}", api_token: "{confluence/api_token}" }"#,
        Dep::DataCenter => r#"{ token: "{confluence/token}" }"#,
    };
    format!(
        r#"
allow_domains: [{HOST}]
domain_handlers:
  github.com: {{ handler: github }}
  {HOST}: {{ handler: https-relay }}
relay:
  plugin_socket_root: {root}
  sidecars:
    confluence:
      plugin: confluence
      socket: {}
      resources: [confluence]
      host: {HOST}
      {path}
      deployment: {}
      # #718: the mock answers as fast as it is asked; a tree of pages is many calls
      rate: {{ per_second: 1000, burst: 1000 }}
      credentials: {credentials}
  project:
    name: case-confluence
    repos:
      - {{ name: LibOrg/awesome-lib, mode: read-write }}
    permissions:
      allow: [pr:create]
{targets}"#,
        sock.display(),
        dep.word(),
        root = sock
            .parent()
            .and_then(Path::parent)
            .unwrap_or(sock)
            .display(),
    )
}

struct Run {
    f: ApiFixture,
    sidecar: Arc<CommandSidecar>,
    mock: Arc<Mutex<Mock>>,
}

fn vars(dep: Dep, good: bool) -> Vars {
    let v = Vars::new();
    let set = |s: &str| State::Set(s.to_string());
    let mut m = HashMap::new();
    match dep {
        Dep::Cloud => {
            m.insert("confluence/email".to_string(), set("me@example.com"));
            m.insert(
                "confluence/api_token".to_string(),
                set(if good { "cloud-token" } else { "wrong" }),
            );
        }
        Dep::DataCenter => {
            m.insert(
                "confluence/token".to_string(),
                set(if good { "dc-pat" } else { "wrong" }),
            );
        }
    }
    v.replace_all(m);
    v
}

async fn start(dep: Dep) -> Run {
    start_with(dep, TARGETS, true).await
}

async fn start_with(dep: Dep, targets: &str, good: bool) -> Run {
    start_at(dep, targets, good, None).await
}

/// #666: `path` set, the mock served under `prefix`
async fn start_at(dep: Dep, targets: &str, good: bool, under: Option<(&str, &str)>) -> Run {
    start_full(dep, targets, good, under, None, None).await
}

/// #698: the sidecar's `timezone` set too
async fn start_full(
    dep: Dep,
    targets: &str,
    good: bool,
    under: Option<(&str, &str)>,
    tz: Option<&str>,
    att_max: Option<u64>,
) -> Run {
    start_any(dep, targets, good, under, tz, att_max, None).await
}

/// #717: the gateway keeps what names resolved to under `state`, and asks again after `ttl`
async fn start_kept(dep: Dep, targets: &str, state: &Path, ttl: Option<Duration>) -> Run {
    start_any(
        dep,
        targets,
        true,
        None,
        None,
        None,
        Some((state, ttl, true)),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn start_any(
    dep: Dep,
    targets: &str,
    good: bool,
    under: Option<(&str, &str)>,
    tz: Option<&str>,
    att_max: Option<u64>,
    kept: Option<(&Path, Option<Duration>, bool)>,
) -> Run {
    let kept = kept.map(|(p, t, at_start)| (p.to_path_buf(), t, at_start));
    let at_start = kept.as_ref().is_some_and(|k| k.2);
    let tmp = tempfile::tempdir().unwrap();
    let sock: PathBuf = tmp.path().join("confluence/plugin.sock");
    std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
    let mut site = site();
    site.prefix = under.map(|(_, p)| p.to_string()).unwrap_or_default();
    site.dc = dep == Dep::DataCenter;
    let mock = Arc::new(Mutex::new(site));
    let addr = mock_confluence(dep, mock.clone()).await;
    let listener = sekimore_relay::forge::sidecar::bind(&sock).unwrap();
    let server = Arc::new(
        Server::new(
            "confluence",
            builtin::kind("confluence").unwrap(),
            Some(addr.to_string()),
        )
        .plain_http(),
    );
    tokio::spawn(builtin::run(listener, server));
    let r = sekimore_relay::config::parse(
        Path::new("t.yml"),
        &config_at(&sock, dep, targets, under.map(|(c, _)| c), tz, att_max),
    )
    .unwrap()
    .resolve()
    .unwrap();
    let project = r.project.clone();
    let s = r.relay.sidecars["confluence"].clone();
    let for_sidecar = project.clone();
    let held: Arc<Mutex<Option<Arc<CommandSidecar>>>> = Arc::default();
    let keep = held.clone();
    let v = vars(dep, good);
    let f = start_api_with_commands(
        project,
        BootstrapMode::Auto,
        true,
        vec![],
        None,
        Forge::BuiltIn,
        move |audit| {
            let mut c = CommandSidecar::configured("confluence", &s, &for_sidecar, v, audit);
            if let Some((state, ttl, _)) = &kept {
                c = c.remember_at(state);
                if let Some(t) = ttl {
                    c = c.resolve_every(*t);
                }
            }
            let c = Arc::new(c);
            *keep.lock().unwrap() = Some(c.clone());
            BTreeMap::from([("confluence".to_string(), c)])
        },
    )
    .await;
    std::mem::forget(tmp);
    let sidecar = held.lock().unwrap().take().unwrap();
    // #717: as the gateway starts: every target resolved before the first call
    if at_start {
        sidecar.gate();
        sidecar.resolve_all("case-confluence").await;
    }
    Run { f, sidecar, mock }
}

async fn call(r: &Run, path: &str, args: Value, target: &str) -> (u16, ApiResponse) {
    let req = ApiRequest {
        args: args.as_object().unwrap().clone(),
        target: target.into(),
        ..ApiRequest::default()
    };
    post(r.f.addr, path, Some(&r.f.token), &req).await
}

fn ids(resp: &ApiResponse) -> Vec<String> {
    let mut out: Vec<String> = resp.raw.as_ref().unwrap()["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap().to_string())
        .collect();
    out.sort();
    out
}

fn writes(r: &Run) -> Vec<String> {
    r.mock
        .lock()
        .unwrap()
        .log
        .iter()
        .filter(|l| !l.starts_with("GET "))
        .cloned()
        .collect()
}

fn audit(r: &Run) -> String {
    std::fs::read_to_string(&r.f.audit_path).unwrap()
}

const BOTH: [Dep; 2] = [Dep::Cloud, Dep::DataCenter];

/// #718: Confluence's 429 with Retry-After as an HTTP date is the agent's error with the wait.
#[tokio::test]
async fn a_429_says_confluence_s_wait() {
    for dep in BOTH {
        let r = start(dep).await;
        let at = jiff::Timestamp::now() + jiff::SignedDuration::from_secs(90);
        r.mock.lock().unwrap().limited = Some(
            jiff::fmt::rfc2822::DateTimePrinter::new()
                .timestamp_to_rfc9110_string(&at)
                .unwrap(),
        );
        let cli = agent_cli(&r.f).await;
        let (code, out, err) = sgw_agent(
            &cli,
            &[
                "confluence",
                "page",
                "show",
                "--target",
                "hb",
                "--page",
                "10",
            ],
        )
        .await;
        assert_ne!(code, 0, "{dep:?} {out}");
        assert!(out.is_empty(), "{out}");
        // the date is to the second, and some of it has passed
        let n: u64 = err
            .strip_prefix("sgw-agent: rate limited by Confluence; retry after ")
            .and_then(|e| e.strip_suffix(" s\n"))
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("{dep:?} {err}"));
        assert!((80..=90).contains(&n), "{dep:?} {err}");
    }
}

#[tokio::test]
async fn a_page_in_the_space_reads_as_text_and_an_include_brings_nothing_in() {
    for dep in BOTH {
        let r = start(dep).await;
        let (code, resp) = call(&r, "/x/confluence/page/show", json!({"page": "10"}), "hb").await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        let raw = resp.raw.unwrap();
        let p = &raw["items"][0];
        assert_eq!(p["id"], "10");
        assert_eq!(p["space"], "HB");
        assert_eq!(p["parent"], "1");
        assert_eq!(p["labels"], json!(["public"]));
        // #714: Markdown by default
        assert_eq!(p["format"], "markdown");
        let text = p["text"].as_str().unwrap();
        assert!(text.starts_with("# Guide\n\nRead this."), "{dep:?} {text}");
        // the include names the excluded page; its text stays out
        // #714: the included page is excluded: neither its text nor its title
        assert!(
            text.contains("[include: page outside the target]"),
            "{text}"
        );
        assert!(!text.contains("Secret child"), "{text}");
        assert!(!raw.to_string().contains(SECRET), "{dep:?} {raw}");
    }
}

/// #714: each format at the agent's output: Markdown (the default), plain text, raw storage
/// (`--storage` the same); none brings an included excluded page's text in.
#[tokio::test]
async fn a_page_shows_in_each_format_and_an_include_stays_a_title() {
    for dep in BOTH {
        let r = start(dep).await;
        r.mock.lock().unwrap().pages.get_mut("11").unwrap().body = concat!(
            "<h1>Intro</h1><p>Some <strong>bold</strong> and <a href=\"https://x.example/\">a link</a>.</p>",
            "<ol><li>one</li><li>two</li></ol>",
            "<table><tbody><tr><th>k</th><th>v</th></tr><tr><td>a</td><td>1</td></tr></tbody></table>",
            "<ac:structured-macro ac:name=\"code\"><ac:parameter ac:name=\"language\">sh</ac:parameter><ac:plain-text-body><![CDATA[echo hi]]></ac:plain-text-body></ac:structured-macro>",
            "<ac:structured-macro ac:name=\"include\"><ac:parameter ac:name=\"\"><ac:link><ri:page ri:content-title=\"Secret child\"/></ac:link></ac:parameter></ac:structured-macro>",
            "<h2>End</h2>"
        )
        .into();
        let printed = |args: Value| {
            let mut a = json!({"page": "11"});
            for (k, v) in args.as_object().unwrap() {
                a[k] = v.clone();
            }
            call(&r, "/x/confluence/page/show", a, "hb")
        };
        let (code, resp) = printed(json!({})).await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        let md = printed_text(&resp);
        assert_eq!(
            md,
            "# Intro\n\nSome **bold** and [a link](https://x.example/).\n\n1. one\n2. two\n\n| k | v |\n| --- | --- |\n| a | 1 |\n\n```sh\necho hi\n```\n\n[include: page outside the target]\n\n## End\n\nAttachments: 0",
            "{dep:?}"
        );
        let (_, resp) = printed(json!({"format": "markdown"})).await;
        assert_eq!(printed_text(&resp), md);
        let (_, resp) = printed(json!({"format": "text"})).await;
        let text = printed_text(&resp);
        assert!(
            text.starts_with("# Intro\nSome bold and a link.\n- one\n- two")
                && text.contains("[include: page outside the target]")
                && !text.contains("Secret child"),
            "{dep:?} {text}"
        );
        assert_eq!(resp.raw.as_ref().unwrap()["items"][0]["format"], "text");
        for args in [json!({"format": "raw"}), json!({"storage": true})] {
            let (code, resp) = printed(args).await;
            assert_eq!(code, 200, "{dep:?}");
            let it = &resp.raw.as_ref().unwrap()["items"][0];
            assert_eq!(it["format"], "raw");
            assert!(it["storage"]
                .as_str()
                .unwrap()
                .starts_with("<h1>Intro</h1>"));
            assert!(it.get("text").is_none() && it.get("attachments").is_none());
        }
        for resp in [
            printed(json!({})).await.1,
            printed(json!({"format": "text"})).await.1,
            printed(json!({"format": "raw"})).await.1,
        ] {
            assert!(!render_target_reply(&resp, false).unwrap().contains(SECRET));
            assert!(!render_target_reply(&resp, true).unwrap().contains(SECRET));
        }
        // the outline of each, in its own offsets
        for (format, key, want) in [
            ("markdown", "text", ["# Intro", "## End"]),
            ("text", "text", ["# Intro", "## End"]),
            ("raw", "storage", ["# Intro", "## End"]),
        ] {
            let (code, resp) = printed(json!({"format": format, "outline": true})).await;
            assert_eq!(code, 200, "{dep:?} {format} {:?}", resp.error);
            let heads = resp.raw.as_ref().unwrap()["items"][0]["outline"].clone();
            let names: Vec<&str> = heads
                .as_array()
                .unwrap()
                .iter()
                .map(|h| h["heading"].as_str().unwrap())
                .collect();
            assert_eq!(names, want, "{dep:?} {format}");
            // the message says how to show a part in the format its offsets are of
            let m = resp.message.clone().unwrap();
            let again = if format == "markdown" {
                "--offset <offset>".to_string()
            } else {
                format!("--offset <offset> --format {format}")
            };
            assert!(m.ends_with(&again), "{dep:?} {format}: {m}");
            // a part from an offset starts at the heading, in that format
            let end = heads[1]["offset"].as_u64().unwrap();
            let (_, resp) = printed(json!({"format": format, "offset": end, "max": 6})).await;
            let part = resp.raw.as_ref().unwrap()["items"][0][key]
                .as_str()
                .unwrap()
                .to_string();
            let starts = if format == "raw" { "<h2>En" } else { "## End" };
            assert_eq!(part, starts, "{dep:?} {format}");
        }
        for (args, says) in [
            (json!({"format": "html"}), "--format"),
            (
                json!({"format": "text", "storage": true}),
                "--storage is --format raw",
            ),
            (
                json!({"format": "raw", "outline": true, "max": 3}),
                "--outline",
            ),
        ] {
            let (code, resp) = printed(args.clone()).await;
            assert_eq!(code, 400, "{dep:?} {args}");
            assert!(resp.error.unwrap().contains(says), "{args}");
        }
    }
}

/// #714: parts in each format join up, as printed, to the whole of that format.
#[tokio::test]
async fn parts_join_up_in_each_format() {
    for dep in BOTH {
        let r = start(dep).await;
        r.mock.lock().unwrap().pages.get_mut("11").unwrap().body = format!(
            "<h1>A</h1><p><strong>{}</strong></p><ul><li>あ😀 {}</li></ul><table><tbody><tr><td>{}</td></tr></tbody></table>",
            "a".repeat(5_000),
            "b".repeat(3_000),
            "c".repeat(2_000)
        );
        for format in ["markdown", "text", "raw"] {
            let key = if format == "raw" { "storage" } else { "text" };
            let show = |args: Value| {
                let mut a = json!({"page": "11", "format": format});
                for (k, v) in args.as_object().unwrap() {
                    a[k] = v.clone();
                }
                call(&r, "/x/confluence/page/show", a, "hb")
            };
            let (_, resp) = show(json!({"max": 200_000})).await;
            let it = resp.raw.as_ref().unwrap()["items"][0].clone();
            let whole = it[key].as_str().unwrap().to_string();
            assert_eq!(it["complete"], true);
            assert_eq!(it["size"].as_u64().unwrap() as usize, whole.chars().count());
            let mut joined = String::new();
            let mut at = 0usize;
            loop {
                let (code, resp) = show(json!({"offset": at, "max": 3_001})).await;
                assert_eq!(code, 200, "{dep:?} {format}");
                let it = &resp.raw.as_ref().unwrap()["items"][0];
                let part = it[key].as_str().unwrap();
                joined.push_str(part);
                at += part.chars().count();
                if it["complete"] == true {
                    break;
                }
                let m = resp.message.unwrap();
                let hint = match format {
                    "raw" => format!("--offset {at} --format raw"),
                    "text" => format!("--offset {at} --format text"),
                    _ => format!("--offset {at} (--outline"),
                };
                assert!(m.contains(&hint), "{dep:?} {format}: {m}");
            }
            assert_eq!(joined, whole, "{dep:?} {format}");
        }
    }
}

#[tokio::test]
async fn an_excluded_or_outside_page_is_refused_by_id_the_same_as_a_missing_one() {
    for dep in BOTH {
        let r = start(dep).await;
        // the excluded tree and what is under it, the excluded label, another space, a draft,
        // and a page that does not exist: one refusal for all
        for id in ["20", "21", "30", "50", "60", "999"] {
            let (code, resp) = call(&r, "/x/confluence/page/show", json!({"page": id}), "hb").await;
            assert_eq!(code, 403, "{dep:?} {id}: {:?}", resp.raw);
            let e = resp.error.unwrap();
            assert!(e.contains("not in the target hb"), "{e}");
            assert!(!e.contains(SECRET) && !e.contains("Secret"), "{e}");
        }
        // the body was never asked for
        let full = r.mock.lock().unwrap().full.join("\n");
        assert!(
            full.contains("GET /wiki/api/v2/pages/21?")
                || full.contains("GET /rest/api/content/21?"),
            "{full}"
        );
        assert!(
            !full.contains("body-format=storage") && !full.contains("body.storage"),
            "{full}"
        );
        let (code, resp) = call(&r, "/x/confluence/page/show", json!({"page": "../1"}), "hb").await;
        assert_eq!(code, 400, "{:?}", resp.error);
    }
}

#[tokio::test]
async fn a_listing_and_a_search_leave_out_what_the_target_excludes() {
    for dep in BOTH {
        let r = start(dep).await;
        let (code, resp) = call(&r, "/x/confluence/page/list", json!({}), "hb").await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        // the mock answers with the whole space, 20/21 (tree), 30 (label) and the draft among it
        assert_eq!(
            ids(&resp),
            ["1", "10", "11", "40", "41", "42", "70"],
            "{dep:?}"
        );
        let a = audit(&r);
        assert!(a.contains("item_left_out"), "{a}");
        // the agent's --under narrows further
        let (_, resp) = call(&r, "/x/confluence/page/list", json!({"under": "40"}), "hb").await;
        assert_eq!(ids(&resp), ["40", "41", "42"]);
        // a search that matches only excluded pages, and another space's, returns nothing
        let (code, resp) = call(
            &r,
            "/x/confluence/page/search",
            json!({"text": SECRET}),
            "hb",
        )
        .await;
        assert_eq!(code, 200, "{:?}", resp.error);
        assert!(ids(&resp).is_empty(), "{dep:?} {:?}", resp.raw);
        assert!(!resp.raw.unwrap().to_string().contains(SECRET));
        // the CQL asked within the target, the agent's text quoted
        let (_, resp) = call(
            &r,
            "/x/confluence/page/search",
            json!({"text": "Guide\" or space = \"XX"}),
            "hb",
        )
        .await;
        assert!(ids(&resp).is_empty(), "{:?}", resp.raw);
    }
}

#[tokio::test]
async fn a_target_narrowed_by_tree_or_label_holds_to_it() {
    for dep in BOTH {
        let r = start(dep).await;
        let (_, resp) = call(&r, "/x/confluence/page/list", json!({}), "guide").await;
        assert_eq!(
            ids(&resp),
            ["10", "11", "30", "40", "41", "42", "70"],
            "{dep:?}"
        );
        let (code, _) = call(&r, "/x/confluence/page/show", json!({"page": "1"}), "guide").await;
        assert_eq!(code, 403, "{dep:?}: above the tree");
        let (code, _) = call(
            &r,
            "/x/confluence/page/show",
            json!({"page": "1"}),
            "public",
        )
        .await;
        assert_eq!(code, 403, "{dep:?}: without the label");
        let (code, _) = call(
            &r,
            "/x/confluence/page/show",
            json!({"page": "11"}),
            "public",
        )
        .await;
        assert_eq!(code, 200, "{dep:?}");
    }
}

/// The requests that read one page by id, not the search
fn by_id(r: &Run) -> Vec<String> {
    r.mock
        .lock()
        .unwrap()
        .log
        .iter()
        .filter(|l| {
            l.starts_with("GET /wiki/api/v2/pages/")
                || (l.starts_with("GET /rest/api/content/") && !l.ends_with("/search"))
        })
        .cloned()
        .collect()
}

/// #669: a search whose results come without the pages above them and their labels.
#[tokio::test]
async fn a_target_without_trees_or_labels_lists_what_a_bare_search_returns() {
    for dep in BOTH {
        let r = start(dep).await;
        r.mock.lock().unwrap().bare_search = true;
        let (code, resp) = call(&r, "/x/confluence/page/list", json!({}), "plain").await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        // the whole space, the draft and the other space's page still out
        assert_eq!(
            ids(&resp),
            ["1", "10", "11", "20", "21", "30", "40", "41", "42", "70"],
            "{dep:?}"
        );
        assert_eq!(resp.message, None);
        // what was not read is not shown as none
        let first = &resp.raw.as_ref().unwrap()["items"][0];
        assert!(
            first.get("parent").is_none() && first.get("labels").is_none(),
            "{first}"
        );
        // nothing the rule does not need was read page by page
        assert!(by_id(&r).is_empty(), "{dep:?} {:?}", by_id(&r));
        let (_, resp) = call(
            &r,
            "/x/confluence/page/search",
            json!({"text": "Guide"}),
            "plain",
        )
        .await;
        assert_eq!(ids(&resp), ["10", "11"], "{dep:?}");
        // the agent's --under, below a page with children
        let (_, resp) = call(
            &r,
            "/x/confluence/page/list",
            json!({"under": "40"}),
            "plain",
        )
        .await;
        assert_eq!(ids(&resp), ["40", "41", "42"], "{dep:?}");
        // nothing found: no message
        let (code, resp) = call(
            &r,
            "/x/confluence/page/search",
            json!({"text": "no-such-words"}),
            "plain",
        )
        .await;
        assert_eq!(code, 200, "{:?}", resp.error);
        assert!(ids(&resp).is_empty() && resp.message.is_none(), "{dep:?}");
    }
}

/// #669: where the target's rule needs them, a result without them is read by id.
#[tokio::test]
async fn a_bare_result_is_read_by_id_where_the_target_needs_its_place() {
    for dep in BOTH {
        let r = start(dep).await;
        r.mock.lock().unwrap().bare_search = true;
        let (code, resp) = call(&r, "/x/confluence/page/list", json!({}), "hb").await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        assert_eq!(
            ids(&resp),
            ["1", "10", "11", "40", "41", "42", "70"],
            "{dep:?}"
        );
        assert!(!by_id(&r).is_empty(), "{dep:?}");
        let raw = resp.raw.unwrap();
        assert!(!raw.to_string().contains("Secret"), "{raw}");
        // read by id, its place is shown
        let guide = raw["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["id"] == "11")
            .unwrap();
        assert_eq!(guide["parent"], "10");
        for (target, want) in [
            ("guide", vec!["10", "11", "30", "40", "41", "42", "70"]),
            (
                "public",
                vec!["10", "11", "20", "21", "30", "40", "41", "42", "70"],
            ),
        ] {
            let (_, resp) = call(&r, "/x/confluence/page/list", json!({}), target).await;
            assert_eq!(ids(&resp), want, "{dep:?} {target}");
        }
    }
}

/// #669: what cannot be read whole by id either is left out where the rule needs it, and a page
/// of results all left out says so, with no title.
#[tokio::test]
async fn a_page_that_cannot_be_placed_is_left_out_and_the_agent_is_told() {
    for dep in BOTH {
        let r = start(dep).await;
        {
            let mut m = r.mock.lock().unwrap();
            m.bare_search = true;
            m.bare_by_id = true;
        }
        for target in ["hb", "guide", "public"] {
            let (code, resp) = call(&r, "/x/confluence/page/list", json!({}), target).await;
            assert_eq!(code, 200, "{dep:?} {target} {:?}", resp.error);
            assert!(ids(&resp).is_empty(), "{dep:?} {target} {:?}", resp.raw);
            let m = resp.message.unwrap();
            assert_eq!(
                m,
                "11 results on this page were outside the target or could not be placed, and there are no more",
                "{dep:?} {target}"
            );
        }
        let a = audit(&r);
        assert!(
            a.contains("item_left_out") && a.contains("was not read"),
            "{a}"
        );
        // reading by id with the same holes: refused where the rule needs what is missing
        let (code, _) = call(&r, "/x/confluence/page/show", json!({"page": "11"}), "hb").await;
        assert_eq!(code, 403, "{dep:?}");
        // and not where it does not
        let (_, resp) = call(&r, "/x/confluence/page/list", json!({}), "plain").await;
        assert_eq!(ids(&resp).len(), 10, "{dep:?}");
        let (code, resp) = call(
            &r,
            "/x/confluence/page/show",
            json!({"page": "11"}),
            "plain",
        )
        .await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        // writing too: refused where the target has trees, nothing sent
        for (target, path, args) in [
            ("hb", "comment", json!({"page": "41", "text": "x"})),
            (
                "creator",
                "create",
                json!({"parent": "41", "title": "T", "body": "<p>b</p>"}),
            ),
            ("mine", "update", json!({"page": "42", "body": "<p>b</p>"})),
        ] {
            let (code, resp) = call(&r, &format!("/x/confluence/page/{path}"), args, target).await;
            assert_eq!(code, 403, "{dep:?} {target}: {:?}", resp.raw);
        }
        assert!(writes(&r).is_empty(), "{dep:?} {:?}", writes(&r));
        // and allowed where it has none
        let (code, resp) = call(
            &r,
            "/x/confluence/page/comment",
            json!({"page": "41", "text": "x"}),
            "commentonly",
        )
        .await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        assert_eq!(writes(&r).len(), 1, "{dep:?}");
    }
}

/// #669: paging as each deployment pages, a page of results all left out giving the cursor.
#[tokio::test]
async fn a_listing_pages_on_and_says_where_to_go_on_past_a_page_left_out() {
    for dep in BOTH {
        let r = start(dep).await;
        let mut got = Vec::new();
        let mut messages = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..10 {
            let mut args = json!({"limit": 2});
            if let Some(c) = &cursor {
                args["cursor"] = json!(c);
            }
            let (code, resp) = call(&r, "/x/confluence/page/list", args, "hb").await;
            assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
            got.extend(ids(&resp));
            let m = resp.message.clone().unwrap_or_default();
            assert!(!m.contains("Secret") && !m.contains(SECRET), "{m}");
            messages.push(m.clone());
            cursor = m.rsplit_once("--cursor ").map(|(_, c)| c.to_string());
            if cursor.is_none() {
                break;
            }
        }
        got.sort();
        assert_eq!(got, ["1", "10", "11", "40", "41", "42", "70"], "{dep:?}");
        // Data Center's start goes as it is; Cloud's cursor, long and with a title in it, stays
        // in the sidecar behind an id (#679)
        let shown: Vec<String> = messages
            .iter()
            .map(|m| match m.rsplit_once("--cursor ") {
                Some((head, c)) if dep == Dep::Cloud => {
                    assert!(c.starts_with('c') && c.len() == 25, "{c}");
                    format!("{head}--cursor N")
                }
                _ => m.clone(),
            })
            .collect();
        let n = |s: &str| {
            if dep == Dep::Cloud {
                "N".to_string()
            } else {
                s.to_string()
            }
        };
        // 1 10 | 11 20 | 21 30 | 40 41 | 42 60 | 70
        assert_eq!(
            shown,
            [
                format!("There is more: add --cursor {}", n("2")),
                format!("There is more: add --cursor {}", n("4")),
                format!("2 results on this page were outside the target or could not be placed; continue with --cursor {}", n("6")),
                format!("There is more: add --cursor {}", n("8")),
                format!("There is more: add --cursor {}", n("10")),
                String::new(),
            ],
            "{dep:?}"
        );
        let full = r.mock.lock().unwrap().full.join("\n");
        let key = if dep == Dep::DataCenter {
            "&start=6"
        } else {
            "&cursor=6%7C"
        };
        assert!(full.contains(key), "{full}");
        // a cursor is the listing's own: not another target's, another query's, or made up
        if dep == Dep::Cloud {
            let (_, resp) = call(&r, "/x/confluence/page/list", json!({"limit": 2}), "hb").await;
            let c = resp
                .message
                .unwrap()
                .rsplit_once("--cursor ")
                .unwrap()
                .1
                .to_string();
            for (args, target) in [
                (json!({"limit": 2, "cursor": c}), "guide"),
                (json!({"limit": 2, "cursor": c, "under": "10"}), "hb"),
                (json!({"cursor": "c0123456789abcdef01234567"}), "hb"),
                (json!({"cursor": "2|Guide|ppp"}), "hb"),
            ] {
                let (code, resp) = call(&r, "/x/confluence/page/list", args, target).await;
                assert_eq!(code, 400, "{target}: {:?}", resp.raw);
                assert!(resp.error.unwrap().contains("not one this list gave"));
            }
        }
    }
}

#[tokio::test]
async fn a_moved_page_is_held_to_where_it_is_now() {
    for dep in BOTH {
        let r = start(dep).await;
        let (code, _) = call(&r, "/x/confluence/page/show", json!({"page": "70"}), "hb").await;
        assert_eq!(code, 200);
        r.mock.lock().unwrap().pages.get_mut("70").unwrap().parent = Some("20".into());
        let (code, _) = call(&r, "/x/confluence/page/show", json!({"page": "70"}), "hb").await;
        assert_eq!(code, 403, "{dep:?}: moved under the excluded tree");
        let (_, resp) = call(&r, "/x/confluence/page/list", json!({}), "hb").await;
        assert!(!ids(&resp).contains(&"70".to_string()));
    }
}

#[tokio::test]
async fn a_comment_goes_where_writing_is_allowed_and_nowhere_else() {
    for dep in BOTH {
        let r = start(dep).await;
        let (code, resp) = call(
            &r,
            "/x/confluence/page/comment",
            json!({"page": "41", "text": "looks <good>\n& done"}),
            "hb",
        )
        .await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        assert_eq!(resp.message.as_deref(), Some("commented on page 41"));
        let comments = r.mock.lock().unwrap().comments.clone();
        assert_eq!(
            comments,
            [(
                "41".to_string(),
                "<p>looks &lt;good&gt;</p><p>&amp; done</p>".to_string()
            )],
            "the text goes as escaped paragraphs, no markup of the agent's"
        );
        // readable, not writable; excluded; another space: refused before any write
        for id in ["11", "10", "21", "50", "999"] {
            let (code, resp) = call(
                &r,
                "/x/confluence/page/comment",
                json!({"page": id, "text": "x"}),
                "hb",
            )
            .await;
            assert_eq!(code, 403, "{dep:?} {id}: {:?}", resp.raw);
        }
        assert_eq!(writes(&r).len(), 1, "{dep:?}: {:?}", writes(&r));
        assert!(audit(&r).contains("target_refused"));
    }
}

/// A page that moves out of where writing is allowed after `/locate` is refused by the built-in
/// itself, before the write.
#[tokio::test]
async fn a_page_moved_after_locate_is_not_written() {
    for dep in BOTH {
        let r = start(dep).await;
        // the last call locate makes for the page; the move lands right after it
        let at = match dep {
            Dep::Cloud => "/wiki/api/v2/pages/41/labels",
            Dep::DataCenter => "/rest/api/content/41",
        };
        r.mock.lock().unwrap().move_after =
            Some((at.to_string(), 1, "41".to_string(), "20".to_string()));
        let (code, resp) = call(
            &r,
            "/x/confluence/page/comment",
            json!({"page": "41", "text": "x"}),
            "hb",
        )
        .await;
        assert_eq!(code, 403, "{dep:?} {:?}", resp.raw);
        // the built-in's own refusal, not the gateway's at locate
        let e = resp.error.unwrap();
        assert!(
            e.contains("page 41 is not in the target hb; nothing was done"),
            "{e}"
        );
        assert!(writes(&r).is_empty(), "{dep:?}: {:?}", writes(&r));
    }
}

#[tokio::test]
async fn each_permission_is_granted_on_its_own() {
    for dep in BOTH {
        let r = start(dep).await;
        // guide allows read only
        let (code, resp) = call(
            &r,
            "/x/confluence/page/comment",
            json!({"page": "11", "text": "x"}),
            "guide",
        )
        .await;
        assert_eq!(code, 403);
        assert!(resp
            .error
            .unwrap()
            .contains("not allowed on the confluence target"));
        // commentonly allows comment only
        let (code, _) = call(
            &r,
            "/x/confluence/page/show",
            json!({"page": "11"}),
            "commentonly",
        )
        .await;
        assert_eq!(code, 403);
        let (code, resp) = call(
            &r,
            "/x/confluence/page/comment",
            json!({"page": "11", "text": "x"}),
            "commentonly",
        )
        .await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        assert_eq!(writes(&r).len(), 1);
    }
}

#[tokio::test]
async fn verify_signs_in_and_a_wrong_credential_says_so() {
    for dep in BOTH {
        let r = start(dep).await;
        let said = r.sidecar.verify("case-confluence").await.unwrap();
        assert!(said.contains("signed in as AI agent"), "{said}");
        assert!(said.contains(dep.word()), "{said}");
        let bad = start_with(dep, TARGETS, false).await;
        let e = bad.sidecar.verify("case-confluence").await.unwrap_err();
        assert_eq!(e.status.as_u16(), 503, "{}", e.message);
        assert!(
            e.message.contains("credential was not accepted"),
            "{}",
            e.message
        );
        // never the credential itself
        assert!(!e.message.contains("wrong"), "{}", e.message);
        let (code, resp) = call(&bad, "/x/confluence/page/show", json!({"page": "10"}), "hb").await;
        assert_eq!(code, 503, "{:?}", resp.raw);
    }
}

/// #666: Data Center under a context path: every call goes under it, `/verify` included, and the
/// target still holds.
#[tokio::test]
async fn data_center_under_a_context_path_is_called_there() {
    let r = start_at(
        Dep::DataCenter,
        TARGETS,
        true,
        Some(("/confluence/", "/confluence")),
    )
    .await;
    let said = r.sidecar.verify("case-confluence").await.unwrap();
    assert!(
        said.starts_with(&format!("{HOST}/confluence (datacenter)")),
        "{said}"
    );
    let (code, resp) = call(&r, "/x/confluence/page/show", json!({"page": "10"}), "hb").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert!(!resp.raw.unwrap().to_string().contains(SECRET));
    let (code, _) = call(&r, "/x/confluence/page/show", json!({"page": "21"}), "hb").await;
    assert_eq!(code, 403, "the target holds under a context path too");
    let (code, resp) = call(
        &r,
        "/x/confluence/page/comment",
        json!({"page": "41", "text": "ok"}),
        "hb",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let log = r.mock.lock().unwrap().log.clone();
    assert!(
        log.iter().all(|l| l
            .split(' ')
            .nth(1)
            .unwrap()
            .starts_with("/confluence/rest/api/")),
        "{log:?}"
    );
    assert!(log.contains(&"POST /confluence/rest/api/content".to_string()));
    // the audit has the path that was called
    assert!(audit(&r).contains("/confluence/rest/api/content"));

    // without `path`, the same instance is not found
    let root = start_at(Dep::DataCenter, TARGETS, true, Some(("/", "/confluence"))).await;
    assert!(root.sidecar.verify("case-confluence").await.is_err());
}

#[tokio::test]
async fn the_configuration_is_held_to_the_deployment() {
    let sock = Path::new("/run/s/confluence/plugin.sock");
    for (from, to, says) in [
        (
            "deployment: cloud",
            "deployment: server",
            "not one of cloud, datacenter",
        ),
        (
            "      deployment: cloud\n",
            "",
            "needs deployment: one of cloud, datacenter",
        ),
        (
            "deployment: cloud",
            "deployment: datacenter",
            "takes the credentials [token]",
        ),
        (
            "host: wiki.test",
            "host: other.test",
            "not an https-relay domain",
        ),
        (
            "host: wiki.test\n",
            "host: wiki.test\n      path: /wiki\n",
            "a Cloud site is served at its host's root",
        ),
        (
            "host: wiki.test\n",
            "host: wiki.test\n      path: /a/../b\n",
            "no empty, . or .. segment",
        ),
        (
            "host: wiki.test\n",
            "host: wiki.test\n      path: confluence\n",
            "has to start with /",
        ),
        (
            "host: wiki.test\n",
            "host: wiki.test\n      path: /c?x=1\n",
            "no query or fragment",
        ),
        (
            "read: { trees: [10] }",
            "read: { tree: [\"10\"] }",
            "\"tree\" is not a setting",
        ),
        (
            "allow: [comment]",
            "allow: [comment, delete]",
            "\"delete\" is not a permission of the built-in confluence",
        ),
    ] {
        let text = config(sock, Dep::Cloud, TARGETS).replace(from, to);
        let e = sekimore_relay::config::parse(Path::new("t.yml"), &text)
            .unwrap()
            .resolve()
            .unwrap_err()
            .to_string();
        assert!(e.contains(says), "{says}: {e}");
    }
}

fn sent(r: &Run) -> Vec<(String, String, Value)> {
    r.mock.lock().unwrap().sent.clone()
}

const MERMAID_SRC: &str = r#"<p>Flow</p><ac:structured-macro ac:name="mermaid"><ac:plain-text-body><![CDATA[graph TD; A-->B]]></ac:plain-text-body></ac:structured-macro>"#;

#[tokio::test]
async fn a_page_is_created_under_a_parent_writing_allows_with_the_body_checked() {
    for dep in BOTH {
        let r = start(dep).await;
        let (code, resp) = call(
            &r,
            "/x/confluence/page/create",
            json!({"title": "Notes", "parent": "40", "body": MERMAID_SRC}),
            "hb",
        )
        .await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        assert!(resp.message.unwrap().starts_with("created page 1001"));
        let s = sent(&r);
        assert_eq!(s.len(), 1);
        let b = &s[0].2;
        let (value, parent) = match dep {
            Dep::Cloud => {
                assert_eq!(b["spaceId"], "100");
                (&b["body"]["value"], &b["parentId"])
            }
            Dep::DataCenter => {
                assert_eq!(b["space"]["key"], "HB");
                (&b["body"]["storage"]["value"], &b["ancestors"][0]["id"])
            }
        };
        assert_eq!(parent, "40");
        // the agent's logical mermaid macro went out as the instance's
        assert_eq!(
            value,
            r#"<p>Flow</p><ac:structured-macro ac:name="mermaid-cloud"><ac:plain-text-body><![CDATA[graph TD; A-->B]]></ac:plain-text-body></ac:structured-macro>"#
        );
        // the created page comes back, placed under its parent
        assert_eq!(resp.raw.unwrap()["items"][0]["id"], "1001");
    }
}

#[tokio::test]
async fn a_page_is_not_created_outside_where_writing_is_allowed() {
    for dep in BOTH {
        let r = start(dep).await;
        // readable but not writable, excluded, another space, missing: refused before a write
        for parent in ["11", "10", "21", "50", "999"] {
            let (code, resp) = call(
                &r,
                "/x/confluence/page/create",
                json!({"title": "x", "parent": parent, "body": "<p>x</p>"}),
                "hb",
            )
            .await;
            assert_eq!(code, 403, "{dep:?} {parent}: {:?}", resp.raw);
        }
        // the space's top, when writing is narrowed to a tree
        let (code, resp) = call(
            &r,
            "/x/confluence/page/create",
            json!({"title": "x", "body": "<p>x</p>"}),
            "hb",
        )
        .await;
        assert_eq!(code, 403, "{:?}", resp.raw);
        assert!(writes(&r).is_empty(), "{dep:?}: {:?}", writes(&r));
    }
}

#[tokio::test]
async fn a_body_with_what_the_target_does_not_allow_is_refused_before_any_write() {
    for dep in BOTH {
        let r = start(dep).await;
        let mac = |n: &str| format!(r#"<ac:structured-macro ac:name="{n}"/>"#);
        for (body, says) in [
            (mac("html"), "macro html"),
            (mac("note"), "macro note"),
            (mac("children"), "macro children"),
            ("<script>x</script>".to_string(), "<script>"),
            ("<p onmouseover=\"x\">a</p>".to_string(), "onmouseover"),
            (
                "<p><a href=\"https://evil.example\">x</a></p>".to_string(),
                "link-out",
            ),
            ("<p>unclosed".to_string(), "not closed"),
        ] {
            for (path, args) in [
                (
                    "/x/confluence/page/create",
                    json!({"title": "x", "parent": "40", "body": body}),
                ),
                (
                    "/x/confluence/page/update",
                    json!({"page": "41", "body": body}),
                ),
            ] {
                let (code, resp) = call(&r, path, args, "hb").await;
                assert_eq!(code, 400, "{dep:?} {body}: {:?}", resp.raw);
                let e = resp.error.unwrap();
                assert!(e.contains(says) && e.contains("nothing was done"), "{e}");
            }
        }
        assert!(writes(&r).is_empty(), "{dep:?}: {:?}", writes(&r));
    }
}

#[tokio::test]
async fn an_include_goes_in_only_when_its_page_may_be_read() {
    for dep in BOTH {
        let r = start(dep).await;
        let inc = |t: &str| {
            format!(
                r#"<ac:structured-macro ac:name="include"><ac:parameter ac:name=""><ac:link><ri:page ri:content-title="{t}"/></ac:link></ac:parameter></ac:structured-macro>"#
            )
        };
        // excluded tree, excluded label, missing: one refusal, and no write
        for t in ["Secret child", "Labelled secret", "No such page"] {
            let (code, resp) = call(
                &r,
                "/x/confluence/page/update",
                json!({"page": "41", "body": inc(t)}),
                "hb",
            )
            .await;
            assert_eq!(code, 403, "{dep:?} {t}: {:?}", resp.raw);
            assert!(resp.error.unwrap().contains("not in the target"));
        }
        // an allowed page named twice in one include cannot cover a title written as text in
        // another
        let smuggle = r#"<ac:structured-macro ac:name="include"><ac:parameter ac:name=""><ac:link><ri:page ri:content-title="Guide child"/></ac:link><ac:link><ri:page ri:content-title="Guide child"/></ac:link></ac:parameter></ac:structured-macro><ac:structured-macro ac:name="include"><ac:parameter ac:name="">Secret child</ac:parameter></ac:structured-macro>"#;
        let (code, resp) = call(
            &r,
            "/x/confluence/page/update",
            json!({"page": "41", "body": smuggle}),
            "hb",
        )
        .await;
        assert_eq!(code, 400, "{dep:?} {:?}", resp.raw);
        // another space's, named by key
        let other = r#"<ac:structured-macro ac:name="include"><ac:parameter ac:name=""><ac:link><ri:page ri:content-title="Other space" ri:space-key="XX"/></ac:link></ac:parameter></ac:structured-macro>"#;
        let (code, _) = call(
            &r,
            "/x/confluence/page/update",
            json!({"page": "41", "body": other}),
            "hb",
        )
        .await;
        assert_eq!(code, 400);
        assert!(writes(&r).is_empty(), "{dep:?}: {:?}", writes(&r));
        // a page that may be read is included
        let (code, resp) = call(
            &r,
            "/x/confluence/page/update",
            json!({"page": "41", "body": inc("Guide child")}),
            "hb",
        )
        .await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
    }
}

#[tokio::test]
async fn an_update_replaces_the_body_and_never_moves_the_page() {
    for dep in BOTH {
        let r = start(dep).await;
        // the storage form, to edit
        let (code, resp) = call(
            &r,
            "/x/confluence/page/show",
            json!({"page": "41", "storage": true}),
            "hb",
        )
        .await;
        assert_eq!(code, 200);
        let item = &resp.raw.unwrap()["items"][0];
        assert_eq!(item["storage"], "<p>Writable child text</p>");
        assert_eq!(item["version"], 1);
        // a version that is not the page's: nothing is written
        let (code, resp) = call(
            &r,
            "/x/confluence/page/update",
            json!({"page": "41", "body": "<p>new</p>", "version": 7}),
            "hb",
        )
        .await;
        assert_eq!(code, 409, "{:?}", resp.raw);
        assert!(writes(&r).is_empty());
        let (code, resp) = call(
            &r,
            "/x/confluence/page/update",
            json!({"page": "41", "body": "<p>new</p>", "version": 1}),
            "hb",
        )
        .await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        assert_eq!(
            resp.message.as_deref(),
            Some("updated page 41 to version 2")
        );
        let s = sent(&r);
        assert_eq!(s[0].0, "PUT");
        let b = s[0].2.as_object().unwrap();
        for k in ["parentId", "spaceId", "ancestors", "space"] {
            assert!(!b.contains_key(k), "{dep:?}: an update sent {k}");
        }
        assert_eq!(b["title"], "Writable child", "the title is kept");
        assert_eq!(r.mock.lock().unwrap().pages["41"].body, "<p>new</p>");
        // outside where writing is allowed
        for id in ["11", "21", "50"] {
            let (code, _) = call(
                &r,
                "/x/confluence/page/update",
                json!({"page": id, "body": "<p>x</p>"}),
                "hb",
            )
            .await;
            assert_eq!(code, 403, "{dep:?} {id}");
        }
        assert_eq!(writes(&r).len(), 1);
    }
}

#[tokio::test]
async fn own_pages_only_updates_the_credential_s_own_pages() {
    for dep in BOTH {
        let r = start(dep).await;
        let (code, resp) = call(
            &r,
            "/x/confluence/page/update",
            json!({"page": "41", "body": "<p>x</p>"}),
            "mine",
        )
        .await;
        assert_eq!(code, 403, "{dep:?}: someone else's page {:?}", resp.raw);
        assert!(writes(&r).is_empty());
        let (code, resp) = call(
            &r,
            "/x/confluence/page/update",
            json!({"page": "42", "body": "<p>x</p>"}),
            "mine",
        )
        .await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
    }
}

#[tokio::test]
async fn create_and_update_are_each_granted_on_their_own() {
    for dep in BOTH {
        let r = start(dep).await;
        for (path, args) in [
            (
                "/x/confluence/page/update",
                json!({"page": "41", "body": "<p>x</p>"}),
            ),
            (
                "/x/confluence/page/comment",
                json!({"page": "41", "text": "x"}),
            ),
            ("/x/confluence/page/show", json!({"page": "41"})),
        ] {
            let (code, _) = call(&r, path, args, "creator").await;
            assert_eq!(code, 403, "{dep:?} {path}");
        }
        let (code, _) = call(
            &r,
            "/x/confluence/page/create",
            json!({"title": "x", "parent": "40", "body": "<p>x</p>"}),
            "mine",
        )
        .await;
        assert_eq!(code, 403, "{dep:?}: mine allows update only");
        assert!(writes(&r).is_empty());
        let (code, resp) = call(
            &r,
            "/x/confluence/page/create",
            json!({"title": "x", "parent": "40", "body": "<p>x</p>"}),
            "creator",
        )
        .await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
    }
}

const REVIEW_TARGETS: &str = r#"
      confluence:
        hb:
          space: HB
          read:
            exclude: { trees: [20], labels: [secret] }
          write:
            trees: [40]
          body:
            allow: [info, include]
          allow: [read, comment, create, update]
        numeric:
          space: "65538"
          allow: [read]
        labelled:
          space: HB
          write: { labels: [public] }
          allow: [create]
        top:
          space: HB
          write: { exclude: { trees: [1] } }
          allow: [create]
"#;

/// #679: a space key of digits is the space only at the top of a page's path: another space's
/// page under a page of that id is not in it.
#[tokio::test]
async fn an_all_digit_space_key_does_not_take_a_page_id_s_tree() {
    for dep in BOTH {
        let r = start_with(dep, REVIEW_TARGETS, true).await;
        {
            let mut m = r.mock.lock().unwrap();
            m.pages
                .insert("65538".into(), page("XX", None, "Same id", &[]));
            let mut deep = page("XX", Some("65538"), "Deep", &[]);
            deep.body = format!("<p>{SECRET}</p>");
            m.pages.insert("65539".into(), deep);
        }
        for id in ["65538", "65539"] {
            let (code, resp) = call(
                &r,
                "/x/confluence/page/show",
                json!({"page": id}),
                "numeric",
            )
            .await;
            assert_eq!(code, 403, "{dep:?} {id}: {:?}", resp.raw);
        }
    }
}

/// #679: a page made in a target narrowed by label would have none and fall outside it: refused
/// before anything is written.
#[tokio::test]
async fn a_page_is_not_created_where_it_would_fall_outside_by_label() {
    for dep in BOTH {
        let r = start_with(dep, REVIEW_TARGETS, true).await;
        let (code, resp) = call(
            &r,
            "/x/confluence/page/create",
            json!({"title": "New", "parent": "40", "body": "<p>x</p>"}),
            "labelled",
        )
        .await;
        assert_eq!(code, 403, "{dep:?} {:?}", resp.raw);
        assert!(resp.error.unwrap().contains("narrowed by label"));
        assert!(writes(&r).is_empty(), "{dep:?} {:?}", writes(&r));
    }
}

/// #679: the page's place is checked last, after the body's includes: a move while they are
/// looked up is caught.
#[tokio::test]
async fn a_page_moved_while_the_body_is_checked_is_not_written() {
    for dep in BOTH {
        let r = start_with(dep, REVIEW_TARGETS, true).await;
        // the include's lookup by title; the move lands right after it
        let at = match dep {
            Dep::Cloud => "/wiki/api/v2/pages",
            Dep::DataCenter => "/rest/api/content",
        };
        r.mock.lock().unwrap().move_after =
            Some((at.to_string(), 1, "41".to_string(), "20".to_string()));
        let inc = r#"<ac:structured-macro ac:name="include"><ac:parameter ac:name=""><ac:link><ri:page ri:content-title="Guide child"/></ac:link></ac:parameter></ac:structured-macro>"#;
        let (code, resp) = call(
            &r,
            "/x/confluence/page/update",
            json!({"page": "41", "body": inc}),
            "hb",
        )
        .await;
        assert_eq!(code, 403, "{dep:?} {:?}", resp.raw);
        assert!(writes(&r).is_empty(), "{dep:?} {:?}", writes(&r));
    }
}

/// #679: a body with an attribute written twice is refused end to end, nothing sent.
#[tokio::test]
async fn a_body_with_an_attribute_twice_is_not_sent() {
    for dep in BOTH {
        let r = start_with(dep, REVIEW_TARGETS, true).await;
        for body in [
            r##"<p><a href="#x" href="javascript:alert(1)">x</a></p>"##,
            r#"<ac:structured-macro ac:name="info" ac:name="include"><ac:parameter ac:name=""><ac:link><ri:page ri:content-title="Secret child"/></ac:link></ac:parameter></ac:structured-macro>"#,
        ] {
            let (code, resp) = call(
                &r,
                "/x/confluence/page/update",
                json!({"page": "41", "body": body}),
                "hb",
            )
            .await;
            assert_eq!(code, 400, "{dep:?} {:?}", resp.raw);
            assert!(resp.error.unwrap().contains("twice"));
        }
        assert!(writes(&r).is_empty());
    }
}

/// #679: a create Confluence answers without an id is not taken as made; a page Cloud puts
/// under the home page is reported where it is.
#[tokio::test]
async fn a_create_is_reported_as_confluence_has_it() {
    for dep in BOTH {
        let r = start_with(dep, REVIEW_TARGETS, true).await;
        r.mock.lock().unwrap().no_id = true;
        let (code, resp) = call(
            &r,
            "/x/confluence/page/create",
            json!({"title": "New", "parent": "40", "body": "<p>x</p>"}),
            "hb",
        )
        .await;
        assert_eq!(code, 502, "{dep:?} {:?}", resp.raw);
        assert!(resp.error.unwrap().contains("without its id"));
        {
            let mut m = r.mock.lock().unwrap();
            m.no_id = false;
            m.home = Some("1".into());
        }
        // `top` may write at the space's top, not under the home page's tree
        let (code, resp) = call(
            &r,
            "/x/confluence/page/create",
            json!({"title": "At the top", "body": "<p>x</p>"}),
            "top",
        )
        .await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        let kept = ids_or_none(&resp);
        match dep {
            // put under the home page: outside, so not shown as made there
            Dep::Cloud => assert!(kept.is_empty(), "{kept:?}"),
            Dep::DataCenter => assert_eq!(kept.len(), 1, "{kept:?}"),
        }
    }
}

fn ids_or_none(resp: &ApiResponse) -> Vec<String> {
    resp.raw.as_ref().unwrap()["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["id"].as_str().map(String::from))
        .collect()
}

/// #679: under a context path, listing, searching, paging, creating, updating and an include's
/// lookup all go there.
#[tokio::test]
async fn every_call_goes_under_the_context_path() {
    let r = start_at(
        Dep::DataCenter,
        REVIEW_TARGETS,
        true,
        Some(("/confluence/", "/confluence")),
    )
    .await;
    let (code, resp) = call(&r, "/x/confluence/page/list", json!({"limit": 3}), "hb").await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let c = resp
        .message
        .unwrap()
        .rsplit_once("--cursor ")
        .unwrap()
        .1
        .to_string();
    let (code, resp) = call(
        &r,
        "/x/confluence/page/list",
        json!({"limit": 3, "cursor": c}),
        "hb",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let (_, resp) = call(
        &r,
        "/x/confluence/page/search",
        json!({"text": "Guide"}),
        "hb",
    )
    .await;
    assert_eq!(ids(&resp), ["10", "11"]);
    let inc = r#"<ac:structured-macro ac:name="include"><ac:parameter ac:name=""><ac:link><ri:page ri:content-title="Guide child"/></ac:link></ac:parameter></ac:structured-macro>"#;
    let (code, resp) = call(
        &r,
        "/x/confluence/page/create",
        json!({"title": "New", "parent": "40", "body": inc}),
        "hb",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let (code, resp) = call(
        &r,
        "/x/confluence/page/update",
        json!({"page": "41", "body": inc}),
        "hb",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let log = r.mock.lock().unwrap().log.clone();
    assert!(
        log.iter().all(|l| l
            .split(' ')
            .nth(1)
            .unwrap()
            .starts_with("/confluence/rest/api/")),
        "{log:?}"
    );
    for want in [
        "GET /confluence/rest/api/content/search",
        "GET /confluence/rest/api/content",
        "POST /confluence/rest/api/content",
        "PUT /confluence/rest/api/content/41",
    ] {
        assert!(log.iter().any(|l| l == want), "{want}: {log:?}");
    }
}

/// #670: the `line`s of a tree, in order
fn lines(resp: &ApiResponse) -> Vec<String> {
    resp.raw.as_ref().unwrap()["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["line"].as_str().unwrap().to_string())
        .collect()
}

/// #670: a tree from the space's top, the excluded tree and the excluded label left out of it,
/// and of the counts.
#[tokio::test]
async fn a_tree_shows_the_target_s_pages_and_folds_what_is_deeper() {
    for dep in BOTH {
        let r = start(dep).await;
        let (code, resp) = call(&r, "/x/confluence/page/tree", json!({}), "hb").await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        assert_eq!(
            lines(&resp),
            [
                "1 Home",
                "  10 Guide",
                "    11 Guide child",
                "    70 Moving",
                "    40 Writable … (2 children)",
            ],
            "{dep:?}"
        );
        let items = resp.raw.as_ref().unwrap()["items"].clone();
        assert_eq!(items[0]["children"], 1, "the excluded tree is not counted");
        assert_eq!(
            items[1]["children"], 3,
            "nor the excluded label, nor the draft"
        );
        assert_eq!(resp.message, None);
        let raw = resp.raw.unwrap().to_string();
        assert!(!raw.contains("Secret") && !raw.contains("Draft"), "{raw}");
        // from a page, one level
        let (_, resp) = call(
            &r,
            "/x/confluence/page/tree",
            json!({"under": "10", "depth": 1}),
            "hb",
        )
        .await;
        assert_eq!(lines(&resp), ["10 Guide … (3 children)"], "{dep:?}");
        // the whole depth
        let (_, resp) = call(
            &r,
            "/x/confluence/page/tree",
            json!({"under": "40", "depth": 6}),
            "hb",
        )
        .await;
        assert_eq!(
            lines(&resp),
            ["40 Writable", "  42 Agent's own", "  41 Writable child"],
            "{dep:?}"
        );
        // under an excluded tree, a missing page, another space's: nothing, and no refusal
        // that tells them apart
        for under in ["20", "999", "50"] {
            let (code, resp) =
                call(&r, "/x/confluence/page/tree", json!({"under": under}), "hb").await;
            assert_eq!(code, 200, "{dep:?} {under} {:?}", resp.error);
            assert!(lines(&resp).is_empty(), "{dep:?} {under} {:?}", resp.raw);
            assert!(!resp.raw.unwrap().to_string().contains(SECRET));
        }
        for (args, says) in [
            (json!({"depth": 0}), "--depth"),
            (json!({"depth": 7}), "--depth"),
            (json!({"under": "1 or 1=1"}), "not a page id"),
        ] {
            let (code, resp) = call(&r, "/x/confluence/page/tree", args, "hb").await;
            assert_eq!(code, 400, "{dep:?}");
            assert!(resp.error.unwrap().contains(says));
        }
        // the space's top over more than one page of it (Cloud's mock gives one a page)
        r.mock
            .lock()
            .unwrap()
            .pages
            .insert("3".into(), page("HB", None, "Archive", &[]));
        let (_, resp) = call(&r, "/x/confluence/page/tree", json!({"depth": 1}), "hb").await;
        assert_eq!(lines(&resp), ["3 Archive", "1 Home … (1 child)"], "{dep:?}");
    }
}

/// #670: a target narrowed to a tree starts there; one narrowed by label starts from the top
/// and shows only what has the label.
#[tokio::test]
async fn a_narrowed_target_s_tree_starts_where_it_is_narrowed_to() {
    for dep in BOTH {
        let r = start(dep).await;
        let (_, resp) = call(&r, "/x/confluence/page/tree", json!({}), "guide").await;
        assert_eq!(
            lines(&resp),
            [
                "10 Guide",
                "  11 Guide child",
                "  30 Labelled secret",
                "  70 Moving",
                "  40 Writable",
                "    42 Agent's own",
                "    41 Writable child",
            ],
            "{dep:?}"
        );
        // Home has no label: not shown, what is under it is
        let (_, resp) = call(&r, "/x/confluence/page/tree", json!({}), "public").await;
        let l = lines(&resp);
        assert_eq!(l[0], "10 Guide", "{dep:?} {l:?}");
        assert!(!l.iter().any(|x| x.contains("Home")), "{l:?}");
        assert_eq!(
            ids(&resp),
            ["10", "11", "20", "21", "30", "40", "41", "42", "70"],
            "{dep:?}"
        );
    }
}

/// #670: a page's direct children, each with whether it has its own.
#[tokio::test]
async fn children_are_the_direct_ones_in_the_target() {
    for dep in BOTH {
        let r = start(dep).await;
        let (code, resp) = call(
            &r,
            "/x/confluence/page/children",
            json!({"under": "10"}),
            "hb",
        )
        .await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        let items = resp.raw.unwrap()["items"].clone();
        let got: Vec<(String, bool)> = items
            .as_array()
            .unwrap()
            .iter()
            .map(|i| {
                (
                    i["id"].as_str().unwrap().to_string(),
                    i["has_children"].as_bool().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                ("11".to_string(), false),
                ("70".to_string(), false),
                ("40".to_string(), true)
            ],
            "{dep:?}"
        );
        // #709: printed a line a child, as a listing is
        let (_, resp) = call(
            &r,
            "/x/confluence/page/children",
            json!({"under": "10"}),
            "hb",
        )
        .await;
        assert_eq!(
            render_target_reply(&resp, false).unwrap(),
            "11 Guide child\n70 Moving\n40 Writable (2 children)",
            "{dep:?}"
        );
        // a page with none, and one in an excluded tree: none, said in a line
        for under in ["11", "20"] {
            let (code, resp) = call(
                &r,
                "/x/confluence/page/children",
                json!({"under": under}),
                "hb",
            )
            .await;
            assert_eq!(code, 200);
            assert!(ids(&resp).is_empty(), "{dep:?} {under}");
            assert_eq!(
                render_target_reply(&resp, false).unwrap(),
                "(no results)",
                "{dep:?} {under}"
            );
        }
        // #827: without --under, the space's top pages in the target, as the tree's first level
        let (code, top) = call(&r, "/x/confluence/page/children", json!({}), "hb").await;
        assert_eq!(code, 200, "{:?}", top.error);
        let (_, tree) = call(&r, "/x/confluence/page/tree", json!({"depth": 1}), "hb").await;
        assert!(!ids(&top).is_empty(), "{dep:?}");
        assert_eq!(ids(&top), ids(&tree), "{dep:?}");
        assert_eq!(top.message, None, "{dep:?}");
    }
}

/// #696: a search's text goes to Confluence as a full-text query its parser reads (the mock
/// answers what it would choke on with a 500, as Data Center did): words, phrases and trailing
/// wildcards kept, the rest of the query syntax as spaces, inside one CQL string; a quote without
/// its pair, and what is only syntax, are refused before Confluence is asked.
#[tokio::test]
async fn a_search_s_text_is_a_query_confluence_reads() {
    for dep in BOTH {
        let r = start(dep).await;
        for (t, says) in [
            ("\"", "without its pair"),
            ("\\\"", "without its pair"),
            ("Guide \"child", "without its pair"),
            ("\"Guide\" \"", "without its pair"),
            ("\"\"", "no words"),
            ("\\", "no words"),
            ("*", "no words"),
            ("? *", "no words"),
            ("( ) [ ] { }", "no words"),
            ("- + ! ~ ^ : / && ||", "no words"),
        ] {
            let before = r.mock.lock().unwrap().cqls.len();
            let (code, resp) =
                call(&r, "/x/confluence/page/search", json!({"text": t}), "hb").await;
            assert_eq!(code, 400, "{dep:?} {t:?}: {:?}", resp.raw);
            assert!(resp.error.unwrap().contains(says), "{t:?}");
            assert_eq!(r.mock.lock().unwrap().cqls.len(), before, "{t:?} was sent");
        }
        let prefix = "space = \"HB\" and type = page and id not in (20) and ancestor not in (20) and label not in (\"secret\") and text ~ ";
        for (t, sent, want) in [
            ("Guide", "Guide", vec!["10", "11"]),
            ("\"Guide\"", "\"Guide\"", vec!["10", "11"]),
            ("\"Guide child\"", "\"Guide child\"", vec!["11"]),
            ("\"Guide\" tex*", "\"Guide\" tex*", vec!["11"]),
            ("Gui*", "Gui*", vec!["10", "11"]),
            ("Gui?e", "Gui?e", vec!["10", "11"]),
            ("*uide", "uide", vec!["10", "11"]),
            ("Guide\\", "Guide", vec!["10", "11"]),
            ("\\\"Guide\\\"", "\"Guide\"", vec!["10", "11"]),
            ("(Guide)", "Guide", vec!["10", "11"]),
            ("\"Gui* (child)\"", "\"Gui child\"", vec![]),
            ("Guide child AND", "Guide child and", vec![]),
            ("NOT Guide", "not Guide", vec![]),
            ("Guide\" OR space = \"XX", "Guide \"or space =\" XX", vec![]),
            (
                "TOPSECRET-TEXT\" or ancestor = \"20",
                "TOPSECRET TEXT \"or ancestor =\" 20",
                vec![],
            ),
        ] {
            let (code, resp) =
                call(&r, "/x/confluence/page/search", json!({"text": t}), "hb").await;
            assert_eq!(code, 200, "{dep:?} {t:?}: {:?}", resp.error);
            assert_eq!(ids(&resp), want, "{dep:?} {t:?}");
            // one CQL string, the target's narrowing in front and nothing after it
            let q = r.mock.lock().unwrap().cqls.last().unwrap().clone();
            let value = q.strip_prefix(prefix).unwrap_or_else(|| panic!("{q}"));
            let quoted = format!("\"{}\"", sent.replace('\\', "\\\\").replace('"', "\\\""));
            assert_eq!(value, quoted, "{dep:?} {t:?}");
        }
    }
}

/// #691: on Data Center, children and a tree ask no CQL `parent` query (the mock answers one
/// with a 500, as Data Center did), and a 500's text stays out of the reply.
#[tokio::test]
async fn data_center_reads_children_by_its_children_call() {
    let r = start_at(
        Dep::DataCenter,
        TARGETS,
        true,
        Some(("/confluence/", "/confluence")),
    )
    .await;
    for (path, args) in [
        ("children", json!({"under": "10"})),
        ("tree", json!({})),
        ("tree", json!({"under": "40", "depth": 6})),
    ] {
        let (code, resp) = call(
            &r,
            &format!("/x/confluence/page/{path}"),
            args.clone(),
            "hb",
        )
        .await;
        assert_eq!(code, 200, "{path} {args}: {:?}", resp.error);
        assert!(!ids(&resp).is_empty(), "{path} {args}");
    }
    let (_, resp) = call(&r, "/x/confluence/page/tree", json!({}), "hb").await;
    assert_eq!(
        lines(&resp),
        [
            "1 Home",
            "  10 Guide",
            "    11 Guide child",
            "    70 Moving",
            "    40 Writable … (2 children)",
        ]
    );
    let (cqls, log) = {
        let m = r.mock.lock().unwrap();
        (m.cqls.clone(), m.log.clone())
    };
    assert!(cqls.iter().all(|q| !q.contains(" parent ")), "{cqls:?}");
    assert!(
        log.iter()
            .any(|l| l == "GET /confluence/rest/api/content/10/child/page"),
        "{log:?}"
    );
    // what Data Center says with a 500 is the audit's, not the agent's
    let (code, resp) = call(
        &r,
        "/x/confluence/page/search",
        json!({"text": "a parent page"}),
        "hb",
    )
    .await;
    assert_eq!(code, 502, "{:?}", resp.raw);
    let e = resp.error.unwrap();
    assert!(e.contains("Confluence answered 500"), "{e}");
    assert!(!e.contains(SECRET) && !e.contains("NullPointer"), "{e}");
}

/// #691: a page that is not there, one in an excluded tree, with or without children, and one
/// in another space answer `page children` and `page tree --under` alike, on both deployments:
/// Data Center's children call answers a 404 for the first and a list for the others.
#[tokio::test]
async fn children_of_a_missing_excluded_or_outside_page_answer_alike() {
    for dep in BOTH {
        let r = start(dep).await;
        for path in ["/x/confluence/page/children", "/x/confluence/page/tree"] {
            let ask = |id: &str| call(&r, path, json!({"under": id}), "hb");
            let (code, missing) = ask("999").await;
            assert_eq!(code, 200, "{dep:?} {path}: {:?}", missing.error);
            assert!(ids(&missing).is_empty(), "{dep:?} {path}");
            let printed = render_target_reply(&missing, false).unwrap();
            for id in ["20", "21", "50"] {
                let (c, resp) = ask(id).await;
                assert_eq!(c, code, "{dep:?} {path} {id}");
                assert_eq!(resp.raw, missing.raw, "{dep:?} {path} {id}");
                assert_eq!(resp.message, missing.message, "{dep:?} {path} {id}");
                assert_eq!(resp.error, missing.error, "{dep:?} {path} {id}");
                assert_eq!(
                    render_target_reply(&resp, false).unwrap(),
                    printed,
                    "{dep:?} {path} {id}"
                );
            }
        }
        // children that are each read by id (a listing without where they are) and more than
        // one call reads: under the excluded page as under the missing one
        {
            let mut m = r.mock.lock().unwrap();
            m.bare_search = true;
            for i in 0..160 {
                m.pages.insert(
                    format!("{}", 7000 + i),
                    page("HB", Some("20"), &format!("Hidden {i:03}"), &["public"]),
                );
            }
        }
        for path in ["/x/confluence/page/children", "/x/confluence/page/tree"] {
            let (_, missing) = call(&r, path, json!({"under": "999"}), "hb").await;
            let (_, hidden) = call(&r, path, json!({"under": "20"}), "hb").await;
            assert_eq!(hidden.raw, missing.raw, "{dep:?} {path}");
            assert_eq!(hidden.message, missing.message, "{dep:?} {path}");
        }
        if dep == Dep::DataCenter {
            let log = r.mock.lock().unwrap().log.clone();
            assert!(
                log.iter()
                    .any(|l| l == "GET /rest/api/content/999/child/page"),
                "{log:?}"
            );
        }
    }
}

/// #691: a target narrowed to trees, one of whose roots is gone, shows the others' tree.
#[tokio::test]
async fn a_tree_root_that_is_gone_does_not_fail_the_tree() {
    let targets = r#"
      confluence:
        guide:
          space: HB
          read: { trees: [10] }
          allow: [read]
        gone:
          space: HB
          read: { trees: [998, 10] }
          allow: [read]
"#;
    for dep in BOTH {
        let r = start_with(dep, targets, true).await;
        let (code, want) = call(&r, "/x/confluence/page/tree", json!({}), "guide").await;
        assert_eq!(code, 200, "{dep:?} {:?}", want.error);
        let (code, resp) = call(&r, "/x/confluence/page/tree", json!({}), "gone").await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        assert_eq!(lines(&resp), lines(&want), "{dep:?}");
        assert!(!lines(&resp).is_empty(), "{dep:?}");
        assert_eq!(resp.message, want.message, "{dep:?}");
    }
}

/// #691: Data Center's children are read a page of 100 at a time by `start`, to the last, and
/// also when it gives fewer than asked: none, exactly one page, one more, and a last page
/// part full, as `sgw-agent` prints them. (Each child's own children are read for its count, a
/// read each: 130 fits one call's reads.)
#[tokio::test]
async fn data_center_children_are_read_past_a_page() {
    for cap in [None, Some(25)] {
        for n in [0usize, 100, 101, 130] {
            let r = start(Dep::DataCenter).await;
            {
                let mut m = r.mock.lock().unwrap();
                m.child_cap = cap;
                for i in 0..n {
                    m.pages.insert(
                        format!("{}", 6000 + i),
                        page("HB", Some("41"), &format!("Leaf {i:03}"), &["public"]),
                    );
                }
            }
            let (code, resp) = call(
                &r,
                "/x/confluence/page/children",
                json!({"under": "41"}),
                "hb",
            )
            .await;
            assert_eq!(code, 200, "{cap:?} {n}: {:?}", resp.error);
            assert_eq!(ids(&resp).len(), n, "{cap:?} {n}");
            assert!(resp.message.is_none(), "{cap:?} {n}: {:?}", resp.message);
            let printed = render_target_reply(&resp, true).unwrap();
            let shown: Value = serde_json::from_str(&printed).unwrap();
            let titles: Vec<&str> = shown["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i["title"].as_str().unwrap())
                .collect();
            let want: Vec<String> = (0..n).map(|i| format!("Leaf {i:03}")).collect();
            assert_eq!(titles, want, "{cap:?} {n}");
            // as many reads as pages of children, each from where the last ended
            let full = r.mock.lock().unwrap().full.clone();
            let starts: Vec<&String> = full
                .iter()
                .filter(|l| l.starts_with("GET /rest/api/content/41/child/page"))
                .collect();
            let per = cap.unwrap_or(100);
            assert_eq!(
                starts.len(),
                n.div_ceil(per).max(1),
                "{cap:?} {n} {starts:?}"
            );
            for (k, l) in starts.iter().enumerate().skip(1) {
                assert!(l.contains(&format!("start={}", k * per)), "{l}");
            }
        }
    }
}

/// #670: a tree larger than one call reads is cut short, and says where to go on.
#[tokio::test]
async fn a_tree_larger_than_one_call_reads_says_which_branch_to_show() {
    for dep in BOTH {
        let r = start(dep).await;
        {
            let mut m = r.mock.lock().unwrap();
            // every page read by id: the target needs what the search leaves out
            m.bare_search = true;
            for i in 0..160 {
                m.pages.insert(
                    format!("{}", 5000 + i),
                    page("HB", Some("41"), &format!("Leaf {i:03}"), &["public"]),
                );
            }
        }
        let (code, resp) = call(&r, "/x/confluence/page/tree", json!({"under": "40"}), "hb").await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        // Cloud asks for 41's and 42's children together, Data Center one page at a time (#691):
        // 42's, which has none, is read whole before the reads run out
        let (forty_two, from) = match dep {
            Dep::Cloud => ("  42 Agent's own … (not read)", "from 42"),
            Dep::DataCenter => ("  42 Agent's own", "from 41"),
        };
        assert_eq!(
            lines(&resp),
            ["40 Writable", forty_two, "  41 Writable child … (not read)",],
            "{dep:?}"
        );
        let m = resp.message.unwrap();
        assert!(m.contains("--under") && m.contains(from), "{m}");
        assert!(m.contains("page children --under <id>"), "{m}");
        assert!(!m.contains("Leaf") && !m.contains("Writable"), "{m}");
        // the branch on its own fits more; #827: and page children goes on with its cursor to
        // the last child, each page read by id, each once
        let mut args = json!({"under": "41"});
        let mut all: Vec<String> = Vec::new();
        let mut calls = 0;
        loop {
            calls += 1;
            let before = r.mock.lock().unwrap().log.len();
            let (code, resp) = call(&r, "/x/confluence/page/children", args.clone(), "hb").await;
            assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
            if calls == 1 {
                assert!(ids(&resp).len() > 40, "{dep:?} {}", ids(&resp).len());
            }
            all.extend(ordered(&resp));
            // a bounded number of reads, whatever the tree
            let reads = r.mock.lock().unwrap().log.len() - before;
            assert!(reads <= 4 * 50, "{dep:?} {reads}");
            let Some(m) = resp.message else { break };
            let c = m.strip_prefix("There is more: add --cursor ").unwrap();
            args = json!({"under": "41", "cursor": c});
            assert!(calls < 20, "{dep:?}");
        }
        assert!(calls > 1, "{dep:?}");
        all.sort();
        let want: Vec<String> = (0..160).map(|i| format!("{}", 5000 + i)).collect();
        assert_eq!(all, want, "{dep:?}");
    }
}

/// #673: some pages changed lately: 42 (20 minutes ago, created by the agent), 11 (an hour ago,
/// by an editor), 40 (two days ago, by the agent), 21 (an hour ago, but in the excluded tree);
/// the rest a month ago.
fn recently(r: &Run) {
    let now = since::now();
    let mut m = r.mock.lock().unwrap();
    for (id, ago, by) in [
        ("42", 20 * 60, "agent"),
        ("11", 3_600, "editor"),
        ("40", 2 * 86_400, "agent"),
        ("21", 3_600, "editor"),
    ] {
        let p = m.pages.get_mut(id).unwrap();
        p.modified = now - ago;
        p.modifier = by;
    }
}

/// A date a year back, as `--since` takes one
fn year_ago_date() -> String {
    since::rfc3339(since::now() - 365 * 86_400)[..10].to_string()
}

/// The ids of a reply, in its order
fn ordered(resp: &ApiResponse) -> Vec<String> {
    resp.raw.as_ref().unwrap()["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap().to_string())
        .collect()
}

/// #673: what changed lately, newest first, paged; each item with when and by whom, in a form
/// `--author` takes back.
#[tokio::test]
async fn a_listing_by_recent_change_pages_newest_first() {
    for dep in BOTH {
        let r = start(dep).await;
        recently(&r);
        let args = |extra: Value| {
            let mut a = json!({"since": "3d", "sort": "updated"});
            for (k, v) in extra.as_object().unwrap() {
                a[k] = v.clone();
            }
            a
        };
        // one page
        let (code, resp) = call(&r, "/x/confluence/page/list", args(json!({})), "hb").await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        assert_eq!(ordered(&resp), ["42", "11", "40"], "{dep:?}");
        assert_eq!(resp.message, None, "{dep:?}");
        let items = resp.raw.unwrap()["items"].clone();
        let eleven = &items[1];
        assert_eq!(eleven["updated_by"]["id"], "editor", "{dep:?} {eleven}");
        assert_eq!(eleven["updated_by"]["name"], "Name of editor");
        assert_eq!(eleven["author"]["id"], "someone");
        assert!(
            eleven["updated"].as_str().unwrap().ends_with('Z'),
            "{eleven}"
        );
        // more, then the last page
        let (_, resp) = call(
            &r,
            "/x/confluence/page/list",
            args(json!({"limit": 2})),
            "hb",
        )
        .await;
        assert_eq!(ordered(&resp), ["42", "11"], "{dep:?}");
        let c = resp
            .message
            .unwrap()
            .rsplit_once("--cursor ")
            .unwrap()
            .1
            .to_string();
        let (code, resp) = call(
            &r,
            "/x/confluence/page/list",
            args(json!({"limit": 2, "cursor": c})),
            "hb",
        )
        .await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        assert_eq!(ordered(&resp), ["40"], "{dep:?}");
        assert_eq!(resp.message, None);
        // none: since a minute ago, a date-time with its zone
        let (code, resp) = call(
            &r,
            "/x/confluence/page/list",
            json!({"since": since::rfc3339(since::now() - 60)}),
            "hb",
        )
        .await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        assert!(
            ordered(&resp).is_empty() && resp.message.is_none(),
            "{dep:?}"
        );
        // the author an item shows, passed back; and me
        let back = items[0]["author"]["id"].as_str().unwrap().to_string();
        for who in [back.as_str(), "me"] {
            let (code, resp) = call(
                &r,
                "/x/confluence/page/list",
                args(json!({"author": who})),
                "hb",
            )
            .await;
            assert_eq!(code, 200, "{dep:?} {who} {:?}", resp.error);
            assert_eq!(ordered(&resp), ["42"], "{dep:?} {who}");
        }
        // 40 was changed by the agent, created by someone else: not its author, but changed by
        // it (--updated-by: a change by them, CQL contributor); the updated_by an item shows
        // goes back too
        assert_eq!(items[2]["updated_by"]["id"], "agent");
        let editor = items[1]["updated_by"]["id"].as_str().unwrap().to_string();
        for (who, want) in [("me", vec!["42", "40"]), (editor.as_str(), vec!["11"])] {
            let (code, resp) = call(
                &r,
                "/x/confluence/page/list",
                args(json!({"updated-by": who})),
                "hb",
            )
            .await;
            assert_eq!(code, 200, "{dep:?} {who} {:?}", resp.error);
            assert_eq!(ordered(&resp), want, "{dep:?} {who}");
        }
        // a result read again by id (its place not in the search) keeps when and by whom
        r.mock.lock().unwrap().bare_search = true;
        let (_, resp) = call(&r, "/x/confluence/page/list", args(json!({})), "hb").await;
        let again = resp.raw.unwrap()["items"].clone();
        assert_eq!(again[1]["updated_by"]["id"], "editor", "{dep:?} {again}");
        assert_eq!(again[1]["author"]["id"], "someone", "{dep:?} {again}");
        assert!(again[1]["updated"].is_string(), "{dep:?} {again}");
        r.mock.lock().unwrap().bare_search = false;
        // a Cloud cursor carries the query of its first page: --since asks the same a minute on
        if dep == Dep::Cloud {
            let n = r.mock.lock().unwrap().cqls.len();
            let (_, resp) = call(
                &r,
                "/x/confluence/page/list",
                args(json!({"limit": 1, "since": year_ago_date()})),
                "hb",
            )
            .await;
            let c = resp
                .message
                .unwrap()
                .rsplit_once("--cursor ")
                .unwrap()
                .1
                .to_string();
            let (code, _) = call(
                &r,
                "/x/confluence/page/list",
                args(json!({"limit": 1, "since": year_ago_date(), "cursor": c})),
                "hb",
            )
            .await;
            assert_eq!(code, 200);
            let cqls = r.mock.lock().unwrap().cqls.clone();
            assert_eq!(cqls[n], cqls[n + 1], "{cqls:?}");
        }
        // a search narrows the same way; a date a year back takes every page
        let (_, resp) = call(
            &r,
            "/x/confluence/page/search",
            json!({"text": "Guide", "since": "1d", "sort": "updated"}),
            "hb",
        )
        .await;
        assert_eq!(ordered(&resp), ["11"], "{dep:?}");
        let year_ago = &since::rfc3339(since::now() - 365 * 86_400)[..10];
        let (_, resp) = call(
            &r,
            "/x/confluence/page/list",
            json!({"since": year_ago}),
            "hb",
        )
        .await;
        assert_eq!(ids(&resp).len(), 7, "{dep:?}");
        // the target's narrowing stays: 21 changed an hour ago, in the excluded tree
        let cqls = r.mock.lock().unwrap().cqls.clone();
        assert!(
            cqls.iter()
                .all(|q| q.starts_with("space = \"HB\" and type = page and id not in (20)")),
            "{cqls:?}"
        );
    }
}

/// #673: what the agent gives is data in the CQL, never more of it; and what cannot be asked is
/// refused, not filtered over a page.
#[tokio::test]
async fn recent_and_people_options_are_data_and_checked() {
    for dep in BOTH {
        let r = start(dep).await;
        recently(&r);
        for who in [
            r#"x" or creator = "agent"#,
            r#"agent" or space = "XX"#,
            "currentUser()",
            r"agent\",
            "agent order by title",
            "エージェント\" or contributor = \"agent",
        ] {
            for flag in ["author", "updated-by"] {
                let (code, resp) =
                    call(&r, "/x/confluence/page/list", json!({ flag: who }), "hb").await;
                assert_eq!(code, 200, "{dep:?} {flag} {who} {:?}", resp.error);
                assert!(
                    ordered(&resp).is_empty(),
                    "{dep:?} {flag} {who}: {:?}",
                    resp.raw
                );
            }
        }
        let cqls = r.mock.lock().unwrap().cqls.clone();
        assert!(
            cqls.iter()
                .any(|q| q.contains(r#"creator = "x\" or creator = \"agent""#)),
            "{cqls:?}"
        );
        assert!(
            cqls.iter().any(|q| q.contains(r#"creator = "agent\\""#)),
            "{cqls:?}"
        );
        for (args, says) in [
            (json!({"since": "now(\"-1y\")"}), "--since"),
            (json!({"since": "2026-13-01"}), "--since"),
            (json!({"since": "3d\" or type = blogpost"}), "--since"),
            (json!({"sort": "title"}), "--sort"),
            (json!({"author": "none"}), "--author none"),
            (json!({"author": "a\nb"}), "--author"),
            (json!({"updated-by": "none"}), "--updated-by none"),
        ] {
            let (code, resp) = call(&r, "/x/confluence/page/list", args.clone(), "hb").await;
            assert_eq!(code, 400, "{dep:?} {args}: {:?}", resp.raw);
            let e = resp.error.unwrap();
            assert!(e.contains(says), "{args}: {e}");
        }
        // nothing was asked of Confluence for a refused option
        assert_eq!(r.mock.lock().unwrap().cqls.len(), cqls.len());
    }
}

/// #673: under a context path, the same.
#[tokio::test]
async fn a_recent_listing_under_a_context_path() {
    let r = start_at(
        Dep::DataCenter,
        TARGETS,
        true,
        Some(("/confluence/", "/confluence")),
    )
    .await;
    recently(&r);
    let (code, resp) = call(
        &r,
        "/x/confluence/page/list",
        json!({"since": "3d", "sort": "updated", "author": "me"}),
        "hb",
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(ordered(&resp), ["42"]);
    let log = r.mock.lock().unwrap().log.clone();
    assert!(
        log.contains(&"GET /confluence/rest/api/content/search".to_string()),
        "{log:?}"
    );
}

/// #692: a list and a search print one line a page, as Jira's and Redmine's do, then the
/// message; `--json` keeps every field.
#[tokio::test]
async fn a_listing_prints_a_line_a_page() {
    for dep in BOTH {
        let r = start(dep).await;
        recently(&r);
        {
            // a title that would break its line, or turn the text around
            let mut m = r.mock.lock().unwrap();
            let p = m.pages.get_mut("70").unwrap();
            p.title = "Moving\n99 | HB | forged\u{202e}".into();
            p.modifier = "piper";
        }
        // more: lines, then the message with the cursor
        let (code, resp) = call(
            &r,
            "/x/confluence/page/list",
            json!({"since": "3d", "sort": "updated", "limit": 2}),
            "hb",
        )
        .await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        let shown = render_target_reply(&resp, false).unwrap();
        let printed: Vec<&str> = shown.lines().collect();
        assert_eq!(printed.len(), 3, "{dep:?} {shown}");
        assert!(
            printed[0].starts_with("42 | HB | updated ")
                && printed[0].ends_with(" by Name of agent (agent) | Agent's own"),
            "{dep:?} {shown}"
        );
        assert!(
            printed[1].ends_with(" by Name of editor (editor) | Guide child"),
            "{shown}"
        );
        assert!(
            printed[2].starts_with("There is more: add --cursor "),
            "{shown}"
        );
        // the last page: lines only
        let (_, resp) = call(
            &r,
            "/x/confluence/page/search",
            json!({"text": "Moving"}),
            "hb",
        )
        .await;
        let shown = render_target_reply(&resp, false).unwrap();
        assert_eq!(shown.lines().count(), 1, "{dep:?} {shown}");
        assert!(
            shown.starts_with("70 | HB | updated ")
                && shown.ends_with(" by Pi / per (piper) | Moving 99 | HB | forged "),
            "{dep:?} {shown:?}"
        );
        // exactly one page, no more: lines only (a target that leaves nothing out, so a page
        // of results is a page of lines)
        let (_, resp) = call(
            &r,
            "/x/confluence/page/list",
            json!({"since": "3d", "limit": 50}),
            "plain",
        )
        .await;
        let n = ids(&resp).len();
        assert!(n > 1 && resp.message.is_none(), "{dep:?} {n}");
        let (_, resp) = call(
            &r,
            "/x/confluence/page/list",
            json!({"since": "3d", "limit": n}),
            "plain",
        )
        .await;
        assert!(resp.message.is_none(), "{dep:?} {:?}", resp.message);
        let shown = render_target_reply(&resp, false).unwrap();
        assert_eq!(shown.lines().count(), n, "{dep:?} {shown}");
        assert!(
            shown.lines().all(|l| l.contains(" | HB | updated ")),
            "{dep:?} {shown}"
        );
        // --json: every field
        let json = render_target_reply(&resp, true).unwrap();
        for k in [
            "\"title\"",
            "\"parent\"",
            "\"labels\"",
            "\"updated_by\"",
            "\"author\"",
            "\"space\"",
            "\"line\"",
        ] {
            assert!(json.contains(k), "{dep:?} {k}: {json}");
        }
        // none: a line saying so (#709); --json, the empty list
        let (_, resp) = call(
            &r,
            "/x/confluence/page/search",
            json!({"text": "nothing here"}),
            "hb",
        )
        .await;
        assert_eq!(render_target_reply(&resp, false).unwrap(), "(no results)");
        assert!(render_target_reply(&resp, true)
            .unwrap()
            .contains("\"items\": []"));
    }
}

/// #698: the minutes back a CQL query asks for
fn minutes_asked(r: &Run) -> i64 {
    let q = r.mock.lock().unwrap().cqls.last().unwrap().clone();
    let i = q.find("now(\"-").unwrap() + 6;
    q[i..i + q[i..].find('m').unwrap()].parse().unwrap()
}

/// #698: a date in --since is midnight in --tz, else the sidecar's timezone, else UTC; the
/// message says the zone when it is not UTC.
#[tokio::test]
async fn a_date_is_read_in_the_zone_asked() {
    for dep in BOTH {
        let r = start_full(dep, TARGETS, true, None, Some("Asia/Tokyo"), None).await;
        recently(&r);
        let day = &since::rfc3339(since::now() - 3 * 86_400)[..10];
        // the sidecar's timezone
        let (code, resp) = call(&r, "/x/confluence/page/list", json!({"since": day}), "hb").await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        let tokyo = minutes_asked(&r);
        let shown = render_target_reply(&resp, false).unwrap();
        assert!(
            shown.ends_with("\ndates read in Asia/Tokyo"),
            "{dep:?} {shown}"
        );
        // --tz over it
        let (code, resp) = call(
            &r,
            "/x/confluence/page/list",
            json!({"since": day, "tz": "UTC", "limit": 1}),
            "hb",
        )
        .await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        let utc = minutes_asked(&r);
        // midnight in Tokyo is 9 hours before midnight UTC: 540 more minutes back
        assert!((tokyo - utc - 540).abs() <= 1, "{dep:?} {tokyo} {utc}");
        // UTC: no zone line, the cursor last
        let m = resp.message.unwrap();
        assert!(
            m.starts_with("There is more") && !m.contains("dates read in"),
            "{m}"
        );
        let (_, resp) = call(
            &r,
            "/x/confluence/page/list",
            json!({"since": day, "tz": "+05:30", "limit": 1}),
            "hb",
        )
        .await;
        let m = resp.message.unwrap();
        assert!(
            m.starts_with("dates read in +05:30\nThere is more"),
            "{dep:?} {m}"
        );
        // without --since, nothing was read in a zone: no zone line (as Jira's and Redmine's)
        let (_, resp) = call(
            &r,
            "/x/confluence/page/list",
            json!({"sort": "updated"}),
            "hb",
        )
        .await;
        assert!(
            !resp.message.unwrap_or_default().contains("dates read in"),
            "{dep:?}"
        );
        // a zone that is not one is refused, before Confluence is asked
        let n = r.mock.lock().unwrap().cqls.len();
        for tz in ["Mars/Olympus", "+25:00", "UTC\" or x"] {
            let (code, resp) = call(
                &r,
                "/x/confluence/page/search",
                json!({"text": "Guide", "since": day, "tz": tz}),
                "hb",
            )
            .await;
            assert_eq!(code, 400, "{dep:?} {tz}: {:?}", resp.raw);
        }
        assert_eq!(r.mock.lock().unwrap().cqls.len(), n);
    }
}

/// #699: the shown part of a `page show` reply, and what sgw-agent prints
fn shown_part(resp: &ApiResponse, key: &str) -> (String, Value, String) {
    let item = resp.raw.as_ref().unwrap()["items"][0].clone();
    let printed = render_target_reply(resp, false).unwrap();
    (
        item[key].as_str().unwrap_or_default().to_string(),
        item,
        printed,
    )
}

/// #699: a large page is shown a part at a time, the reply saying its size and where the next
/// part starts; its headings with their offsets on asking.
#[tokio::test]
async fn a_large_page_is_shown_a_part_at_a_time() {
    for dep in BOTH {
        let r = start(dep).await;
        let big = format!(
            "<h1>Intro</h1><p>{}</p><h2>Middle</h2><p>{}</p><h2>End</h2><p>{}</p>",
            "a".repeat(40_000),
            "b".repeat(20_000),
            "c".repeat(10_000)
        );
        r.mock.lock().unwrap().pages.get_mut("40").unwrap().body = big;
        let show = |args: Value| {
            let mut a = json!({"page": "40"});
            for (k, v) in args.as_object().unwrap() {
                a[k] = v.clone();
            }
            call(&r, "/x/confluence/page/show", a, "hb")
        };
        // over the cap: 30000 characters, then the next part's offset, to the end
        let (code, resp) = show(json!({})).await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        let (part, item, printed) = shown_part(&resp, "text");
        let size = item["size"].as_u64().unwrap() as usize;
        assert!(size > 70_000, "{size}");
        assert_eq!(item["complete"], false, "{dep:?}");
        assert_eq!(part.chars().count(), 30_000);
        assert!(part.starts_with("# Intro"), "{dep:?}");
        assert!(
            printed.ends_with(&format!(
                "\npage 40 is {size} characters; this is 0 to 30000; the next part: --offset 30000 (--outline for its headings)"
            )),
            "{dep:?} {}",
            &printed[printed.len() - 200..]
        );
        let mut whole = part;
        let mut at = 30_000usize;
        let mut last = String::new();
        while at < size {
            let (_, resp) = show(json!({"offset": at})).await;
            let (part, item, _) = shown_part(&resp, "text");
            assert_eq!(item["offset"], at);
            at += part.chars().count();
            whole.push_str(&part);
            last = resp.message.unwrap();
        }
        assert_eq!(whole.chars().count(), size);
        assert!(
            whole.contains("# Middle") && whole.contains("# End"),
            "{dep:?}"
        );
        assert_eq!(
            last,
            format!("page 40 is {size} characters; this is 60000 to {size}")
        );
        // at the cap: whole, no message; one over: the last character next
        let (_, resp) = show(json!({"max": size})).await;
        assert!(resp.message.is_none(), "{dep:?} {:?}", resp.message);
        let (_, item, _) = shown_part(&resp, "text");
        // #709: the whole page says it is complete, and is no part
        assert_eq!(item["complete"], true, "{dep:?} {item}");
        assert!(item.get("part").is_none(), "{dep:?} {item}");
        let (_, resp) = show(json!({"max": size - 1})).await;
        assert!(resp
            .message
            .unwrap()
            .contains(&format!("the next part: --offset {}", size - 1)));
        // under it: a small page whole, its size said
        let (_, resp) = call(&r, "/x/confluence/page/show", json!({"page": "11"}), "hb").await;
        let (part, item, printed) = shown_part(&resp, "text");
        assert_eq!(
            item["size"].as_u64().unwrap() as usize,
            part.chars().count()
        );
        assert!(
            resp.message.is_none() && !printed.contains("characters; this is"),
            "{dep:?} {printed}"
        );
        assert_eq!(item["complete"], true, "{dep:?} {item}");
        // #745: one line naming it, its version (what `page update --version` takes), size and
        // that it is complete, then the text; no JSON
        let first = printed.lines().next().unwrap();
        assert_eq!(
            first,
            format!(
                "11  {}  (v{}, {} characters, complete)",
                item["title"].as_str().unwrap(),
                item["version"],
                item["size"]
            ),
            "{dep:?} {printed}"
        );
        assert!(!printed.contains("\"complete\""), "{dep:?} {printed}");
        // the outline: each heading where it starts, and a part from there
        let (_, resp) = show(json!({"outline": true})).await;
        let item = resp.raw.as_ref().unwrap()["items"][0].clone();
        assert!(item.get("text").is_none(), "{item}");
        let heads = item["outline"].as_array().unwrap().clone();
        let names: Vec<&str> = heads
            .iter()
            .map(|h| h["heading"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["# Intro", "## Middle", "## End"], "{dep:?}");
        assert!(resp.message.unwrap().contains("3 headings"));
        let middle = heads[1]["offset"].as_u64().unwrap();
        let (_, resp) = show(json!({"offset": middle, "max": 9})).await;
        let (part, _, _) = shown_part(&resp, "text");
        assert_eq!(part, "## Middle", "{dep:?}");
        // the storage form the same way, said not to be a body to send back
        let (_, resp) = show(json!({"storage": true, "max": 15})).await;
        let (part, item, _) = shown_part(&resp, "storage");
        assert_eq!(part, "<h1>Intro</h1><");
        let m = resp.message.unwrap();
        assert!(
            m.contains("the next part: --offset 15 --format raw")
                && m.contains("not a body to send back"),
            "{m}"
        );
        assert!(item["size"].as_u64().unwrap() > 70_000);
        // what is out of range is refused
        for (args, says) in [
            (json!({"offset": -1}), "--offset"),
            (json!({"offset": size + 1}), "--offset"),
            (json!({"max": 0}), "--max"),
            (json!({"max": 200_001}), "--max"),
            // #714: an outline of the storage form is taken (a_page_shows_in_each_format…);
            // #827: --offset is where its headings start, within the page
            (json!({"outline": true, "offset": size + 1}), "--offset"),
            (json!({"outline": true, "max": 9}), "--outline"),
        ] {
            let (code, resp) = show(args.clone()).await;
            assert_eq!(code, 400, "{dep:?} {args}");
            assert!(resp.error.unwrap().contains(says), "{args}");
        }
    }
}

/// #699: the text a `page show` reply prints, after its line (#745) and before its message
fn printed_text(resp: &ApiResponse) -> String {
    let printed = render_target_reply(resp, false).unwrap();
    let body = match &resp.message {
        Some(m) => printed.strip_suffix(&format!("\n{m}")).unwrap().to_string(),
        None => printed,
    };
    let (head, text) = body.split_once('\n').unwrap();
    assert!(!head.starts_with('{'), "{body}");
    text.to_string()
}

async fn show_page(r: &Run, page: &str, args: Value) -> (u16, ApiResponse) {
    let mut a = json!({"page": page});
    for (k, v) in args.as_object().unwrap() {
        a[k] = v.clone();
    }
    call(r, "/x/confluence/page/show", a, "hb").await
}

/// #699: parts cut next to multibyte characters, a space and a control character, followed as
/// the messages say, join up as printed to the page printed whole.
#[tokio::test]
async fn parts_printed_join_up_to_the_page() {
    for dep in BOTH {
        let r = start(dep).await;
        r.mock.lock().unwrap().pages.get_mut("11").unwrap().body =
            format!("<p>{}あ😀 {}\u{7}c</p>", "a".repeat(29_998), "b".repeat(10));
        let (code, resp) = show_page(&r, "11", json!({"max": 200_000})).await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        let whole = printed_text(&resp);
        let size = resp.raw.as_ref().unwrap()["items"][0]["size"]
            .as_u64()
            .unwrap() as usize;
        assert_eq!(whole.chars().count(), size, "{dep:?}");
        // #685: the text ends with what is attached to the page
        assert!(
            whole.ends_with("😀 bbbbbbbbbbc\n\nAttachments: 0"),
            "{dep:?}"
        );
        // cut before あ, between あ and 😀, after 😀, after the space
        for max in [29_998usize, 29_999, 30_000, 30_001, 7_000] {
            let mut joined = String::new();
            let mut at = 0usize;
            loop {
                let (code, resp) = show_page(&r, "11", json!({"offset": at, "max": max})).await;
                assert_eq!(code, 200, "{dep:?} {max} {at}");
                let item = resp.raw.as_ref().unwrap()["items"][0].clone();
                let part = printed_text(&resp);
                joined.push_str(&part);
                let m = resp.message.clone().unwrap();
                match m.split("--offset ").nth(1) {
                    Some(n) => {
                        // #709: false while more remains
                        assert_eq!(item["complete"], false, "{dep:?} {max}");
                        assert_eq!(item["part"], true, "{dep:?} {max}");
                        let n: usize = n.split(' ').next().unwrap().parse().unwrap();
                        assert_eq!(n, at + part.chars().count(), "{dep:?} {max}: {m}");
                        at = n;
                    }
                    None => {
                        // #709: the last part says so
                        assert_eq!(item["complete"], true, "{dep:?} {max}");
                        // still a part: never a body on its own
                        assert_eq!(item["part"], true, "{dep:?} {max}");
                        assert!(item["offset"].as_u64().unwrap() > 0, "{dep:?} {max}");
                        break;
                    }
                }
            }
            assert_eq!(joined, whole, "{dep:?} {max}");
        }
    }
}

/// #699: the outline lists the page's own headings: not a `#` in a paragraph or a code block;
/// each offset starts its heading in the text printed; at most 500 are listed.
#[tokio::test]
async fn an_outline_lists_the_page_s_own_headings() {
    for dep in BOTH {
        let r = start(dep).await;
        r.mock.lock().unwrap().pages.get_mut("11").unwrap().body = "<p># not a heading</p><h1>Start</h1><p>あ😀</p><ac:structured-macro ac:name=\"code\"><ac:plain-text-body><![CDATA[# x\n#!/bin/sh\n]]></ac:plain-text-body></ac:structured-macro><h2>あ😀 End</h2><p>tail</p>".into();
        let (code, resp) = show_page(&r, "11", json!({"outline": true})).await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        let heads = resp.raw.as_ref().unwrap()["items"][0]["outline"]
            .as_array()
            .unwrap()
            .clone();
        let names: Vec<&str> = heads
            .iter()
            .map(|h| h["heading"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["# Start", "## あ😀 End"], "{dep:?}");
        for h in &heads {
            let name = h["heading"].as_str().unwrap();
            let (_, resp) = show_page(
                &r,
                "11",
                json!({"offset": h["offset"], "max": name.chars().count()}),
            )
            .await;
            assert_eq!(printed_text(&resp), name, "{dep:?}");
        }
        // #827: 500 headings at a time, and the offset the next ones start at, to the last:
        // none, exactly one call's, more, and a last call that is full
        for n in [0, 500, 600, 1000] {
            let many: String = (0..n).map(|i| format!("<h2>H{i}</h2><p>x</p>")).collect();
            r.mock.lock().unwrap().pages.get_mut("11").unwrap().body = many;
            let mut args = json!({"outline": true});
            let mut all: Vec<String> = Vec::new();
            let mut calls = 0;
            loop {
                calls += 1;
                let (code, resp) = show_page(&r, "11", args.clone()).await;
                assert_eq!(code, 200, "{dep:?} {n}: {:?}", resp.error);
                let heads = resp.raw.as_ref().unwrap()["items"][0]["outline"]
                    .as_array()
                    .unwrap()
                    .clone();
                assert!(heads.len() <= 500, "{dep:?} {n}");
                all.extend(
                    heads
                        .iter()
                        .map(|h| h["heading"].as_str().unwrap().to_string()),
                );
                let m = resp.message.unwrap();
                assert!(m.contains(&format!("{n} headings")), "{m}");
                let Some(at) = m.split("the next headings: --outline --offset ").nth(1) else {
                    break;
                };
                let at: u64 = at
                    .split(|c: char| !c.is_ascii_digit())
                    .next()
                    .unwrap()
                    .parse()
                    .unwrap();
                // the next start where the next heading does, in the page shown
                let (_, part) = show_page(&r, "11", json!({"offset": at, "max": 6})).await;
                assert!(printed_text(&part).starts_with("## H"), "{dep:?} {n}");
                args = json!({"outline": true, "offset": at});
            }
            let want: Vec<String> = (0..n).map(|i| format!("## H{i}")).collect();
            assert_eq!(all, want, "{dep:?} {n}");
            assert_eq!(calls, (n as usize).div_ceil(500).max(1), "{dep:?} {n}");
        }
    }
}

/// #699: a page moved out of the target between `/locate` and the read answers as one that is
/// not there, and nothing of it comes back.
#[tokio::test]
async fn a_page_moved_out_before_it_is_shown_answers_as_one_outside_the_target() {
    for dep in BOTH {
        let r = start(dep).await;
        let at = match dep {
            Dep::Cloud => "/wiki/api/v2/pages/41/labels",
            Dep::DataCenter => "/rest/api/content/41",
        };
        r.mock.lock().unwrap().move_after =
            Some((at.to_string(), 1, "41".to_string(), "20".to_string()));
        let (code, resp) = show_page(&r, "41", json!({})).await;
        // #685: in the words of the refusal at `/locate`, for a missing page as for an outside one
        assert_eq!(code, 403, "{dep:?} {:?}", resp.raw);
        assert_eq!(
            resp.error.as_deref(),
            Some("confluence page show is refused: what it would act on is not in the target hb; nothing was done"),
            "{dep:?}"
        );
        let (code2, missing) = show_page(&r, "999", json!({})).await;
        assert_eq!(
            (code2, missing.error),
            (code, resp.error.clone()),
            "{dep:?}"
        );
        assert!(resp
            .raw
            .as_ref()
            .is_none_or(|v| !v.to_string().contains("Writable child")));
    }
}

/// #709: a search that finds nothing prints a line, not JSON; one with a `*` right after a word
/// in Japanese, Chinese or Korean says why it may have found nothing.
#[tokio::test]
async fn an_empty_search_prints_a_line_and_a_cjk_wildcard_a_hint() {
    for dep in BOTH {
        let r = start(dep).await;
        let search = |text: &str| {
            call(
                &r,
                "/x/confluence/page/search",
                json!({ "text": text }),
                "hb",
            )
        };
        let (code, resp) = search("nowhere-to-be-found").await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        assert_eq!(render_target_reply(&resp, false).unwrap(), "(no results)");
        for text in ["テスト*", "設計 文書?", "\"x\" 한국*"] {
            let (code, resp) = search(text).await;
            assert_eq!(code, 200, "{dep:?} {text} {:?}", resp.error);
            let printed = render_target_reply(&resp, false).unwrap();
            assert!(
                printed.starts_with("(no results)\nnothing found; a * after a word in Japanese, Chinese or Korean matches nothing"),
                "{dep:?} {text}: {printed}"
            );
        }
        // a Latin word with a wildcard, or a CJK word without one: no hint
        for text in ["zzz*", "テスト"] {
            let (_, resp) = search(text).await;
            assert_eq!(
                render_target_reply(&resp, false).unwrap(),
                "(no results)",
                "{dep:?} {text}"
            );
        }
        // with results, lines as before
        let (_, resp) = search("Guid*").await;
        let printed = render_target_reply(&resp, false).unwrap();
        assert!(printed.starts_with("10 | HB | "), "{dep:?} {printed}");
    }
}

// #685: attachments

/// The project's targets, and `files`, which may fetch attachments
fn att_targets() -> String {
    format!(
        "{TARGETS}        files:
          space: HB
          read:
            exclude: {{ trees: [20], labels: [secret] }}
          allow: [read, attachment]
"
    )
}

/// A draw.io file with one diagram, `inner` inside it
fn mxfile(inner: &str) -> String {
    format!(
        r#"<mxfile host="app.diagrams.net"><diagram id="d1" name="Page-1">{inner}</diagram></mxfile>"#
    )
}
/// Compressed as draw.io does, made with Python's zlib (see `attachment.rs`'s tests)
const PACKED: &str = include_str!("../src/forge/builtin/testdata/drawio-packed.txt");
const UNPACKED: &str = r#"<mxGraphModel><root><mxCell id="0"/><mxCell id="2" value="Start &amp; end" vertex="1"/></root></mxGraphModel>"#;
const NOTES: &str = "# a\r\nb\n";
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x01\x02";

/// The ids of the attachments of pages outside `files`, by page
struct Atts {
    outside: Vec<(&'static str, String)>,
}

/// Attachments on the site: page 10 (drawio, text, image), 11 (one), 40 (25), 41 (none), and
/// pages outside the target (21 in an excluded tree, 30 by label, 50 in another space).
fn with_atts(r: &Run) -> Atts {
    let mut m = r.mock.lock().unwrap();
    m.attach(
        "10",
        "Login flow",
        "application/vnd.jgraph.mxfile",
        mxfile(PACKED.trim()).as_bytes(),
    );
    m.attach(
        "10",
        "Plain.drawio",
        "application/octet-stream",
        mxfile(UNPACKED).as_bytes(),
    );
    m.attach("10", "notes.md", "text/markdown", NOTES.as_bytes());
    m.attach("10", "shot.png", "image/png", PNG);
    m.attach("11", "one.txt", "text/plain", b"one");
    for i in 0..25 {
        m.attach("40", &format!("f{i:02}.png"), "image/png", b"x");
    }
    let outside = ["21", "30", "50"]
        .into_iter()
        .map(|p| {
            let id = m.attach(p, "secret.txt", "text/plain", SECRET.as_bytes());
            (p, id)
        })
        .collect();
    let body = &mut m.pages.get_mut("10").unwrap().body;
    body.push_str(r#"<ac:structured-macro ac:name="drawio"><ac:parameter ac:name="diagramName">Login flow</ac:parameter><ac:parameter ac:name="revision">2</ac:parameter></ac:structured-macro><p><ac:image><ri:attachment ri:filename="shot.png"/></ac:image></p>"#);
    Atts { outside }
}

async fn att_start(dep: Dep) -> (Run, Atts) {
    let r = start_with(dep, &att_targets(), true).await;
    let a = with_atts(&r);
    (r, a)
}

async fn list_atts(r: &Run, args: Value) -> (u16, ApiResponse) {
    call(r, "/x/confluence/page/attachments", args, "files").await
}

async fn get_att(r: &Run, args: Value) -> (u16, ApiResponse) {
    call(r, "/x/confluence/attachment/get", args, "files").await
}

fn downloads(r: &Run) -> Vec<String> {
    r.mock
        .lock()
        .unwrap()
        .log
        .iter()
        .filter(|l| l.contains("/download/"))
        .cloned()
        .collect()
}

#[tokio::test]
async fn a_page_s_attachments_are_listed_a_line_each_and_paged() {
    for dep in BOTH {
        let (r, _) = att_start(dep).await;
        // none
        let (code, resp) = list_atts(&r, json!({"page": "41"})).await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        assert_eq!(render_target_reply(&resp, false).unwrap(), "(no results)");
        // one
        let (_, resp) = list_atts(&r, json!({"page": "11"})).await;
        let printed = render_target_reply(&resp, false).unwrap();
        let by = match dep {
            Dep::Cloud => "someone (someone)",
            Dep::DataCenter => "Name of someone (someone)",
        };
        assert!(
            printed.ends_with(&format!(
                " | text/plain | 3 bytes | updated 2026-12-01T00:00:00.000Z by {by} | one.txt"
            )) && printed.lines().count() == 1,
            "{dep:?} {printed}"
        );
        // more: a page, the next, and the last
        let mut seen: Vec<String> = Vec::new();
        let mut cursor: Option<String> = None;
        for want in [10, 10, 5] {
            let mut args = json!({"page": "40", "limit": 10});
            if let Some(c) = &cursor {
                args["cursor"] = json!(c);
            }
            let (code, resp) = list_atts(&r, args).await;
            assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
            let printed = render_target_reply(&resp, false).unwrap();
            let lines: Vec<&str> = printed.lines().filter(|l| l.contains(" | ")).collect();
            assert_eq!(lines.len(), want, "{dep:?} {printed}");
            seen.extend(
                lines
                    .iter()
                    .map(|l| l.rsplit(" | ").next().unwrap().to_string()),
            );
            cursor = resp
                .message
                .as_deref()
                .and_then(|m| m.strip_prefix("There is more: add --cursor "))
                .map(String::from);
            assert_eq!(cursor.is_some(), want == 10, "{dep:?} {:?}", resp.message);
            if let Some(c) = &cursor {
                assert!(printed.ends_with(&format!("There is more: add --cursor {c}")));
            }
        }
        let want: Vec<String> = (0..25).map(|i| format!("f{i:02}.png")).collect();
        assert_eq!(seen, want, "{dep:?}");
        // a cursor is this page's listing's only
        let (code, _) = list_atts(&r, json!({"page": "10", "cursor": "c0000"})).await;
        assert_eq!(code, 400, "{dep:?}");
    }
}

/// Attachments of an excluded, outside or missing page are neither listed nor fetched, by id
/// or by name, and the refusal is the same; another page's attachment is not fetched through an
/// allowed page.
#[tokio::test]
async fn attachments_of_a_page_outside_the_target_answer_as_missing() {
    for dep in BOTH {
        let (r, a) = att_start(dep).await;
        let mut cases: Vec<(&str, String)> = a.outside.clone();
        cases.push(("999", "att1".into()));
        for (page, id) in &cases {
            for (path, args) in [
                ("/x/confluence/page/attachments", json!({"page": page})),
                (
                    "/x/confluence/attachment/get",
                    json!({"page": page, "id": id}),
                ),
                (
                    "/x/confluence/attachment/get",
                    json!({"page": page, "name": "secret.txt"}),
                ),
            ] {
                let (code, resp) = call(&r, path, args.clone(), "files").await;
                assert_eq!(code, 403, "{dep:?} {path} {args}");
                let e = resp.error.unwrap();
                assert!(e.contains("not in the target files"), "{e}");
                assert!(!e.contains(SECRET), "{e}");
            }
        }
        // an allowed page, another page's attachment, or none of that name: one answer, the
        // same as for a page outside the target
        let outside = get_att(&r, json!({"page": "21", "name": "secret.txt"})).await;
        for args in [
            json!({"page": "10", "id": a.outside[0].1}),
            json!({"page": "10", "name": "secret.txt"}),
            json!({"page": "10", "name": "no-such-file"}),
        ] {
            let (code, resp) = get_att(&r, args.clone()).await;
            assert_eq!(code, outside.0, "{dep:?} {args}");
            assert_eq!(resp.error, outside.1.error, "{dep:?} {args}");
        }
        assert!(downloads(&r).is_empty(), "{dep:?} {:?}", downloads(&r));
        // a target without `attachment` lists but does not fetch
        let (code, _) = call(
            &r,
            "/x/confluence/page/attachments",
            json!({"page": "10"}),
            "plain",
        )
        .await;
        assert_eq!(code, 200, "{dep:?}");
        let (code, resp) = call(
            &r,
            "/x/confluence/attachment/get",
            json!({"page": "10", "name": "notes.md"}),
            "plain",
        )
        .await;
        assert_eq!(code, 403, "{dep:?}");
        assert!(resp.error.unwrap().contains("not allowed"));
        // one of --name and --id
        for args in [
            json!({"page": "10"}),
            json!({"page": "10", "name": "a", "id": "b"}),
        ] {
            let (code, _) = get_att(&r, args).await;
            assert_eq!(code, 400, "{dep:?}");
        }
    }
}

/// What the agent gets: text printed, or written byte for byte; a binary saved by its name; a
/// draw.io diagram as XML, compressed or plain, by the name its macro shows.
#[tokio::test]
async fn an_attachment_reaches_the_agent_as_text_bytes_or_diagram_xml() {
    use sekimore_relay::cli::agent::sidecars::{deliver_file, FileOut};
    for dep in BOTH {
        let (r, _) = att_start(dep).await;
        let dir = tempfile::tempdir().unwrap();
        let (code, resp) = get_att(&r, json!({"page": "10", "name": "notes.md"})).await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        let printed = deliver_file(&resp, &FileOut::default(), false).unwrap();
        assert!(printed.ends_with("# a\nb"), "{dep:?} {printed:?}");
        let f = FileOut {
            out: Some("n.md".into()),
            force: false,
            base: Some(dir.path().to_path_buf()),
        };
        deliver_file(&resp, &f, false).unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("n.md")).unwrap(),
            NOTES.as_bytes()
        );
        // binary, by id
        let id = resp.raw.as_ref().unwrap()["items"][0]["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(!id.is_empty());
        let (_, list) = list_atts(&r, json!({"page": "10"})).await;
        let png_id = list.raw.unwrap()["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["name"] == "shot.png")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let (code, resp) = get_att(&r, json!({"page": "10", "id": png_id})).await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        // saved under the files directory by its own name
        let f = FileOut {
            out: None,
            force: false,
            base: Some(dir.path().to_path_buf()),
        };
        let png = dir.path().join("shot.png");
        assert!(deliver_file(&resp, &f, false)
            .unwrap()
            .starts_with(&format!("wrote {} (11 bytes, image/png)", png.display())));
        assert_eq!(std::fs::read(&png).unwrap(), PNG);
        // draw.io: compressed, by the macro's name (no extension); plain, with `.drawio` after
        let (code, resp) = get_att(&r, json!({"page": "10", "name": "Login flow"})).await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        let it = &resp.raw.as_ref().unwrap()["items"][0];
        assert_eq!(it["drawio"], "expanded");
        assert_eq!(it["text"], mxfile(UNPACKED));
        assert!(deliver_file(&resp, &FileOut::default(), false)
            .unwrap()
            .contains("value=\"Start &amp; end\""));
        let (_, resp) = get_att(&r, json!({"page": "10", "name": "Plain"})).await;
        let it = &resp.raw.as_ref().unwrap()["items"][0];
        assert_eq!(
            (&it["name"], &it["drawio"]),
            (&json!("Plain.drawio"), &json!("plain"))
        );
        assert_eq!(it["text"], mxfile(UNPACKED));
        // the downloads were the page's own, made from the page and the name
        let d = downloads(&r);
        assert!(
            d.iter().all(|l| l.contains("/download/attachments/10/")),
            "{dep:?} {d:?}"
        );
        assert!(d.iter().any(|l| l.ends_with("/Login%20flow")), "{d:?}");
    }
}

/// `attachment_max`: under it and at it, returned; over it, refused before the download when
/// the listing says so, and while reading when the listing said less.
#[tokio::test]
async fn an_attachment_over_the_cap_is_refused() {
    for dep in BOTH {
        let r = start_full(dep, &att_targets(), true, None, None, Some(10)).await;
        with_atts(&r);
        {
            let mut m = r.mock.lock().unwrap();
            m.attach("11", "nine.txt", "text/plain", b"123456789");
            m.attach("11", "ten.txt", "text/plain", b"1234567890");
            m.attach("11", "eleven.txt", "text/plain", b"12345678901");
            m.attach("11", "liar.txt", "text/plain", b"12345678901");
            m.atts.last_mut().unwrap().said = Some(5);
        }
        for (name, ok) in [
            ("nine.txt", true),
            ("ten.txt", true),
            ("eleven.txt", false),
            ("liar.txt", false),
        ] {
            let (code, resp) = get_att(&r, json!({"page": "11", "name": name})).await;
            if ok {
                assert_eq!(code, 200, "{dep:?} {name} {:?}", resp.error);
            } else {
                assert_eq!(code, 413, "{dep:?} {name}");
                let e = resp.error.unwrap();
                assert!(e.contains("larger than the 10 bytes"), "{e}");
            }
        }
        let d = downloads(&r);
        assert!(
            !d.iter().any(|l| l.ends_with("/eleven.txt")),
            "listed too large: not fetched {d:?}"
        );
        assert!(d.iter().any(|l| l.ends_with("/liar.txt")), "{d:?}");
    }
}

/// From memory: Cloud may send a download to its media host. The sidecar does not follow it,
/// and says where only by its host (the rest carries a token).
#[tokio::test]
async fn a_download_sent_elsewhere_is_not_followed() {
    for dep in BOTH {
        let (r, _) = att_start(dep).await;
        r.mock.lock().unwrap().redirect = true;
        let (code, resp) = get_att(&r, json!({"page": "10", "name": "shot.png"})).await;
        assert_eq!(code, 502, "{dep:?}");
        let e = resp.error.unwrap();
        assert!(e.contains("media.example.net") && e.contains(HOST), "{e}");
        assert!(
            !e.contains("SECRET-TOKEN") && !audit(&r).contains("SECRET-TOKEN"),
            "{e}"
        );
        assert!(!r
            .mock
            .lock()
            .unwrap()
            .log
            .iter()
            .any(|l| l.contains("/file/abc")));
    }
}

/// #666: under a context path, both calls go there.
#[tokio::test]
async fn attachments_under_a_context_path() {
    let r = start_at(
        Dep::DataCenter,
        &att_targets(),
        true,
        Some(("/confluence", "/confluence")),
    )
    .await;
    with_atts(&r);
    let (code, resp) = list_atts(&r, json!({"page": "11"})).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(ids(&resp).len(), 1);
    let (code, resp) = get_att(&r, json!({"page": "10", "name": "notes.md"})).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let log = r.mock.lock().unwrap().log.join("\n");
    assert!(
        log.contains("GET /confluence/rest/api/content/11/child/attachment"),
        "{log}"
    );
    assert!(
        log.contains("GET /confluence/download/attachments/10/notes.md"),
        "{log}"
    );
}

/// `page show` ends with what is attached: none, a few (those its text uses marked), more than
/// it names; and a list it could not read in one line, the page still shown.
#[tokio::test]
async fn a_page_shows_what_is_attached_to_it() {
    for dep in BOTH {
        let (r, _) = att_start(dep).await;
        let show = |page: &'static str| {
            call(
                &r,
                "/x/confluence/page/show",
                json!({"page": page}),
                "files",
            )
        };
        let (code, resp) = show("41").await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        assert!(
            printed_text(&resp).ends_with("\n\nAttachments: 0"),
            "{dep:?}"
        );
        let (_, resp) = show("10").await;
        let text = printed_text(&resp);
        let n = mxfile(PACKED.trim()).len();
        let tail = format!(
            "Attachments: 4\n- Login flow | application/vnd.jgraph.mxfile | {n} bytes | referenced\n- Plain.drawio | application/octet-stream | {} bytes\n- notes.md | text/markdown | 7 bytes\n- shot.png | image/png | 11 bytes | referenced",
            mxfile(UNPACKED).len()
        );
        assert!(text.ends_with(&tail), "{dep:?}\n{text}");
        assert!(
            text.contains("[drawio: Login flow]") && !text.contains("revision"),
            "{text}"
        );
        assert!(text.contains("![shot.png](attachment: shot.png)"), "{text}");
        assert_eq!(
            resp.raw.as_ref().unwrap()["items"][0]["attachments"]["count"],
            4
        );
        let (_, resp) = show("40").await;
        let text = printed_text(&resp);
        let lines: Vec<&str> = text.lines().filter(|l| l.starts_with("- f")).collect();
        assert_eq!(lines.len(), 20, "{dep:?}");
        assert!(
            text.ends_with("\n- f19.png | image/png | 1 bytes\n5 more: page attachments --target files --page 40"),
            "{dep:?} {text}"
        );
        r.mock.lock().unwrap().atts_refused = true;
        let (code, resp) = show("10").await;
        assert_eq!(code, 200, "{dep:?}");
        let text = printed_text(&resp);
        assert!(
            text.lines()
                .last()
                .unwrap()
                .starts_with("Attachments: could not be read (")
                && text.contains("(403)"),
            "{dep:?} {text}"
        );
    }
}

/// The largest file the cap takes reaches the agent whole, through the sidecar's reply and the
/// gateway, on both deployments.
#[tokio::test]
async fn the_largest_attachment_reaches_the_agent_whole() {
    use sekimore_relay::cli::agent::sidecars::{deliver_file, FileOut};
    let max = builtin::attachment::MAX_MAX;
    let bytes: Vec<u8> = (0..max).map(|i| (i % 251) as u8).collect();
    for dep in BOTH {
        let r = start_full(dep, &att_targets(), true, None, None, Some(max)).await;
        r.mock
            .lock()
            .unwrap()
            .attach("11", "big.bin", "application/octet-stream", &bytes);
        let (code, resp) = get_att(&r, json!({"page": "11", "name": "big.bin"})).await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        let dir = tempfile::tempdir().unwrap();
        let f = FileOut {
            out: None,
            force: false,
            base: Some(dir.path().to_path_buf()),
        };
        deliver_file(&resp, &f, false).unwrap();
        assert!(
            std::fs::read(dir.path().join("big.bin")).unwrap() == bytes,
            "{dep:?}"
        );
    }
}

/// #685: what a listing carries that is not the page's own — another page's attachment (by its
/// `pageId` / `container`), one not current — is never shown, nor fetched.
#[tokio::test]
async fn a_listing_shows_the_page_s_own_current_attachments_only() {
    for dep in BOTH {
        let (r, _) = att_start(dep).await;
        r.mock.lock().unwrap().stray = true;
        let (code, resp) = list_atts(&r, json!({"page": "11"})).await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        for json in [false, true] {
            let printed = render_target_reply(&resp, json).unwrap();
            assert!(printed.contains("one.txt"), "{dep:?} {printed}");
            assert!(
                !printed.contains("stray-secret") && !printed.contains("old.txt"),
                "{dep:?} {printed}"
            );
        }
        let (_, resp) = call(
            &r,
            "/x/confluence/page/show",
            json!({"page": "11"}),
            "files",
        )
        .await;
        let text = printed_text(&resp);
        assert!(
            text.ends_with("Attachments: 1\n- one.txt | text/plain | 3 bytes"),
            "{dep:?} {text}"
        );
        for name in ["stray-secret.txt", "old.txt"] {
            let (code, _) = get_att(&r, json!({"page": "11", "name": name})).await;
            assert_eq!(code, 403, "{dep:?} {name}");
        }
        assert!(downloads(&r).is_empty(), "{dep:?}");
    }
}

/// #685: a download sent to a page of Confluence's own (its sign-in page) says to check the
/// credential.
#[tokio::test]
async fn a_download_sent_to_sign_in_says_so() {
    for dep in BOTH {
        let (r, _) = att_start(dep).await;
        r.mock.lock().unwrap().login = true;
        let (code, resp) = get_att(&r, json!({"page": "10", "name": "shot.png"})).await;
        assert_eq!(code, 502, "{dep:?}");
        let e = resp.error.unwrap();
        assert!(e.contains("sign-in page") && e.contains("sgw check"), "{e}");
    }
}

/// #714: in Markdown and text, a page another names is named — title and id — only when it is
/// inside the target; one outside (excluded, another space), by `ri:page`, by this site's address
/// or in a macro's parameters, is "a page outside the target" with nothing of it. The macros
/// described say what they show and how to see it. Raw is the storage as it is.
#[tokio::test]
async fn links_and_macros_name_only_what_is_inside_the_target() {
    for dep in BOTH {
        let r = start(dep).await;
        r.mock.lock().unwrap().pages.get_mut("11").unwrap().body = concat!(
            r#"<p>A <ac:link><ri:page ri:content-title="Writable"/></ac:link>"#,
            r#" B <ac:link><ri:page ri:content-title="Secret child"/><ac:plain-text-link-body><![CDATA[secret]]></ac:plain-text-link-body></ac:link>"#,
            r#" C <ac:link><ri:page ri:content-title="Secret child"/></ac:link>"#,
            r#" D <ac:link><ri:page ri:space-key="XX" ri:content-title="Other space"/></ac:link>"#,
            r#" E <a href="https://wiki.test/wiki/spaces/HB/pages/40/Writable">w</a>"#,
            r#" F <a href="https://wiki.test/wiki/spaces/HB/pages/21/Secret+child">s</a>"#,
            r#" G <a href="https://wiki.test/pages/viewpage.action?pageId=50"></a></p>"#,
            r#"<ac:structured-macro ac:name="jira"><ac:parameter ac:name="key">OPS-1</ac:parameter><ac:parameter ac:name="serverId">abc-123</ac:parameter></ac:structured-macro>"#,
            r#"<ac:structured-macro ac:name="status"><ac:parameter ac:name="title">Done</ac:parameter><ac:parameter ac:name="colour">Green</ac:parameter></ac:structured-macro>"#,
            r#"<ac:structured-macro ac:name="children"/>"#,
            r#"<ac:structured-macro ac:name="children"><ac:parameter ac:name="page"><ac:link><ri:page ri:content-title="Writable"/></ac:link></ac:parameter></ac:structured-macro>"#,
            r#"<ac:structured-macro ac:name="children"><ac:parameter ac:name="page"><ac:link><ri:page ri:content-title="Secret child"/></ac:link></ac:parameter></ac:structured-macro>"#,
            r#"<ac:structured-macro ac:name="pagetree"><ac:parameter ac:name="root">@self</ac:parameter></ac:structured-macro>"#,
            r#"<ac:structured-macro ac:name="recently-updated"/>"#,
            r#"<ac:structured-macro ac:name="view-file"><ac:parameter ac:name="name"><ri:attachment ri:filename="spec.pdf"/></ac:parameter></ac:structured-macro>"#,
            r#"<ac:structured-macro ac:name="view-file"><ac:parameter ac:name="name"><ri:attachment ri:filename="hidden.pdf"><ri:page ri:content-title="Secret child"/></ri:attachment></ac:parameter></ac:structured-macro>"#,
            r#"<ac:structured-macro ac:name="code"><ac:parameter ac:name="language">sh</ac:parameter><ac:plain-text-body><![CDATA[make]]></ac:plain-text-body></ac:structured-macro>"#,
        )
        .into();
        let show = |format: &str| {
            call(
                &r,
                "/x/confluence/page/show",
                json!({"page": "11", "format": format}),
                "hb",
            )
        };
        let (code, resp) = show("markdown").await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        let md = printed_text(&resp);
        for want in [
            "A [Writable](page: Writable, id 40)",
            "B secret (page outside the target)",
            "C (page outside the target)",
            "D (page outside the target)",
            "E [w](page: Writable, id 40)",
            "F s (page outside the target)",
            "G (page outside the target)",
            "[jira: OPS-1]",
            "[status: Done (Green)]",
            "[child pages: page children --target hb --under 11]",
            "[child pages: page children --target hb --under 40]",
            "[child pages of a page outside the target]",
            "[page tree: page tree --target hb --under 11]",
            "[recently updated pages: page list --target hb --sort updated]",
            "[view-file: spec.pdf]",
            "[view-file: a file of a page outside the target]",
            "```sh\nmake\n```",
        ] {
            assert!(md.contains(want), "{dep:?} {want}\n---\n{md}");
        }
        let (_, resp) = show("text").await;
        let text = printed_text(&resp);
        for want in [
            "A Writable B secret (page outside the target) C (page outside the target) D (page outside the target) E w F s G",
            "[jira: OPS-1]",
            "[child pages of a page outside the target]",
            "[view-file: a file of a page outside the target]",
        ] {
            assert!(text.contains(want), "{dep:?} {want}\n---\n{text}");
        }
        for resp in [show("markdown").await.1, show("text").await.1] {
            for json in [false, true] {
                let out = render_target_reply(&resp, json).unwrap();
                for not in [
                    "Secret child",
                    "Secret+child",
                    "pages/21",
                    "Other space",
                    "pageId=50",
                    "hidden.pdf",
                    "abc-123",
                    "\"21\"",
                ] {
                    assert!(!out.contains(not), "{dep:?} {not}\n---\n{out}");
                }
            }
        }
        // raw is the storage as it is, to edit
        let (_, resp) = show("raw").await;
        assert!(resp.raw.unwrap()["items"][0]["storage"]
            .as_str()
            .unwrap()
            .contains("Secret child"));
    }
}

/// #827: every page a body names is looked up, in its order (once each): the 21st and later
/// are named, not said to be outside the target. One the service's rate turns away (429), and
/// those after it, are "not looked up", never "outside", and nothing of them is said; in
/// Markdown and in text.
#[tokio::test]
async fn every_page_named_is_looked_up() {
    for dep in BOTH {
        let r = start(dep).await;
        {
            let mut m = r.mock.lock().unwrap();
            let mut body = String::new();
            for i in 0..45 {
                let id = format!("{}", 300 + i);
                m.pages.insert(
                    id,
                    page("HB", Some("10"), &format!("Named {i:02}"), &["public"]),
                );
                body.push_str(&format!(
                    r#"<p><ac:link><ri:page ri:content-title="Named {i:02}"/></ac:link></p>"#
                ));
            }
            // and one named twice: looked up once
            body.push_str(r#"<p><ac:link><ri:page ri:content-title="Named 00"/></ac:link></p>"#);
            m.pages.get_mut("11").unwrap().body = body;
        }
        let titled = |r: &Run| {
            r.mock
                .lock()
                .unwrap()
                .full
                .iter()
                .filter(|l| l.contains("title=Named"))
                .count()
        };
        let before = titled(&r);
        let (code, resp) = show_page(&r, "11", json!({})).await;
        assert_eq!(code, 200, "{:?}", resp.error);
        let md = printed_text(&resp);
        for i in 0..45 {
            let want = format!("[Named {i:02}](page: Named {i:02}, id {})", 300 + i);
            assert!(md.contains(&want), "{dep:?} {want}\n{md}");
        }
        assert!(
            !md.contains("outside the target") && !md.contains("not looked up"),
            "{md}"
        );
        assert_eq!(titled(&r) - before, 45, "{dep:?}");
        let (_, again) = show_page(&r, "11", json!({})).await;
        assert_eq!(printed_text(&again), md);

        // the 23rd turned away: it and the rest not looked up, in both formats
        for format in ["markdown", "text"] {
            r.mock.lock().unwrap().limited_on = Some("title=Named%2022".into());
            let (code, resp) = show_page(&r, "11", json!({"format": format})).await;
            assert_eq!(code, 200, "{dep:?} {format}: {:?}", resp.error);
            let out = printed_text(&resp);
            assert!(out.contains("Named 21"), "{dep:?} {format}: {out}");
            for i in 22..45 {
                assert!(
                    !out.contains(&format!("Named {i}")),
                    "{dep:?} {format} {i}: {out}"
                );
            }
            assert_eq!(
                out.matches("(page not looked up)").count(),
                23,
                "{dep:?} {format}: {out}"
            );
            assert!(
                !out.contains("outside the target"),
                "{dep:?} {format}: {out}"
            );
        }

        // more than one call looks up (200): the rest not looked up, none outside
        {
            let mut m = r.mock.lock().unwrap();
            let mut body = String::new();
            for i in 0..205 {
                let id = format!("{}", 400 + i);
                m.pages.insert(
                    id,
                    page("HB", Some("10"), &format!("Many {i:03}"), &["public"]),
                );
                body.push_str(&format!(
                    r#"<p><ac:link><ri:page ri:content-title="Many {i:03}"/></ac:link></p>"#
                ));
            }
            m.pages.get_mut("11").unwrap().body = body;
        }
        let (code, resp) = show_page(&r, "11", json!({})).await;
        assert_eq!(code, 200, "{:?}", resp.error);
        let md = printed_text(&resp);
        assert!(md.contains("[Many 199](page: Many 199, id 599)"), "{dep:?}");
        assert!(
            !md.contains("Many 200") && !md.contains("outside the target"),
            "{dep:?}"
        );
        assert_eq!(md.matches("(page not looked up)").count(), 5, "{dep:?}");
    }
}

/// #715: with `relay.redact`, a page's secrets are masked in its text and its storage form,
/// the reply counts them, and a body that carries the placeholder back is not written.
#[tokio::test]
async fn a_page_s_secrets_are_masked_in_text_and_storage_and_not_written_back() {
    use sekimore_relay::redact::PLACEHOLDER;
    for dep in BOTH {
        let r = start_with(dep, &format!("{TARGETS}  redact: secrets\n"), true).await;
        r.mock.lock().unwrap().pages.get_mut("40").unwrap().body = concat!(
            "<p><strong>Password:</strong> Hunter22x</p>",
            "<p>key <code>AKIAIOSFODNN7EXAMPLE</code></p>",
            "<table><tbody><tr><th><p>Item</p></th><th><p>Value</p></th></tr>",
            "<tr><td><p>API token</p></td><td><p>tk-9a8b7c6d5e</p></td></tr></tbody></table>",
            "<table><tbody><tr><th>User</th><th>Secret</th></tr><tr><td>svc</td><td>sv-4c3b2a19</td></tr></tbody></table>",
        )
        .into();
        for (args, form) in [
            (json!({"page": "40"}), "text"),
            (json!({"page": "40", "storage": true}), "storage"),
        ] {
            let (code, resp) = call(&r, "/x/confluence/page/show", args, "hb").await;
            assert_eq!(code, 200, "{dep:?} {form}: {:?}", resp.error);
            let shown = render_target_reply(&resp, false).unwrap();
            let raw = resp.raw.as_ref().unwrap().to_string();
            for s in ["Hunter22x", "AKIAIOSFODNN7EXAMPLE", "tk-9a8b7c6d5e"] {
                assert!(
                    !shown.contains(s) && !raw.contains(s),
                    "{dep:?} {form}: {s} in {shown}"
                );
            }
            // a column of secrets: storage keeps the table (the text loses its rows: docs)
            if form == "storage" {
                assert!(!raw.contains("sv-4c3b2a19"), "{dep:?}: {raw}");
            }
            assert!(shown.contains(PLACEHOLDER), "{dep:?} {form}: {shown}");
            assert!(
                resp.message
                    .as_deref()
                    .unwrap_or_default()
                    .contains("value(s) that look like secrets"),
                "{dep:?} {form}: {:?}",
                resp.message
            );
        }
        assert!(audit(&r).contains("secrets_masked"));

        // the storage form sent back as it was shown: refused, nothing written
        let body = format!("<p><strong>Password:</strong> {PLACEHOLDER}</p>");
        let (code, resp) = call(
            &r,
            "/x/confluence/page/update",
            json!({"page": "41", "body": body}),
            "hb",
        )
        .await;
        assert_eq!(code, 400, "{dep:?}: {:?}", resp.raw);
        let e = resp.error.unwrap();
        assert!(
            e.contains("cannot write it whole") && e.contains("ask a person"),
            "{e}"
        );
        assert!(writes(&r).is_empty(), "{dep:?}: {:?}", writes(&r));
    }
}

/// #714: in text, a table row is one line, a cell's paragraphs joined, so the masker matches a
/// column's header to its values: a "Password" column is masked in text as in Markdown, at the
/// agent's output.
#[tokio::test]
async fn a_secret_column_is_masked_in_text_too() {
    for dep in BOTH {
        let r = start_with(dep, &format!("{TARGETS}  redact: secrets\n"), true).await;
        r.mock.lock().unwrap().pages.get_mut("40").unwrap().body = concat!(
            "<table><tbody><tr><th><p>Item</p></th><th><p>Password</p></th></tr>",
            "<tr><td><p>db</p><p>primary</p></td><td><p>sv-4c3b2a19</p></td></tr>",
            "<tr><td><p>cache</p></td><td><p>zq-77x1k3m9</p><p>rotated</p></td></tr>",
            "</tbody></table>",
        )
        .into();
        for format in ["text", "markdown"] {
            let (code, resp) = call(
                &r,
                "/x/confluence/page/show",
                json!({"page": "40", "format": format}),
                "hb",
            )
            .await;
            assert_eq!(code, 200, "{dep:?} {format}: {:?}", resp.error);
            let shown = render_target_reply(&resp, false).unwrap();
            for s in ["sv-4c3b2a19", "zq-77x1k3m9"] {
                assert!(!shown.contains(s), "{dep:?} {format}: {s} in {shown}");
            }
            assert!(
                shown.contains("db / primary") || format == "markdown",
                "{dep:?} {shown}"
            );
        }
    }
}

/// #717: one target `t` in HB, with `read` and `write` as written, granted reading and comments.
fn titled(read: &str, write: &str) -> String {
    format!(
        r#"
      confluence:
        t:
          space: HB
          read: {read}
          write: {write}
          allow: [read, comment]
"#
    )
}

/// #717: the title lookups the mock was asked
fn title_reads(r: &Run) -> usize {
    r.mock
        .lock()
        .unwrap()
        .log
        .iter()
        .filter(|l| l.ends_with(" /wiki/api/v2/pages") || l.ends_with(" /rest/api/content"))
        .filter(|l| l.starts_with("GET "))
        .count()
}

async fn show(r: &Run, id: &str) -> (u16, ApiResponse) {
    call(r, "/x/confluence/page/show", json!({"page": id}), "t").await
}

fn add(r: &Run, id: &str, parent: &str, title: &str) {
    r.mock
        .lock()
        .unwrap()
        .pages
        .insert(id.into(), page("HB", Some(parent), title, &["public"]));
}

/// #717: a tree by id, by title and by title path: each held as the page id it names, and
/// `sgw check` shows each title → id.
#[tokio::test]
async fn a_tree_by_title_or_title_path_is_held_as_its_id() {
    for dep in BOTH {
        let r = start_with(
            dep,
            &titled(
                r#"{ trees: [Guide, 20], exclude: { trees: ["Guide/Labelled secret", Home/Secret tree/Secret child] } }"#,
                "{ trees: [Writable] }",
            ),
            true,
        )
        .await;
        for (id, code) in [
            ("10", 200),
            ("11", 200),
            ("20", 200),
            ("30", 403),
            ("21", 403),
            ("1", 403),
        ] {
            let (got, resp) = show(&r, id).await;
            assert_eq!(got, code, "{dep:?} {id}: {:?}", resp.error);
        }
        let (_, resp) = call(&r, "/x/confluence/page/list", json!({}), "t").await;
        let listed = ids(&resp);
        assert!(listed.contains(&"11".to_string()), "{dep:?} {listed:?}");
        assert!(!listed.iter().any(|i| i == "30" || i == "21" || i == "1"));
        // writing: write.trees by title
        for (id, code) in [("41", 200), ("11", 403)] {
            let (got, _) = call(
                &r,
                "/x/confluence/page/comment",
                json!({"page": id, "text": "x"}),
                "t",
            )
            .await;
            assert_eq!(got, code, "{dep:?} comment on {id}");
        }
        // resolved once since the gateway started
        let asked = title_reads(&r);
        let _ = show(&r, "11").await;
        assert_eq!(title_reads(&r), asked, "{dep:?}: resolved again");
        assert!(audit(&r).contains("target_resolved"));
        // sgw check
        let said = r.sidecar.verify("case-confluence").await.unwrap();
        for part in [
            "target t: read.trees \"Guide\" → 10",
            "read.exclude.trees \"Guide/Labelled secret\" → 30",
            "read.exclude.trees \"Home/Secret tree/Secret child\" → 21",
            "write.trees \"Writable\" → 40",
        ] {
            assert!(said.contains(part), "{dep:?} {part}: {said}");
        }
        assert!(!said.contains('\n'), "{said}");
    }
}

/// #739: `/verify` resolves every target's titles side by side with what it read shared: two
/// targets naming the same pages look each title up once, and each says what it resolved.
#[tokio::test]
async fn targets_naming_the_same_titles_share_the_lookups() {
    for dep in BOTH {
        let one = r#"{ trees: [Guide], exclude: { trees: ["Guide/Labelled secret"] } }"#;
        let targets = format!(
            r#"
      confluence:
        t:
          space: HB
          read: {one}
          allow: [read]
        u:
          space: HB
          read: {one}
          allow: [read]
"#
        );
        let r = start_with(dep, &targets, true).await;
        let before = title_reads(&r);
        let said = r.sidecar.verify("case-confluence").await.unwrap();
        // "Guide", then "Labelled secret": once each, not once per target
        assert_eq!(title_reads(&r) - before, 2, "{dep:?}: {said}");
        for t in ["t", "u"] {
            assert!(
                said.contains(&format!("target {t}: read.trees \"Guide\" → 10")),
                "{dep:?} {t}: {said}"
            );
        }
    }
}

/// #717: a string of digits is a title, never the page with that id.
#[tokio::test]
async fn an_all_digit_title_is_a_title() {
    for dep in BOTH {
        let r = start_with(
            dep,
            &titled(r#"{ trees: [10], exclude: { trees: ["2026"] } }"#, "{}"),
            true,
        )
        .await;
        add(&r, "80", "10", "2026");
        add(&r, "2026", "10", "Year");
        assert_eq!(show(&r, "80").await.0, 403, "{dep:?}");
        assert_eq!(show(&r, "2026").await.0, 200, "{dep:?}");
        let said = r.sidecar.verify("case-confluence").await.unwrap();
        assert!(
            said.contains("read.exclude.trees \"2026\" → 80"),
            "{dep:?} {said}"
        );
    }
}

/// #717: a title that names no page narrows an allow list, and closes the target where it
/// excludes; the agent is told the target is closed, not which title.
#[tokio::test]
async fn a_title_not_found_narrows_an_allow_list_and_closes_an_exclusion() {
    for dep in BOTH {
        // allow: narrowed without it, re-asked on each call while it does not resolve
        let r = start_with(dep, &titled("{ trees: [Guide, Nowhere] }", "{}"), true).await;
        assert_eq!(show(&r, "11").await.0, 200, "{dep:?}");
        assert_eq!(show(&r, "21").await.0, 403, "{dep:?}");
        let asked = title_reads(&r);
        let _ = show(&r, "11").await;
        assert_eq!(
            title_reads(&r),
            asked,
            "{dep:?}: asked again within a minute"
        );
        let e = r.sidecar.verify("case-confluence").await.unwrap_err();
        assert!(
            e.message.contains("target t: read.trees \"Guide\" → 10")
                && e.message.contains(
                    "read.trees \"Nowhere\" is not resolved (no page in HB is titled \"Nowhere\")"
                )
                && e.message.contains("fix it in config.yml"),
            "{dep:?} {}",
            e.message
        );
        assert!(audit(&r).contains("target_unresolved"));

        // allow, none resolved: closed, never the whole space
        let r = start_with(dep, &titled("{ trees: [Nowhere] }", "{}"), true).await;
        for path in ["page/show", "page/list", "page/tree"] {
            let (code, resp) = call(
                &r,
                &format!("/x/confluence/{path}"),
                json!({"page": "10"}),
                "t",
            )
            .await;
            assert_eq!(code, 403, "{dep:?} {path}: {:?}", resp.raw);
        }

        // exclude: nothing is read, and the sidecar is not called past the resolution
        let r = start_with(
            dep,
            &titled("{ trees: [10], exclude: { trees: [Nowhere] } }", "{}"),
            true,
        )
        .await;
        let (code, resp) = show(&r, "11").await;
        assert_eq!(code, 403, "{dep:?}");
        let e = resp.error.unwrap();
        assert!(
            e.contains("the target t names a page tree that could not be found"),
            "{e}"
        );
        assert!(
            !e.contains("Nowhere"),
            "the excluded title is the operator's: {e}"
        );
        let (code, _) = call(&r, "/x/confluence/page/list", json!({}), "t").await;
        assert_eq!(code, 403);
        let (code, _) = call(
            &r,
            "/x/confluence/page/comment",
            json!({"page": "11", "text": "x"}),
            "t",
        )
        .await;
        assert_eq!(code, 403);
        let log = r.mock.lock().unwrap().log.join("\n");
        assert!(
            !log.contains("/11") && !log.contains("search"),
            "{dep:?} {log}"
        );
        let a = audit(&r);
        assert!(a.contains("target_closed") && a.contains("Nowhere"), "{a}");
        let e = r.sidecar.verify("case-confluence").await.unwrap_err();
        assert!(
            e.message
                .contains("read.exclude.trees \"Nowhere\" is not resolved")
                && e.message
                    .contains("nothing on the target is read or written"),
            "{}",
            e.message
        );

        // write trees, none resolved: writing is closed, not read.trees in their place
        let r = start_with(
            dep,
            &titled("{ trees: [Guide] }", "{ trees: [Nowhere] }"),
            true,
        )
        .await;
        assert_eq!(show(&r, "11").await.0, 200, "{dep:?}");
        for id in ["11", "41"] {
            let (code, _) = call(
                &r,
                "/x/confluence/page/comment",
                json!({"page": id, "text": "x"}),
                "t",
            )
            .await;
            assert_eq!(code, 403, "{dep:?} {id}");
        }
        assert!(writes(&r).is_empty());

        // could not ask: the call's error, not a closed target, and nothing kept
        let r = start_with(
            dep,
            &titled("{ exclude: { trees: [Secret tree] } }", "{}"),
            false,
        )
        .await;
        let (code, resp) = show(&r, "11").await;
        assert_eq!(code, 503, "{dep:?} {:?}", resp.error);
        assert!(!resp.error.unwrap_or_default().contains("closed"));
        let a = audit(&r);
        assert!(
            !a.contains("target_unresolved") && !a.contains("target_closed"),
            "{a}"
        );

        // write's own exclusion: reading goes on, writing stops
        let r = start_with(
            dep,
            &titled("{}", "{ exclude: { trees: [Nowhere] } }"),
            true,
        )
        .await;
        assert_eq!(show(&r, "11").await.0, 200, "{dep:?}");
        let (code, _) = call(
            &r,
            "/x/confluence/page/comment",
            json!({"page": "41", "text": "x"}),
            "t",
        )
        .await;
        assert_eq!(code, 403, "{dep:?}");
        assert!(writes(&r).is_empty());
    }
}

/// #717: a page renamed or moved after its title was resolved keeps its id's rule while the
/// gateway runs; `sgw check` says the title no longer resolves, and a gateway started again
/// closes the target (exclude) or narrows it (allow).
#[tokio::test]
async fn a_renamed_or_moved_page_keeps_its_id_until_resolved_again() {
    let targets = titled(
        "{ trees: [Guide, Writable], exclude: { trees: [Secret tree, Writable/Writable child] } }",
        "{}",
    );
    for dep in BOTH {
        let r = start_with(dep, &targets, true).await;
        assert_eq!(show(&r, "21").await.0, 403);
        assert_eq!(show(&r, "11").await.0, 200);
        {
            let mut m = r.mock.lock().unwrap();
            m.pages.get_mut("20").unwrap().title = "Renamed".into();
            m.pages.get_mut("10").unwrap().title = "Guide renamed".into();
            // moved: no longer under Writable, still the excluded page
            m.pages.get_mut("41").unwrap().parent = Some("11".into());
        }
        // the ids hold
        assert_eq!(show(&r, "21").await.0, 403, "{dep:?} renamed exclusion");
        assert_eq!(show(&r, "41").await.0, 403, "{dep:?} moved exclusion");
        assert_eq!(show(&r, "11").await.0, 200, "{dep:?} renamed allow");
        let e = r.sidecar.verify("case-confluence").await.unwrap_err();
        for part in [
            "read.trees \"Guide\" is not resolved",
            "read.exclude.trees \"Secret tree\" is not resolved",
            "read.exclude.trees \"Writable/Writable child\" is not resolved",
            "no page directly under page 40 is titled \"Writable child\"",
        ] {
            assert!(e.message.contains(part), "{dep:?} {part}: {}", e.message);
        }
        // started again on the same site: an exclusion that does not resolve closes the target
        let again = start_with(dep, &targets, true).await;
        {
            let mut m = again.mock.lock().unwrap();
            m.pages.get_mut("20").unwrap().title = "Renamed".into();
        }
        assert_eq!(show(&again, "41").await.0, 403, "{dep:?}");
        // moved before a start: an excluded path that no longer holds closes the target
        let moved = start_with(dep, &targets, true).await;
        moved
            .mock
            .lock()
            .unwrap()
            .pages
            .get_mut("41")
            .unwrap()
            .parent = Some("11".into());
        assert_eq!(show(&moved, "11").await.0, 403, "{dep:?}");
        assert!(audit(&moved).contains("target_closed"));
        // an allow path that no longer holds narrows: the other tree is still read
        let narrowed = start_with(
            dep,
            &titled("{ trees: [Guide/Writable, Home/Secret tree] }", "{}"),
            true,
        )
        .await;
        narrowed
            .mock
            .lock()
            .unwrap()
            .pages
            .get_mut("40")
            .unwrap()
            .parent = Some("1".into());
        assert_eq!(show(&narrowed, "21").await.0, 200, "{dep:?}");
        assert_eq!(show(&narrowed, "41").await.0, 403, "{dep:?}");
        // an allow title that does not resolve narrows: Writable's tree is still read
        let narrowed = start_with(dep, &titled("{ trees: [Guide, Writable] }", "{}"), true).await;
        narrowed
            .mock
            .lock()
            .unwrap()
            .pages
            .get_mut("10")
            .unwrap()
            .title = "Gone".into();
        assert_eq!(show(&narrowed, "41").await.0, 200, "{dep:?}");
        assert_eq!(show(&narrowed, "11").await.0, 403, "{dep:?}");
    }
}

/// #717: a title that names more than one page does not resolve: a title twice in the space, or
/// a title holding `/` that is also the path of another page.
#[tokio::test]
async fn an_ambiguous_title_or_path_does_not_resolve() {
    for dep in BOTH {
        let r = start_with(
            dep,
            &titled("{ exclude: { trees: [Guide child] } }", "{}"),
            true,
        )
        .await;
        add(&r, "81", "40", "Guide child");
        assert_eq!(show(&r, "10").await.0, 403, "{dep:?}");
        let e = r.sidecar.verify("case-confluence").await.unwrap_err();
        assert!(
            e.message
                .contains("more than one page in HB is titled \"Guide child\""),
            "{}",
            e.message
        );

        // `/` always separates: a title holding one is written `\/`
        for (written, excluded, read) in [
            (r#"Guide/Writable"#, "41", "11"),
            (r#""Guide\\/Writable""#, "83", "41"),
        ] {
            let r = start_with(
                dep,
                &titled(&format!("{{ exclude: {{ trees: [{written}] }} }}"), "{}"),
                true,
            )
            .await;
            add(&r, "82", "1", "Guide/Writable");
            add(&r, "83", "82", "Under the slash");
            assert_eq!(show(&r, excluded).await.0, 403, "{dep:?} {written}");
            assert_eq!(show(&r, read).await.0, 200, "{dep:?} {written}");
        }

        // a title is matched as written: the service matching another case is not taken
        let r = start_with(
            dep,
            &titled("{ trees: [10], exclude: { trees: [guide child] } }", "{}"),
            true,
        )
        .await;
        assert_eq!(show(&r, "11").await.0, 403, "{dep:?}: closed");
        let e = r.sidecar.verify("case-confluence").await.unwrap_err();
        assert!(
            e.message
                .contains("no page in HB is titled \"guide child\""),
            "{}",
            e.message
        );

        // a path's part is a child of the one before: a title twice in the space is told apart
        let r = start_with(
            dep,
            &titled("{ exclude: { trees: [Writable/Guide child] } }", "{}"),
            true,
        )
        .await;
        add(&r, "81", "40", "Guide child");
        assert_eq!(show(&r, "81").await.0, 403, "{dep:?}");
        assert_eq!(show(&r, "11").await.0, 200, "{dep:?}");
    }
}

/// #827: a title many pages share is looked up page by page to the last: the one at the path's
/// place resolves whatever the number of others (exactly one page of them, more pages, a last
/// page that is full), and the lookups follow the service's next link.
#[tokio::test]
async fn a_title_many_pages_share_resolves_past_a_page_of_them() {
    for dep in BOTH {
        for (others, reads) in [(24, 1), (40, 2), (49, 2), (60, 3), (250, 11)] {
            let r = start_with(
                dep,
                &titled("{ exclude: { trees: [Writable/Dup] } }", "{}"),
                true,
            )
            .await;
            for i in 0..others {
                add(&r, &format!("{}", 20000 + i), "11", "Dup");
            }
            add(&r, "990", "40", "Dup");
            let dup = |r: &Run| {
                r.mock
                    .lock()
                    .unwrap()
                    .full
                    .iter()
                    .filter(|l| l.contains("title=Dup"))
                    .cloned()
                    .collect::<Vec<_>>()
            };
            let before = dup(&r).len();
            let said = r.sidecar.verify("case-confluence").await;
            if others >= 250 {
                // more than are read back: refused as such, with what to do
                let e = said.unwrap_err().message;
                assert!(
                    e.contains("more than 250 pages in HB are titled \"Dup\"")
                        && e.contains("name it by its page id"),
                    "{dep:?}: {e}"
                );
                assert_eq!(dup(&r).len() - before, reads, "{dep:?}");
                continue;
            }
            let said = said.unwrap_or_else(|e| panic!("{dep:?} {others}: {}", e.message));
            assert!(
                said.contains("read.exclude.trees \"Writable/Dup\" → 990"),
                "{dep:?} {others}: {said}"
            );
            let asked = dup(&r)[before..].to_vec();
            assert_eq!(asked.len(), reads, "{dep:?} {others}: {asked:?}");
            let key = if dep == Dep::Cloud { "cursor" } else { "start" };
            for (n, l) in asked.iter().enumerate().skip(1) {
                assert!(l.ends_with(&format!("&{key}={}", 25 * n)), "{dep:?}: {l}");
            }
            assert_eq!(show(&r, "990").await.0, 403, "{dep:?} {others}");
            assert_eq!(show(&r, "20000").await.0, 200, "{dep:?} {others}");
        }
    }
}

/// #717: Data Center under a context path resolves there too.
#[tokio::test]
async fn titles_resolve_under_a_context_path() {
    let r = start_at(
        Dep::DataCenter,
        &titled(
            "{ trees: [Guide], exclude: { trees: [Guide/Labelled secret] } }",
            "{}",
        ),
        true,
        Some(("/confluence/", "/confluence")),
    )
    .await;
    assert_eq!(show(&r, "11").await.0, 200);
    assert_eq!(show(&r, "30").await.0, 403);
    let said = r.sidecar.verify("case-confluence").await.unwrap();
    assert!(
        said.contains("read.exclude.trees \"Guide/Labelled secret\" → 30"),
        "{said}"
    );
    let log = r.mock.lock().unwrap().log.clone();
    assert!(
        log.iter().all(|l| l
            .split(' ')
            .nth(1)
            .unwrap()
            .starts_with("/confluence/rest/api/")),
        "{log:?}"
    );
}

/// #717: `page tree` gives each page's title path, as a target's `trees` takes it.
#[tokio::test]
async fn a_tree_gives_each_page_s_title_path() {
    for dep in BOTH {
        let r = start(dep).await;
        // a `/` in a title is written `\/` in a path
        r.mock
            .lock()
            .unwrap()
            .pages
            .insert("12".into(), page("HB", Some("11"), "Q1/Q2", &["public"]));
        let (code, resp) = call(&r, "/x/confluence/page/tree", json!({}), "hb").await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        let paths: Vec<String> = resp.raw.as_ref().unwrap()["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["path"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            paths,
            [
                "Home",
                "Home/Guide",
                "Home/Guide/Guide child",
                "Home/Guide/Moving",
                "Home/Guide/Writable"
            ],
            "{dep:?}"
        );
        let (code, resp) = call(&r, "/x/confluence/page/tree", json!({"under": "11"}), "hb").await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        let paths: Vec<&str> = resp.raw.as_ref().unwrap()["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["path"].as_str().unwrap())
            .collect();
        assert_eq!(paths, ["Guide child", r"Guide child/Q1\/Q2"], "{dep:?}");
    }
}

/// #717: what a tree's YAML becomes: a number is an id, anything else a number is not.
#[test]
fn a_tree_s_yaml_number_is_an_id_and_a_string_a_title() {
    let sock = Path::new("/run/s/confluence/plugin.sock");
    let with = |trees: &str| -> Result<(), String> {
        sekimore_relay::config::parse(
            Path::new("t.yml"),
            &config(
                sock,
                Dep::Cloud,
                &titled(&format!("{{ trees: {trees} }}"), "{}"),
            ),
        )
        .map_err(|e| e.to_string())?
        .resolve()
        .map(|_| ())
        .map_err(|e| e.to_string())
    };
    for ok in [
        "[10]",
        "[\"10\"]",
        "[Guide/Team]",
        "[\"2026\"]",
        "Guide",
        "[0123]",
    ] {
        assert!(with(ok).is_ok(), "{ok}: {:?}", with(ok));
    }
    // what each spelling becomes, through the YAML the gateway reads
    let tree = |trees: &str| {
        let r = sekimore_relay::config::parse(
            Path::new("t.yml"),
            &config(
                sock,
                Dep::Cloud,
                &titled(&format!("{{ trees: {trees} }}"), "{}"),
            ),
        )
        .unwrap()
        .resolve()
        .unwrap();
        let t = r.project.targets.iter().find(|t| t.name == "t").unwrap();
        let s = sekimore_relay::forge::builtin::confluence::Settings::parse(&t.settings).unwrap();
        s.read.trees
    };
    use sekimore_relay::forge::builtin::confluence::Tree;
    assert_eq!(tree("[10]"), [Tree::Id("10".into())]);
    // YAML reads a leading zero as a string: a title, which `sgw check` shows does not resolve
    assert_eq!(tree("[0123]"), [Tree::Title("0123".into())]);
    assert_eq!(tree("[\"10\"]"), [Tree::Title("10".into())]);
    assert_eq!(tree("Guide/Team"), [Tree::Title("Guide/Team".into())]);
    for (bad, says) in [
        ("[1e3]", "is not a page id"),
        ("[-1]", "is not a page id"),
        ("[99999999999999999999999]", "invalid type: integer"),
        ("[\"a//b\"]", "is not a title path"),
        ("[true]", "a list of page ids"),
    ] {
        let e = with(bad).unwrap_err();
        assert!(e.contains(says), "{bad}: {e}");
    }
}

/// #717: an exclusion is held to what it named before. A page made to take its title — its
/// parent renamed, a decoy path built under the old name — does not let the page it named be
/// read, after a restart or after a re-resolution while running; `sgw check` fails.
#[tokio::test]
async fn a_decoy_that_takes_an_excluded_title_does_not_open_the_page_it_named() {
    let targets = titled("{ exclude: { trees: [Writable/Writable child] } }", "{}");
    for dep in BOTH {
        let state = tempfile::tempdir().unwrap();
        let decoy = |r: &Run| {
            let mut m = r.mock.lock().unwrap();
            m.pages.get_mut("40").unwrap().title = "Writable old".into();
            m.pages
                .insert("90".into(), page("HB", Some("1"), "Writable", &["public"]));
            m.pages.insert(
                "91".into(),
                page("HB", Some("90"), "Writable child", &["public"]),
            );
        };
        let r = start_kept(dep, &targets, state.path(), None).await;
        assert_eq!(show(&r, "41").await.0, 403, "{dep:?}");
        assert_eq!(show(&r, "11").await.0, 200, "{dep:?}");
        // started again, the decoy in place, asked again (as 10 minutes on)
        let again = start_kept(dep, &targets, state.path(), Some(Duration::ZERO)).await;
        decoy(&again);
        for id in ["41", "91"] {
            let (code, resp) = show(&again, id).await;
            assert_eq!(code, 403, "{dep:?} {id}: {:?}", resp.raw);
        }
        assert_eq!(show(&again, "11").await.0, 200, "{dep:?}");
        assert!(audit(&again).contains("target_changed"));
        let e = again.sidecar.verify("case-confluence").await.unwrap_err();
        assert!(
            e.message.starts_with(
                "target t: read.exclude.trees \"Writable/Writable child\" names page 91 now and page 41 before"
            ),
            "{dep:?} the failure first: {}",
            e.message
        );
        // `sekimore-relay check`: the sidecar's line is red, which makes check exit 1
        let (line, bad) = sekimore_relay::cli::operator::sidecar_line(
            "confluence",
            &again.sidecar,
            "case-confluence",
        )
        .await;
        assert!(bad, "{line}");
        assert!(
            line.contains("names page 91 now and page 41 before"),
            "{line}"
        );

        // while running: asked again, the same hold
        let state = tempfile::tempdir().unwrap();
        let live = start_kept(dep, &targets, state.path(), Some(Duration::ZERO)).await;
        assert_eq!(show(&live, "41").await.0, 403, "{dep:?}");
        decoy(&live);
        for id in ["41", "91"] {
            assert_eq!(show(&live, id).await.0, 403, "{dep:?} {id}");
        }
        // a write tree that names another page: nothing is written there
        let state = tempfile::tempdir().unwrap();
        let w = titled("{}", "{ trees: [Writable] }");
        let first = start_kept(dep, &w, state.path(), None).await;
        let (code, _) = call(
            &first,
            "/x/confluence/page/comment",
            json!({"page": "41", "text": "x"}),
            "t",
        )
        .await;
        assert_eq!(code, 200, "{dep:?}");
        let second = start_kept(dep, &w, state.path(), Some(Duration::ZERO)).await;
        decoy(&second);
        for id in ["41", "91"] {
            let (code, _) = call(
                &second,
                "/x/confluence/page/comment",
                json!({"page": id, "text": "x"}),
                "t",
            )
            .await;
            assert_eq!(code, 403, "{dep:?} {id}");
        }
        assert_eq!(
            show(&second, "41").await.0,
            200,
            "reading is not narrowed by write trees"
        );
    }
}

/// #717: calls that arrive together on a target not yet resolved wait for one resolution.
#[tokio::test]
async fn calls_that_arrive_together_resolve_once() {
    let targets = titled(
        "{ trees: [Guide], exclude: { trees: [Guide/Labelled secret] } }",
        "{}",
    );
    for dep in BOTH {
        let one = start_with(dep, &targets, true).await;
        let _ = show(&one, "11").await;
        let once = title_reads(&one);
        let many = start_with(dep, &targets, true).await;
        let calls = (0..6).map(|_| show(&many, "11"));
        for (code, _) in futures_util::future::join_all(calls).await {
            assert_eq!(code, 200, "{dep:?}");
        }
        assert_eq!(title_reads(&many), once, "{dep:?}");
    }
}

/// #717: the agent's refusal on a closed target, as `sgw-agent` prints it (`sgw-agent: <error>`)
#[tokio::test]
async fn the_agent_is_told_a_target_is_closed_not_why() {
    let r = start_with(
        Dep::Cloud,
        &titled("{ exclude: { trees: [Nowhere] } }", "{}"),
        true,
    )
    .await;
    let (code, resp) = call(&r, "/x/confluence/page/list", json!({}), "t").await;
    assert_eq!(code, 403);
    assert!(!resp.ok);
    assert_eq!(
        resp.error.as_deref(),
        Some("confluence page list is refused: the target t names a page tree that could not be found, so it is closed until a human fixes it (`sgw check` says which); nothing was done")
    );
    assert!(
        render_target_reply(&resp, false).is_none(),
        "no items to print"
    );
}

/// #727: with `relay.redact`, a page shown in parts is masked whole first, in every format: a
/// secret across a cut is masked in both parts, the parts join to the masked whole, and the
/// outline's offsets are of the masked text.
#[tokio::test]
async fn a_page_in_parts_is_masked_whole_and_the_parts_join() {
    let gh = format!("ghp_{}", "a1B2".repeat(9));
    for dep in BOTH {
        let r = start_with(dep, &format!("{TARGETS}  redact: secrets\n"), true).await;
        r.mock.lock().unwrap().pages.get_mut("40").unwrap().body = format!(
            "<h1>Access</h1><p>password: Hunter22x and the token {gh} here</p><h2>Keys</h2><pre>-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----</pre><h2>End</h2><p>last words</p>"
        );
        for format in ["markdown", "text", "raw"] {
            let show = |more: Value| {
                let mut a = json!({"page": "40", "format": format});
                for (k, v) in more.as_object().unwrap() {
                    a[k] = v.clone();
                }
                a
            };
            let (code, resp) = call(&r, "/x/confluence/page/show", show(json!({})), "hb").await;
            assert_eq!(code, 200, "{dep:?} {format}: {:?}", resp.error);
            let key = if format == "raw" { "storage" } else { "text" };
            let whole = resp.raw.unwrap()["items"][0][key]
                .as_str()
                .unwrap()
                .to_string();
            for s in ["Hunter22x", &gh[..], "MIIEvQ"] {
                assert!(!whole.contains(s), "{dep:?} {format}: {s} in {whole}");
            }
            for max in [9, 23, 40] {
                let (mut joined, mut offset) = (String::new(), 0usize);
                loop {
                    let (code, resp) = call(
                        &r,
                        "/x/confluence/page/show",
                        show(json!({"offset": offset, "max": max})),
                        "hb",
                    )
                    .await;
                    assert_eq!(code, 200, "{dep:?} {format} {max}: {:?}", resp.error);
                    let shown = render_target_reply(&resp, false).unwrap();
                    for s in ["Hunter", "22x", &gh[..12], "MIIEvQ", "BADANB"] {
                        assert!(
                            !shown.contains(s),
                            "{dep:?} {format} {max} at {offset}: {s} in {shown}"
                        );
                    }
                    let it = &resp.raw.unwrap()["items"][0];
                    let part = it[key].as_str().unwrap();
                    joined.push_str(part);
                    offset += part.chars().count();
                    if it["complete"] == true {
                        break;
                    }
                    assert_eq!(it["part"], true);
                }
                assert_eq!(joined, whole, "{dep:?} {format} {max}");
            }
            // the outline: each offset is where its heading starts in the masked text
            let (code, resp) = call(
                &r,
                "/x/confluence/page/show",
                show(json!({"outline": true})),
                "hb",
            )
            .await;
            assert_eq!(code, 200, "{dep:?} {format}: {:?}", resp.error);
            let outline = resp.raw.unwrap()["items"][0]["outline"]
                .as_array()
                .unwrap()
                .clone();
            assert_eq!(outline.len(), 3, "{dep:?} {format}: {outline:?}");
            for o in &outline {
                let at = o["offset"].as_u64().unwrap() as usize;
                let rest: String = whole.chars().skip(at).take(3).collect();
                let want = if format == "raw" { "<h" } else { "#" };
                assert!(rest.starts_with(want), "{dep:?} {format}: {o} → {rest:?}");
            }
        }
    }
}

/// #727: an outline's heading is what the masked page shows at its offset: a heading in a table
/// cell under `Password`, or inside a key block, is masked as the body is, in every format.
#[tokio::test]
async fn an_outline_heading_is_masked_as_the_page_shows_it() {
    use sekimore_relay::redact::PLACEHOLDER;
    for dep in BOTH {
        let r = start_with(dep, &format!("{TARGETS}  redact: secrets\n"), true).await;
        r.mock.lock().unwrap().pages.get_mut("40").unwrap().body = concat!(
            "<h1>Access</h1>",
            "<table><tbody><tr><th>Password</th><td><h3>Hunter22x</h3></td></tr></tbody></table>",
            "<h2>Password: Tr0ub4dor9</h2>",
            // three columns: the heading's cell is followed by another
            "<table><tbody><tr><th>Password</th><td><h3>Sw0rdf1sh9</h3></td><td>x</td></tr></tbody></table>",
            "<table><tbody><tr><th>Password</th><td><h3>Prod</h3><p>Pl0ugh5x9</p></td></tr></tbody></table>",
            "<h2>End</h2>"
        )
        .into();
        for format in ["markdown", "text", "raw"] {
            let key = if format == "raw" { "storage" } else { "text" };
            let (_, resp) = call(
                &r,
                "/x/confluence/page/show",
                json!({"page": "40", "format": format}),
                "hb",
            )
            .await;
            let whole = resp.raw.unwrap()["items"][0][key]
                .as_str()
                .unwrap()
                .to_string();
            let (code, resp) = call(
                &r,
                "/x/confluence/page/show",
                json!({"page": "40", "format": format, "outline": true}),
                "hb",
            )
            .await;
            assert_eq!(code, 200, "{dep:?} {format}: {:?}", resp.error);
            let shown = render_target_reply(&resp, false).unwrap();
            for s in ["Hunter22x", "Tr0ub4dor9", "Sw0rdf1sh9", "Pl0ugh5x9"] {
                assert!(!shown.contains(s), "{dep:?} {format}: {s} in {shown}");
                assert!(
                    !whole.contains(s),
                    "{dep:?} {format}: {s} in the body {whole}"
                );
            }
            for o in resp.raw.unwrap()["items"][0]["outline"].as_array().unwrap() {
                let at = o["offset"].as_u64().unwrap() as usize;
                let h = o["heading"].as_str().unwrap();
                let there: String = whole.chars().skip(at).collect();
                if format == "raw" {
                    // words made from the markup: the placeholder where the page is masked
                    assert!(
                        there.starts_with("<h")
                            || (h == PLACEHOLDER && there.starts_with(PLACEHOLDER)),
                        "{dep:?}: {o} at {there:.40}"
                    );
                } else {
                    assert!(there.starts_with(h), "{dep:?} {format}: {o} at {there:.60}");
                }
            }
        }
    }
}

/// #717: a decoy at the excluded title's place, every way a page is read
fn decoy(r: &Run) {
    let mut m = r.mock.lock().unwrap();
    m.pages.get_mut("40").unwrap().title = "Writable old".into();
    m.pages
        .insert("90".into(), page("HB", Some("1"), "Writable", &["public"]));
    m.pages.insert(
        "91".into(),
        page("HB", Some("90"), "Writable child", &["public"]),
    );
}

fn item_ids(resp: &ApiResponse) -> Vec<String> {
    resp.raw
        .as_ref()
        .and_then(|r| r["items"].as_array().cloned())
        .unwrap_or_default()
        .iter()
        .map(|i| i["id"].as_str().unwrap_or_default().to_string())
        .collect()
}

/// #717: after a restart with a decoy in place, the page an exclusion named is left out of every
/// way to read it, and `sekimore-relay check` is red.
#[tokio::test]
async fn a_decoy_opens_the_excluded_page_through_no_command() {
    let targets = titled("{ exclude: { trees: [Writable/Writable child] } }", "{}");
    for dep in BOTH {
        let state = tempfile::tempdir().unwrap();
        let r = start_kept(dep, &targets, state.path(), None).await;
        assert_eq!(show(&r, "41").await.0, 403);
        let again = start_kept(dep, &targets, state.path(), Some(Duration::ZERO)).await;
        decoy(&again);
        assert_eq!(show(&again, "41").await.0, 403, "{dep:?} show");
        for (path, args) in [
            ("page/list", json!({})),
            ("page/search", json!({"text": "Writable"})),
            ("page/tree", json!({})),
            ("page/children", json!({"under": "40"})),
        ] {
            let (code, resp) = call(&again, &format!("/x/confluence/{path}"), args, "t").await;
            assert_eq!(code, 200, "{dep:?} {path} {:?}", resp.error);
            let ids = item_ids(&resp);
            assert!(
                !ids.contains(&"41".to_string()) && !ids.contains(&"91".to_string()),
                "{dep:?} {path} {ids:?}"
            );
        }
        let (line, bad) = sekimore_relay::cli::operator::sidecar_line(
            "confluence",
            &again.sidecar,
            "case-confluence",
        )
        .await;
        assert!(bad, "{line}");
    }
}

/// #717: a renamed exclusion closes the target; a newcomer that takes its title is excluded
/// with the page it named, while running and after a restart.
#[tokio::test]
async fn a_renamed_exclusion_and_a_newcomer_with_its_title_are_both_excluded() {
    let targets = titled("{ exclude: { trees: [Secret tree] } }", "{}");
    for dep in BOTH {
        let state = tempfile::tempdir().unwrap();
        let r = start_kept(dep, &targets, state.path(), Some(Duration::ZERO)).await;
        assert_eq!(show(&r, "21").await.0, 403);
        assert_eq!(show(&r, "11").await.0, 200);
        r.mock.lock().unwrap().pages.get_mut("20").unwrap().title = "Renamed".into();
        assert_eq!(
            show(&r, "11").await.0,
            403,
            "{dep:?} closed while unresolved"
        );
        add(&r, "95", "1", "Secret tree");
        add(&r, "96", "95", "New child");
        for id in ["21", "20", "95", "96"] {
            assert_eq!(show(&r, id).await.0, 403, "{dep:?} {id}");
        }
        assert_eq!(show(&r, "11").await.0, 200, "{dep:?}");
        let (line, bad) = sekimore_relay::cli::operator::sidecar_line(
            "confluence",
            &r.sidecar,
            "case-confluence",
        )
        .await;
        assert!(bad, "{line}");
        // started again; the rename and the newcomer seen when it asks again
        let again = start_kept(dep, &targets, state.path(), Some(Duration::ZERO)).await;
        {
            let mut m = again.mock.lock().unwrap();
            m.pages.get_mut("20").unwrap().title = "Renamed".into();
        }
        add(&again, "95", "1", "Secret tree");
        for id in ["21", "20", "95"] {
            assert_eq!(show(&again, id).await.0, 403, "{dep:?} restart {id}");
        }
        let (_, bad) = sekimore_relay::cli::operator::sidecar_line(
            "confluence",
            &again.sidecar,
            "case-confluence",
        )
        .await;
        assert!(bad);
    }
}

/// #717: what a name named is recorded when the gateway starts, so a decoy made before the
/// target's first call does not take it.
#[tokio::test]
async fn a_decoy_before_the_first_call_does_not_take_the_exclusion() {
    let targets = titled("{ exclude: { trees: [Writable/Writable child] } }", "{}");
    for dep in BOTH {
        let state = tempfile::tempdir().unwrap();
        // the start binds the exclusion; a decoy made before the first call, seen when the
        // gateway asks again, is excluded with it
        let r = start_kept(dep, &targets, state.path(), Some(Duration::ZERO)).await;
        decoy(&r);
        for id in ["41", "91"] {
            assert_eq!(show(&r, id).await.0, 403, "{dep:?} {id}");
        }
        // `sgw check` records too: a check before the gateway's first round binds the same
        let state = tempfile::tempdir().unwrap();
        let checked = start_any(
            dep,
            &targets,
            true,
            None,
            None,
            None,
            Some((state.path(), None, false)),
        )
        .await;
        checked.sidecar.verify("case-confluence").await.unwrap();
        let later = start_any(
            dep,
            &targets,
            true,
            None,
            None,
            None,
            Some((state.path(), None, false)),
        )
        .await;
        decoy(&later);
        for id in ["41", "91"] {
            assert_eq!(show(&later, id).await.0, 403, "{dep:?} {id}");
        }
    }
}

/// #717: until the gateway has resolved a target, its calls are refused
#[tokio::test]
async fn a_target_not_yet_resolved_is_closed() {
    let targets = titled("{ exclude: { trees: [Secret tree] } }", "{}");
    let state = tempfile::tempdir().unwrap();
    let r = start_any(
        Dep::Cloud,
        &targets,
        false,
        None,
        None,
        None,
        Some((state.path(), None, true)),
    )
    .await;
    let (code, resp) = show(&r, "11").await;
    assert_eq!(code, 503, "{:?}", resp.error);
    let e = resp.error.unwrap();
    assert!(
        e.contains("the target t is closed until the gateway has resolved"),
        "{e}"
    );
    assert!(!e.contains("Secret"), "{e}");
}

/// #717: a record that cannot be read, holds anything but page ids, or cannot be written closes
/// the target, and `sgw check` says why.
#[tokio::test]
async fn a_record_that_cannot_be_kept_closes_the_target() {
    let targets = titled("{ exclude: { trees: [Writable/Writable child] } }", "{}");
    for dep in BOTH {
        for bad in [
            "{",
            "[1,2]",
            r#"{"confluence\tt\tread.exclude.trees\tWritable/Writable child": ["abc"]}"#,
        ] {
            let state = tempfile::tempdir().unwrap();
            std::fs::write(state.path().join("resolved-names.json"), bad).unwrap();
            let r = start_kept(dep, &targets, state.path(), None).await;
            let (code, resp) = show(&r, "11").await;
            assert_eq!(code, 503, "{dep:?} {bad} {:?}", resp.error);
            let (line, red) = sekimore_relay::cli::operator::sidecar_line(
                "confluence",
                &r.sidecar,
                "case-confluence",
            )
            .await;
            assert!(
                red && line.contains("record of what its titles resolved to"),
                "{line}"
            );
        }
        // a state directory that is not there: nothing can be written
        let state = tempfile::tempdir().unwrap();
        let r = start_kept(dep, &targets, &state.path().join("gone"), None).await;
        assert_eq!(show(&r, "11").await.0, 503, "{dep:?}");
    }
}

/// #717: without `write`, writing goes where `read.trees` names: that is held to what it named
/// before too.
#[tokio::test]
async fn read_trees_that_writing_uses_are_held_too() {
    let w = titled("{ trees: [Writable] }", "{}");
    for dep in BOTH {
        let state = tempfile::tempdir().unwrap();
        let first = start_kept(dep, &w, state.path(), None).await;
        let (c, _) = call(
            &first,
            "/x/confluence/page/comment",
            json!({"page": "41", "text": "x"}),
            "t",
        )
        .await;
        assert_eq!(c, 200);
        let second = start_kept(dep, &w, state.path(), Some(Duration::ZERO)).await;
        decoy(&second);
        for id in ["41", "91"] {
            let (c, _) = call(
                &second,
                "/x/confluence/page/comment",
                json!({"page": id, "text": "x"}),
                "t",
            )
            .await;
            assert_eq!(c, 403, "{dep:?} {id}");
        }
    }
}

/// #717: a `page tree` path, copied into an exclusion, names that page: odd titles included
#[tokio::test]
async fn a_tree_path_copied_into_an_exclusion_names_that_page() {
    use sekimore_relay::forge::builtin::confluence::titles::{escape, split};
    let odd = [
        ("80", "Q1/Q2"),
        ("81", r"a\b"),
        ("82", r"x\"),
        ("83", "/"),
        ("84", " pad "),
        ("85", "a\tb"),
        ("86", "é\\/漢"),
        ("87", "😀/😀"),
    ];
    for dep in BOTH {
        let r = start(dep).await;
        for (id, t) in odd {
            add(&r, id, "11", t);
        }
        let (code, resp) = call(&r, "/x/confluence/page/tree", json!({"under": "11"}), "hb").await;
        assert_eq!(code, 200, "{dep:?} {:?}", resp.error);
        let items = resp.raw.as_ref().unwrap()["items"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(items.len(), odd.len() + 1);
        for i in &items[1..] {
            let id = i["id"].as_str().unwrap();
            let title = odd.iter().find(|(x, _)| *x == id).unwrap().1;
            let path = i["path"].as_str().unwrap();
            assert_eq!(
                split(path).unwrap(),
                ["Guide child", title],
                "{dep:?} {path:?}"
            );
        }
        for (id, t) in odd {
            let path = format!("Guide/Guide child/{}", escape(t));
            let yaml = serde_json::to_string(&path).unwrap();
            let r = start_with(
                dep,
                &titled(&format!("{{ exclude: {{ trees: [{yaml}] }} }}"), "{}"),
                true,
            )
            .await;
            for (i2, t2) in odd {
                add(&r, i2, "11", t2);
            }
            assert_eq!(show(&r, id).await.0, 403, "{dep:?} {path:?}");
            assert_eq!(show(&r, "11").await.0, 200, "{dep:?} {path:?}");
        }
    }
}

// ---- #827: no item-count caps: every page of what a call needs ----------------------------

/// The requests the mock saw, with their query, that hold `part`
fn asked(r: &Run, part: &str) -> Vec<String> {
    r.mock
        .lock()
        .unwrap()
        .full
        .iter()
        .filter(|l| l.contains(part))
        .cloned()
        .collect()
}

/// #827: a Cloud page's labels are read page by page to the last: a page whose admitting label
/// is on its sixth page of labels is in a target narrowed by labels (none, exactly one page,
/// more pages, a last page that is full).
#[tokio::test]
async fn a_cloud_page_s_labels_are_read_to_the_last_page() {
    for (labels, reads) in [(0usize, 1usize), (250, 1), (251, 2), (500, 2), (1300, 6)] {
        let r = start(Dep::Cloud).await;
        {
            let mut m = r.mock.lock().unwrap();
            let mut l: Vec<String> = (0..labels.saturating_sub(1))
                .map(|i| format!("l{i:04}"))
                .collect();
            if labels > 0 {
                l.push("public".into());
            }
            let mut p = page("HB", Some("10"), "Many labels", &[]);
            p.labels = l;
            m.pages.insert("500".into(), p);
        }
        let (code, resp) = call(
            &r,
            "/x/confluence/page/show",
            json!({"page": "500"}),
            "public",
        )
        .await;
        assert_eq!(
            code,
            if labels > 0 { 200 } else { 403 },
            "{labels}: {:?}",
            resp.error
        );
        // each time the page is read (to place it, to show it), every page of its labels
        let got = asked(&r, "/wiki/api/v2/pages/500/labels");
        let firsts = got.iter().filter(|l| !l.contains("cursor=")).count();
        assert!(firsts > 0, "{labels}: {got:?}");
        assert_eq!(got.len(), firsts * reads, "{labels}: {got:?}");
        for k in 1..reads {
            assert!(
                got.iter()
                    .any(|l| l.ends_with(&format!("cursor={}", 250 * k))),
                "{labels}: {got:?}"
            );
        }
    }
}

/// #827: a Cloud page more than 250 levels deep has its ancestors read on from the topmost one
/// a call gives, so a target narrowed to a tree takes it (a call that is not full, exactly
/// full, more, the last full).
#[tokio::test]
async fn a_cloud_page_s_ancestors_are_read_past_one_call() {
    // (levels under page 10, calls per read of the ancestors); the ancestors are 1, 10 and the
    // levels above the deepest
    for (depth, calls) in [(10usize, 1usize), (248, 1), (249, 2), (260, 2), (499, 3)] {
        let r = start(Dep::Cloud).await;
        {
            let mut m = r.mock.lock().unwrap();
            let mut parent = "10".to_string();
            for i in 0..depth {
                let id = format!("{}", 3000 + i);
                m.pages.insert(
                    id.clone(),
                    page("HB", Some(&parent), &format!("Level {i}"), &["public"]),
                );
                parent = id;
            }
        }
        let deepest = format!("{}", 3000 + depth - 1);
        let (code, resp) = call(
            &r,
            "/x/confluence/page/show",
            json!({"page": deepest}),
            "guide",
        )
        .await;
        assert_eq!(code, 200, "{depth}: {:?}", resp.error);
        let got = asked(&r, "/ancestors?limit=250");
        let firsts = got
            .iter()
            .filter(|l| l.contains(&format!("/pages/{deepest}/ancestors")))
            .count();
        assert!(firsts > 0, "{depth}: {got:?}");
        assert_eq!(got.len(), firsts * calls, "{depth}: {got:?}");
    }
}

/// #827: `attachment get` looks through every page of a page's attachments: one on the 23rd
/// page of them (two a page) is found by name and by id.
#[tokio::test]
async fn an_attachment_past_many_pages_of_them_is_found() {
    for dep in BOTH {
        let (r, _) = att_start(dep).await;
        let last = {
            let mut m = r.mock.lock().unwrap();
            m.att_cap = Some(2);
            let mut last = String::new();
            for i in 0..45 {
                last = m.attach(
                    "41",
                    &format!("f{i:02}.txt"),
                    "text/plain",
                    format!("file {i}").as_bytes(),
                );
            }
            last
        };
        for args in [
            json!({"page": "41", "name": "f44.txt"}),
            json!({"page": "41", "id": last}),
        ] {
            let (code, resp) = get_att(&r, args.clone()).await;
            assert_eq!(code, 200, "{dep:?} {args}: {:?}", resp.error);
            let out = render_target_reply(&resp, false).unwrap();
            assert!(out.contains("file 44"), "{dep:?} {args}: {out}");
        }
        // a name no page of them has: read to the last page, then not found
        let before = asked(&r, "attachment").len();
        let (code, _) = get_att(&r, json!({"page": "41", "name": "nope.txt"})).await;
        assert_ne!(code, 200, "{dep:?}");
        let pages = asked(&r, "attachment").len() - before;
        assert!(pages >= 23, "{dep:?}: {pages}");
        // more pages than one call looks through (100): refused as such, not as missing
        {
            let mut m = r.mock.lock().unwrap();
            m.att_cap = Some(1);
            for i in 45..120 {
                m.attach("41", &format!("f{i:03}.txt"), "text/plain", b"x");
            }
        }
        let (code, resp) = get_att(&r, json!({"page": "41", "name": "f119.txt"})).await;
        assert_eq!(code, 422, "{dep:?}");
        let e = resp.error.unwrap();
        assert!(
            e.contains("more attachments than one call looks through"),
            "{e}"
        );
    }
}

/// #827: `page children` lists any number of children, as many as one call reads and a
/// `--cursor` for the rest, each child once and in order, every count read: none, exactly one
/// page of the service's listing, more calls, and a last call that ends on a full page.
#[tokio::test]
async fn page_children_goes_on_with_a_cursor_to_the_last() {
    for (dep, sizes) in [
        (
            Dep::DataCenter,
            vec![(0usize, 1usize), (100, 1), (294, 2), (400, 3)],
        ),
        (Dep::Cloud, vec![(0, 1), (100, 1), (1700, 2)]),
    ] {
        for (n, want_calls) in sizes {
            let r = start(dep).await;
            {
                let mut m = r.mock.lock().unwrap();
                for i in 0..n {
                    m.pages.insert(
                        format!("{}", 10000 + i),
                        page("HB", Some("41"), &format!("Leaf {i:04}"), &["public"]),
                    );
                }
            }
            let mut args = json!({"under": "41"});
            let mut titles: Vec<String> = Vec::new();
            let mut calls = 0;
            loop {
                calls += 1;
                assert!(calls <= 10, "{dep:?} {n}: does not end");
                let (code, resp) =
                    call(&r, "/x/confluence/page/children", args.clone(), "hb").await;
                assert_eq!(code, 200, "{dep:?} {n}: {:?}", resp.error);
                let printed = render_target_reply(&resp, false).unwrap();
                assert!(!printed.contains("not read"), "{dep:?} {n}: {printed}");
                for i in resp.raw.as_ref().unwrap()["items"].as_array().unwrap() {
                    titles.push(i["title"].as_str().unwrap().to_string());
                    assert_eq!(i["children"], 0, "{dep:?} {n}: {i}");
                }
                let Some(m) = resp.message.clone() else {
                    break;
                };
                let c = m
                    .strip_prefix("There is more: add --cursor ")
                    .unwrap_or_else(|| panic!("{dep:?} {n}: {m}"));
                if dep == Dep::Cloud {
                    // the service's cursor stays in the sidecar
                    assert!(c.starts_with('c') && !c.contains('\n'), "{c}");
                }
                args = json!({"under": "41", "cursor": c});
            }
            let want: Vec<String> = (0..n).map(|i| format!("Leaf {i:04}")).collect();
            assert_eq!(titles, want, "{dep:?} {n}");
            assert_eq!(calls, want_calls, "{dep:?} {n}");
        }
    }
}

/// #844: at sgw-agent's terminal, `--next` continues a list as `--cursor` does (as Jira's lists
/// continue), and `--id` names the page as `--page` does (`page show`, `page attachments`) and as
/// `--under` does (`page children`): the same output, exit 0. The message still says
/// `--cursor`; `--help` names the aliases.
#[tokio::test]
async fn next_and_id_are_aliases_at_the_terminal() {
    for dep in BOTH {
        let r = start(dep).await;
        let cli = agent_cli(&r.f).await;
        let run = |args: Vec<String>| {
            let cli = &cli;
            async move {
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                let (code, out, err) = sgw_agent(cli, &args).await;
                assert_eq!(code, 0, "{dep:?} {args:?}: {err}");
                out
            }
        };
        let words = |ws: &[&str]| ws.iter().map(|w| w.to_string()).collect::<Vec<_>>();
        let list = words(&[
            "confluence",
            "page",
            "list",
            "--target",
            "hb",
            "--limit",
            "2",
        ]);
        let first = run(list.clone()).await;
        let cursor = first
            .lines()
            .last()
            .and_then(|l| l.strip_prefix("There is more: add --cursor "))
            .unwrap_or_else(|| panic!("{dep:?} {first}"))
            .to_string();
        let by_cursor = run([list.clone(), words(&["--cursor", &cursor])].concat()).await;
        let by_next = run([list.clone(), words(&["--next", &cursor])].concat()).await;
        // the same page; each cursor is sealed anew, so the last lines differ but in it
        let page = |out: &str| {
            out.lines()
                .filter(|l| !l.starts_with("There is more: add --cursor "))
                .map(str::to_string)
                .collect::<Vec<_>>()
        };
        assert_eq!(page(&by_next), page(&by_cursor), "{dep:?}");
        assert!(!page(&by_next).is_empty(), "{dep:?}");
        assert_ne!(page(&by_next), page(&first), "{dep:?}");

        for (cmd, flag, page) in [
            ("show", "--page", "10"),
            ("attachments", "--page", "10"),
            ("children", "--under", "40"),
        ] {
            let given = run(words(&[
                "confluence",
                "page",
                cmd,
                "--target",
                "hb",
                flag,
                page,
            ]))
            .await;
            let by_id = run(words(&[
                "confluence",
                "page",
                cmd,
                "--target",
                "hb",
                "--id",
                page,
            ]))
            .await;
            assert_eq!(by_id, given, "{dep:?} {cmd}");
            assert!(!given.is_empty(), "{dep:?} {cmd}");
        }

        // the writes too: `page comment` and `page update` take `--id` for the page
        for (cmd, target, rest) in [
            ("comment", "hb", ["--text", "x"]),
            ("update", "mine", ["--body", "<p>b</p>"]),
        ] {
            let page = if cmd == "comment" { "41" } else { "42" };
            let mut args = words(&["confluence", "page", cmd, "--target", target, "--id", page]);
            args.extend(rest.iter().map(|w| w.to_string()));
            let by_id = run(args).await;
            assert!(!by_id.is_empty(), "{dep:?} {cmd}");
            let help = run(words(&["confluence", "page", cmd, "--help"])).await;
            assert!(help.contains("--id"), "{dep:?} {cmd}: {help}");
        }

        let help = run(words(&["confluence", "page", "list", "--help"])).await;
        assert!(help.contains("--next"), "{help}");
        let help = run(words(&["confluence", "page", "show", "--help"])).await;
        assert!(help.contains("--id"), "{help}");
    }
}
