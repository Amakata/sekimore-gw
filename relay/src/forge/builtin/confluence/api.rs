//! #596: the Confluence calls, for both deployments.
//!
//! | | Cloud | Data Center |
//! |---|---|---|
//! | A page | `GET /wiki/api/v2/pages/{id}`, `…/ancestors`, `…/labels`, `GET /wiki/api/v2/spaces/{id}` | `GET /rest/api/content/{id}?expand=…` |
//! | List, search (CQL) | `GET /wiki/rest/api/content/search` | `GET /rest/api/content/search` |
//! | Comment | `POST /wiki/api/v2/footer-comments` | `POST /rest/api/content` (`type: comment`) |
//! | Who the credential is | `GET /wiki/rest/api/user/current` | `GET /rest/api/user/current` |
//! | A page by title (an include) | `GET /wiki/api/v2/pages?space-id=…&title=…` | `GET /rest/api/content?spaceKey=…&title=…` |
//! | A space's id | `GET /wiki/api/v2/spaces?keys=…` | — |
//! | Create | `POST /wiki/api/v2/pages` | `POST /rest/api/content` (`type: page`) |
//! | Update | `PUT /wiki/api/v2/pages/{id}` | `PUT /rest/api/content/{id}` |
//! | A page's attachments (#685) | `GET /wiki/api/v2/pages/{id}/attachments` | `GET /rest/api/content/{id}/child/attachment` |
//! | An attachment's bytes (#685) | `GET /wiki/download/attachments/{page}/{name}` | `GET /download/attachments/{page}/{name}` |
//!
//! Where a page is — its space, the pages above it, its labels — is read from the service on
//! every call, never from what the agent or the target says. A page without its space has no
//! place, and the gateway leaves it out. #669: pages above it or labels that were not read whole
//! (absent, or a list with a next page the client did not follow) are reported as unread, and
//! the gateway refuses the page where the target's rule looks at them.

use base64::Engine;
use hyper::{Method, StatusCode};
use serde_json::{json, Value};
use std::sync::Arc;

use super::super::attachment::Listed;
use super::super::{Call, Download, Upstream};
use crate::forge::sidecar::WireError;
use crate::forge::target::{ItemScope, ScopeRule};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deployment {
    Cloud,
    DataCenter,
}

/// #827: the ancestors one Cloud call gives at most; a page deeper is read on from the topmost
const ANCESTORS_PAGE: usize = 250;
/// #827: safeties on one page's reads: the calls for its ancestors and the pages of its labels.
/// Past them it is left without a place (left out, fail closed)
const ANCESTOR_CALLS: usize = 40;
const LABEL_PAGES: usize = 40;
/// #827: the most pages one title lookup lists (each is read back), a safety on its time
pub const TITLE_IDS: usize = 250;

/// [`ItemScope::kind`] of a page the credential's account created
pub const OWN: &str = "own";

pub fn fail(status: StatusCode, message: impl Into<String>) -> WireError {
    WireError {
        status: status.as_u16(),
        message: message.into(),
    }
}

/// A page, as far as it was read.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Page {
    pub id: String,
    pub title: String,
    /// Its space's key. `None`: not read
    pub space: Option<String>,
    /// The ids of the pages above it, from the top. `None`: not read whole
    pub ancestors: Option<Vec<String>>,
    /// `None`: not read whole
    pub labels: Option<Vec<String>>,
    pub version: Option<u64>,
    /// The account that created it: an `accountId` (Cloud), a `userKey` (Data Center)
    pub creator: Option<String>,
    /// Storage format, when asked for
    pub body: Option<String>,
    /// Whether the credential's account created it, when that was asked
    pub own: Option<bool>,
    /// #673: when it last changed, as Confluence writes it
    pub updated: Option<String>,
    /// #673: who changed it last, and who created it, each as `--author` takes one back
    pub updated_by: Option<Person>,
    pub author: Option<Person>,
}

/// #673: a person as a listing shows one: the id `--author` takes back (Cloud's `accountId`,
/// Data Center's user name) and the name shown.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Person {
    pub id: String,
    pub name: String,
}

fn person(u: &Value) -> Option<Person> {
    let id = [&u["accountId"], &u["username"]]
        .into_iter()
        .find_map(|v| v.as_str().filter(|s| !s.is_empty()))?;
    Some(Person {
        id: id.to_string(),
        name: u["displayName"].as_str().unwrap_or(id).to_string(),
    })
}

impl Page {
    /// Where it is: its space, the pages above it, itself. `None` when its space is not known:
    /// such a page is placed nowhere, and the gateway leaves it out. #669: pages above it or
    /// labels not read whole are said to be unread, and a rule that looks at them refuses it.
    pub fn scope(&self) -> Option<ItemScope> {
        let mut path = vec![self.space.clone()?];
        path.extend(self.ancestors.clone().unwrap_or_default());
        path.push(self.id.clone());
        Some(ItemScope {
            path,
            // lower case, as the target's labels are read
            labels: self
                .labels
                .iter()
                .flatten()
                .map(|l| l.to_lowercase())
                .collect(),
            // #596: whose page it is, for `write.own_pages_only`; unasked is neither
            kind: match self.own {
                Some(true) => OWN.to_string(),
                Some(false) => "other".to_string(),
                None => String::new(),
            },
            path_unread: self.ancestors.is_none(),
            labels_unread: self.labels.is_none(),
        })
    }

    /// #669: whether it was read whole as far as `rule` looks: else it is worth reading by id
    pub fn read_for(&self, rule: &ScopeRule) -> bool {
        self.space.is_some()
            && (self.ancestors.is_some() || !rule.needs_path())
            && (self.labels.is_some() || !rule.needs_labels())
    }

    pub fn parent(&self) -> Option<&str> {
        self.ancestors.as_ref()?.last().map(String::as_str)
    }
}

/// One page of a listing or a search, and the cursor of the next.
#[derive(Default)]
pub struct Found {
    pub pages: Vec<Page>,
    /// #669: results that were not a current page
    pub skipped: usize,
    pub next: Option<String>,
}

pub struct Api<'a> {
    up: &'a Upstream,
    pub deployment: Deployment,
    auth: String,
    /// #714: Cloud's space ids by key, as read in this call: a page that names many pages by
    /// title looks each up in the same space. #739: read once, however many ask at once
    space_ids: Once<String, String>,
    /// #739: within one call, the title lookups and the page reads of resolving titles
    /// ([`super::titles`]): `/verify` resolves every target's with one `Api`, side by side, and
    /// their paths often share pages. One read each: a second asker waits for the first
    titled: Once<(String, String), Vec<String>>,
    pages: Once<String, Option<Page>>,
}

/// #739: an answer per key, read once however many ask at the same time; an error is not kept.
type Once<K, V> = std::sync::Mutex<std::collections::HashMap<K, Arc<tokio::sync::OnceCell<V>>>>;

fn cell<K: std::hash::Hash + Eq, V>(once: &Once<K, V>, key: K) -> Arc<tokio::sync::OnceCell<V>> {
    once.lock()
        .unwrap_or_else(|e| e.into_inner())
        .entry(key)
        .or_default()
        .clone()
}

fn id_of(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            Some(s.clone())
        }
        Value::Number(n) => n.as_u64().map(|n| n.to_string()),
        _ => None,
    }
}

/// #717: the pages one title lookup asks for a page; #827: every page of them is read
const TITLE_PAGE: usize = 25;

/// `+`-free percent-encoding of a query value.
pub fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

/// A query parameter's value in a `_links.next`, decoded.
fn query_param(link: &str, key: &str) -> Option<String> {
    let q = link.split_once('?')?.1;
    url::form_urlencoded::parse(q.as_bytes())
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

/// The cursor of a search's next page: Cloud's `cursor`, Data Center's `start`, from
/// `_links.next`. #669: a Data Center next link without `start` (one that pages by a cursor of
/// its own) goes on from where this page ended, `start + size`.
fn next_cursor(v: &Value, deployment: Deployment) -> Option<String> {
    let link = v["_links"]["next"].as_str()?;
    match deployment {
        Deployment::Cloud => query_param(link, "cursor"),
        Deployment::DataCenter => next_start(v),
    }
}

/// The `start` of a v1 listing's next page: from `_links.next`, else where this page ended.
fn next_start(v: &Value) -> Option<String> {
    let link = v["_links"]["next"].as_str()?;
    query_param(link, "start").or_else(|| match (v["start"].as_u64(), v["size"].as_u64()) {
        (Some(start), Some(size)) if size > 0 => Some((start + size).to_string()),
        _ => None,
    })
}

/// A page as the v1 API gives it (Data Center's content, and search results on both): `None`
/// for what is not a current page.
pub fn from_v1(v: &Value) -> Option<Page> {
    if v["type"].as_str() != Some("page") {
        return None;
    }
    if let Some(s) = v["status"].as_str() {
        if s != "current" {
            return None;
        }
    }
    let id = id_of(&v["id"])?;
    let ancestors = v["ancestors"]
        .as_array()
        .map(|xs| {
            xs.iter()
                .map(|a| id_of(&a["id"]))
                .collect::<Option<Vec<_>>>()
        })
        .unwrap_or(None);
    let l = &v["metadata"]["labels"];
    let whole = l["_links"]["next"].is_null()
        && match (l["size"].as_u64(), l["limit"].as_u64()) {
            (Some(size), Some(limit)) => limit == 0 || size < limit,
            _ => true,
        };
    let labels = l["results"]
        .as_array()
        .filter(|_| whole)
        .map(|xs| {
            xs.iter()
                .map(|x| x["name"].as_str().map(String::from))
                .collect::<Option<Vec<_>>>()
        })
        .unwrap_or(None);
    let creator = v["history"]["createdBy"]["accountId"]
        .as_str()
        .or_else(|| v["history"]["createdBy"]["userKey"].as_str())
        .map(String::from);
    Some(Page {
        id,
        title: v["title"].as_str().unwrap_or_default().to_string(),
        space: v["space"]["key"].as_str().map(String::from),
        ancestors,
        labels,
        version: v["version"]["number"].as_u64(),
        creator,
        body: v["body"]["storage"]["value"].as_str().map(String::from),
        own: None,
        updated: v["version"]["when"].as_str().map(String::from),
        updated_by: person(&v["version"]["by"]),
        author: person(&v["history"]["createdBy"]),
    })
}

impl<'a> Api<'a> {
    pub fn new(call: &'a Call<'_>) -> Result<Self, WireError> {
        let deployment = match call.service.deployment.as_deref() {
            Some("cloud") => Deployment::Cloud,
            Some("datacenter") => Deployment::DataCenter,
            other => {
                return Err(fail(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("deployment {other:?} is not cloud or datacenter"),
                ))
            }
        };
        let auth = match deployment {
            Deployment::Cloud => format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!(
                    "{}:{}",
                    call.credential("email")?,
                    call.credential("api_token")?
                ))
            ),
            Deployment::DataCenter => format!("Bearer {}", call.credential("token")?),
        };
        Ok(Api {
            up: call.upstream,
            deployment,
            auth,
            space_ids: Default::default(),
            titled: Default::default(),
            pages: Default::default(),
        })
    }

    /// The v1 REST API's root: what v2 does not have (CQL search, the current user) on Cloud,
    /// and everything on Data Center.
    fn v1(&self) -> &'static str {
        match self.deployment {
            Deployment::Cloud => "/wiki/rest/api",
            Deployment::DataCenter => "/rest/api",
        }
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Value), WireError> {
        self.up
            .send(
                method,
                path,
                &[
                    ("authorization", self.auth.as_str()),
                    ("accept", "application/json"),
                ],
                body,
            )
            .await
    }

    /// A `GET` that has to succeed.
    async fn get_ok(&self, path: &str, what: &str) -> Result<Value, WireError> {
        let (status, v) = self.send(Method::GET, path, None).await?;
        if (200..300).contains(&status) {
            return Ok(v);
        }
        Err(refused(status, what))
    }

    /// The page `id`, where it is and — with `body` — its storage-format body. `None`: no such
    /// current page that the credential can see.
    pub async fn page(&self, id: &str, body: bool) -> Result<Option<Page>, WireError> {
        match self.deployment {
            Deployment::DataCenter => {
                let path = format!(
                    "/rest/api/content/{id}?expand=space,ancestors,metadata.labels,version,history{}",
                    if body { ",body.storage" } else { "" }
                );
                let (status, v) = self.send(Method::GET, &path, None).await?;
                match status {
                    200 => Ok(from_v1(&v)),
                    400 | 404 => Ok(None),
                    s => Err(refused(s, &format!("page {id}"))),
                }
            }
            Deployment::Cloud => self.cloud_page(id, body).await,
        }
    }

    async fn cloud_page(&self, id: &str, body: bool) -> Result<Option<Page>, WireError> {
        let path = format!(
            "/wiki/api/v2/pages/{id}{}",
            if body { "?body-format=storage" } else { "" }
        );
        let (status, v) = self.send(Method::GET, &path, None).await?;
        match status {
            200 => {}
            400 | 404 => return Ok(None),
            s => return Err(refused(s, &format!("page {id}"))),
        }
        if v["status"].as_str() != Some("current") || id_of(&v["id"]).as_deref() != Some(id) {
            return Ok(None);
        }
        let mut page = Page {
            id: id.to_string(),
            title: v["title"].as_str().unwrap_or_default().to_string(),
            version: v["version"]["number"].as_u64(),
            creator: v["authorId"].as_str().map(String::from),
            body: v["body"]["storage"]["value"].as_str().map(String::from),
            ..Page::default()
        };
        if let Some(space) = id_of(&v["spaceId"]) {
            let s = self
                .get_ok(&format!("/wiki/api/v2/spaces/{space}"), "its space")
                .await?;
            page.space = s["key"].as_str().map(String::from);
        }
        page.ancestors = self
            .cloud_ancestors(id, id_of(&v["parentId"]).as_deref())
            .await?;
        page.labels = self.cloud_labels(id).await?;
        Ok(Some(page))
    }

    /// A Cloud page's ancestors, the topmost first. One call gives at most [`ANCESTORS_PAGE`]
    /// and no link to the rest (#679: as many as asked for may be cut short): #827 a full answer
    /// is read on from its topmost page, whose ancestors go before it, to the space's top.
    /// `None` (left without a place) when an answer is not one this can read: a next link, an
    /// entry without an id, a page seen twice.
    ///
    /// The first answer's nearest ancestor has to be the page's own `parentId` (when it has one),
    /// else the answer is not this page's place.
    async fn cloud_ancestors(
        &self,
        id: &str,
        parent: Option<&str>,
    ) -> Result<Option<Vec<String>>, WireError> {
        let mut out: Vec<String> = Vec::new();
        let mut from = id.to_string();
        for _ in 0..ANCESTOR_CALLS {
            let path = format!("/wiki/api/v2/pages/{from}/ancestors?limit={ANCESTORS_PAGE}");
            let (status, a) = self.send(Method::GET, &path, None).await?;
            match status {
                200..=299 => {}
                // read on from what is not a page (a folder, say): left without a place
                404 if from != id => return Ok(None),
                s => return Err(refused(s, "the pages above it")),
            }
            if !a["_links"]["next"].is_null() {
                return Ok(None);
            }
            let Some(above) = a["results"].as_array().and_then(|xs| {
                xs.iter()
                    .map(|x| id_of(&x["id"]))
                    .collect::<Option<Vec<_>>>()
            }) else {
                return Ok(None);
            };
            if above.iter().any(|x| *x == id || out.contains(x)) {
                return Ok(None);
            }
            if from == id && parent.is_some() && above.last().map(String::as_str) != parent {
                return Ok(None);
            }
            let full = above.len() >= ANCESTORS_PAGE;
            let top = above.first().cloned();
            out.splice(0..0, above);
            match top {
                Some(t) if full => from = t,
                _ => return Ok(Some(out)),
            }
        }
        Ok(None)
    }

    /// A Cloud page's labels, every page of them (#827: to the last); `None` when an answer is
    /// not one this can read.
    async fn cloud_labels(&self, id: &str) -> Result<Option<Vec<String>>, WireError> {
        let mut path = format!("/wiki/api/v2/pages/{id}/labels?limit=250");
        let mut out = Vec::new();
        let mut asked: Vec<String> = Vec::new();
        loop {
            // a service that gives the same next link again does not move on
            if asked.contains(&path) || asked.len() >= LABEL_PAGES {
                return Ok(None);
            }
            asked.push(path.clone());
            let v = self.get_ok(&path, "its labels").await?;
            let Some(xs) = v["results"].as_array() else {
                return Ok(None);
            };
            // a page of none that still links on does not move on
            if xs.is_empty() && !v["_links"]["next"].is_null() {
                return Ok(None);
            }
            for x in xs {
                let Some(n) = x["name"].as_str() else {
                    return Ok(None);
                };
                out.push(n.to_string());
            }
            match v["_links"]["next"].as_str() {
                None => return Ok(Some(out)),
                // the next page, on this host and this API only
                Some(next) if next.starts_with("/wiki/api/v2/") => path = next.to_string(),
                Some(_) => return Ok(None),
            }
        }
    }

    /// A CQL query, one page of `limit` results from `cursor`, each page with where it is.
    pub async fn search(
        &self,
        cql: &str,
        limit: u64,
        cursor: Option<&str>,
    ) -> Result<Found, WireError> {
        let mut path = format!(
            "{}/content/search?cql={}&limit={limit}&expand=space,ancestors,metadata.labels,version,history",
            self.v1(),
            enc(cql)
        );
        let key = match self.deployment {
            Deployment::Cloud => "cursor",
            Deployment::DataCenter => "start",
        };
        if let Some(c) = cursor {
            path.push_str(&format!("&{key}={}", enc(c)));
        }
        let v = self.get_ok(&path, "the search").await?;
        let results = v["results"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let pages: Vec<Page> = results.iter().filter_map(from_v1).collect();
        Ok(Found {
            skipped: results.len() - pages.len(),
            pages,
            next: next_cursor(&v, self.deployment),
        })
    }

    /// #691: one page of Data Center's child pages of `id`, each with where it is, paged by
    /// `start`. Data Center answered the tree's CQL `parent in (…)` with a 500 whatever the
    /// pages; this call asks for no CQL, and a page's children are what it is for. A page that
    /// is not there or not visible (400, 404) has none, as [`Self::page`] has no page: an
    /// excluded page's children are all left out, and the two answer alike.
    pub async fn dc_children(&self, id: &str, start: Option<&str>) -> Result<Found, WireError> {
        let mut path = format!(
            "/rest/api/content/{id}/child/page?limit=100&expand=space,ancestors,metadata.labels,version,history"
        );
        if let Some(s) = start {
            path.push_str(&format!("&start={}", enc(s)));
        }
        let (status, v) = self.send(Method::GET, &path, None).await?;
        match status {
            200..=299 => {}
            400 | 404 => return Ok(Found::default()),
            s => return Err(refused(s, "the pages under it")),
        }
        let results = v["results"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let pages: Vec<Page> = results.iter().filter_map(from_v1).collect();
        Ok(Found {
            skipped: results.len() - pages.len(),
            pages,
            next: next_start(&v),
        })
    }

    /// #670: one page of the space's top-level pages (`depth=root`), each with where it is as
    /// far as the call says: Data Center's v1 content of the space (paged by `start`), Cloud's v2
    /// pages of the space (paged by its cursor; no labels, and a page above it only as
    /// `parentId`).
    pub async fn space_top(&self, key: &str, next: Option<&str>) -> Result<Found, WireError> {
        if self.deployment == Deployment::Cloud {
            return self.cloud_space_top(key, next).await;
        }
        let start = next;
        let mut path = format!(
            "{}/space/{}/content/page?depth=root&limit=100&expand=space,ancestors,metadata.labels,version",
            self.v1(),
            enc(key)
        );
        if let Some(s) = start {
            path.push_str(&format!("&start={}", enc(s)));
        }
        let v = self.get_ok(&path, "the space's top pages").await?;
        let results = v["results"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let pages: Vec<Page> = results.iter().filter_map(from_v1).collect();
        Ok(Found {
            skipped: results.len() - pages.len(),
            pages,
            next: next_start(&v),
        })
    }

    async fn cloud_space_top(&self, key: &str, cursor: Option<&str>) -> Result<Found, WireError> {
        let space = self.cloud_space_id(key).await?;
        let mut path =
            format!("/wiki/api/v2/spaces/{space}/pages?depth=root&status=current&limit=250");
        if let Some(c) = cursor {
            path.push_str(&format!("&cursor={}", enc(c)));
        }
        let v = self.get_ok(&path, "the space's top pages").await?;
        let results = v["results"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let pages: Vec<Page> = results
            .iter()
            .filter(|x| x["status"].as_str() == Some("current"))
            .filter_map(|x| {
                Some(Page {
                    id: id_of(&x["id"])?,
                    title: x["title"].as_str().unwrap_or_default().to_string(),
                    // the space asked for, where the page says it is in it
                    space: (id_of(&x["spaceId"]).as_deref() == Some(space.as_str()))
                        .then(|| key.to_string()),
                    // at the top only where it has no parent; else read by id
                    ancestors: x["parentId"].is_null().then(Vec::new),
                    ..Page::default()
                })
            })
            .collect();
        Ok(Found {
            skipped: results.len() - pages.len(),
            pages,
            next: v["_links"]["next"]
                .as_str()
                .and_then(|l| query_param(l, "cursor")),
        })
    }

    /// Who the credential is: its display name and its account (`accountId`, `userKey`).
    pub async fn whoami(&self) -> Result<(String, String), WireError> {
        let v = self
            .get_ok(&format!("{}/user/current", self.v1()), "the current user")
            .await?;
        if v["type"].as_str() == Some("anonymous") {
            return Err(fail(
                StatusCode::SERVICE_UNAVAILABLE,
                "Confluence took the call as anonymous: the credential was not accepted",
            ));
        }
        let account = v["accountId"]
            .as_str()
            .or_else(|| v["userKey"].as_str())
            .or_else(|| v["username"].as_str())
            .unwrap_or_default()
            .to_string();
        let name = v["displayName"]
            .as_str()
            .unwrap_or(account.as_str())
            .to_string();
        Ok((name, account))
    }

    /// [`Self::page`], with whether the credential's account created it.
    pub async fn page_with_owner(&self, id: &str) -> Result<Option<Page>, WireError> {
        let Some(mut p) = self.page(id, false).await? else {
            return Ok(None);
        };
        let (_, me) = self.whoami().await?;
        p.own = Some(!me.is_empty() && p.creator.as_deref() == Some(me.as_str()));
        Ok(Some(p))
    }

    /// A Cloud space's id, from its key.
    async fn cloud_space_id(&self, key: &str) -> Result<String, WireError> {
        cell(&self.space_ids, key.to_string())
            .get_or_try_init(|| self.cloud_space_id_read(key))
            .await
            .cloned()
    }

    async fn cloud_space_id_read(&self, key: &str) -> Result<String, WireError> {
        let v = self
            .get_ok(
                &format!("/wiki/api/v2/spaces?keys={}", enc(key)),
                &format!("the space {key}"),
            )
            .await?;
        v["results"]
            .as_array()
            .and_then(|xs| xs.iter().find(|x| x["key"].as_str() == Some(key)))
            .and_then(|x| id_of(&x["id"]))
            .ok_or_else(|| fail(StatusCode::NOT_FOUND, format!("the space {key}: not found")))
    }

    /// The id of the current page titled `title` in the space `key`, if there is one.
    pub async fn page_by_title(&self, key: &str, title: &str) -> Result<Option<String>, WireError> {
        let (path, results) = match self.deployment {
            Deployment::Cloud => (
                format!(
                    "/wiki/api/v2/pages?space-id={}&title={}&status=current",
                    self.cloud_space_id(key).await?,
                    enc(title)
                ),
                "results",
            ),
            Deployment::DataCenter => (
                format!(
                    "/rest/api/content?type=page&spaceKey={}&title={}",
                    enc(key),
                    enc(title)
                ),
                "results",
            ),
        };
        let v = self.get_ok(&path, "a page by its title").await?;
        Ok(v[results]
            .as_array()
            .and_then(|xs| xs.first())
            .and_then(|x| id_of(&x["id"])))
    }

    /// #717: the ids of the current pages titled `title` in the space `key`: the service may
    /// match a title more loosely than it is written, and Cloud lets a space have a title at
    /// more than one place. The caller reads each back. #827: every page of them, to the last
    /// (Cloud by its cursor, Data Center by `start`); a page that brings no id not seen before
    /// ends it.
    pub async fn page_ids_by_title(
        &self,
        key: &str,
        title: &str,
    ) -> Result<Vec<String>, WireError> {
        let first = match self.deployment {
            Deployment::Cloud => format!(
                "/wiki/api/v2/pages?space-id={}&title={}&status=current&limit={TITLE_PAGE}",
                self.cloud_space_id(key).await?,
                enc(title)
            ),
            Deployment::DataCenter => format!(
                "/rest/api/content?type=page&spaceKey={}&title={}&limit={TITLE_PAGE}",
                enc(key),
                enc(title)
            ),
        };
        let mut out: Vec<String> = Vec::new();
        let mut path = first.clone();
        loop {
            let v = self.get_ok(&path, "a page by its title").await?;
            let before = out.len();
            for id in v["results"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|x| id_of(&x["id"]))
            {
                if !out.contains(&id) {
                    out.push(id);
                }
            }
            // more than are read back: the caller refuses the title, saying so
            if out.len() == before || out.len() > TITLE_IDS {
                return Ok(out);
            }
            let Some(next) = next_cursor(&v, self.deployment) else {
                return Ok(out);
            };
            let key = match self.deployment {
                Deployment::Cloud => "cursor",
                Deployment::DataCenter => "start",
            };
            path = format!("{first}&{key}={}", enc(&next));
        }
    }

    /// #739: [`Api::page_ids_by_title`], read once in this call.
    pub async fn page_ids_by_title_once(
        &self,
        key: &str,
        title: &str,
    ) -> Result<Vec<String>, WireError> {
        cell(&self.titled, (key.to_string(), title.to_string()))
            .get_or_try_init(|| self.page_ids_by_title(key, title))
            .await
            .cloned()
    }

    /// #739: [`Api::page`] without its body, read once in this call.
    pub async fn page_once(&self, id: &str) -> Result<Option<Page>, WireError> {
        cell(&self.pages, id.to_string())
            .get_or_try_init(|| self.page(id, false))
            .await
            .cloned()
    }

    /// Create a page in the space `key`, under `parent` or at the top. Its id.
    pub async fn create(
        &self,
        key: &str,
        parent: Option<&str>,
        title: &str,
        storage: &str,
    ) -> Result<String, WireError> {
        let (path, body) = match self.deployment {
            Deployment::Cloud => {
                let mut b = json!({
                    "spaceId": self.cloud_space_id(key).await?,
                    "status": "current",
                    "title": title,
                    "body": {"representation": "storage", "value": storage}
                });
                if let Some(p) = parent {
                    b["parentId"] = json!(p);
                }
                ("/wiki/api/v2/pages".to_string(), b)
            }
            Deployment::DataCenter => {
                let mut b = json!({
                    "type": "page",
                    "title": title,
                    "space": {"key": key},
                    "body": {"storage": {"value": storage, "representation": "storage"}}
                });
                if let Some(p) = parent {
                    b["ancestors"] = json!([{ "id": p }]);
                }
                ("/rest/api/content".to_string(), b)
            }
        };
        let (status, v) = self.send(Method::POST, &path, Some(&body)).await?;
        // #679: one text for every 400, a title taken by a page the target does not see among
        // them: Confluence's own would say which
        if status == 400 {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                "creating the page: Confluence refused it (400): the title may be taken in the space, or the page not accepted; nothing was created",
            ));
        }
        if !(200..300).contains(&status) {
            return Err(refused(status, "creating the page"));
        }
        id_or_502(&v, "creating the page")
    }

    /// Replace page `id`'s title and body, as version `version`. Its place is not sent: an
    /// update never moves a page.
    pub async fn update(
        &self,
        id: &str,
        title: &str,
        version: u64,
        storage: &str,
    ) -> Result<(), WireError> {
        let (path, body) = match self.deployment {
            Deployment::Cloud => (
                format!("/wiki/api/v2/pages/{id}"),
                json!({
                    "id": id,
                    "status": "current",
                    "title": title,
                    "body": {"representation": "storage", "value": storage},
                    "version": {"number": version}
                }),
            ),
            Deployment::DataCenter => (
                format!("/rest/api/content/{id}"),
                json!({
                    "id": id,
                    "type": "page",
                    "title": title,
                    "version": {"number": version},
                    "body": {"storage": {"value": storage, "representation": "storage"}}
                }),
            ),
        };
        let (status, _) = self.send(Method::PUT, &path, Some(&body)).await?;
        if !(200..300).contains(&status) {
            return Err(refused(status, &format!("updating page {id}")));
        }
        Ok(())
    }

    /// Add a footer comment, storage format, to page `id`. Its id.
    pub async fn comment(&self, id: &str, storage: &str) -> Result<String, WireError> {
        let (path, body) = match self.deployment {
            Deployment::Cloud => (
                "/wiki/api/v2/footer-comments".to_string(),
                json!({"pageId": id, "body": {"representation": "storage", "value": storage}}),
            ),
            Deployment::DataCenter => (
                "/rest/api/content".to_string(),
                json!({
                    "type": "comment",
                    "container": {"id": id, "type": "page"},
                    "body": {"storage": {"value": storage, "representation": "storage"}}
                }),
            ),
        };
        let (status, v) = self.send(Method::POST, &path, Some(&body)).await?;
        if !(200..300).contains(&status) {
            return Err(refused(status, &format!("a comment on page {id}")));
        }
        id_or_502(&v, &format!("a comment on page {id}"))
    }
}

/// #685: one page of a page's attachments, and the cursor of the next.
#[derive(Debug, Default)]
pub struct Attachments {
    pub list: Vec<Listed>,
    pub next: Option<String>,
}

/// #685: an attachment as Cloud's v2 API gives it; `None` for one of another page.
fn cloud_attachment(v: &Value, page: &str) -> Option<Listed> {
    if v["pageId"].as_str().is_some_and(|p| p != page) {
        return None;
    }
    if v["status"].as_str().is_some_and(|s| s != "current") {
        return None;
    }
    Some(Listed {
        id: v["id"].as_str()?.to_string(),
        name: v["title"].as_str()?.to_string(),
        media_type: v["mediaType"].as_str().map(String::from),
        size: v["fileSize"].as_u64(),
        updated: v["version"]["createdAt"].as_str().map(String::from),
        by: v["version"]["authorId"]
            .as_str()
            .map(|a| (a.to_string(), a.to_string())),
        download: None,
    })
}

/// #685: an attachment as the v1 API (Data Center) gives it; `None` for one of another page.
fn v1_attachment(v: &Value, page: &str) -> Option<Listed> {
    if v["type"].as_str().is_some_and(|t| t != "attachment") {
        return None;
    }
    if v["status"].as_str().is_some_and(|s| s != "current") {
        return None;
    }
    if id_of(&v["container"]["id"]).is_some_and(|c| c != page) {
        return None;
    }
    let by = person(&v["version"]["by"]).map(|p| (p.id, p.name));
    Some(Listed {
        id: id_of(&v["id"])?,
        name: v["title"].as_str()?.to_string(),
        media_type: v["extensions"]["mediaType"]
            .as_str()
            .or_else(|| v["metadata"]["mediaType"].as_str())
            .map(String::from),
        size: v["extensions"]["fileSize"].as_u64(),
        updated: v["version"]["when"].as_str().map(String::from),
        by,
        download: None,
    })
}

impl Api<'_> {
    /// #685: one page of page `id`'s attachments, from `cursor`. `None`: no such page the
    /// credential can see. An attachment the service says is another page's is left out.
    pub async fn attachments(
        &self,
        id: &str,
        limit: u64,
        cursor: Option<&str>,
    ) -> Result<Option<Attachments>, WireError> {
        let (mut path, key) = match self.deployment {
            Deployment::Cloud => (
                format!("/wiki/api/v2/pages/{id}/attachments?limit={limit}"),
                "cursor",
            ),
            Deployment::DataCenter => (
                format!(
                    "/rest/api/content/{id}/child/attachment?limit={limit}&expand=version,container"
                ),
                "start",
            ),
        };
        if let Some(c) = cursor {
            path.push_str(&format!("&{key}={}", enc(c)));
        }
        let (status, v) = self.send(Method::GET, &path, None).await?;
        match status {
            200..=299 => {}
            400 | 404 => return Ok(None),
            s => return Err(refused(s, &format!("the attachments of page {id}"))),
        }
        let results = v["results"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let list = results
            .iter()
            .filter_map(|x| match self.deployment {
                Deployment::Cloud => cloud_attachment(x, id),
                Deployment::DataCenter => v1_attachment(x, id),
            })
            .collect();
        let next = match self.deployment {
            Deployment::Cloud => v["_links"]["next"]
                .as_str()
                .and_then(|l| query_param(l, "cursor")),
            Deployment::DataCenter => next_start(&v),
        };
        Ok(Some(Attachments { list, next }))
    }

    /// #827: page `page`'s attachment `att`, read by its id: `None` when there is none, or it
    /// is not said to be that page's (its page is required here, not only checked when given).
    pub async fn attachment(&self, page: &str, att: &str) -> Result<Option<Listed>, WireError> {
        let path = match self.deployment {
            Deployment::Cloud => format!("/wiki/api/v2/attachments/{}", enc(att)),
            Deployment::DataCenter => {
                format!("/rest/api/content/{}?expand=version,container", enc(att))
            }
        };
        let (status, v) = self.send(Method::GET, &path, None).await?;
        match status {
            200..=299 => {}
            400 | 404 => return Ok(None),
            s => return Err(refused(s, &format!("an attachment of page {page}"))),
        }
        let (of, listed) = match self.deployment {
            Deployment::Cloud => (
                v["pageId"].as_str().map(String::from),
                cloud_attachment(&v, page),
            ),
            Deployment::DataCenter => (id_of(&v["container"]["id"]), v1_attachment(&v, page)),
        };
        Ok(listed.filter(|a| of.as_deref() == Some(page) && a.id == att))
    }

    /// #685: the bytes of page `page`'s attachment `name`, up to `max`. The path is made from the
    /// page and the name, never from a link the service or the agent gives.
    pub async fn download(
        &self,
        page: &str,
        name: &str,
        max: usize,
    ) -> Result<Download, WireError> {
        let root = match self.deployment {
            Deployment::Cloud => "/wiki",
            Deployment::DataCenter => "",
        };
        let path = format!("{root}/download/attachments/{page}/{}", enc(name));
        self.up
            .get_bytes(&path, &[("authorization", self.auth.as_str())], max)
            .await
    }
}

/// #679: the id of what a 2xx says it made; an answer without one is not taken as success.
fn id_or_502(v: &Value, what: &str) -> Result<String, WireError> {
    id_of(&v["id"]).ok_or_else(|| {
        fail(
            StatusCode::BAD_GATEWAY,
            format!("{what}: Confluence answered without its id; check whether it was made"),
        )
    })
}

/// A status Confluence answered with, as the agent's error. Never the answer's text: it can
/// carry what the page holds.
pub fn refused(status: u16, what: &str) -> WireError {
    let (code, why) = match status {
        401 => (
            StatusCode::SERVICE_UNAVAILABLE,
            "the credential was not accepted (401); ask a human to check it with sgw check"
                .to_string(),
        ),
        403 => (
            StatusCode::FORBIDDEN,
            "the account behind the credential may not (403)".to_string(),
        ),
        404 => (StatusCode::NOT_FOUND, "not found (404)".to_string()),
        409 => (
            StatusCode::CONFLICT,
            "it changed meanwhile (409); read it again".to_string(),
        ),
        // a paced sidecar answers a 429 in Upstream::send (#718); this is for an unpaced client
        429 => (
            StatusCode::TOO_MANY_REQUESTS,
            "Confluence asks to slow down (429); try again later".to_string(),
        ),
        s => (StatusCode::BAD_GATEWAY, format!("Confluence answered {s}")),
    };
    fail(code, format!("{what}: {why}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_v1_page_is_placed_only_when_read_whole() {
        let v = json!({
            "id": "12", "type": "page", "status": "current", "title": "T",
            "space": {"key": "HB"},
            "ancestors": [{"id": "1"}, {"id": "5"}],
            // as Data Center gives labels: a page of them, with a link to itself
            "metadata": {"labels": {
                "results": [{"prefix": "global", "name": "a", "id": "98", "label": "a"}],
                "start": 0, "limit": 200, "size": 1,
                "_links": {"self": "https://wiki.example.com/rest/api/content/12/label"}
            }},
            "version": {"number": 3},
            "history": {"createdBy": {"userKey": "u1"}}
        });
        let p = from_v1(&v).unwrap();
        let s = p.scope().unwrap();
        assert_eq!(s.path, ["HB", "1", "5", "12"]);
        assert_eq!(s.labels, ["a"]);
        assert_eq!(p.parent(), Some("5"));
        assert_eq!(p.creator.as_deref(), Some("u1"));
        assert!(!s.path_unread && !s.labels_unread);
        let plain = ScopeRule {
            root: "HB".into(),
            subtree: true,
            ..ScopeRule::default()
        };
        let trees = ScopeRule {
            exclude: vec!["7".into()],
            ..plain.clone()
        };
        let labelled = ScopeRule {
            labels_exclude: vec!["secret".into()],
            ..plain.clone()
        };
        // labels with a next page, or as many as the limit: not whole, said to be unread
        let mut more = v.clone();
        more["metadata"]["labels"]["_links"] = json!({"next": "/x"});
        let mut full = v.clone();
        full["metadata"]["labels"]["size"] = json!(200);
        // #669: a search result without the expansions, as `_expandable` names them
        let mut bare = v.clone();
        bare.as_object_mut().unwrap().remove("metadata");
        bare["_expandable"] = json!({"metadata": "", "ancestors": ""});
        for x in [&more, &full, &bare] {
            let p = from_v1(x).unwrap();
            let s = p.scope().unwrap();
            assert!(
                s.labels_unread && s.labels.is_empty() && !s.path_unread,
                "{x}"
            );
            assert!(p.read_for(&plain) && p.read_for(&trees) && !p.read_for(&labelled));
            assert!(plain.admits(&s).is_ok() && labelled.admits(&s).is_err());
        }
        let mut no_ancestors = v.clone();
        no_ancestors.as_object_mut().unwrap().remove("ancestors");
        let p = from_v1(&no_ancestors).unwrap();
        let s = p.scope().unwrap();
        assert_eq!(s.path, ["HB", "12"]);
        assert!(s.path_unread && !s.labels_unread);
        assert_eq!(p.parent(), None);
        assert!(p.read_for(&plain) && !p.read_for(&trees) && p.read_for(&labelled));
        assert!(plain.admits(&s).is_ok() && trees.admits(&s).is_err());
        // an ancestor without an id is not read either
        let mut odd = v.clone();
        odd["ancestors"] = json!([{"id": "1"}, {"title": "x"}]);
        assert!(from_v1(&odd).unwrap().scope().unwrap().path_unread);
        // no space: nowhere, whatever the rule
        let mut x = v.clone();
        x.as_object_mut().unwrap().remove("space");
        let p = from_v1(&x).unwrap();
        assert!(p.scope().is_none() && !p.read_for(&plain));
        // what is not a current page is not a page
        let mut c = v.clone();
        c["type"] = json!("comment");
        assert!(from_v1(&c).is_none());
        let mut d = v.clone();
        d["status"] = json!("trashed");
        assert!(from_v1(&d).is_none());
        let mut bad = v.clone();
        bad["id"] = json!("../1");
        assert!(from_v1(&bad).is_none());
    }

    #[test]
    fn query_values_are_encoded_and_cursors_read_back() {
        assert_eq!(enc("a b\"&="), "a%20b%22%26%3D");
        assert_eq!(
            query_param(
                "/rest/api/content/search?next=true&cursor=ab%2Bc&limit=2",
                "cursor"
            ),
            Some("ab+c".into())
        );
        assert_eq!(query_param("/x?start=25", "start"), Some("25".into()));
    }

    #[test]
    fn a_search_s_next_page_is_read_as_each_deployment_pages() {
        let dc = json!({
            "results": [], "start": 25, "limit": 25, "size": 25,
            "_links": {"next": "/rest/api/content/search?next=true&cursor=raw&limit=25&start=50&cql=x"}
        });
        assert_eq!(next_cursor(&dc, Deployment::DataCenter), Some("50".into()));
        assert_eq!(next_cursor(&dc, Deployment::Cloud), Some("raw".into()));
        // a Data Center next link that pages by its cursor only: on from where this page ended
        let mut cursor_only = dc.clone();
        cursor_only["_links"]["next"] = json!("/rest/api/content/search?next=true&cursor=raw");
        assert_eq!(
            next_cursor(&cursor_only, Deployment::DataCenter),
            Some("50".into())
        );
        cursor_only["size"] = json!(0);
        assert_eq!(next_cursor(&cursor_only, Deployment::DataCenter), None);
        // no next link: the last page
        let mut last = dc.clone();
        last["_links"] = json!({"self": "/rest/api/content/search"});
        assert_eq!(next_cursor(&last, Deployment::DataCenter), None);
    }
}
