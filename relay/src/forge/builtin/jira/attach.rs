//! #685: an issue's attachments: `issue attachments` lists them (`read`), `attachment get`
//! fetches one (`attachment`), on the shared API of [`super::super::attachment`].
//!
//! Jira gives every attachment of an issue in its `attachment` field (`id`, `filename`,
//! `mimeType`, `size`, `author`, `created`; as remembered), so a listing is paged here. An
//! attachment is fetched only as one of the issue's own, by the path the sidecar makes from its
//! id (and on Data Center its name), never from the `content` link Jira gives:
//!
//! | | Cloud | Data Center |
//! |---|---|---|
//! | Bytes | `GET /rest/api/3/attachment/content/{id}?redirect=false` | `GET /secure/attachment/{id}/{name}` |
//!
//! No redirect is followed: Cloud is asked not to send one (`redirect=false`, as remembered);
//! one that comes anyway is said, with where it pointed (its host only).

use hyper::StatusCode;
use serde_json::{json, Value};

use super::super::attachment::{self as att, Listed, Pick};
use super::{err, s, scope_of, user_id, valid_id, Api, Jira, Target, READ};
use crate::forge::builtin::{Call, Outcome};
use crate::forge::sidecar::WireError;
use crate::forge::target::{ItemScope, ScopedItem};

/// How many attachments a listing shows, by default and at most
pub const LIMIT: i64 = 50;
pub const LIMIT_MAX: i64 = 100;
/// The furthest `--next` may be: no issue has more attachments than this
const NEXT_MAX: i64 = 100_000;

/// An issue's attachments, as its `attachment` field lists them, in Jira's order. An entry
/// without an id Jira could have given is left out: its path could not be made.
pub fn of_issue(fields: &Value) -> Vec<Listed> {
    fields["attachment"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|a| valid_id(s(a, &["id"])))
        .map(|a| {
            let author = &a["author"];
            let by = (!user_id(author).is_empty() || !s(author, &["displayName"]).is_empty()).then(
                || {
                    (
                        user_id(author).to_string(),
                        s(author, &["displayName"]).to_string(),
                    )
                },
            );
            let nonempty = |x: &str| (!x.is_empty()).then(|| x.to_string());
            Listed {
                id: s(a, &["id"]).to_string(),
                name: s(a, &["filename"]).to_string(),
                media_type: nonempty(s(a, &["mimeType"])),
                size: a["size"].as_u64(),
                updated: nonempty(s(a, &["created"])),
                by,
                download: None,
            }
        })
        .collect()
}

/// The file names a body converted to Markdown uses (`![name](attachment: <name>)`, the name
/// percent-encoded where Markdown would end it), for `referenced`.
pub fn referenced(markdown: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = markdown;
    while let Some(at) = rest.find("](attachment: ") {
        rest = &rest[at + "](attachment: ".len()..];
        let Some(end) = rest.find(')') else {
            break;
        };
        let name = decode(&rest[..end]);
        if !name.is_empty() && !out.contains(&name) {
            out.push(name);
        }
        rest = &rest[end..];
    }
    out
}

/// `%XX` decoded; anything else as it is.
fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |x: u8| (x as char).to_digit(16);
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A file name as one path segment: every byte but letters, digits and `-._~` escaped. `None`
/// for a name of dots only (or none): a URL reads `.` and `..` as a step, escaped or not
/// (`%2E%2E`), and would leave the attachment's own path.
pub fn segment(name: &str) -> Option<String> {
    if name.chars().all(|c| c == '.') {
        return None;
    }
    let mut out = String::with_capacity(name.len());
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    Some(out)
}

/// Data Center's download path of attachment `id` named `name`; `None` where the name would not
/// stay one segment under `/secure/attachment/<id>/` as a URL reads it.
pub fn dc_path(id: &str, name: &str) -> Option<String> {
    let path = format!("/secure/attachment/{id}/{}", segment(name)?);
    let parsed = url::Url::parse(&format!("http://host{path}")).ok()?;
    let prefix = format!("/secure/attachment/{id}/");
    let rest = parsed.path().strip_prefix(&prefix)?;
    (!rest.is_empty()
        && !rest.contains('/')
        && parsed.query().is_none()
        && parsed.fragment().is_none())
    .then_some(path)
}

/// #685 / #697: an issue or an attachment outside the target, or not there: one answer, the
/// gateway's own refusal at `/locate`.
fn not_in_target(call: &Call<'_>) -> WireError {
    err(
        StatusCode::FORBIDDEN,
        crate::forge::command::not_in_target(
            call.sidecar,
            call.command,
            call.target().map(|t| t.name.as_str()).unwrap_or_default(),
        ),
    )
}

impl Jira {
    /// The issue `--key` names, read with its attachments, held to the target's read rule: its
    /// scope and its attachments; else the one refusal.
    async fn with_attachments(
        call: &Call<'_>,
        api: &Api<'_>,
        t: &Target,
    ) -> Result<(String, ItemScope, Vec<Listed>), WireError> {
        let key = Self::key(call)?;
        let types = api.types(t, READ).await?;
        let issue = api
            .issue_if_shown(&key, &["attachment".to_string()])
            .await?
            .ok_or_else(|| not_in_target(call))?;
        let scope = scope_of(&issue, types.as_ref())
            .filter(|sc| t.rule(READ).admits(sc).is_ok())
            .ok_or_else(|| not_in_target(call))?;
        let key = match s(&issue, &["key"]) {
            k if super::valid_issue_key(k) => k.to_string(),
            _ => key,
        };
        Ok((key, scope, of_issue(&issue["fields"])))
    }

    /// `issue attachments`: a page of an issue's attachments, a line each.
    pub(super) async fn attachments(&self, call: &Call<'_>) -> Result<Outcome, WireError> {
        let bad = |m: String| err(StatusCode::BAD_REQUEST, m);
        let limit = match call.args.get("limit").and_then(Value::as_i64) {
            None => LIMIT,
            Some(n) if (1..=LIMIT_MAX).contains(&n) => n,
            Some(_) => return Err(bad(format!("--limit is 1 to {LIMIT_MAX}"))),
        };
        let start = match call.arg_str("next") {
            None => 0,
            Some(n) => n
                .parse::<i64>()
                .ok()
                .filter(|n| (0..=NEXT_MAX).contains(n))
                .ok_or_else(|| bad("--next is the number a previous page gave".into()))?,
        };
        let api = Api::new(call)?;
        let t = Self::target(call)?;
        let (key, scope, list) = Self::with_attachments(call, &api, &t).await?;
        let page: Vec<&Listed> = list
            .iter()
            .skip(start as usize)
            .take(limit as usize)
            .collect();
        let end = start as usize + page.len();
        let message = if end < list.len() {
            Some(format!("more: --next {end}"))
        } else if page.is_empty() && start > 0 {
            Some(format!(
                "{key} has {} attachments; --next {start} is past the last",
                list.len()
            ))
        } else {
            None
        };
        Ok(Outcome {
            message,
            items: page
                .iter()
                .map(|a| {
                    let mut v = a.data();
                    v["key"] = json!(key);
                    ScopedItem {
                        scope: Some(scope.clone()),
                        data: v,
                    }
                })
                .collect(),
            data: None,
        })
    }

    /// `attachment get`: one of an issue's attachments, its text or its bytes.
    pub(super) async fn attachment_get(&self, call: &Call<'_>) -> Result<Outcome, WireError> {
        let pick = att::pick(call)?;
        let api = Api::new(call)?;
        let t = Self::target(call)?;
        let (key, scope, list) = Self::with_attachments(call, &api, &t).await?;
        // Jira lets an issue have two attachments of one name: the agent picks by id then. As
        // `find` matches: the exact name, else the name with `.drawio` after it
        if let Pick::Name(n) = &pick {
            let exact = list.iter().filter(|a| a.name == *n).count();
            let same = if exact > 0 {
                exact
            } else {
                let drawio = format!("{n}.drawio");
                list.iter().filter(|a| a.name == drawio).count()
            };
            if same > 1 {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    format!("{key} has {same} attachments named {n:?}; give --id, as issue attachments lists them"),
                ));
            }
        }
        let a = att::find(&list, &pick).ok_or_else(|| not_in_target(call))?;
        let max = att::max(call.service);
        if a.size.is_some_and(|n| n > max as u64) {
            return Err(att::too_large(&a.name, a.size, max));
        }
        let path = if api.cloud {
            format!("/rest/api/3/attachment/content/{}?redirect=false", a.id)
        } else {
            dc_path(&a.id, &a.name).ok_or_else(|| {
                err(
                    StatusCode::BAD_GATEWAY,
                    format!("attachment {} is named {:?}, which cannot be put in Data Center's download path; ask a human to rename it in Jira", a.id, a.name),
                )
            })?
        };
        let d = call
            .upstream
            .get_bytes(&path, &[("Authorization", api.auth.as_str())], max)
            .await
            .map_err(|e| {
                // larger than it was listed: its listed size is not what it is
                if e.status == StatusCode::PAYLOAD_TOO_LARGE.as_u16() {
                    att::too_large(&a.name, None, max)
                } else {
                    e
                }
            })?;
        // a redirect to the Jira host itself, written whole, is one to a page of its own too
        let own_host = call.service.host.as_deref().map(|h| {
            h.rsplit_once(':')
                .map_or(h, |(n, _)| n)
                .to_ascii_lowercase()
        });
        let to_itself = d.relative
            || d.location
                .as_deref()
                .is_some_and(|l| own_host.as_deref() == Some(l.to_ascii_lowercase().as_str()));
        match d.status {
            200..=299 => {}
            300..=399 if to_itself => {
                return Err(err(
                    StatusCode::BAD_GATEWAY,
                    format!("Jira redirected the download of {:?} to a page of its own (a sign-in page, as a rule), which the sidecar does not follow: ask a human to check the credential with sgw check", a.name),
                ))
            }
            300..=399 => {
                return Err(err(
                    StatusCode::BAD_GATEWAY,
                    format!(
                        "Jira sent the download of {:?} to {}; the sidecar follows no redirect and reaches {} only; report it to a human",
                        a.name,
                        d.location.as_deref().unwrap_or("another place"),
                        call.service.host.as_deref().unwrap_or("its host")
                    ),
                ))
            }
            404 => return Err(not_in_target(call)),
            other => {
                return Err(super::upstream_error(
                    other,
                    &Value::Null,
                    &format!("attachment {:?}", a.name),
                ))
            }
        }
        let media = a.media_type.clone().or_else(|| {
            d.content_type
                .map(|c| c.split(';').next().unwrap_or("").trim().to_string())
        });
        let mut v = att::content(&a.id, &a.name, media.as_deref(), &d.bytes, max);
        v["key"] = json!(key);
        Ok(Outcome {
            message: None,
            items: vec![ScopedItem {
                scope: Some(scope),
                data: v,
            }],
            data: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_one_segment() {
        let p = |n: &str| dc_path("9", n);
        assert_eq!(
            p("shot 1.png").unwrap(),
            "/secure/attachment/9/shot%201.png"
        );
        assert_eq!(p("../x").unwrap(), "/secure/attachment/9/..%2Fx");
        assert_eq!(p("a/b").unwrap(), "/secure/attachment/9/a%2Fb");
        assert_eq!(p("x?y#z").unwrap(), "/secure/attachment/9/x%3Fy%23z");
        assert_eq!(p("100%").unwrap(), "/secure/attachment/9/100%25");
        assert_eq!(p("図.png").unwrap(), "/secure/attachment/9/%E5%9B%B3.png");
        // a URL reads these as steps, escaped or not
        for n in ["..", ".", "...", ""] {
            assert_eq!(p(n), None, "{n:?}");
        }
    }

    #[test]
    fn referenced_names_come_from_the_body() {
        let md = "![shot.png](attachment: shot.png) and [a](attachment: spec.pdf) ![image](attachment) ![ab.png](attachment: a%28b%29%20c.png) ![x](attachment: 100%)";
        assert_eq!(
            referenced(md),
            ["shot.png", "spec.pdf", "a(b) c.png", "100%"]
        );
    }

    #[test]
    fn an_attachment_without_a_numeric_id_is_left_out() {
        let l = of_issue(&json!({"attachment": [
            {"id": "900", "filename": "a.png", "mimeType": "image/png", "size": 3,
             "author": {"accountId": "acc-1", "displayName": "Ann"}, "created": "c"},
            {"id": "../9", "filename": "b"},
        ]}));
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].by, Some(("acc-1".into(), "Ann".into())));
    }
}
