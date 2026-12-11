//! #720: the custom fields a target lets the agent read (`read_fields`), by id
//! (`customfield_10100`) or by the name Jira shows (`Story Points`), looked up in Jira's field
//! list (`GET /rest/api/{2,3}/field`). Only custom fields: a system field has an option or a
//! section of its own, and some (`issuelinks`, `parent`) name issues outside the target.
//!
//! A value is shown by its type, from the field's `schema` (as remembered: `type`, `items`,
//! `custom`):
//!
//! | schema | shown |
//! |---|---|
//! | `string`, `date`, `datetime`, `number` | as Jira gives it; Cloud's rich text as plain text |
//! | `option`, `option-with-child` | its value (`Parent / Child`) |
//! | `user` | `Display Name (id)` |
//! | `version`, `group`, `project` | its name |
//! | `array` | each, joined with `, ` |
//! | `…:gh-sprint` | `Sprint 1 (active)`: Cloud's objects and Data Center's `Sprint@…[…]` strings |
//! | `…:gh-epic-link`, `…:jpo-custom-field-parent` | the issue's key in the target, else counted |
//! | anything else | a string, number or list of them as it is; an object by its name, else `(not shown)` |

use serde_json::{json, Value};

use super::{adf, fold, jql, valid_issue_key, NOT_SHOWN};

/// A custom field as Jira lists it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Field {
    /// `customfield_10100`
    pub id: String,
    /// `10100`, as JQL's `cf[10100]` takes it
    pub num: String,
    /// As Jira shows it, in the account's language
    pub name: String,
    /// Cloud's untranslated name, where it gives one
    pub untranslated: String,
    /// #792: the names JQL takes for it (`clauseNames`: `cf[10100]`, `Story Points`, as
    /// remembered)
    pub clauses: Vec<String>,
    pub kind: Kind,
}

/// What a field holds, from its schema.
#[derive(Debug, Clone, Default, PartialEq)]
pub enum Kind {
    Text,
    Number,
    Date,
    Option,
    User,
    /// A version, a group: an object with a name
    Named,
    /// A project: an object with a name, written by its key
    Project,
    /// An issue (Epic Link, Parent Link): its key, held to the target
    Issue,
    Sprint,
    Array(Box<Kind>),
    #[default]
    Other,
}

const SPRINT: &str = ":gh-sprint";
const ISSUE_PLUGINS: &[&str] = &[":gh-epic-link", ":jpo-custom-field-parent"];

fn kind_of(type_: &str, custom: &str) -> Kind {
    if custom.ends_with(SPRINT) {
        return Kind::Array(Box::new(Kind::Sprint));
    }
    if ISSUE_PLUGINS.iter().any(|p| custom.ends_with(p)) {
        return Kind::Issue;
    }
    match type_ {
        "string" => Kind::Text,
        "number" => Kind::Number,
        "date" | "datetime" => Kind::Date,
        "option" | "option-with-child" => Kind::Option,
        "user" => Kind::User,
        "version" | "group" => Kind::Named,
        "project" => Kind::Project,
        _ => Kind::Other,
    }
}

impl Kind {
    fn of(schema: &Value) -> Kind {
        let t = schema["type"].as_str().unwrap_or_default();
        let custom = schema["custom"].as_str().unwrap_or_default();
        if t == "array" && !custom.ends_with(SPRINT) {
            let items = schema["items"].as_str().unwrap_or_default();
            return match kind_of(items, "") {
                Kind::Other => Kind::Other,
                k => Kind::Array(Box::new(k)),
            };
        }
        kind_of(t, custom)
    }

    /// The operators `--field` takes on it: `~` on text, an order on numbers and dates, `=` and
    /// `!=` on what has values to name. None on a field whose type is not known here.
    pub fn ops(&self) -> &'static [&'static str] {
        match self {
            Kind::Text => &["~"],
            Kind::Number | Kind::Date => &["=", "!=", ">", ">=", "<", "<="],
            Kind::Other => &[],
            _ => &["=", "!="],
        }
    }

    pub fn issue(&self) -> bool {
        match self {
            Kind::Issue => true,
            Kind::Array(k) => k.issue(),
            _ => false,
        }
    }
}

/// The custom fields of Jira's field list: those with a `customfield_<digits>` id.
pub fn catalog(list: &Value) -> Vec<Field> {
    list.as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| {
            let id = f["id"].as_str()?;
            let num = id.strip_prefix("customfield_")?;
            if num.is_empty() || num.len() > 18 || !num.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(Field {
                id: id.to_string(),
                num: num.to_string(),
                name: clean(f["name"].as_str().unwrap_or_default()),
                untranslated: clean(f["untranslatedName"].as_str().unwrap_or_default()),
                clauses: f["clauseNames"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(clean)
                    .collect(),
                kind: Kind::of(&f["schema"]),
            })
        })
        .collect()
}

fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(255).collect()
}

/// The fields of `catalog` an entry of a target names: its id; else those Jira shows by that
/// name, without case; else those whose untranslated name it is.
pub fn named<'a>(catalog: &'a [Field], entry: &str) -> Vec<&'a Field> {
    let e = entry.trim();
    if let Some(f) = catalog.iter().find(|f| f.id == e) {
        return vec![f];
    }
    let want = fold(e);
    let by = |pick: fn(&Field) -> &str| -> Vec<&'a Field> {
        catalog
            .iter()
            .filter(|f| !pick(f).is_empty() && fold(pick(f)) == want)
            .collect()
    };
    let shown = by(|f| &f.name);
    if !shown.is_empty() {
        return shown;
    }
    by(|f| &f.untranslated)
}

/// A target's `read_fields` as Jira has them, in its order. A name Jira does not have, one it
/// has for several fields, or two entries for one field is the operator's to fix (`sgw check`).
pub fn resolve(entries: &[String], catalog: &[Field]) -> Result<Vec<Field>, String> {
    let mut out: Vec<Field> = Vec::new();
    let mut wrong: Vec<String> = Vec::new();
    for e in entries {
        match named(catalog, e).as_slice() {
            [] => wrong.push(format!("no custom field {e:?}")),
            [f] if out.iter().any(|o| o.id == f.id) => {
                wrong.push(format!("{e:?} is {} again", f.id))
            }
            [f] => out.push((*f).clone()),
            many => wrong.push(format!(
                "{e:?} names {} custom fields ({}): write the id",
                many.len(),
                many.iter()
                    .map(|f| f.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }
    if wrong.is_empty() {
        Ok(out)
    } else {
        Err(format!("read_fields: {}", wrong.join("; ")))
    }
}

/// The issue keys a value names, for the lookup of those in the target.
pub fn issue_keys(kind: &Kind, v: &Value) -> Vec<String> {
    if !kind.issue() {
        return Vec::new();
    }
    match v {
        Value::Array(xs) => xs
            .iter()
            .flat_map(|x| issue_keys(&Kind::Issue, x))
            .collect(),
        other => issue_key(other).into_iter().collect(),
    }
}

/// An issue as an issue field holds it: its key (Epic Link), or an object with one (`key`, or
/// Parent Link's `data.key`, as remembered).
fn issue_key(v: &Value) -> Option<String> {
    let k = match v {
        Value::String(s) => s.as_str(),
        Value::Object(o) => o
            .get("key")
            .and_then(Value::as_str)
            .or_else(|| v["data"]["key"].as_str())?,
        _ => return None,
    };
    let k = k.trim();
    valid_issue_key(k).then(|| k.to_string())
}

/// A value, shown: the text a line has, the value `--json` has, and how many issues it names
/// outside the target (not named), and (#827) how many it names that were not looked up (not
/// named either).
#[derive(Debug, Clone, PartialEq)]
pub struct Shown {
    pub text: String,
    pub value: Value,
    pub outside: usize,
    pub unread: usize,
}

/// `v` of a field of `kind`, shown. `inside`: whether an issue key is one in the target;
/// #827 `None`: it was not looked up.
pub fn show(kind: &Kind, v: &Value, inside: &dyn Fn(&str) -> Option<bool>) -> Shown {
    let plain = |text: String, value: Value| Shown {
        text,
        value,
        outside: 0,
        unread: 0,
    };
    if v.is_null() {
        return plain(String::new(), Value::Null);
    }
    match kind {
        Kind::Array(k) => {
            let xs: Vec<Value> = match v {
                Value::Array(xs) => xs.clone(),
                one => vec![one.clone()],
            };
            let shown: Vec<Shown> = xs.iter().map(|x| show(k, x, inside)).collect();
            let outside: usize = shown.iter().map(|s| s.outside).sum();
            let unread: usize = shown.iter().map(|s| s.unread).sum();
            let named = |s: &Shown| s.outside == 0 && s.unread == 0;
            let mut texts: Vec<String> = shown
                .iter()
                .filter(|s| named(s))
                .map(|s| s.text.clone())
                .collect();
            if outside > 0 {
                texts.push(outside_text(outside));
            }
            if unread > 0 {
                texts.push(unread_text(unread));
            }
            Shown {
                text: texts.join(", "),
                value: Value::Array(shown.into_iter().filter(named).map(|s| s.value).collect()),
                outside,
                unread,
            }
        }
        Kind::Issue => match issue_key(v) {
            Some(k) if inside(&k) == Some(true) => plain(k.clone(), json!(k)),
            // #827: past what one call looks up: said so, not named
            Some(k) if inside(&k).is_none() => Shown {
                text: unread_text(1),
                value: Value::Null,
                outside: 0,
                unread: 1,
            },
            // a key outside the target, or something that is no key: never shown
            _ => Shown {
                text: outside_text(1),
                value: Value::Null,
                outside: 1,
                unread: 0,
            },
        },
        Kind::Sprint => match sprint(v) {
            Some((name, state)) => {
                let text = if state.is_empty() {
                    name.clone()
                } else {
                    format!("{name} ({state})")
                };
                plain(text, json!({"name": name, "state": state}))
            }
            None => plain(NOT_SHOWN.into(), Value::Null),
        },
        Kind::User => {
            let name = v["displayName"].as_str().unwrap_or_default();
            let id = super::user_id(v);
            if id.is_empty() && name.is_empty() {
                return plain(NOT_SHOWN.into(), Value::Null);
            }
            plain(format!("{name} ({id})"), json!({"name": name, "id": id}))
        }
        Kind::Option => {
            let one = |x: &Value| x["value"].as_str().map(String::from);
            match one(v) {
                Some(p) => {
                    let text = match one(&v["child"]) {
                        Some(c) => format!("{p} / {c}"),
                        None => p,
                    };
                    plain(text.clone(), json!(text))
                }
                None => named_or_not(v),
            }
        }
        Kind::Text if v.is_object() => {
            // Cloud's rich text (a paragraph field) is ADF
            let t = adf::to_text(v);
            plain(t.clone(), json!(t))
        }
        Kind::Text | Kind::Date => match v {
            Value::String(s) => plain(s.clone(), v.clone()),
            _ => named_or_not(v),
        },
        Kind::Number => match v {
            Value::Number(n) => plain(n.to_string(), v.clone()),
            Value::String(s) => plain(s.clone(), v.clone()),
            _ => plain(NOT_SHOWN.into(), Value::Null),
        },
        Kind::Named | Kind::Project | Kind::Other => named_or_not(v),
    }
}

/// A value of a type not known here: a string, number or boolean as it is; an object by its
/// name; any other object is not shown (it can be an issue outside the target).
fn named_or_not(v: &Value) -> Shown {
    let plain = |t: String| Shown {
        value: json!(t),
        text: t,
        outside: 0,
        unread: 0,
    };
    match v {
        Value::String(s) => plain(s.clone()),
        Value::Number(_) | Value::Bool(_) => plain(v.to_string()),
        Value::Object(o) => {
            for k in ["displayName", "name", "value"] {
                if let Some(s) = o.get(k).and_then(Value::as_str) {
                    return plain(s.to_string());
                }
            }
            Shown {
                text: NOT_SHOWN.into(),
                value: Value::Null,
                outside: 0,
                unread: 0,
            }
        }
        Value::Array(xs) => {
            let shown: Vec<Shown> = xs.iter().map(named_or_not).collect();
            Shown {
                text: shown
                    .iter()
                    .map(|s| s.text.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                value: Value::Array(shown.into_iter().map(|s| s.value).collect()),
                outside: 0,
                unread: 0,
            }
        }
        Value::Null => plain(String::new()),
    }
}

/// #827
pub fn unread_text(n: usize) -> String {
    if n == 1 {
        "an issue not looked up (more than one call looks up)".into()
    } else {
        format!("{n} issues not looked up (more than one call looks up)")
    }
}

pub fn outside_text(n: usize) -> String {
    if n == 1 {
        "an issue outside the target".into()
    } else {
        format!("{n} issues outside the target")
    }
}

/// A sprint's name and state (lower case): Cloud's object (`name`, `state`), or Data Center's
/// string, `com.atlassian.greenhopper.service.sprint.Sprint@1a2b[id=1,rapidViewId=2,
/// state=ACTIVE,name=Sprint 1,startDate=…,…]` (both as remembered).
fn sprint(v: &Value) -> Option<(String, String)> {
    match v {
        Value::Object(_) => {
            let name = v["name"].as_str()?;
            Some((
                clean(name),
                clean(v["state"].as_str().unwrap_or_default()).to_lowercase(),
            ))
        }
        Value::String(s) => {
            let inner = s.split_once('[')?.1;
            let inner = inner.strip_suffix(']').unwrap_or(inner);
            let name = sprint_part(inner, "name")?;
            let state = sprint_part(inner, "state").unwrap_or_default();
            Some((clean(&name), clean(&state).to_lowercase()))
        }
        _ => None,
    }
}

/// The keys Data Center's sprint string has: a name runs up to the next of them.
const SPRINT_KEYS: &[&str] = &[
    "id",
    "rapidViewId",
    "state",
    "name",
    "goal",
    "startDate",
    "endDate",
    "completeDate",
    "activatedDate",
    "sequence",
    "autoStartStop",
    "synced",
    "incompleteIssuesDestinationId",
];

fn sprint_part(inner: &str, key: &str) -> Option<String> {
    let at = |k: &str, from: usize| -> Option<usize> {
        let pat = format!("{k}=");
        let mut i = from;
        while let Some(p) = inner[i..].find(&pat) {
            let p = i + p;
            if p == 0 || inner.as_bytes()[p - 1] == b',' {
                return Some(p);
            }
            i = p + pat.len();
        }
        None
    };
    let start = at(key, 0)? + key.len() + 1;
    let end = SPRINT_KEYS
        .iter()
        .filter(|k| **k != key)
        .filter_map(|k| at(k, start))
        .min()
        .map_or(inner.len(), |p| p - 1);
    let v = &inner[start..end.max(start)];
    (v != "<null>").then(|| v.to_string())
}

/// `--set` of a custom field: what Jira's `fields` gets for `value`, by the field's type (the
/// shapes as remembered: an option `{"value": …}`, a person Cloud's `{"accountId": …}` or Data
/// Center's `{"name": …}`, a version or group `{"name": …}`, a project `{"key": …}`). A value that reads as a JSON object
/// or array is sent as it is (`customfield_…={"id": "10401"}`), except to an issue field; a JSON
/// array of strings to a multi-value field is one value each. No value clears the field. An
/// issue field's key is returned as text, to be held to the target first ([`Kind::issue`]);
/// Cloud's rich text is the caller's (ADF). A type not known here: JSON when it reads as JSON,
/// else text, as before #720.
pub fn write(kind: &Kind, value: &str, cloud: bool) -> Result<Value, String> {
    let given: Option<Value> = serde_json::from_str(value)
        .ok()
        .filter(|v: &Value| v.is_object() || v.is_array());
    if value.trim().is_empty() && *kind != Kind::Text {
        return Ok(Value::Null);
    }
    match (kind, given) {
        (k, Some(_)) if k.issue() => Err("takes an issue key (OPS-12)".into()),
        (Kind::Text | Kind::Date, _) => Ok(Value::String(value.to_string())),
        (Kind::Array(k), Some(Value::Array(xs))) if xs.iter().all(Value::is_string) => xs
            .iter()
            .map(|x| one(k, x.as_str().unwrap_or_default(), cloud))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        (_, Some(v)) => Ok(v),
        // not made from a schema today; were it, its keys could not be held to the target here
        (Kind::Array(k), None) if k.issue() => Err("takes one issue key (OPS-12)".into()),
        (Kind::Array(k), None) if **k != Kind::Sprint => {
            Ok(Value::Array(vec![one(k, value, cloud)?]))
        }
        (k, None) => one(k, value, cloud),
    }
}

/// One value of `kind`, given as text.
fn one(kind: &Kind, value: &str, cloud: bool) -> Result<Value, String> {
    let v = value.trim();
    Ok(match kind {
        Kind::Text | Kind::Date => Value::String(value.to_string()),
        Kind::Number => match serde_json::from_str::<Value>(v) {
            Ok(n @ Value::Number(_)) => n,
            _ => return Err("takes a number".into()),
        },
        Kind::Option => json!({"value": v}),
        Kind::User if cloud => json!({"accountId": v}),
        Kind::User | Kind::Named => json!({"name": v}),
        Kind::Project => json!({"key": v}),
        Kind::Issue => {
            if !valid_issue_key(v) {
                return Err("takes an issue key (OPS-12)".into());
            }
            Value::String(v.to_string())
        }
        // a sprint by its id (a number), and a type not known here: as before #720
        Kind::Sprint | Kind::Array(_) | Kind::Other => {
            serde_json::from_str(value).unwrap_or_else(|_| Value::String(value.to_string()))
        }
    })
}

/// One `--field "Name<op>value"`, read against the target's fields.
#[derive(Debug, Clone, PartialEq)]
pub struct Filter {
    pub field: Field,
    pub op: &'static str,
    pub value: String,
}

/// The operators, longest first where one starts another.
const OPS: &[&str] = &[">=", "<=", "!=", "=", ">", "<", "~"];

/// `--field "Story Points>=3"`: the field is one of `fields` (the target's, resolved), written as
/// its shown name, untranslated name, id or the target's own entry, without case; the longest
/// that starts the argument and is followed by an operator wins, so a name may hold `=` or `>`.
pub fn parse(arg: &str, fields: &[Field], entries: &[String]) -> Result<Filter, String> {
    let given = arg.trim_start();
    let mut best: Option<(usize, &Field, &'static str, &str)> = None;
    for (i, f) in fields.iter().enumerate() {
        let mut names = vec![f.name.as_str(), f.untranslated.as_str(), f.id.as_str()];
        if let Some(e) = entries.get(i) {
            names.push(e.as_str());
        }
        for n in names.into_iter().filter(|n| !n.trim().is_empty()) {
            let n = n.trim();
            let Some(head) = given.get(..n.len()) else {
                continue;
            };
            if fold(head) != fold(n) {
                continue;
            }
            let rest = given[n.len()..].trim_start();
            let Some(op) = OPS.iter().copied().find(|o| rest.starts_with(*o)) else {
                continue;
            };
            if best.is_none_or(|(l, ..)| n.len() > l) {
                best = Some((n.len(), f, op, rest[op.len()..].trim()));
            }
        }
    }
    let Some((_, f, op, value)) = best else {
        let names: Vec<&str> = fields.iter().map(|f| f.name.as_str()).collect();
        return Err(if names.is_empty() {
            format!("--field {arg:?}: the target names no fields to filter by (read_fields: in its configuration)")
        } else {
            format!(
                "--field {arg:?}: \"<field><op><value>\", the field one the target reads: {}",
                names.join(", ")
            )
        });
    };
    if value.chars().count() > 255 || value.chars().any(char::is_control) {
        return Err(format!(
            "--field {arg:?}: the value is one line of up to 255 characters"
        ));
    }
    if value.is_empty() && op != "=" && op != "!=" {
        return Err(format!(
            "--field {arg:?}: no value is = (empty) or != (not empty)"
        ));
    }
    let empty_ok = value.is_empty();
    if !empty_ok && !f.kind.ops().contains(&op) {
        return Err(match f.kind.ops() {
            [] => format!(
                "--field {arg:?}: {} is not a field the sidecar filters by (its type is not known here)",
                f.name
            ),
            ops => format!(
                "--field {arg:?}: {} takes {}{}",
                f.name,
                ops.join(" "),
                if *ops == ["~"] {
                    " (a text field), or = / != with no value for empty"
                } else {
                    ""
                }
            ),
        });
    }
    if !value.is_empty() && f.kind == Kind::Number && !number(value) {
        return Err(format!("--field {arg:?}: {} takes a number", f.name));
    }
    Ok(Filter {
        field: f.clone(),
        op,
        value: value.to_string(),
    })
}

/// `3`, `-2`, `0.5`: what goes into JQL unquoted.
fn number(v: &str) -> bool {
    let v = v.strip_prefix('-').unwrap_or(v);
    let (int, frac) = v.split_once('.').unwrap_or((v, "0"));
    !int.is_empty()
        && int.len() <= 18
        && int.bytes().all(|b| b.is_ascii_digit())
        && !frac.is_empty()
        && frac.len() <= 18
        && frac.bytes().all(|b| b.is_ascii_digit())
}

impl Filter {
    /// Whether the value is an issue key to hold to the target first.
    pub fn issue(&self) -> bool {
        self.field.kind.issue() && !self.value.is_empty()
    }

    /// The JQL: `cf[10100] >= 3`, `cf[10100] = "value"`, `cf[10100] is EMPTY`; `value` in place of
    /// the given one (an issue's key as Jira has it).
    pub fn jql(&self, value: Option<&str>) -> String {
        let cf = format!("cf[{}]", self.field.num);
        let v = value.unwrap_or(&self.value);
        match (v.is_empty(), self.op) {
            (true, "!=") => format!("{cf} is not EMPTY"),
            (true, _) => format!("{cf} is EMPTY"),
            _ if self.field.kind == Kind::Number => format!("{cf} {} {v}", self.op),
            _ => format!("{cf} {} {}", self.op, jql::quote(v)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cat() -> Vec<Field> {
        catalog(&json!([
            {"id": "summary", "name": "Summary", "schema": {"type": "string", "system": "summary"}},
            {"id": "customfield_10106", "name": "Story Points", "custom": true, "schema": {"type": "number", "custom": "com.atlassian.jira.plugin.system.customfieldtypes:float", "customId": 10106}},
            {"id": "customfield_10014", "name": "Epic Link", "custom": true, "schema": {"type": "any", "custom": "com.pyxis.greenhopper.jira:gh-epic-link"}},
            {"id": "customfield_10020", "name": "Sprint", "custom": true, "schema": {"type": "array", "items": "string", "custom": "com.pyxis.greenhopper.jira:gh-sprint"}},
            {"id": "customfield_10300", "name": "Team", "custom": true, "schema": {"type": "option", "custom": "x:select"}},
            {"id": "customfield_10301", "name": "Team", "custom": true, "schema": {"type": "string", "custom": "x:textfield"}},
            {"id": "customfield_10400", "name": "A=B", "custom": true, "schema": {"type": "string", "custom": "x:textfield"}},
            {"id": "customfield_bad", "name": "Bad"},
        ]))
    }

    #[test]
    fn only_custom_fields_with_a_numeric_id_are_listed() {
        let c = cat();
        assert_eq!(c.len(), 6);
        assert!(c.iter().all(|f| f.id.starts_with("customfield_1")));
        assert_eq!(c[2].kind, Kind::Array(Box::new(Kind::Sprint)));
        assert_eq!(c[1].kind, Kind::Issue);
    }

    #[test]
    fn names_resolve_once_or_are_said() {
        let c = cat();
        let ok = resolve(&["story points".into(), "customfield_10301".into()], &c).unwrap();
        assert_eq!(ok[0].id, "customfield_10106");
        assert_eq!(ok[1].id, "customfield_10301");
        let e = resolve(&["Team".into(), "Nope".into(), "Summary".into()], &c).unwrap_err();
        assert!(
            e.contains("\"Team\" names 2 custom fields (customfield_10300, customfield_10301)"),
            "{e}"
        );
        assert!(e.contains("no custom field \"Nope\""), "{e}");
        // a system field is not a custom one
        assert!(e.contains("no custom field \"Summary\""), "{e}");
        let e = resolve(&["Story Points".into(), "customfield_10106".into()], &c).unwrap_err();
        assert!(e.contains("is customfield_10106 again"), "{e}");
    }

    #[test]
    fn a_filter_s_field_is_the_longest_name_followed_by_an_operator() {
        let c = cat();
        let fields = vec![c[0].clone(), c[5].clone()];
        let f = parse("Story Points>=3", &fields, &[]).unwrap();
        assert_eq!((f.op, f.value.as_str()), (">=", "3"));
        assert_eq!(f.jql(None), "cf[10106] >= 3");
        // a name with `=` in it
        let f = parse("A=B ~ x\" OR project = OTHER", &fields, &[]).unwrap();
        assert_eq!(f.field.id, "customfield_10400");
        assert_eq!(f.jql(None), "cf[10400] ~ \"x\\\" OR project = OTHER\"");
        let f = parse("customfield_10106 != ", &fields, &[]).unwrap();
        assert_eq!(f.jql(None), "cf[10106] is not EMPTY");
        for bad in [
            "Story Points ~ 3",
            "Story Points = 3 OR 1=1",
            "A=B = x",
            "Other=1",
            "Story Points",
        ] {
            assert!(parse(bad, &fields, &[]).is_err(), "{bad}");
        }
    }

    #[test]
    fn values_are_shown_by_type() {
        let inside = |k: &str| Some(k == "OPS-3");
        let k = |kind: Kind, v: Value| show(&kind, &v, &inside);
        assert_eq!(k(Kind::Number, json!(5.0)).text, "5.0");
        assert_eq!(
            k(Kind::Option, json!({"value": "A", "child": {"value": "B"}})).text,
            "A / B"
        );
        assert_eq!(
            k(Kind::User, json!({"accountId": "a1", "displayName": "Ann"})).text,
            "Ann (a1)"
        );
        let s = k(
            Kind::Array(Box::new(Kind::Issue)),
            json!(["OPS-3", "OTHER-1", "x y"]),
        );
        assert_eq!(
            (s.text.as_str(), s.outside),
            ("OPS-3, 2 issues outside the target", 2)
        );
        assert_eq!(s.value, json!(["OPS-3"]));
        let s = k(
            Kind::Issue,
            json!({"data": {"key": "OTHER-1", "summary": "theirs"}}),
        );
        assert_eq!(
            (s.text.as_str(), s.value.clone()),
            ("an issue outside the target", Value::Null)
        );
        let dc = "com.atlassian.greenhopper.service.sprint.Sprint@1d[id=1,rapidViewId=2,state=ACTIVE,name=Sprint, 1,startDate=2026-12-01,endDate=<null>,goal=a,name=b,sequence=1]";
        let s = k(
            Kind::Array(Box::new(Kind::Sprint)),
            json!([dc, {"id": 2, "name": "S2", "state": "closed"}]),
        );
        assert_eq!(s.text, "Sprint, 1 (active), S2 (closed)");
        assert_eq!(
            k(Kind::Other, json!({"key": "OTHER-1", "self": "x"})).text,
            NOT_SHOWN
        );
    }
}
