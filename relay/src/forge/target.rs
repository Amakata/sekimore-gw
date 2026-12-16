//! #595 / #596 / #651: targets in the command sidecar protocol — the `targets` feature.
//!
//! A command may declare that it acts on a target: a Redmine project, a Jira project, a
//! Confluence space, written under `relay.project.permissions.<sidecar>.<name>`. The agent names
//! the target by its logical name; the gateway decides on that target alone
//! (`Project::authorize_target_command`), sends the target's settings as written, and holds what
//! comes back to it:
//!
//! - **before a call**, the items the command will act on, as the sidecar locates them
//!   (`POST /locate`): one outside the target refuses the call, so nothing is written there;
//! - **after it**, every item of the reply: one outside the target is left out, and one that does
//!   not say where it is, too.
//!
//! Where an item is — its project and the projects above it, its page and the pages above it — is
//! the service's data. The sidecar reads it upstream (calls the gateway audits) and reports it as
//! an [`ItemScope`]; the gateway checks it against the [`ScopeRule`] the sidecar's built-in kind
//! makes from the target's settings. That report is where a built-in sidecar is trusted.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The protocol feature that carries targets.
pub const FEATURE: &str = "targets";

/// #743: the feature of a plugin that makes its targets' rules itself (`POST /rule`). Without it
/// the gateway makes them with its own code for the kind.
pub const RULE_FEATURE: &str = "rule";

/// The first word of `sgw-agent <sidecar> targets`, the CLI's own: no command of a sidecar with
/// targets may start with it.
pub const TARGETS_WORD: &str = "targets";

/// The argument the CLI names a target with. A command that declares a target may not declare
/// an argument of this name.
pub const TARGET_ARG: &str = "target";

/// A target on the wire, in `POST /command` and `POST /locate`: its logical name and its
/// settings as written in `config.yml` (everything but `allow` / `deny`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WireTarget {
    pub name: String,
    #[serde(default)]
    pub settings: Map<String, Value>,
    /// #903: the permissions the target grants in effect, after its own deny and the
    /// project-wide one (#849), on a command's call. `None`: not said (a gateway before 0.3.6, or
    /// a call that is not a command's), which a kind takes as granting nothing more than the
    /// command's own permission
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants: Option<Vec<String>>,
}

impl WireTarget {
    /// #903: whether the gateway said the target grants `permission`. Not said is not granted.
    pub fn grants(&self, permission: &str) -> bool {
        self.grants
            .as_ref()
            .is_some_and(|g| g.iter().any(|p| p == permission))
    }
}

/// Where an item is, as the sidecar read it from the service.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ItemScope {
    /// From the top of the service's hierarchy down to the item's own container: a Redmine
    /// project and the projects above it (`["platform", "platform-api"]`), a Jira project key
    /// (`["OPS"]`), a Confluence space key then the page ids above the page and the page itself
    /// (`["HB", "1001", "1002"]`)
    pub path: Vec<String>,
    /// The item's labels, where the service has them
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    /// The item's kind, where the service has one (a Jira issue type)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    /// #669: what is between the root and the item was not read: `path` ends with the root and
    /// the item alone. A rule that looks below the root refuses it
    #[serde(default, skip_serializing_if = "is_false")]
    pub path_unread: bool,
    /// #669: its labels were not read, and `labels` is empty. A rule on labels refuses it
    #[serde(default, skip_serializing_if = "is_false")]
    pub labels_unread: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// One item of a reply to a command with a target: where it is, and what the agent gets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScopedItem {
    /// Without it the item is left out: the gateway cannot place it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<ItemScope>,
    #[serde(default)]
    pub data: Value,
}

/// What the gateway holds an item to, for one target and one permission. A built-in kind makes
/// it from the target's settings (`project: ops, subprojects: true, exclude: [ops-secret]`). An
/// exclusion wins over everything that admits.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ScopeRule {
    /// The target's own element of [`ItemScope::path`]: a project identifier, a space key
    pub root: String,
    /// Whether items below `root` (subprojects, pages under the space) are in the target
    pub subtree: bool,
    /// Path elements at or below `root` that take an item out: an excluded subproject, a page
    /// tree
    pub exclude: Vec<String>,
    /// When not empty, an item is in only at or below one of these path elements (a page tree
    /// the target is narrowed to)
    pub only_under: Vec<String>,
    pub labels_exclude: Vec<String>,
    /// When not empty, an item is in only with one of these labels
    pub labels_only: Vec<String>,
    pub kinds_exclude: Vec<String>,
    /// When not empty, an item is in only with one of these kinds
    pub kinds_only: Vec<String>,
    /// #679: `root` is the path's first element only, and `exclude` / `only_under` name what is
    /// below it: a Confluence space key, which can be all digits like the page ids under it
    pub root_first: bool,
    /// #717: the target admits nothing, and why (for the audit): an exclusion written as a name
    /// that does not resolve to an item, or a narrowing none of whose names resolves
    pub closed: Option<String>,
}

impl ScopeRule {
    /// #669: whether where an item is below the root counts: a tree it has to be under or may
    /// not be in, or a target without what is under the root
    pub fn needs_path(&self) -> bool {
        !self.subtree || !self.exclude.is_empty() || !self.only_under.is_empty()
    }

    /// #669: whether an item's labels count
    pub fn needs_labels(&self) -> bool {
        !self.labels_exclude.is_empty() || !self.labels_only.is_empty()
    }

    /// Whether the item is in the target; when it is not, why, for the audit and the agent.
    pub fn admits(&self, s: &ItemScope) -> Result<(), String> {
        if let Some(why) = &self.closed {
            return Err(why.clone());
        }
        let at: Vec<usize> = s
            .path
            .iter()
            .enumerate()
            .filter(|(_, p)| **p == self.root)
            .map(|(i, _)| i)
            .collect();
        let i = match at.as_slice() {
            // a page id further down that reads like the key is a page, not the space
            [0, ..] if self.root_first => 0,
            _ if self.root_first => return Err(format!("it is not in {}", self.root)),
            [i] => *i,
            [] => return Err(format!("it is not in {}", self.root)),
            _ => return Err(format!("its path names {} more than once", self.root)),
        };
        // #669: what was not read is not taken as empty where the rule looks at it
        if s.path_unread && self.needs_path() {
            return Err(format!(
                "where it is under {} was not read, and the target is narrowed by it",
                self.root
            ));
        }
        if s.labels_unread && self.needs_labels() {
            return Err("its labels were not read, and the target is narrowed by them".into());
        }
        let own = &s.path[i..];
        if !self.subtree && own.len() > 1 {
            return Err(format!(
                "it is in {}, under {}, and the target does not take what is under it",
                own[own.len() - 1],
                self.root
            ));
        }
        // what is below the root, where the root is a key of its own kind (#679)
        let below = if self.root_first { &own[1..] } else { own };
        if let Some(x) = below.iter().find(|p| self.exclude.contains(p)) {
            return Err(format!("{x} is excluded from the target"));
        }
        if let Some(l) = s.labels.iter().find(|l| self.labels_exclude.contains(l)) {
            return Err(format!("its label {l} is excluded from the target"));
        }
        if self.kinds_exclude.contains(&s.kind) {
            return Err(format!("its kind {} is excluded from the target", s.kind));
        }
        if !self.only_under.is_empty() && !below.iter().any(|p| self.only_under.contains(p)) {
            return Err(format!(
                "it is not under {} in the target",
                self.only_under.join(" or ")
            ));
        }
        if !self.labels_only.is_empty() && !s.labels.iter().any(|l| self.labels_only.contains(l)) {
            return Err(format!(
                "it has none of the labels {}",
                self.labels_only.join(", ")
            ));
        }
        if !self.kinds_only.is_empty() && !self.kinds_only.contains(&s.kind) {
            return Err(format!(
                "its kind {:?} is not one of {}",
                s.kind,
                self.kinds_only.join(", ")
            ));
        }
        Ok(())
    }
}

/// #743: a rule as `POST /rule` answers it: [`ScopeRule`] on the wire. Read strictly, against the
/// protocol's rule that an unknown field is ignored: a field the gateway does not know could
/// narrow the target, and ignoring it would widen it. A new field comes with a new feature.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireRule {
    pub root: String,
    #[serde(default)]
    pub subtree: bool,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub only_under: Vec<String>,
    #[serde(default)]
    pub labels_exclude: Vec<String>,
    #[serde(default)]
    pub labels_only: Vec<String>,
    #[serde(default)]
    pub kinds_exclude: Vec<String>,
    #[serde(default)]
    pub kinds_only: Vec<String>,
    #[serde(default)]
    pub root_first: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed: Option<String>,
}

/// The longest name a rule may hold, in characters (a project key, a page id, a label).
const RULE_NAME_MAX: usize = 255;

impl WireRule {
    pub fn from_rule(r: &ScopeRule) -> Self {
        WireRule {
            root: r.root.clone(),
            subtree: r.subtree,
            exclude: r.exclude.clone(),
            only_under: r.only_under.clone(),
            labels_exclude: r.labels_exclude.clone(),
            labels_only: r.labels_only.clone(),
            kinds_exclude: r.kinds_exclude.clone(),
            kinds_only: r.kinds_only.clone(),
            root_first: r.root_first,
            closed: r.closed.clone(),
        }
    }

    /// The rule the gateway holds items to, when its shape holds: a root, and every name a
    /// plain one (they reach the audit and the agent's errors).
    pub fn into_rule(self) -> Result<ScopeRule, String> {
        let plain = |what: &str, s: &str| -> Result<(), String> {
            if s.trim().is_empty() {
                return Err(format!("{what} is empty"));
            }
            if s.chars().count() > RULE_NAME_MAX
                || s.chars().any(crate::forge::command::is_unsafe_char)
            {
                return Err(format!(
                    "{what} is not a plain name of at most {RULE_NAME_MAX} characters"
                ));
            }
            Ok(())
        };
        plain("root", &self.root)?;
        for (what, xs) in [
            ("exclude", &self.exclude),
            ("only_under", &self.only_under),
            ("labels_exclude", &self.labels_exclude),
            ("labels_only", &self.labels_only),
            ("kinds_exclude", &self.kinds_exclude),
            ("kinds_only", &self.kinds_only),
        ] {
            for x in xs {
                plain(what, x)?;
            }
        }
        let closed = self.closed.map(|c| {
            let c: String = c
                .chars()
                .filter(|ch| !crate::forge::command::is_unsafe_char(*ch))
                .take(500)
                .collect();
            if c.trim().is_empty() {
                "the plugin closed it".to_string()
            } else {
                c
            }
        });
        Ok(ScopeRule {
            root: self.root,
            subtree: self.subtree,
            exclude: self.exclude,
            only_under: self.only_under,
            labels_exclude: self.labels_exclude,
            labels_only: self.labels_only,
            kinds_exclude: self.kinds_exclude,
            kinds_only: self.kinds_only,
            root_first: self.root_first,
            closed,
        })
    }
}

impl ScopeRule {
    /// #743, operator decision 2026-12-10: whether this rule (a plugin's) admits nothing `own`
    /// (the gateway's for the same target) does not: the same root, read the same way; no subtree
    /// where `own` has none; every exclusion of `own` kept; and each narrowing of `own` (trees,
    /// labels, kinds it has to be in) kept or narrowed further. A rule that admits nothing
    /// (closed) is within any. What is not within says the first way it is wider.
    pub fn within(&self, own: &ScopeRule) -> Result<(), String> {
        if self.closed.is_some() {
            return Ok(());
        }
        if self.root != own.root || self.root_first != own.root_first {
            return Err(format!(
                "its root is {:?}, and the target's is {:?}",
                self.root, own.root
            ));
        }
        if self.subtree && !own.subtree {
            return Err(format!(
                "it takes what is under {}, and the target does not",
                own.root
            ));
        }
        for (what, mine, theirs) in [
            ("exclude", &self.exclude, &own.exclude),
            ("labels_exclude", &self.labels_exclude, &own.labels_exclude),
            ("kinds_exclude", &self.kinds_exclude, &own.kinds_exclude),
        ] {
            if let Some(x) = theirs.iter().find(|x| !mine.contains(x)) {
                return Err(format!("it leaves out the target's {what} {x}"));
            }
        }
        for (what, mine, theirs) in [
            ("only_under", &self.only_under, &own.only_under),
            ("labels_only", &self.labels_only, &own.labels_only),
            ("kinds_only", &self.kinds_only, &own.kinds_only),
        ] {
            if theirs.is_empty() {
                continue;
            }
            if mine.is_empty() {
                return Err(format!(
                    "it drops the target's {what} {}",
                    theirs.join(", ")
                ));
            }
            if let Some(x) = mine.iter().find(|x| !theirs.contains(x)) {
                return Err(format!("its {what} adds {x}"));
            }
        }
        Ok(())
    }

    /// #743: the rule in a line, for the operator (`sgw check`): what a plugin made is read
    /// there.
    pub fn summary(&self) -> String {
        if let Some(why) = &self.closed {
            return format!("closed ({why})");
        }
        let mut out = vec![format!(
            "{}{}",
            self.root,
            if self.subtree { " and below" } else { " only" }
        )];
        for (what, xs) in [
            ("under", &self.only_under),
            ("not", &self.exclude),
            ("labels", &self.labels_only),
            ("not labels", &self.labels_exclude),
            ("kinds", &self.kinds_only),
            ("not kinds", &self.kinds_exclude),
        ] {
            if !xs.is_empty() {
                out.push(format!("{what} {}", xs.join(", ")));
            }
        }
        out.join("; ")
    }
}

/// A setting as a list of strings: absent is empty, one string is a list of one.
pub fn string_list(settings: &Map<String, Value>, key: &str) -> Result<Vec<String>, String> {
    match settings.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(s)) => Ok(vec![s.clone()]),
        Some(Value::Array(xs)) => xs
            .iter()
            .map(|x| match x {
                Value::String(s) => Ok(s.clone()),
                Value::Number(n) => Ok(n.to_string()),
                _ => Err(format!("{key}: a list of names")),
            })
            .collect(),
        Some(_) => Err(format!("{key}: a list of names")),
    }
}

/// A setting that must be a non-empty string (a number is taken as written: a page id).
pub fn required_string(settings: &Map<String, Value>, key: &str) -> Result<String, String> {
    match settings.get(key) {
        Some(Value::String(s)) if !s.trim().is_empty() => Ok(s.clone()),
        Some(Value::Number(n)) => Ok(n.to_string()),
        _ => Err(format!(
            "{key} is required: the name of the target in the service"
        )),
    }
}

/// A setting that is `true` or `false`, `false` when absent.
pub fn flag(settings: &Map<String, Value>, key: &str) -> Result<bool, String> {
    match settings.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("{key}: true or false")),
    }
}

/// Settings keys a kind does not know are refused: a misspelt `exclude` would otherwise
/// widen the target without a word.
pub fn known_keys(settings: &Map<String, Value>, known: &[&str]) -> Result<(), String> {
    match settings.keys().find(|k| !known.contains(&k.as_str())) {
        Some(k) => Err(format!(
            "{k:?} is not a setting of this target; the settings are {}",
            known.join(", ")
        )),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #743, operator decision 2026-12-10: a plugin's rule may only be as wide as the gateway's.
    #[test]
    fn a_plugin_s_rule_is_within_the_gateway_s_or_says_how_it_is_wider() {
        let own = ScopeRule {
            root: "ops".into(),
            subtree: true,
            exclude: vec!["ops-secret".into()],
            labels_only: vec!["public".into(), "team".into()],
            ..ScopeRule::default()
        };
        // equal, and narrower in every way
        own.within(&own).unwrap();
        ScopeRule {
            subtree: false,
            exclude: vec!["ops-secret".into(), "ops-old".into()],
            labels_only: vec!["public".into()],
            kinds_exclude: vec!["Epic".into()],
            only_under: vec!["ops-api".into()],
            ..own.clone()
        }
        .within(&own)
        .unwrap();
        ScopeRule {
            root: "anything".into(),
            closed: Some("x".into()),
            ..ScopeRule::default()
        }
        .within(&own)
        .unwrap();
        for (wider, says) in [
            (
                ScopeRule {
                    root: "platform".into(),
                    ..own.clone()
                },
                "its root is \"platform\"",
            ),
            (
                ScopeRule {
                    root_first: true,
                    ..own.clone()
                },
                "its root is",
            ),
            (
                ScopeRule {
                    exclude: vec![],
                    ..own.clone()
                },
                "leaves out the target's exclude ops-secret",
            ),
            (
                ScopeRule {
                    labels_only: vec![],
                    ..own.clone()
                },
                "drops the target's labels_only public, team",
            ),
            (
                ScopeRule {
                    labels_only: vec!["public".into(), "secret".into()],
                    ..own.clone()
                },
                "its labels_only adds secret",
            ),
        ] {
            let e = wider.within(&own).unwrap_err();
            assert!(e.contains(says), "{says}: {e}");
        }
        let narrow = ScopeRule {
            subtree: false,
            ..own.clone()
        };
        assert!(own
            .within(&narrow)
            .unwrap_err()
            .contains("takes what is under ops"));
    }

    fn at(path: &[&str]) -> ItemScope {
        ItemScope {
            path: path.iter().map(|s| s.to_string()).collect(),
            ..ItemScope::default()
        }
    }

    #[test]
    fn a_target_takes_its_own_items_and_what_is_under_it_only_when_asked() {
        let only = ScopeRule {
            root: "ops".into(),
            ..ScopeRule::default()
        };
        assert!(only.admits(&at(&["ops"])).is_ok());
        assert!(only.admits(&at(&["top", "ops"])).is_ok());
        assert!(only.admits(&at(&["ops", "ops-api"])).is_err());
        assert!(only.admits(&at(&["other"])).is_err());
        assert!(only.admits(&at(&[])).is_err());
        // a path that names the root twice cannot be placed
        assert!(only.admits(&at(&["ops", "x", "ops"])).is_err());
        let tree = ScopeRule {
            subtree: true,
            exclude: vec!["ops-secret".into()],
            ..only.clone()
        };
        assert!(tree.admits(&at(&["ops", "ops-api", "deep"])).is_ok());
        // an exclusion wins, at any depth under it
        let e = tree
            .admits(&at(&["ops", "ops-secret", "child"]))
            .unwrap_err();
        assert!(e.contains("ops-secret is excluded"), "{e}");
        // an exclusion above the root does not count: it is not part of the target
        assert!(ScopeRule {
            exclude: vec!["top".into()],
            ..tree.clone()
        }
        .admits(&at(&["top", "ops"]))
        .is_ok());
    }

    #[test]
    fn labels_kinds_and_trees_narrow_and_an_exclusion_wins() {
        let r = ScopeRule {
            root: "HB".into(),
            subtree: true,
            only_under: vec!["777".into()],
            labels_exclude: vec!["secret".into()],
            labels_only: vec!["public".into(), "secret".into()],
            kinds_only: vec!["Bug".into()],
            ..ScopeRule::default()
        };
        let item = |path: &[&str], labels: &[&str], kind: &str| ItemScope {
            labels: labels.iter().map(|s| s.to_string()).collect(),
            kind: kind.into(),
            ..at(path)
        };
        assert!(r
            .admits(&item(&["HB", "777", "8"], &["public"], "Bug"))
            .is_ok());
        assert!(r.admits(&item(&["HB", "8"], &["public"], "Bug")).is_err());
        assert!(r
            .admits(&item(&["HB", "777"], &["public", "secret"], "Bug"))
            .is_err());
        assert!(r.admits(&item(&["HB", "777"], &[], "Bug")).is_err());
        assert!(r
            .admits(&item(&["HB", "777"], &["public"], "Task"))
            .is_err());
    }

    /// #679: a space key that reads like a page id is the space only at the top of a path.
    #[test]
    fn a_root_first_rule_takes_its_root_at_the_top_only() {
        let r = ScopeRule {
            root: "65538".into(),
            subtree: true,
            root_first: true,
            ..ScopeRule::default()
        };
        assert!(r.admits(&at(&["65538", "1", "2"])).is_ok());
        // another space's page under a page with that id
        let e = r.admits(&at(&["XX", "65538", "9"])).unwrap_err();
        assert!(e.contains("not in 65538"), "{e}");
        // a page with that id in the space itself
        assert!(r.admits(&at(&["65538", "65538", "9"])).is_ok());
        // a tree named like the key narrows to that page, not the whole space
        let tree = ScopeRule {
            only_under: vec!["65538".into()],
            ..r.clone()
        };
        assert!(tree.admits(&at(&["65538", "1"])).is_err());
        assert!(tree.admits(&at(&["65538", "65538", "1"])).is_ok());
        let ex = ScopeRule {
            exclude: vec!["65538".into()],
            ..r.clone()
        };
        assert!(ex.admits(&at(&["65538", "1"])).is_ok());
        assert!(ex.admits(&at(&["65538", "65538", "1"])).is_err());
        // without it, the root may be anywhere (a Redmine project under others)
        let anywhere = ScopeRule {
            root_first: false,
            ..r
        };
        assert!(anywhere.admits(&at(&["XX", "65538", "9"])).is_ok());
    }

    #[test]
    fn what_was_not_read_counts_only_where_the_rule_looks_at_it() {
        let partial = ItemScope {
            path_unread: true,
            labels_unread: true,
            ..at(&["HB", "9"])
        };
        let plain = ScopeRule {
            root: "HB".into(),
            subtree: true,
            ..ScopeRule::default()
        };
        assert!(plain.admits(&partial).is_ok());
        assert!(!plain.needs_path() && !plain.needs_labels());
        for r in [
            ScopeRule {
                exclude: vec!["7".into()],
                ..plain.clone()
            },
            ScopeRule {
                only_under: vec!["7".into()],
                ..plain.clone()
            },
            ScopeRule {
                subtree: false,
                ..plain.clone()
            },
        ] {
            let e = r.admits(&partial).unwrap_err();
            assert!(e.contains("was not read"), "{r:?}: {e}");
            // its labels read, its path still not
            let labelled = ItemScope {
                labels_unread: false,
                ..partial.clone()
            };
            assert!(r.admits(&labelled).is_err(), "{r:?}");
        }
        for r in [
            ScopeRule {
                labels_exclude: vec!["secret".into()],
                ..plain.clone()
            },
            ScopeRule {
                labels_only: vec!["public".into()],
                ..plain.clone()
            },
        ] {
            let e = r.admits(&partial).unwrap_err();
            assert!(e.contains("labels were not read"), "{e}");
            // its path read, its labels still not
            let placed = ItemScope {
                path_unread: false,
                ..partial.clone()
            };
            assert!(r.admits(&placed).is_err(), "{r:?}");
            let labelled = ItemScope {
                labels_unread: false,
                labels: vec!["public".into()],
                ..partial.clone()
            };
            assert!(r.admits(&labelled).is_ok(), "{r:?}");
        }
        // on the wire, a scope read whole says nothing more
        assert_eq!(
            serde_json::to_value(at(&["HB"])).unwrap(),
            serde_json::json!({"path": ["HB"]})
        );
        let back: ItemScope =
            serde_json::from_value(serde_json::to_value(&partial).unwrap()).unwrap();
        assert_eq!(back, partial);
    }

    #[test]
    fn settings_are_read_strictly() {
        let m = serde_json::json!({"project": "ops", "exclude": ["a", 7], "subprojects": true});
        let m = m.as_object().unwrap();
        assert_eq!(required_string(m, "project").unwrap(), "ops");
        assert_eq!(string_list(m, "exclude").unwrap(), ["a", "7"]);
        assert!(flag(m, "subprojects").unwrap());
        assert!(required_string(m, "space").is_err());
        assert!(known_keys(m, &["project", "subprojects"]).is_err());
        assert!(known_keys(m, &["project", "subprojects", "exclude"]).is_ok());
    }
}
