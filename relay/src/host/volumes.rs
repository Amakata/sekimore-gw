//! #776: the named volumes a project's containers mount that another compose project made.
//!
//! The volumes are named by `DEVCONTAINER_ID` (`gateway-data-<id>` and the rest), so two
//! projects with the same one share them: compose only warns ("volume … already exists but was
//! created for project …") and the second project runs on the first one's gateway data, signing
//! socket and sidecar sockets. Compose labels a volume it creates with its project
//! (`com.docker.compose.project`), and the running containers with theirs; a volume whose label
//! names another project than the container mounting it is one of those.
//!
//! #806: a project whose directory was renamed has the same: its volumes carry the compose
//! project of the old name. `sgw volumes adopt` records them, with the label seen, in the host's
//! signed record (`hostkey::Record::adopted_volumes`), out of dev's reach; check and verify then
//! say nothing of them until their label changes or another compose project's containers mount
//! them.

use std::collections::BTreeMap;

use serde_json::Value;

use super::docker::Docker;

/// The compose label naming the project that made a volume or a container.
pub const PROJECT_LABEL: &str = "com.docker.compose.project";

/// Where the gateway keeps its data, in its container.
const GATEWAY_DATA: &str = "/data";

/// A volume another compose project made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Foreign {
    pub volume: String,
    /// The project its label names
    pub owner: String,
    /// It is the gateway's data
    pub gateway_data: bool,
}

/// The project of `docker volume inspect --format '{{json .Labels}}'`: `{"…project": "p", …}`,
/// or `null` for a volume made without labels (not compose's: nothing to compare).
pub fn owner_of(labels_json: &str) -> Option<String> {
    serde_json::from_str::<Value>(labels_json.trim())
        .ok()?
        .get(PROJECT_LABEL)?
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// The named volumes of a container's `{{json .Mounts}}`, with where each is mounted.
pub fn volumes_of(mounts_json: &str) -> Vec<(String, String)> {
    let Ok(Value::Array(mounts)) = serde_json::from_str::<Value>(mounts_json.trim()) else {
        return Vec::new();
    };
    mounts
        .iter()
        .filter(|m| m.get("Type").and_then(Value::as_str) == Some("volume"))
        .filter_map(|m| {
            let name = m.get("Name").and_then(Value::as_str)?;
            let at = m.get("Destination").and_then(Value::as_str).unwrap_or("");
            (!name.is_empty()).then(|| (name.to_string(), at.to_string()))
        })
        .collect()
}

/// The volumes `containers` mount that another compose project than theirs made, with their
/// project. `gateway`: the one among them that is the gateway, whose `/data` is its data. A
/// container compose did not make, or a volume docker cannot answer for, is passed over: this
/// is a warning, never the reason a command fails.
pub fn foreign(docker: &Docker, containers: &[&str], gateway: &str) -> (String, Vec<Foreign>) {
    let mut project = String::new();
    let mut seen: Vec<(String, bool)> = Vec::new();
    for cid in containers {
        let Ok(own) = docker.label(cid, PROJECT_LABEL) else {
            continue;
        };
        if own.is_empty() || own == "<no value>" {
            continue;
        }
        if project.is_empty() {
            project = own;
        }
        let mounts = docker.inspect(cid, "{{json .Mounts}}").unwrap_or_default();
        for (name, at) in volumes_of(&mounts) {
            let data = *cid == gateway && at.trim_end_matches('/') == GATEWAY_DATA;
            match seen.iter_mut().find(|(n, _)| *n == name) {
                Some((_, d)) => *d |= data,
                None => seen.push((name, data)),
            }
        }
    }
    if project.is_empty() {
        return (project, Vec::new());
    }
    let mut out = Vec::new();
    for (volume, gateway_data) in seen {
        if let Some(owner) = owner(docker, &volume).filter(|o| *o != project) {
            out.push(Foreign {
                volume,
                owner,
                gateway_data,
            });
        }
    }
    (project, out)
}

/// The compose project that made the volume `name`. None: there is no such volume, compose did
/// not make it, or docker cannot say.
pub fn owner(docker: &Docker, name: &str) -> Option<String> {
    let args: Vec<String> = ["volume", "inspect", "--format", "{{json .Labels}}", name]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let c = docker.run_capture(&args, None).ok()?;
    (c.code == 0).then(|| owner_of(&c.stdout)).flatten()
}

/// #807: the named volumes sgw's compose files name after the project's `DEVCONTAINER_ID` `id`,
/// read off the templates (`name: gateway-data-${DEVCONTAINER_ID…}`), so a volume added there is
/// not missed here.
pub fn named_after(id: &str) -> Vec<String> {
    [
        ".devcontainer/docker-compose.yml",
        ".devcontainer/docker-compose.relay.yml",
    ]
    .iter()
    .flat_map(|f| super::templates::template_of(f).lines())
    .filter_map(|l| {
        let (prefix, _) = l
            .trim()
            .strip_prefix("name: ")?
            .split_once("${DEVCONTAINER_ID")?;
        Some(format!("{prefix}{id}"))
    })
    .collect()
}

/// #807: the names of the volumes on this host. None: docker did not answer (not running, say).
pub fn all(docker: &Docker) -> Option<std::collections::BTreeSet<String>> {
    let args: Vec<String> = ["volume", "ls", "--format", "{{.Name}}"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let c = docker.run_capture(&args, None).ok()?;
    (c.code == 0).then(|| {
        c.stdout
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    })
}

/// #807: those of the volumes named after `id` that are in `all`, the plugins' socket volumes
/// (#743, named after an instance too) among them.
pub fn left_of(id: &str, all: &std::collections::BTreeSet<String>) -> Vec<String> {
    let mut out: Vec<String> = named_after(id)
        .into_iter()
        .filter(|v| all.contains(v))
        .collect();
    out.extend(
        all.iter()
            .filter(|v| super::plugins::volume_of_id(v, id))
            .cloned(),
    );
    out
}

/// The compose projects other than `ours` with a container (running or not) that mounts
/// `volume`. None when docker cannot say: then the volume is not known to be this project's alone.
pub fn users(docker: &Docker, volume: &str, ours: &str) -> Option<Vec<String>> {
    let args: Vec<String> = [
        "ps",
        "-a",
        "--filter",
        &format!("volume={volume}"),
        "--format",
        &format!("{{{{.Label \"{PROJECT_LABEL}\"}}}}"),
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let c = docker.run_capture(&args, None).ok()?;
    if c.code != 0 {
        return None;
    }
    let mut out: Vec<String> = c
        .stdout
        .lines()
        .map(str::trim)
        // a container compose did not make (sgw's own one-shot ones) has no project
        .filter(|p| !p.is_empty() && *p != "<no value>" && *p != ours)
        .map(str::to_string)
        .collect();
    out.sort();
    out.dedup();
    Some(out)
}

/// A foreign volume still to be said, with the other compose projects whose containers mount it
/// (None: docker could not say).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    pub foreign: Foreign,
    pub users: Option<Vec<String>>,
}

impl Pending {
    /// No other compose project's container mounts it, as far as docker said
    pub fn adoptable(&self) -> bool {
        self.users.as_ref().is_some_and(Vec::is_empty)
    }
    fn shared(&self) -> bool {
        self.users.as_ref().is_some_and(|u| !u.is_empty())
    }
}

/// The foreign volumes to warn about: all but those adopted with the label they carry now, unless
/// another compose project's containers mount them, or docker cannot say whether any does.
pub fn pending(
    foreign: Vec<Foreign>,
    adopted: &BTreeMap<String, String>,
    users: impl Fn(&str) -> Option<Vec<String>>,
) -> Vec<Pending> {
    foreign
        .into_iter()
        .filter_map(|f| {
            let p = Pending {
                users: users(&f.volume),
                foreign: f,
            };
            let quiet = p.adoptable() && adopted.get(&p.foreign.volume) == Some(&p.foreign.owner);
            (!quiet).then_some(p)
        })
        .collect()
}

/// What this host's record of the project is, for the volumes adopted in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordIs {
    /// Signed for this root, or there is none yet
    Good,
    /// Not one sgw signed for this root: nothing adopted in it is believed
    Bad,
    /// The key to check it with could not be read (the Keychain's words)
    Unread(String),
}

/// The volumes adopted on this host for the project at `root`, and what its record is: none
/// adopted when it does not hold or cannot be checked (then everything is said).
pub fn adopted(root: &std::path::Path) -> (BTreeMap<String, String>, RecordIs) {
    use super::hostkey::RecordState;
    match super::hostkey::record_state(root) {
        RecordState::Good(r) => (r.adopted_volumes, RecordIs::Good),
        RecordState::None => (BTreeMap::new(), RecordIs::Good),
        RecordState::Bad => (BTreeMap::new(), RecordIs::Bad),
        RecordState::Unread(e) => (BTreeMap::new(), RecordIs::Unread(e)),
    }
}

/// The commands that remove the containers of `projects`, never their volumes.
fn down_cmds(projects: &[&String]) -> String {
    projects
        .iter()
        .map(|p| format!("docker compose -p {p} down"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// The other compose projects whose containers mount any of `pending`.
fn all_users(pending: &[&Pending]) -> Vec<String> {
    let mut u: Vec<String> = pending
        .iter()
        .filter_map(|p| p.users.clone())
        .flatten()
        .collect();
    u.sort();
    u.dedup();
    u
}

fn fill(lang: &str, key: &str, vars: &[(&str, &str)]) -> String {
    vars.iter().fold(crate::i18n::t_in(lang, key), |s, (k, v)| {
        s.replace(&format!("{{{k}}}"), v)
    })
}

/// What check (the person's language) and verify (`en`) say of `pending`: a heading, a line for
/// each volume, then what to do. Empty when there is nothing to say.
pub fn said(lang: &str, project: &str, pending: &[Pending], record: &RecordIs) -> Vec<String> {
    use crate::i18n::t_in;
    if pending.is_empty() {
        return Vec::new();
    }
    let mut out = vec![fill(
        lang,
        "sgw.volumes.foreign_head",
        &[("project", project)],
    )];
    for p in pending {
        let gateway = if p.foreign.gateway_data {
            t_in(lang, "sgw.volumes.foreign_gateway")
        } else {
            String::new()
        };
        let users = match &p.users {
            None => t_in(lang, "sgw.volumes.foreign_unknown"),
            Some(u) if u.is_empty() => String::new(),
            Some(u) => fill(
                lang,
                "sgw.volumes.foreign_users",
                &[("users", &u.join(", "))],
            ),
        };
        out.push(fill(
            lang,
            "sgw.volumes.foreign_item",
            &[
                ("volume", &p.foreign.volume),
                ("owner", &p.foreign.owner),
                ("gateway", &gateway),
                ("users", &users),
            ],
        ));
    }
    // #791 only when another project does use them; adopt only for those no other one uses
    let shared: Vec<&Pending> = pending.iter().filter(|p| p.shared()).collect();
    if !shared.is_empty() {
        let users = all_users(&shared);
        let users: Vec<&String> = users.iter().collect();
        out.push(fill(
            lang,
            "sgw.volumes.foreign_shared",
            &[("cmds", &down_cmds(&users))],
        ));
    }
    if pending.iter().any(Pending::adoptable) {
        out.push(match record {
            RecordIs::Good => t_in(lang, "sgw.volumes.foreign_adopt"),
            RecordIs::Bad => t_in(lang, "sgw.volumes.record_bad"),
            RecordIs::Unread(e) => fill(lang, "sgw.volumes.record_unread", &[("error", e)]),
        });
    }
    out
}

/// Why `sgw volumes adopt` leaves out `not`: shared ones (with the commands that clear left-over
/// containers) and ones docker could not answer for. In the person's language.
pub fn not_adopted(not: &[&Pending]) -> Vec<String> {
    let lang = crate::i18n::lang();
    let names = |ps: &[&Pending]| {
        ps.iter()
            .map(|p| p.foreign.volume.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut out = Vec::new();
    let shared: Vec<&Pending> = not.iter().copied().filter(|p| p.shared()).collect();
    if !shared.is_empty() {
        let users = all_users(&shared);
        let users: Vec<&String> = users.iter().collect();
        out.push(fill(
            lang,
            "sgw.volumes.adopt_shared",
            &[("volumes", &names(&shared)), ("cmds", &down_cmds(&users))],
        ));
    }
    let unknown: Vec<&Pending> = not.iter().copied().filter(|p| p.users.is_none()).collect();
    if !unknown.is_empty() {
        out.push(fill(
            lang,
            "sgw.volumes.adopt_unknown",
            &[("volumes", &names(&unknown))],
        ));
    }
    out
}

/// The hash `sgw volumes adopt --approve` takes: of exactly these volumes and their labels.
pub fn adopt_hash(pending: &[&Pending]) -> String {
    let rows: Vec<String> = pending
        .iter()
        .map(|p| format!("{}\t{}", p.foreign.volume, p.foreign.owner))
        .collect();
    crate::gateway::approvals::hash_of(&rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #743: a plugin's socket volume is the project's by its id after the `.`, which no
    /// instance holds; another project's whose id ends the same is not
    #[test]
    fn a_plugins_volume_is_left_of_its_project_only() {
        let all: std::collections::BTreeSet<String> = [
            "sekimore-plugin-jira.app",
            "sekimore-plugin-jira.legacy-app",
            "sekimore-plugin-jira-legacy.app",
            "sekimore-plugin-Bad.app",
            "gateway-data-app",
            "gateway-data-other",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let mut got = left_of("app", &all);
        got.sort();
        assert_eq!(
            got,
            [
                "gateway-data-app",
                "sekimore-plugin-jira-legacy.app",
                "sekimore-plugin-jira.app"
            ]
        );
        assert_eq!(
            left_of("legacy-app", &all),
            ["sekimore-plugin-jira.legacy-app"]
        );
    }

    #[test]
    fn the_volumes_named_after_an_id_are_the_templates_ones() {
        let mut got = named_after("app");
        got.sort();
        assert_eq!(
            got,
            [
                "claude-code-commandhistory-app",
                "claude-code-config-app",
                "docker-store-app",
                "gateway-data-app",
                "mise-store-app",
                "pnpm-store-app",
                "sekimore-agent-keys-app",
                "sekimore-sidecars-app",
                "sekimore-signing-app",
            ]
        );
    }

    /// The shapes are read off Docker 29: `docker volume inspect --format '{{json .Labels}}'` of
    /// a volume compose made, of one `docker volume create` made, and `docker inspect --format
    /// '{{json .Mounts}}'` of a container with a volume and a bind mount.
    #[test]
    fn the_labels_and_the_mounts_are_read_as_docker_prints_them() {
        let labels = r#"{"com.docker.compose.project":"foo_devcontainer","com.docker.compose.version":"2.30.0","com.docker.compose.volume":"gateway-data"}"#;
        assert_eq!(owner_of(labels).as_deref(), Some("foo_devcontainer"));
        assert_eq!(owner_of("null\n"), None);
        assert_eq!(owner_of(r#"{"other":"x"}"#), None);
        assert_eq!(owner_of(""), None);
        let mounts = r#"[{"Type":"volume","Name":"gateway-data-x","Source":"/var/lib/docker/volumes/gateway-data-x/_data","Destination":"/data","Driver":"local","Mode":"z","RW":true,"Propagation":""},{"Type":"bind","Source":"/tmp","Destination":"/host","Mode":"","RW":true,"Propagation":"rprivate"}]"#;
        assert_eq!(
            volumes_of(mounts),
            vec![("gateway-data-x".to_string(), "/data".to_string())]
        );
        assert!(volumes_of("").is_empty());
        assert!(volumes_of("[]").is_empty());
    }

    fn foreign(volume: &str, owner: &str) -> Foreign {
        Foreign {
            volume: volume.into(),
            owner: owner.into(),
            gateway_data: false,
        }
    }

    #[test]
    fn an_adopted_volume_is_quiet_until_its_label_changes_or_another_project_mounts_it() {
        let adopted = BTreeMap::from([("a".to_string(), "old".to_string())]);
        let none = |_: &str| Some(Vec::new());
        assert!(pending(vec![foreign("a", "old")], &adopted, none).is_empty());
        // another label
        assert_eq!(
            pending(vec![foreign("a", "other")], &adopted, none).len(),
            1
        );
        // not adopted
        assert_eq!(pending(vec![foreign("b", "old")], &adopted, none).len(), 1);
        // adopted, and another compose project's containers mount it
        let p = pending(vec![foreign("a", "old")], &adopted, |_| {
            Some(vec!["old".to_string()])
        });
        assert_eq!(p[0].users, Some(vec!["old".to_string()]));
        assert!(!p[0].adoptable());
        // adopted, and docker cannot say who mounts it: said, and not adoptable
        let p = pending(vec![foreign("a", "old")], &adopted, |_| None);
        assert_eq!(p.len(), 1);
        assert!(!p[0].adoptable());
    }

    #[test]
    fn the_adopt_hash_is_of_the_volumes_and_their_labels() {
        let p = |v: &str, o: &str| Pending {
            foreign: foreign(v, o),
            users: Some(Vec::new()),
        };
        let (a, b, by) = (p("a", "x"), p("b", "x"), p("b", "y"));
        let h = adopt_hash(&[&a, &b]);
        assert_eq!(h, adopt_hash(&[&b, &a]));
        assert_ne!(h, adopt_hash(&[&a, &by]));
        assert_ne!(h, adopt_hash(&[&a]));
    }
}
