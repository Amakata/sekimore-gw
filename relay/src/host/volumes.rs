//! #776: the named volumes a project's containers mount that another compose project made.
//!
//! The volumes are named by `DEVCONTAINER_ID` (`gateway-data-<id>` and the rest), so two
//! projects with the same one share them: compose only warns ("volume … already exists but was
//! created for project …") and the second project runs on the first one's gateway data, signing
//! socket and sidecar sockets. Compose labels a volume it creates with its project
//! (`com.docker.compose.project`), and the running containers with theirs; a volume whose label
//! names another project than the container mounting it is one of those.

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

/// The line `sgw check` prints for each, in the person's language.
pub fn said(project: &str, f: &Foreign) -> String {
    let gateway = if f.gateway_data {
        crate::i18n::t("sgw.volumes.foreign_gateway")
    } else {
        String::new()
    };
    crate::i18n::tf(
        "sgw.volumes.foreign",
        &[
            ("volume", &f.volume),
            ("owner", &f.owner),
            ("project", project),
            ("gateway", &gateway),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
