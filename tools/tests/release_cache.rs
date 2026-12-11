//! The release build takes the relay's compiled dependencies from a registry cache
//! (RELEASING.md). That works only while the layer's key stays the same across a release: the
//! Dockerfile copies the manifests through scripts/unversion-relay-manifests.sh, and
//! release-cache.yml writes the cache with the same settings docker-publish.yml reads it with.
//! A drift in either is silent (the tag just compiles again), so it is held here.

use std::process::Command;

use sekimore_tools::repo_root;
use serde_yaml_ng::Value;

fn read(p: &str) -> String {
    std::fs::read_to_string(repo_root().join(p)).unwrap()
}

/// Runs the script on a copy of `toml` and `lock`; the files after it, or its stderr.
fn unversion(toml: &str, lock: &str) -> Result<(String, String), String> {
    let t = tempfile::tempdir().unwrap();
    std::fs::write(t.path().join("Cargo.toml"), toml).unwrap();
    std::fs::write(t.path().join("Cargo.lock"), lock).unwrap();
    let out = Command::new("sh")
        .arg(repo_root().join("scripts/unversion-relay-manifests.sh"))
        .arg(t.path())
        .output()
        .unwrap();
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    let r = |f: &str| std::fs::read_to_string(t.path().join(f)).unwrap();
    Ok((r("Cargo.toml"), r("Cargo.lock")))
}

fn relay_version(toml: &str) -> String {
    toml.lines()
        .find_map(|l| l.strip_prefix("version = \""))
        .and_then(|v| v.strip_suffix('"'))
        .unwrap()
        .to_string()
}

/// The manifests as a release would leave them: the relay's version is `to`.
fn bumped(to: &str) -> (String, String) {
    let toml = read("relay/Cargo.toml");
    let lock = read("relay/Cargo.lock");
    let from = format!("version = \"{}\"", relay_version(&toml));
    let to = format!("version = \"{to}\"");
    let lock = lock.replace(
        &format!("name = \"sekimore-relay\"\n{from}"),
        &format!("name = \"sekimore-relay\"\n{to}"),
    );
    (toml.replacen(&from, &to, 1), lock)
}

fn lines_that_differ(a: &str, b: &str) -> Vec<(String, String)> {
    assert_eq!(a.lines().count(), b.lines().count());
    a.lines()
        .zip(b.lines())
        .filter(|(x, y)| x != y)
        .map(|(x, y)| (x.to_string(), y.to_string()))
        .collect()
}

#[test]
fn a_version_bump_leaves_the_manifests_the_dependencies_are_built_from_unchanged() {
    let (toml, lock) = (read("relay/Cargo.toml"), read("relay/Cargo.lock"));
    let now = unversion(&toml, &lock).unwrap();
    let (btoml, block) = bumped("9.8.7-test.1");
    assert_ne!(btoml, toml, "the bump changed nothing");
    assert_ne!(block, lock, "the bump changed nothing in Cargo.lock");
    assert_eq!(unversion(&btoml, &block).unwrap(), now);
}

#[test]
fn only_the_relays_own_version_is_taken_out() {
    let (toml, lock) = (read("relay/Cargo.toml"), read("relay/Cargo.lock"));
    let (utoml, ulock) = unversion(&toml, &lock).unwrap();
    let v = relay_version(&toml);
    let one = vec![(
        format!("version = \"{v}\""),
        "version = \"0.0.0\"".to_string(),
    )];
    assert_eq!(lines_that_differ(&toml, &utoml), one);
    assert_eq!(lines_that_differ(&lock, &ulock), one);
}

#[test]
fn a_dependency_that_changes_changes_them() {
    let (toml, lock) = (read("relay/Cargo.toml"), read("relay/Cargo.lock"));
    let now = unversion(&toml, &lock).unwrap();
    // another package's version, as `cargo update -p` would move it (past the file's header)
    let other = lock
        .split("[[package]]")
        .skip(1)
        .find(|p| !p.contains("name = \"sekimore-relay\"\n"))
        .unwrap();
    let moved = other.replacen("\nversion = \"", "\nversion = \"99.", 1);
    let changed = unversion(&toml, &lock.replacen(other, &moved, 1)).unwrap();
    assert_ne!(changed.1, now.1);
}

/// A crate whose name starts with the relay's is someone else's: its version stays.
#[test]
fn a_package_named_like_the_relay_keeps_its_version() {
    let toml = "[package]\nname = \"sekimore-relay\"\nversion = \"1.2.3\"\n";
    let lock = "[[package]]\nname = \"sekimore-relay-extra\"\nversion = \"4.5.6\"\n\n\
                [[package]]\nname = \"sekimore-relay\"\nversion = \"1.2.3\"\n";
    let (_, ulock) = unversion(toml, lock).unwrap();
    assert!(
        ulock.contains("name = \"sekimore-relay-extra\"\nversion = \"4.5.6\"\n"),
        "{ulock}"
    );
    assert!(
        ulock.contains("name = \"sekimore-relay\"\nversion = \"0.0.0\"\n"),
        "{ulock}"
    );
}

/// Only [package]'s version: a later table's `version =` is not the relay's.
#[test]
fn only_the_package_tables_version_in_cargo_toml() {
    let toml = "[package]\nname = \"sekimore-relay\"\nversion = \"1.2.3\"\n\n\
                [dependencies.x]\nversion = \"4.5.6\"\n";
    let lock = "[[package]]\nname = \"sekimore-relay\"\nversion = \"1.2.3\"\n";
    let (utoml, _) = unversion(toml, lock).unwrap();
    assert_eq!(
        utoml,
        "[package]\nname = \"sekimore-relay\"\nversion = \"0.0.0\"\n\n\
         [dependencies.x]\nversion = \"4.5.6\"\n"
    );
}

#[test]
fn manifests_without_the_relays_version_are_refused() {
    let lock = "[[package]]\nname = \"sekimore-relay\"\nversion = \"1.2.3\"\n";
    // no [package] version
    let err = unversion("[package]\nname = \"sekimore-relay\"\n", lock).unwrap_err();
    assert!(err.contains("Cargo.toml"), "{err}");
    // a lock without the relay
    let toml = "[package]\nname = \"sekimore-relay\"\nversion = \"1.2.3\"\n";
    let other = "[[package]]\nname = \"sekimore-relay-extra\"\nversion = \"1.2.3\"\n";
    let err = unversion(toml, other).unwrap_err();
    assert!(err.contains("Cargo.lock"), "{err}");
}

#[test]
fn the_dependency_layer_is_built_from_the_unversioned_manifests() {
    let df = read("Dockerfile");
    let stage = |name: &str| {
        let start = df
            .find(&format!(" AS {name}\n"))
            .unwrap_or_else(|| panic!("no stage {name}"));
        let rest = &df[start..];
        let end = rest[1..].find("\nFROM ").map_or(rest.len(), |e| e + 1);
        rest[..end].to_string()
    };
    let manifests = stage("relay-manifests");
    assert!(
        manifests.contains("unversion-relay-manifests"),
        "{manifests}"
    );
    let deps = stage("relay-deps");
    assert!(
        deps.contains("COPY --from=relay-manifests /m/Cargo.toml /m/Cargo.lock ./"),
        "{deps}"
    );
    assert!(
        !deps.contains("COPY relay/Cargo"),
        "relay-deps copies the relay's own manifests: {deps}"
    );
    assert!(df.contains("FROM relay-deps AS relay-builder\n"));
    let builder = stage("relay-builder");
    assert!(
        builder.contains("COPY relay/Cargo.toml relay/Cargo.lock ./"),
        "{builder}"
    );
}

/// The key of every layer includes the platform the stage runs on (the runner's), the target
/// platform and SOURCE_DATE_EPOCH: the writer must build as the tag does, or the tag never hits.
#[test]
fn the_cache_is_written_the_way_the_release_reads_it() {
    // the one job of each workflow that builds the gateway's relay-deps
    let job = |file: &str, name: &str| -> (String, Value) {
        let text = read(file);
        let yaml: Value = serde_yaml_ng::from_str(&text).unwrap();
        let job = yaml["jobs"][name].clone();
        assert!(job.is_mapping(), "{file} has no job {name}");
        (serde_yaml_ng::to_string(&job).unwrap(), job)
    };
    let (publish, publish_job) = job(".github/workflows/docker-publish.yml", "build");
    let (writer, writer_job) = job(".github/workflows/release-cache.yml", "relay-deps");
    let matrix = |j: &Value| -> Vec<(String, String, String)> {
        j["strategy"]["matrix"]["include"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|e| {
                let s = |k: &str| e[k].as_str().unwrap().to_string();
                (s("platform"), s("runner"), s("arch"))
            })
            .collect()
    };
    assert_eq!(matrix(&writer_job), matrix(&publish_job));
    assert_eq!(matrix(&publish_job).len(), 2);
    let epoch = "SOURCE_DATE_EPOCH=1577836800";
    assert!(publish.contains(epoch), "the tag's build: {publish}");
    assert!(writer.contains(epoch), "the writer: {writer}");
    let writer = read(".github/workflows/release-cache.yml");
    assert!(writer.contains("CACHE: ghcr.io/amakata/sekimore-gw-cache\n"));
    assert!(writer.contains("ref=\"${CACHE}:relay-deps-${BRANCH}-${ARCH}\""));
    assert!(writer.contains("target: relay-deps\n"));
    let build_step = publish_job["steps"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|s| s["id"].as_str() == Some("build"))
        .expect("the build step");
    let cache_from = build_step["with"]["cache-from"].as_str().unwrap();
    for branch in ["main", "next"] {
        let read_by_tag = format!(
            "type=registry,ref=ghcr.io/amakata/sekimore-gw-cache:relay-deps-{branch}-${{{{ matrix.arch }}}}\n"
        );
        assert!(
            cache_from.contains(&read_by_tag),
            "the tag reads {branch}'s cache: {cache_from}"
        );
    }
    // the release build reads it and never writes it
    assert!(build_step["with"].get("cache-to").is_none());
    assert!(!publish.contains("cache-to:"));
}
