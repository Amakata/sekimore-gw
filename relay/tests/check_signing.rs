//! #756: `sekimore-relay check` (what `sgw check` runs) without `relay.signing_key`. dev makes no
//! key of its own, so nothing is signed, and the pushes the project demands signed are refused:
//! the check says which.

use std::path::Path;
use std::process::Command;

fn check(dir: &Path, repos: &str) -> String {
    relay(dir, repos, "check")
}

fn relay(dir: &Path, repos: &str, cmd: &str) -> String {
    let config = dir.join("config.yml");
    std::fs::write(
        &config,
        format!(
            "allow_domains: [github.com]\ndomain_handlers:\n  github.com: {{ handler: github }}\nrelay:\n  state_dir: {}\n  project:\n    name: x\n    repos:\n{repos}",
            dir.join("state").display()
        ),
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_sekimore-relay"))
        .env("SEKIMORE_CONFIG_PATH", &config)
        .env("SEKIMORE_LANG", "en")
        .env("NO_COLOR", "1")
        .env_remove("SSH_AUTH_SOCK")
        .arg(cmd)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn check_says_signing_is_not_configured_and_what_will_be_refused() {
    let t = tempfile::tempdir().unwrap();
    let out = check(
        t.path(),
        "      - { name: Org/signed, mode: read-write, signing: required }\n\
         \x20     - { name: Org/tagged, mode: read-write, tags: [\"v*\"] }\n\
         \x20     - { name: Org/loose, mode: read-write, tags: [\"v*\"], signed_tags: false }\n",
    );
    assert!(
        out.contains("  signing key:     not configured — commits from dev are not signed (relay.signing_key)\n"),
        "{out}"
    );
    // said once: the signing key's line, and no other
    assert_eq!(out.matches("not configured").count(), 1, "{out}");
    assert_eq!(out.matches("signing key:").count(), 1, "{out}");
    assert!(
        out.contains("  WARNING: signing: required and no signing key — every branch push will be refused: Org/signed. Set relay.signing_key and ssh-add that key on the host\n"),
        "{out}"
    );
    // a repository that allows no tags refuses them anyway; one with signed_tags: false takes
    // them unsigned
    assert!(
        out.contains("  WARNING: signed_tags and no signing key — every tag push will be refused: Org/tagged. Set relay.signing_key, or signed_tags: false\n"),
        "{out}"
    );
}

#[test]
fn check_warns_of_nothing_when_nothing_needs_a_signature() {
    let t = tempfile::tempdir().unwrap();
    // signed_tags is on by default, but with no tags allowed no tag push is refused for it
    let out = check(t.path(), "      - { name: Org/app, mode: read-write }\n");
    assert!(
        out.contains("  signing key:     not configured — commits from dev are not signed"),
        "{out}"
    );
    assert!(!out.contains("WARNING: sign"), "{out}");
}

/// `sekimore-relay config` (`sgw config`) names the missing key once, with the host-side fix.
#[test]
fn config_says_signing_is_not_configured_without_a_key() {
    let t = tempfile::tempdir().unwrap();
    let out = relay(
        t.path(),
        "      - { name: Org/app, mode: read-write }\n",
        "config",
    );
    assert!(out.contains("Org/app"), "{out}");
    assert!(
        out.lines().any(|l| l.starts_with("signing key:")
            && l.ends_with("not configured — commits from dev are not signed (set relay.signing_key and ssh-add that key on the host)")),
        "{out}"
    );
    assert_eq!(out.matches("not configured").count(), 1, "{out}");
}

/// #859: a per-person fingerprint (`"{signing_key}"`) with no value to read: `check` says the key
/// has no usable value and why, names the value, and offers nothing in its place.
#[test]
fn check_says_a_per_person_signing_key_has_no_usable_value() {
    let t = tempfile::tempdir().unwrap();
    let config = t.path().join("config.yml");
    std::fs::write(
        &config,
        format!(
            "allow_domains: [github.com]\ndomain_handlers:\n  github.com: {{ handler: github }}\nrelay:\n  state_dir: {}\n  signing_key:\n    fingerprint: \"{{signing_key}}\"\n  project:\n    name: x\n    repos:\n      - {{ name: Org/app, mode: read-write }}\n",
            t.path().join("state").display()
        ),
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_sekimore-relay"))
        .env("SEKIMORE_CONFIG_PATH", &config)
        .env("SEKIMORE_LANG", "en")
        .env("NO_COLOR", "1")
        .env_remove("SSH_AUTH_SOCK")
        .arg("check")
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&out.stdout).into_owned();
    let line = out
        .lines()
        .find(|l| l.starts_with("  signing key:"))
        .unwrap_or_else(|| panic!("no signing key line: {out}"));
    assert!(
        line.starts_with("  signing key:     NO USABLE VALUE — {signing_key} ")
            && line.ends_with("; commits will not be signed"),
        "{line}"
    );
    assert!(!out.contains("not configured"), "{out}");
}
