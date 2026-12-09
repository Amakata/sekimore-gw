//! One version number for the gateway, the relay and the base image (#235): every place that
//! writes a version writes `relay/Cargo.toml`'s (was tests/unit/test_base_versions.py, whose
//! source was `pyproject.toml`); then the rules on files broken on purpose.

use sekimore_tools::checks::versions::{
    base_dockerfile_problem, changelog_problem, crate_version, readme_problem, template_problems,
    upgrading_problem, BASE_DOCKERFILE, BASE_READMES, CHANGELOGS, SOURCE, TEMPLATE_COMPOSE,
    TEMPLATE_DOCKERFILE, TEMPLATE_OVERLAY, UPGRADING,
};
use sekimore_tools::repo_root;

fn read(rel: &str) -> String {
    std::fs::read_to_string(repo_root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn version() -> String {
    crate_version(&read(SOURCE)).unwrap()
}

#[test]
fn the_base_image_takes_the_gateway_of_this_very_version() {
    let v = version();
    assert_eq!(base_dockerfile_problem(&read(BASE_DOCKERFILE), &v), None);
}

#[test]
fn the_template_pins_this_version_of_both_images() {
    let v = version();
    let problems = template_problems(
        &read(TEMPLATE_COMPOSE),
        &read(TEMPLATE_OVERLAY),
        &read(TEMPLATE_DOCKERFILE),
        &v,
    );
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn the_base_readmes_quote_this_version() {
    let v = version();
    for name in BASE_READMES {
        assert_eq!(readme_problem(name, &read(name), &v), None);
    }
}

#[test]
fn upgrading_has_been_reviewed_for_this_version() {
    let v = version();
    for name in UPGRADING {
        assert_eq!(upgrading_problem(name, &read(name), &v), None);
    }
}

#[test]
fn the_changelog_writes_this_version_up() {
    let v = version();
    for name in CHANGELOGS {
        assert_eq!(changelog_problem(name, &read(name), &v), None);
    }
}

/// `pyproject.toml` is not a second source that could disagree: it is gone.
#[test]
fn there_is_no_other_version_source() {
    assert!(!repo_root().join("pyproject.toml").exists());
    assert!(!repo_root().join("uv.lock").exists());
}

// ---- the rules on broken inputs ---------------------------------------------------------------

#[test]
fn it_reads_the_package_version_and_nothing_else() {
    let toml =
        "[package]\nname = \"x\"\nversion = \"0.3.0-alpha.8\"\n\n[dependencies]\nversion = \"9\"\n";
    assert_eq!(crate_version(toml).unwrap(), "0.3.0-alpha.8");
    // a dependency's version is not the crate's
    assert!(crate_version("[dependencies]\nversion = \"1.0\"\n").is_err());
    assert!(crate_version("[package]\nname = \"x\"\n").is_err());
}

const V: &str = "0.3.0-alpha.8";

#[test]
fn a_base_dockerfile_on_another_gateway_fails() {
    let ok = "ARG SEKIMORE_GW_IMAGE=ghcr.io/amakata/sekimore-gw:0.3.0-alpha.8\n";
    assert_eq!(base_dockerfile_problem(ok, V), None);
    let old = ok.replace("alpha.8", "alpha.7");
    assert!(base_dockerfile_problem(&old, V)
        .unwrap()
        .contains("takes gateway 0.3.0-alpha.7"));
    assert!(base_dockerfile_problem("FROM scratch\n", V)
        .unwrap()
        .contains("has no ARG"));
}

#[test]
fn a_template_pin_left_behind_fails() {
    let gw = "image: ghcr.io/amakata/sekimore-gw:0.3.0-alpha.8\n";
    let base = "FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.0-alpha.8\n";
    // #741: the compose pins the base too, for a Dockerfile.local (SGW_BASE)
    let arg = "SGW_BASE: ghcr.io/amakata/sgw-devcontainer-base:0.3.0-alpha.8\n";
    let compose = format!("{gw}{arg}");
    assert!(template_problems(&compose, gw, base, V).is_empty());
    let stale = gw.replace("alpha.8", "alpha.7");
    assert_eq!(
        template_problems(&format!("{stale}{arg}"), gw, base, V).len(),
        1
    );
    assert_eq!(template_problems(&compose, &stale, base, V).len(), 1);
    assert_eq!(
        template_problems(&compose, gw, &base.replace("alpha.8", "alpha.7"), V).len(),
        1
    );
    assert_eq!(
        template_problems(
            &format!("{gw}{}", arg.replace("alpha.8", "alpha.7")),
            gw,
            base,
            V
        )
        .len(),
        1
    );
    assert_eq!(template_problems(gw, gw, base, V).len(), 1, "no SGW_BASE");
    // twice is not once
    assert_eq!(
        template_problems(&format!("{gw}{gw}{arg}"), gw, base, V).len(),
        1
    );
    assert_eq!(template_problems("", gw, base, V).len(), 2);
}

#[test]
fn a_readme_quoting_another_version_or_none_fails() {
    let ok = "FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.0-alpha.8\nghcr.io/amakata/sekimore-gw:0.3.0-alpha.8\n";
    assert_eq!(readme_problem("R", ok, V), None);
    let mixed = format!("{ok}ghcr.io/amakata/sekimore-gw:0.3.0-alpha.7\n");
    assert!(readme_problem("R", &mixed, V)
        .unwrap()
        .contains("0.3.0-alpha.7"));
    assert!(readme_problem("R", "nothing\n", V)
        .unwrap()
        .contains("no longer quotes"));
}

#[test]
fn an_upgrading_marker_not_at_this_version_fails() {
    assert_eq!(
        upgrading_problem("U", "<!-- reviewed-up-to: 0.3.0-alpha.8 -->\n# x\n", V),
        None
    );
    assert!(
        upgrading_problem("U", "<!-- reviewed-up-to: 0.3.0-alpha.7 -->\n", V)
            .unwrap()
            .contains("reviewed up to 0.3.0-alpha.7")
    );
    assert!(
        upgrading_problem("U", "# x\n<!-- reviewed-up-to: 0.3.0-alpha.8 -->\n", V)
            .unwrap()
            .contains("no reviewed-up-to marker")
    );
}

/// #800: the README's install line names one release, the script and the sgw of the same one:
/// `releases/latest/` serves the newest stable release's script, older than a prerelease line's.
/// None when it does; else what is wrong.
fn install_line_problem(name: &str, text: &str, v: &str) -> Option<String> {
    let line = text
        .lines()
        .find(|l| l.contains("/install.sh | sh"))
        .map(str::trim);
    let Some(line) = line else {
        return Some(format!("{name}: no install.sh line"));
    };
    let want = format!(
        "curl -q -fsSL --proto '=https' https://github.com/Amakata/sekimore-gw/releases/download/v{v}/install.sh | sh -s -- --version {v}"
    );
    (line != want).then(|| format!("{name}: the install line is\n  {line}\nnot\n  {want}"))
}

#[test]
fn the_readmes_install_this_version() {
    let v = version();
    for name in ["README.md", "README.ja.md"] {
        assert_eq!(install_line_problem(name, &read(name), &v), None);
    }
}

#[test]
fn an_install_line_of_another_version_or_latest_fails() {
    let ok = "```bash\ncurl -q -fsSL --proto '=https' https://github.com/Amakata/sekimore-gw/releases/download/v0.3.0-alpha.8/install.sh | sh -s -- --version 0.3.0-alpha.8\n```\n";
    assert_eq!(install_line_problem("R", ok, V), None);
    let older = ok.replace("0.3.0-alpha.8", "0.3.0-alpha.7");
    assert!(install_line_problem("R", &older, V).is_some());
    let mixed = ok.replacen("v0.3.0-alpha.8", "v0.3.0-alpha.7", 1);
    assert!(install_line_problem("R", &mixed, V).is_some());
    let latest = "curl -fsSL https://github.com/Amakata/sekimore-gw/releases/latest/download/install.sh | sh\n";
    assert!(install_line_problem("R", latest, V).is_some());
    assert!(install_line_problem("R", "# no line\n", V).is_some());
}

#[test]
fn a_changelog_led_by_another_version_fails() {
    let ok = "# Changelog\n\n## 0.3.0-alpha.8\n\n- x\n\n## 0.3.0-alpha.7\n";
    assert_eq!(changelog_problem("C", ok, V), None);
    let behind = "# Changelog\n\n## 0.3.0-alpha.7\n";
    assert!(changelog_problem("C", behind, V)
        .unwrap()
        .contains("leads with Some(\"0.3.0-alpha.7\")"));
    assert!(changelog_problem("C", "# Changelog\n", V).is_some());
}
