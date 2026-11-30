//! No Python in the repository, in CI or in the images (#571); then the rules on inputs broken on
//! purpose.

use sekimore_tools::checks::no_python::{
    python_files, python_in_image, python_in_workflow, tracked, IMAGES,
};
use sekimore_tools::checks::pins::workflows;
use sekimore_tools::repo_root;

#[test]
fn the_repository_has_no_python_file() {
    let paths = tracked(&repo_root()).unwrap();
    assert!(
        paths.len() > 100,
        "git ls-files found {} paths; looking in the wrong place?",
        paths.len()
    );
    let found = python_files(&paths);
    assert!(found.is_empty(), "Python in the repository: {found:#?}");
}

#[test]
fn no_workflow_installs_or_runs_python() {
    let wf = workflows(&repo_root());
    assert!(!wf.is_empty());
    let found: Vec<String> = wf
        .iter()
        .flat_map(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            python_in_workflow(&name, &std::fs::read_to_string(p).unwrap())
        })
        .collect();
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn no_image_is_built_on_or_with_python() {
    let found: Vec<String> = IMAGES
        .iter()
        .flat_map(|f| {
            python_in_image(
                f,
                &std::fs::read_to_string(repo_root().join(f))
                    .unwrap_or_else(|e| panic!("{f}: {e}")),
            )
        })
        .collect();
    assert!(found.is_empty(), "{}", found.join("\n"));
}

// ---- the rules on broken inputs ---------------------------------------------------------------

#[test]
fn it_finds_python_files_and_manifests() {
    let paths: Vec<String> = [
        "src/main.py",
        "tools/x.pyi",
        "a/requirements-dev.txt",
        "pyproject.toml",
        "sub/uv.lock",
        "relay/src/main.rs",
        "lang/python/check.sh",
        "docs/python.md",
        "requirements.md",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert_eq!(
        python_files(&paths),
        [
            "src/main.py",
            "tools/x.pyi",
            "a/requirements-dev.txt",
            "pyproject.toml",
            "sub/uv.lock"
        ]
    );
}

#[test]
fn it_finds_a_python_toolchain_in_a_workflow() {
    let clean = "steps:\n  - run: cargo test\n  # pip install is not run here\n  - name: python language image\n";
    assert!(python_in_workflow("w.yml", clean).is_empty());
    for bad in [
        "  - uses: actions/setup-python@0123 # v7\n",
        "  - run: pip install uv\n",
        "  - run: uv run pytest\n",
        "  - run: uv sync\n",
    ] {
        assert_eq!(python_in_workflow("w.yml", bad).len(), 1, "{bad}");
    }
}

#[test]
fn it_finds_python_in_an_image() {
    let clean = "FROM debian:trixie-slim@sha256:00\n# no python:3 here, no pip install\nCOPY scripts/no-python.sh /usr/local/bin/python\n";
    assert!(python_in_image("D", clean).is_empty());
    for bad in [
        "FROM python:3.14-slim@sha256:00\n",
        "FROM --platform=$BUILDPLATFORM docker.io/library/python:3 AS b\n",
        "FROM ghcr.io/astral-sh/uv:0.13 AS uv\n",
        "RUN pip install x\n",
        "RUN uv pip install --system x\n",
        "RUN python3 -m venv /v\n",
    ] {
        assert_eq!(python_in_image("D", bad).len(), 1, "{bad}");
    }
}
