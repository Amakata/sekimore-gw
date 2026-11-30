//! No Python in the repository (0.3.0 plan, "リポジトリから Python を消す"; #571).
//!
//! The gateway moved from Python to Rust in 0.3.0, and the operator decided that nothing of the
//! Python stays: not in the image, not in the tests, not in CI. A `.py` file, a Python manifest,
//! a workflow that installs Python or a Dockerfile that builds on it would each bring a toolchain
//! back that nothing else needs, so these rules fail on the first one.
//!
//! Not Python code, and so not covered: `lang/python/`, the recipe for the user-facing Python
//! language image (`sgw-lang-python`), which is shell and a version list; and the word "python"
//! where it names that language.

use std::path::Path;
use std::process::Command;

/// The file names that are a Python project's, wherever they are.
const MANIFESTS: [&str; 7] = [
    "pyproject.toml",
    "uv.lock",
    "setup.py",
    "setup.cfg",
    "Pipfile",
    "Pipfile.lock",
    "poetry.lock",
];

/// What a workflow step that installs or runs a Python toolchain looks like.
const CI_PYTHON: [&str; 7] = [
    "actions/setup-python",
    "astral-sh/setup-uv",
    "pip install",
    "uv sync",
    "uv run",
    "uv pip",
    "pytest",
];

/// Every tracked path, from `git ls-files` at `root`.
pub fn tracked(root: &Path) -> Result<Vec<String>, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["ls-files", "-z"])
        .output()
        .map_err(|e| format!("git ls-files: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git ls-files: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .split('\0')
        .filter(|p| !p.is_empty())
        .map(String::from)
        .collect())
}

/// The paths among `paths` that are Python: source, stubs, notebooks, manifests, requirements.
pub fn python_files(paths: &[String]) -> Vec<String> {
    paths
        .iter()
        .filter(|p| {
            let name = p.rsplit('/').next().unwrap_or(p);
            name.ends_with(".py")
                || name.ends_with(".pyi")
                || name.ends_with(".ipynb")
                || MANIFESTS.contains(&name)
                || (name.starts_with("requirements") && name.ends_with(".txt"))
        })
        .cloned()
        .collect()
}

/// The lines of a workflow that install or run a Python toolchain.
pub fn python_in_workflow(name: &str, body: &str) -> Vec<String> {
    body.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim_start().starts_with('#'))
        .filter(|(_, l)| CI_PYTHON.iter().any(|w| l.contains(w)))
        .map(|(n, l)| format!("{name}:{} {}", n + 1, l.trim()))
        .collect()
}

/// The images of this repository that are not a language image: none may hold Python.
pub const IMAGES: [&str; 3] = [
    "Dockerfile",
    "Dockerfile.agent",
    "examples/sidecar-template/Dockerfile",
];

/// The lines of a Dockerfile that bring Python into the image: a Python base, or an
/// installer of Python packages.
pub fn python_in_image(name: &str, body: &str) -> Vec<String> {
    body.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim_start().starts_with('#'))
        .filter(|(_, l)| {
            let t = l.trim_start();
            let from_python = t.starts_with("FROM ")
                && t.split_whitespace()
                    .any(|w| w.starts_with("python:") || w.contains("/python:"));
            from_python
                || t.contains("pip install")
                || t.contains("uv pip")
                || t.contains("astral-sh/uv")
                || t.contains("python3 ")
        })
        .map(|(n, l)| format!("{name}:{} {}", n + 1, l.trim()))
        .collect()
}
