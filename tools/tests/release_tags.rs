//! #325: `latest` never goes back. scripts/release-tags.sh decides which floating tags a release
//! takes (`X.Y`, `X`, `latest`; GitHub's latest Release follows `latest`), and docker-publish.yml
//! and release-latest.yml ask it rather than deciding by themselves. The table is the dry run of
//! that decision: the releases already out, the version being released, what it takes.

use std::io::Write;
use std::process::{Command, Stdio};

use sekimore_tools::repo_root;

/// Runs the script with `released` on standard input; (exit code, stdout, stderr).
fn run(arg: &str, released: &[&str]) -> (i32, String, String) {
    let mut child = Command::new("sh")
        .arg(repo_root().join("scripts/release-tags.sh"))
        .arg(arg)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("sh");
    let input: String = released.iter().map(|r| format!("{r}\n")).collect();
    // The script may decide and exit without reading its input (an argument that is not a
    // version is refused first), so the write races the exit: a closed pipe is not a failure.
    // Its exit code and stderr are what the callers check. Any other write error still fails.
    let mut stdin = child.stdin.take().unwrap();
    match stdin.write_all(input.as_bytes()) {
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        other => other.unwrap(),
    }
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).trim_end().to_string(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn a_release_takes_a_floating_tag_only_when_nothing_released_is_newer() {
    // (released so far, the new tag, the floating tags it takes)
    let table: &[(&[&str], &str, &str)] = &[
        // the 0.2 line on its own, as before 0.3.0
        (&["v0.2.85", "v0.2.86"], "v0.2.87", "0.2 0 latest"),
        // 0.3 alphas beside it change nothing for 0.2, and take nothing themselves
        (&["v0.2.86", "v0.3.0-alpha.9"], "v0.2.87", "0.2 0 latest"),
        (&["v0.2.86", "v0.3.0-alpha.9"], "v0.3.0-alpha.10", ""),
        (&["v0.2.86", "v0.3.0-alpha.9"], "v0.3.0-beta.1", ""),
        (&["v0.2.86", "v0.3.0-beta.1"], "v0.3.0-rc.1", ""),
        // 0.3.0 itself takes everything
        (&["v0.2.86", "v0.3.0-rc.1"], "v0.3.0", "0.3 0 latest"),
        // the case #325 is about: a 0.2.x after 0.3.0 keeps `0.2` and nothing more
        (&["v0.2.86", "v0.3.0"], "v0.2.87", "0.2"),
        (&["v0.2.87", "v0.3.1"], "v0.2.88", "0.2"),
        // and an rc of the next 0.3.x is still nothing
        (&["v0.2.86", "v0.3.0"], "v0.3.1-rc.1", ""),
        (
            &["v0.2.86", "v0.3.0", "v0.3.1-rc.1"],
            "v0.3.1",
            "0.3 0 latest",
        ),
        // an older patch, rebuilt after a newer one in its own line, takes nothing
        (&["v0.2.86", "v0.2.87", "v0.3.0"], "v0.2.86", ""),
        // a re-run for the newest release takes its tags again
        (&["v0.2.86", "v0.3.0"], "v0.3.0", "0.3 0 latest"),
        // numbers compare as numbers, not as text
        (&["v0.9.9", "v0.10.0"], "v0.9.10", "0.9"),
        (&["v0.2.9"], "v0.2.10", "0.2 0 latest"),
        // a major line: `0` stays with the newest 0.x
        (&["v0.3.4", "v1.0.0"], "v0.3.5", "0.3 0"),
        // the tag spelt without its `v`
        (&["v0.2.86"], "0.2.87", "0.2 0 latest"),
        // what `git ls-remote --tags --refs origin 'v*'` prints is read as is
        (
            &["abc123\trefs/tags/v0.2.86", "def456\trefs/tags/v0.3.0"],
            "v0.2.87",
            "0.2",
        ),
        // what is not X.Y.Z in the input is skipped
        (
            &["v0.3.0-alpha.9", "latest", "v0.3", "0.03.1"],
            "v0.2.87",
            "0.2 0 latest",
        ),
    ];
    for (released, tag, want) in table {
        let (code, out, err) = run(tag, released);
        assert_eq!(code, 0, "{released:?} {tag}: {err}");
        assert_eq!(&out, want, "released {released:?}, then {tag}");
    }
}

#[test]
fn newest_is_the_newest_release_never_a_prerelease() {
    let table: &[(&[&str], &str)] = &[
        (&["v0.2.87", "v0.3.0"], "0.3.0"),
        (&["v0.3.0", "v0.2.87"], "0.3.0"),
        (&["v0.2.86", "v0.3.0-alpha.9"], "0.2.86"),
        (&["v0.3.0", "v0.3.1-rc.1", "v0.2.88"], "0.3.0"),
        (&["v0.9.9", "v0.10.0"], "0.10.0"),
        (&[], ""),
    ];
    for (released, want) in table {
        let (code, out, err) = run("--newest", released);
        assert_eq!(code, 0, "{released:?}: {err}");
        assert_eq!(&out, want, "{released:?}");
    }
}

#[test]
fn no_releases_at_all_is_refused_not_read_as_the_first_release() {
    // a `git ls-remote` that failed gives empty input; deciding from it would hand `latest` to
    // whatever is being released
    for input in [&[][..], &[""][..], &["  "][..]] {
        let (code, out, err) = run("v0.2.87", input);
        assert_eq!(code, 2, "{input:?}: {out}");
        assert!(err.contains("no releases"), "{err}");
    }
    // a prerelease takes nothing either way
    assert_eq!(run("v0.3.0-alpha.10", &[]).0, 0);
}

#[test]
fn what_is_not_a_version_is_refused() {
    for arg in ["latest", "0.3", "v0.3.0.1", "x.y.z", "-alpha.1", ""] {
        let (code, out, err) = run(arg, &["v0.2.86"]);
        assert_eq!(code, 2, "{arg:?}: {out}");
        assert!(err.contains("release-tags:"), "{arg:?}: {err}");
    }
}

#[test]
fn the_release_workflows_ask_the_script_and_nothing_else_moves_latest() {
    let read = |p: &str| std::fs::read_to_string(repo_root().join(p)).unwrap();
    let publish = read(".github/workflows/docker-publish.yml");
    // the gateway's tags, the base's tags and the draft Release all ask it
    assert_eq!(
        publish.matches("scripts/release-tags.sh \"").count(),
        3,
        "docker-publish.yml asks release-tags.sh for the gateway, the base and the Release"
    );
    // metadata-action's own `latest` (any tag push) and the default branch's are gone
    assert!(publish.contains("latest=false"));
    assert!(!publish.contains("is_default_branch"));
    assert!(!publish.contains("latest=auto") && !publish.contains("'auto'"));
    assert!(!publish.contains("$minor $major latest"));
    // published drafts get the mark put back on the newest release
    let latest = read(".github/workflows/release-latest.yml");
    assert!(latest.contains("types: [published]"));
    assert!(latest.contains("scripts/release-tags.sh --newest"));
    assert!(latest.contains("make_latest=true"));
}

/// The workflow pipes `git ls-remote` into the script under `set -o pipefail`. A prerelease needs
/// none of that input, and must still read it: a writer left with a closed pipe dies of SIGPIPE
/// and the step fails (v0.3.0-alpha.10's publish did). More lines than a pipe holds, so the
/// writer is still writing when the script decides.
#[test]
fn a_prerelease_reads_its_input_to_the_end() {
    let script = repo_root().join("scripts/release-tags.sh");
    for version in ["0.3.0-alpha.11", "0.3.0"] {
        let out = Command::new("bash")
            .arg("-c")
            .arg("set -euo pipefail; awk 'BEGIN { for (i = 0; i < 200000; i++) print \"abc\\trefs/tags/v0.2.86\" }' | \"$0\" \"$1\"")
            .arg(&script)
            .arg(version)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{version}: {:?} {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
