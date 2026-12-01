"""#325: `latest` never goes back.

scripts/release-tags.sh decides which floating tags a release takes (`X.Y`, `X`, `latest`;
GitHub's latest Release follows `latest`), and docker-publish.yml and release-latest.yml ask it
rather than deciding by themselves. The table is the dry run of that decision: the releases
already out, the version being released, what it takes. next holds the same table in
tools/tests/release_tags.rs.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "release-tags.sh"


def _run(arg: str, released: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["sh", str(SCRIPT), arg],
        input="".join(f"{r}\n" for r in released),
        capture_output=True,
        text=True,
        check=False,
    )


# (released so far, the new tag, the floating tags it takes)
TABLE = [
    # the 0.2 line on its own, as before 0.3.0
    (["v0.2.85", "v0.2.86"], "v0.2.87", "0.2 0 latest"),
    # 0.3 alphas beside it change nothing for 0.2, and take nothing themselves
    (["v0.2.86", "v0.3.0-alpha.9"], "v0.2.87", "0.2 0 latest"),
    (["v0.2.86", "v0.3.0-alpha.9"], "v0.3.0-alpha.10", ""),
    (["v0.2.86", "v0.3.0-alpha.9"], "v0.3.0-beta.1", ""),
    (["v0.2.86", "v0.3.0-beta.1"], "v0.3.0-rc.1", ""),
    # 0.3.0 itself takes everything
    (["v0.2.86", "v0.3.0-rc.1"], "v0.3.0", "0.3 0 latest"),
    # the case #325 is about: a 0.2.x after 0.3.0 keeps `0.2` and nothing more
    (["v0.2.86", "v0.3.0"], "v0.2.87", "0.2"),
    (["v0.2.87", "v0.3.1"], "v0.2.88", "0.2"),
    # and an rc of the next 0.3.x is still nothing
    (["v0.2.86", "v0.3.0"], "v0.3.1-rc.1", ""),
    (["v0.2.86", "v0.3.0", "v0.3.1-rc.1"], "v0.3.1", "0.3 0 latest"),
    # an older patch, rebuilt after a newer one in its own line, takes nothing
    (["v0.2.86", "v0.2.87", "v0.3.0"], "v0.2.86", ""),
    # a re-run for the newest release takes its tags again
    (["v0.2.86", "v0.3.0"], "v0.3.0", "0.3 0 latest"),
    # numbers compare as numbers, not as text
    (["v0.9.9", "v0.10.0"], "v0.9.10", "0.9"),
    (["v0.2.9"], "v0.2.10", "0.2 0 latest"),
    # a major line: `0` stays with the newest 0.x
    (["v0.3.4", "v1.0.0"], "v0.3.5", "0.3 0"),
    # the tag spelt without its `v`
    (["v0.2.86"], "0.2.87", "0.2 0 latest"),
    # what `git ls-remote --tags --refs origin 'v*'` prints is read as is
    (["abc123\trefs/tags/v0.2.86", "def456\trefs/tags/v0.3.0"], "v0.2.87", "0.2"),
    # what is not X.Y.Z in the input is skipped
    (["v0.3.0-alpha.9", "latest", "v0.3", "0.03.1"], "v0.2.87", "0.2 0 latest"),
]


@pytest.mark.parametrize(("released", "tag", "want"), TABLE)
def test_a_release_takes_a_floating_tag_only_when_nothing_released_is_newer(
    released: list[str], tag: str, want: str
) -> None:
    out = _run(tag, released)
    assert out.returncode == 0, out.stderr
    assert out.stdout.rstrip("\n") == want


@pytest.mark.parametrize(
    ("released", "want"),
    [
        (["v0.2.87", "v0.3.0"], "0.3.0"),
        (["v0.3.0", "v0.2.87"], "0.3.0"),
        (["v0.2.86", "v0.3.0-alpha.9"], "0.2.86"),
        (["v0.3.0", "v0.3.1-rc.1", "v0.2.88"], "0.3.0"),
        (["v0.9.9", "v0.10.0"], "0.10.0"),
        ([], ""),
    ],
)
def test_newest_is_the_newest_release_never_a_prerelease(released: list[str], want: str) -> None:
    out = _run("--newest", released)
    assert out.returncode == 0, out.stderr
    assert out.stdout.rstrip("\n") == want


@pytest.mark.parametrize("released", [[], [""], ["  "]])
def test_no_releases_at_all_is_refused_not_read_as_the_first_release(released: list[str]) -> None:
    # a `git ls-remote` that failed gives empty input; deciding from it would hand `latest` to
    # whatever is being released
    out = _run("v0.2.87", released)
    assert out.returncode == 2, out.stdout
    assert "no releases" in out.stderr


@pytest.mark.parametrize("arg", ["latest", "0.3", "v0.3.0.1", "x.y.z", "-alpha.1", ""])
def test_what_is_not_a_version_is_refused(arg: str) -> None:
    out = _run(arg, ["v0.2.86"])
    assert out.returncode == 2, out.stdout
    assert "release-tags:" in out.stderr


def test_the_release_workflows_ask_the_script_and_nothing_else_moves_latest() -> None:
    publish = (ROOT / ".github" / "workflows" / "docker-publish.yml").read_text(encoding="utf-8")
    # the gateway's tags, the base's tags and the draft Release all ask it
    assert publish.count('scripts/release-tags.sh "') == 3
    # metadata-action's own `latest` (any tag push) and the default branch's are gone
    assert "latest=false" in publish
    assert "is_default_branch" not in publish
    assert "'auto'" not in publish
    assert "$REPO:latest" not in publish
    # published drafts get the mark put back on the newest release
    latest = (ROOT / ".github" / "workflows" / "release-latest.yml").read_text(encoding="utf-8")
    assert "types: [published]" in latest
    assert "scripts/release-tags.sh --newest" in latest
    assert "make_latest=true" in latest


@pytest.mark.parametrize("version", ["0.3.0-alpha.11", "0.3.0"])
def test_a_prerelease_reads_its_input_to_the_end(version: str) -> None:
    """The workflow pipes `git ls-remote` into the script under `set -o pipefail`. A prerelease
    needs none of that input and must still read it: a writer left with a closed pipe dies of
    SIGPIPE and the step fails (v0.3.0-alpha.10's publish did). More lines than a pipe holds, so
    the writer is still writing when the script decides."""
    writer = "awk 'BEGIN { for (i = 0; i < 200000; i++) print \"abc\\trefs/tags/v0.2.86\" }'"
    done = subprocess.run(
        ["bash", "-c", f'set -euo pipefail; {writer} | "$0" "$1"', str(SCRIPT), version],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
