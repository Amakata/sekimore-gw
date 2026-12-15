# Releasing

One tag releases everything: the gateway image (`ghcr.io/amakata/sekimore-gw`), the dev-container
base image (`ghcr.io/amakata/sgw-devcontainer-base`, built from `base/` against the gateway image
of the same tag) and, later, the `sgw` binaries. One version number, `relay/Cargo.toml`'s (it was
`pyproject.toml`'s until the Python left the repository in 0.3.0-alpha.8).

## Steps

1. Bump the version in `relay/Cargo.toml`; refresh `relay/Cargo.lock` (`cargo update -p
   sekimore-relay` in `relay/`)
2. Write the release up in `CHANGELOG.md` and `CHANGELOG.ja.md`: one section for the gateway, the
   relay, the base and sgw (`tools/tests/changelog_style.rs` holds the shape)
3. Move the base's pins to the new version: `ARG SEKIMORE_GW_IMAGE` in `base/Dockerfile`, the
   template's compose, relay overlay and Dockerfile (`relay/templates/devcontainer/`), the READMEs under
   `base/`, the pinned install line of `README.md` / `README.ja.md` (`releases/download/vX.Y.Z/install.sh
   | sh -s -- --version X.Y.Z`: `releases/latest/` is the newest stable release's script, #800), and the `reviewed-up-to` marker of `UPGRADING.md` / `UPGRADING.ja.md` after
   deciding whether the release asks anything of a project.
   `tools/tests/base_versions.rs` (`cargo test` in `tools/`) fails until every one of them says
   the version `relay/Cargo.toml` says. Copy the previous release's compose files
   (`relay/templates/devcontainer/.devcontainer/docker-compose.yml` and `docker-compose.relay.yml`
   at its tag) to `relay/templates/history/<previous>/` and add it to `RELEASES` in
   `relay/src/host/history.rs`: the approvals' baseline and `sgw update --migrate` read a project
   that release wrote by it. `history.rs`'s tests fail until every 0.3 release in the changelog
   but the new one is there. A 0.2 release goes to `relay/templates/history/0.2/` on `next` once it
   is out (#888): its three files' shas in `tags.sha256`, `PATCHES_0_2` up to it, and a file of its
   own in `FILES_0_2` only where it differs beyond its pins
4. Run the checks that read what a release pull request changes, then open it:
   ```
   (cd tools && cargo test --locked)                       # pins, changelog, UPGRADING, release tags
   (cd relay && cargo test --locked --features host --lib host::)   # history: RELEASES, compose files
   ```
5. A prerelease (`vX.Y.Z-pre`) whose pull request changes only what steps 1–3 name (versions,
   pins, changelogs, UPGRADING, history): merge it once those pass, without waiting for its CI.
   A release (it moves `X.Y`, `X`, `latest`), or a pull request with anything else in it: wait for
   its CI, as for any pull request. Tag the merge commit (signed) and push the tag.
   - The push of the merge commit runs the whole CI (`relay.yml`, `base.yml`, `preview.yml`,
     `tools.yml`, `base-tests.yml`) on the very commit the tag names, beside the tag's build.
     `base.yml` builds the gateway and the base on both Debians and runs `base/tests/test_image.sh`.
   - `docker-publish.yml` builds the gateway image, then the base image on both Debians, then the `sgw` binaries
     (macOS arm64, Linux x86_64 / arm64), and creates a **draft** Release with the binaries,
     their sha256 files and `install.sh` attached
6. Wait until every run on the tag's commit is green: the tag's and the merge commit's.
   ```
   sekimore github ci runs --repo Amakata/sekimore-gw --ref vX.Y.Z
   ```
   Then publish the Release with the changelog's bullets as its notes:
   ```
   sekimore github release edit --repo Amakata/sekimore-gw --tag vX.Y.Z --notes="- …" --draft false
   ```
   (`release create` would collide with the draft the workflow made). A red run: fix it and release
   the next version; the draft stays a draft, but the images of this version are already on GHCR.

Why a prerelease's pull request does not wait for its CI: it took about 10 minutes (Release
0.3.2-beta.13, PR #836: the relay's tests), in series before the tag's 12. The same CI runs on the
merge commit in parallel with the tag, and the Release is published only after both. What moves
earlier is the image: the tag pushes `X.Y.Z-pre` to GHCR before the merge commit's CI has finished,
so a failure there leaves that tag published without a Release (no floating tag moves for a
prerelease). Before, the same was true of anything only the tag's build found. A release waits,
because there the same failure would move `latest`.

## Two lines: 0.2 on `main`, 0.3 on `next`

- `main` carries the 0.2 line and releases its fixes as `v0.2.N`, the steps above. From 0.3.0 on,
  a 0.2.N is an older line's release: it takes `0.2` alone ([below](#latest-never-goes-back-325)).
- `next` carries the 0.3 line and releases `v0.3.N` the same way, from its merge commit. 0.3.0 was
  its first release, after the prereleases `v0.3.0-alpha.1` to `v0.3.0-beta.2`; it takes `0.3`, `0`
  and `latest`, and becomes GitHub's latest Release. `next` is the default branch; `main` carries
  the 0.2 line only.
- A prerelease (`vX.Y.Z-pre`, on either branch) publishes its own version tag on GHCR and nothing
  else (`X.Y`, `X`, `latest` stay where they were), and its Release is marked prerelease, so
  `releases/latest/download/` keeps handing out the newest release, and `sgw update` never offers a
  prerelease to a project on a release. Where the next line (0.4) is developed is decided when it
  starts.
- 0.3.0 was published after 0.2.87 (Issue #619) and 0.2.88 had been out. From 0.2.87, `sgw update`
  stays on the line the project's pins are on and only offers a newer one (`sgw update --to 0.3`).
  An `sgw` older than that replaces itself with the newest release's `sgw`, whatever its line; the
  0.3 `sgw` then writes nothing in a 0.2 project (UPGRADING, 0.2.87).
- Fixes land on `main` first. Merge `main` into `next` from time to time; do not rebase `next`.
- **Do not resolve a conflict in the template (`relay/templates/`) or the base (`base/`) wholesale
  as next's.** 0.3.0 is the 0.2-compatible version: a project moved from the newest 0.2 must lose
  nothing, and taking next's side of a conflict is how 0.2.73's Rust toolchain left the 0.3
  template (#629). Take main's change into next's file, adapted where 0.3 differs on purpose
  (pins, the `-trixie` base, no Python).
- After the merge, move the 0.2 snapshot to the release it brought, in `tools/`:
  `cargo run -q --bin line-snapshot -- v0.2.N > tests/fixtures/line-0.2.txt`, then `cargo test
  --test line_compat`. It fails on every line of that release's template, base/Dockerfile or
  base/scripts/ that next no longer has. Take each one into next, or, when 0.3 drops it on
  purpose, list it in `DELIBERATE` (`tools/src/checks/line_compat.rs`) with the reason. Until the
  snapshot is moved, the test fails on the newer `## 0.2.N` heading the merge brought into
  `CHANGELOG.md`.
- Pull requests for the 0.3 line use `--base next`.
- A prerelease is spelled the SemVer way everywhere a person writes it: `0.3.0-alpha.1` in
  `relay/Cargo.toml`, the pins, the CHANGELOG heading, the UPGRADING marker and the tag.
- `sgw update` never offers a prerelease to a project on a release; a project on a prerelease is
  offered its line's newest version, prerelease or release (a project on 0.3.0-beta.2 moves to
  0.3.0), and the pins move as for any version.

## `latest` never goes back (#325)

After 0.3.0, 0.2.x releases are still cut from `main`. None of them may move what means "the
newest version" back to 0.2: the `latest` and `0` image tags (gateway and base) and GitHub's latest
Release, which `releases/latest/download/` serves (`install.sh` run without a version; the
install command `sgw update` prints names its version). The workflows decide it by comparing versions, on both lines:

- `scripts/release-tags.sh` takes the version being released and every `v*` tag, and prints the
  floating tags it takes: `X.Y` when no `X.Y.*` release is newer, `X` when no `X.*` is, `latest`
  when no release is. A prerelease takes none, and never counts as newer than a release. So
  0.2.87 after 0.3.0 takes `0.2` alone. `tools/tests/release_tags.rs` holds the table of cases.
- `docker-publish.yml` tags the gateway and the base with what it prints, and creates the draft
  Release with `--latest=false` when it does not print `latest`.
- Publishing a draft makes it GitHub's latest Release whatever its version. `release-latest.yml`
  runs when a Release is published and puts the mark back on the newest published release.

What is left to a person, publishing a 0.2.x after 0.3.0: the usual steps, then a look that the
`Latest Release` run went green and that `releases/latest` still names the 0.3 release. If the run
did not start, start it: `sekimore github ci dispatch --repo Amakata/sekimore-gw --workflow
release-latest.yml --ref main`. Until it finishes (under a minute), `releases/latest/download/`
serves the 0.2.x just published.

A dispatch of `docker-publish.yml` runs on a tag (or with `base_version`); on a branch without
`base_version` it builds nothing, since a branch has no version to compare.

## Tags pushed to GHCR

| Trigger | Gateway image | Base image |
| --- | --- | --- |
| Push of a `vX.Y.Z` tag, the newest release | `X.Y.Z`, `X.Y`, `X`, `latest` | the same, and `X.Y.Z-bookworm`, `X.Y.Z-trixie` |
| Push of a `vX.Y.Z` tag of an older line (0.2.x after 0.3.0) | `X.Y.Z`, `X.Y` | the same, and `X.Y.Z-bookworm`, `X.Y.Z-trixie` |
| Push of a `vX.Y.Z-pre` tag | `X.Y.Z-pre` only | `X.Y.Z-pre`, `X.Y.Z-pre-bookworm`, `X.Y.Z-pre-trixie` |

The base's plain tags (`X.Y.Z`, `X.Y`, `X`, `latest`) are Debian 12 (#507), one manifest list with
`X.Y.Z-bookworm`; `X.Y.Z-trixie` is Debian 13 and has no floating tag. The release's smoke test
fails when the plain tag and `-bookworm` differ, or a tag is on the wrong Debian.

## Release assets

`sgw-<target>.tar.gz` and `.sha256` for `aarch64-apple-darwin`, `x86_64-unknown-linux-musl`,
`aarch64-unknown-linux-musl`, and `install.sh` (`scripts/install-sgw.sh`). The asset names carry
no version, so `releases/latest/download/…` works:

```sh
curl -fsSL https://github.com/Amakata/sekimore-gw/releases/latest/download/install.sh | sh
```

A push to `main` or `next`, or a pull request, publishes no release tag: the preview image
(`preview.yml`); the base is built but not pushed (`base.yml`), its files tested (`base-tests.yml`).

## The sgw-agent signature (#751)

The gateway serves its `sgw-agent` to dev, and dev installs it only with a release signature
that a key compiled into the base's `sgw-agent` verifies. The release build signs it with the
repository secret `SGW_AGENT_SIGNING_KEY` (an Ed25519 private key, PEM) and fails without it, or
when no key in `relay/src/agent_setup/agent_signing_keys.txt` verifies the signature. Every other
build (local, preview, pull requests) is unsigned, and dev keeps its own `sgw-agent` against it.

To rotate the key: generate a new pair, add its public key to that file (the raw 32 bytes in
base64) and release; then set the secret to the new private key, release, and drop the old public
key in a later release. A base image that has only the old key keeps its own `sgw-agent` against
a gateway signed with the new one.

## Local builds of the base image

```sh
docker build -t sgw-devcontainer-base:dev base
docker build -t sgw-devcontainer-base:dev --build-arg SEKIMORE_GW_IMAGE=sekimore-gw:X.Y.Z-local base
base/tests/test_image.sh sgw-devcontainer-base:dev
# Debian 13 (#507)
docker build -t sgw-devcontainer-base:dev-trixie --build-arg DEBIAN=trixie base
SGW_DEBIAN=trixie base/tests/test_image.sh sgw-devcontainer-base:dev-trixie
```

The build needs `ghcr.io` and `pkg-containers.githubusercontent.com`.
