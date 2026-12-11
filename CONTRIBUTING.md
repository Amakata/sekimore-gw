# Contributing to sekimore-gw

Thank you for your interest in contributing to sekimore-gw. This document describes how to set up a development environment and how to submit changes.

## Development setup

### Prerequisites

- The Rust toolchain named in `relay/rust-toolchain.toml` (`mise install` sets it up, with Go)
- Go, for the sidecar template (`examples/sidecar-template/`); the version is in `mise.toml`
- Git, and OpenSSH's client (the relay's end-to-end tests run real `git` and `ssh`)
- Docker 20.10 or later, for the image and the tests that run on it
- Docker Compose 2.0 or later

No Python toolchain: the repository has no Python since 0.3.0-alpha.8 (#571).
`tools/tests/no_python.rs` keeps it that way.

### Initial setup

1. Fork the repository and clone your fork:

```bash
git clone https://github.com/YOUR_USERNAME/sekimore-gw.git
cd sekimore-gw
```

2. Verify the setup:

```bash
mise install
mise run ci
```

`mise run ci` runs the same checks as CI (`relay.yml`, `tools.yml`) in parallel: the relay's fmt,
clippy and tests, the sidecar template's Go checks, and the repository's checks in `tools/`.

## Development workflow

### 1. Create a branch

```bash
git checkout -b feature/your-feature-name
# or
git checkout -b fix/your-bug-fix
```

### 2. Make changes

- Follow the coding standards of the project.
- Add tests for new functionality.
- Update the documentation as needed.

### 3. Run the tests and linters

Before you commit, make sure that all checks pass:

```bash
mise run ci        # everything below, in parallel
mise run fmt       # apply rustfmt to relay/ and tools/

cd relay
cargo fmt --check
cargo clippy --all-targets --features test-hooks,host -- -D warnings
SEKIMORE_E2E_REQUIRED=1 scripts/test-parallel.sh --features test-hooks,host --locked
```

`scripts/test-parallel.sh` builds as `cargo test` does and runs the test binaries side by side,
each in its own process, then the doctests. `cargo test` runs the same tests one binary at a time.
The script is for Linux and the dev container (GNU coreutils, flock, jq); on a Mac, use `cargo test`.

### 4. Commit changes

Use the Conventional Commits format:

```bash
git commit -m "feat: add new domain filtering feature"
git commit -m "fix: resolve DNS resolution issue"
git commit -m "docs: update README with new examples"
git commit -m "test: add unit tests for firewall module"
```

Commit types:

- `feat`: a new feature
- `fix`: a bug fix
- `docs`: documentation changes
- `test`: new or modified tests
- `refactor`: code refactoring
- `chore`: maintenance tasks
- `ci`: CI/CD changes

### 5. Push and create a pull request

```bash
git push origin feature/your-feature-name
```

Then create a pull request on GitHub.

## Code standards

### Rust style

- `cargo fmt`, and `cargo clippy -- -D warnings` with the features CI uses.
- Keep lines at 100 characters or fewer (rustfmt's default).
- `relay/src/gateway/` and `relay/src/webui/` deny `unwrap`, `expect`, indexing and `panic!` in
  production code: the binary is built with `panic = "abort"`, and a panic there stops the gateway.

### Code organization

```
relay/src/
├── gateway/            # the gateway's core: DNS, the firewall, Squid's management, the
│                       # orchestrator (core/), maint, the log followers (`sekimore-relay gateway`)
├── settings/           # reading config.yml as the gateway reads it
├── webui/              # the Web UI, served by `sekimore-relay serve`
├── ssh/ git/ github/ api/ forge/ passthrough.rs   # the git and GitHub API relay (`serve`)
├── store/              # the secret store
├── host/               # `sgw`, the operator's binary (feature `host`)
└── agent_setup/        # agent-setup and `sgw-agent`
entrypoint.sh, scripts/start-gateway.sh, scripts/start-relay.sh   # what the image starts
```

### Testing

- Unit tests sit next to the code (`#[cfg(test)] mod tests`); integration tests are
  `relay/tests/*.rs`.
- A test that needs something the machine may not have (Docker, root, a toolchain) is skipped
  without it, and fails instead under `SEKIMORE_E2E_REQUIRED` (CI and `mise run ci` set it).
- A change to what the gateway does is checked against the equivalence harness's records (below);
  a case it cannot express needs a Rust test.

### Documentation

- Add doc comments to public items, and say why where the code cannot.
- Update README.md for user-facing changes.
- Update the Japanese translation (`*.ja.md`) next to each document that you change. See [docs/localization.md](docs/localization.md#documentation).

## Testing guidelines

### Running the tests

```bash
cd relay
cargo test --features test-hooks,host                 # unit and integration tests
cargo test --test equivalence                         # the equivalence harness (below)
cargo test --test gateway_start                       # entrypoint.sh and start-gateway.sh
cd ../tools && cargo test                             # the repository's checks (below)
```

The tests that need real netfilter tools, a real Squid or a whole gateway run separately; see
"Tests on real tools and on the image" below.

### The host tool `sgw` (`relay/src/host/`)

The operator's binary on the host (#234) is a second binary of the relay crate, behind the
`host` feature so the image build never compiles it:

```bash
cd relay
cargo build --features host --bin sgw
cargo test --features host host          # the unit tests
cargo test --features host --test sgw    # end to end, against a fake docker on PATH
```

CI runs clippy and the tests with `--features test-hooks,host`. Its help and messages are the
`sgw.*` keys of `relay/locales/{en,ja}.json`.

### The equivalence harness (`relay/tests/equivalence/`)

0.3.0 moved the gateway from Python to Rust without changing what it does (#496). The harness
holds the Rust gateway to the Python gateway's recorded answers: how every config in
`relay/tests/fixtures/corpus/` is read (#498), what the Web UI answers (#493), what the log
followers record, what `maint` answers and how the orchestrator read the reload window's state
file (#505; the cases are `relay/tests/fixtures/gateway/`), what commands the firewall issues
(#511), what the DNS server answers (#523), how Squid is managed (#531) and how the orchestrator
drives its parts (#547).

```bash
cd relay
cargo test --test equivalence      # every comparison, against the records
```

The records are `relay/tests/fixtures/oracle/<kind>.json`. A case that is known to differ carries
a `# ledger: …` line in its header and is listed in the 0.3.0 plan's difference ledger; it fails
if it stops differing.

**The records are frozen.** The Python is gone from the repository (0.3.0-alpha.8, #571), and with
it the live oracle (`relay/tests/equivalence/oracle.py`, run with `uv`) that wrote them. Nothing
in this tree can write a record: `SEKIMORE_ORACLE_RECORD` fails the test that sees it. Each record
was last written at a commit that still had the Python it records, and is regenerated, if a case
is ever added, from that commit — the cases are copied there, recorded there, and the record is
brought back. A case that commit's harness cannot express needs a Rust test instead.

| records | made at | the Python removed in |
|---|---|---|
| `config`, `dns`, `firewall`, `squid`, `orchestrator`, `reload_state` | `4f02105` | 0.3.0-alpha.8 |
| `followers`, `maint` | `2f22f15` | 0.3.0-alpha.5 |
| `webui` | `37335fc` | 0.3.0-alpha.4 |

The core's records (`4f02105`, the tip of `next` before #571):

```bash
git worktree add ../core-oracle 4f02105
cp relay/tests/fixtures/*.yml ../core-oracle/relay/tests/fixtures/
cp -r relay/tests/fixtures/{corpus,dns,firewall,squid,orchestrator,gateway} ../core-oracle/relay/tests/fixtures/
(cd ../core-oracle && uv sync --frozen && cd relay && \
  SEKIMORE_ORACLE_RECORD=1 cargo test --test equivalence the_config_is_read_as_python_reads_it && \
  SEKIMORE_ORACLE_RECORD=1 cargo test --test equivalence the_dns_server_answers_as_python_does && \
  SEKIMORE_ORACLE_RECORD=1 cargo test --test equivalence the_firewall_issues_the_commands_python_issues && \
  SEKIMORE_ORACLE_RECORD=1 cargo test --test equivalence squid_is_managed_as_python_manages_it && \
  SEKIMORE_ORACLE_RECORD=1 cargo test --test equivalence the_orchestrator_drives_its_parts_as_python_does && \
  SEKIMORE_ORACLE_RECORD=1 cargo test --test equivalence the_orchestrator_reads_the_window_maint_writes)
cp ../core-oracle/relay/tests/fixtures/oracle/{config,dns,firewall,squid,orchestrator,reload_state}.json relay/tests/fixtures/oracle/
git worktree remove ../core-oracle
```

Record only the kinds whose cases changed, and read the diff of each record before keeping it: a
record that moves for a case nobody touched means that commit's tree is not the one the record
was made from.

The Web UI's record (`37335fc`, the last commit with `src/web_ui/`):

```bash
git worktree add ../webui-oracle 37335fc
cp relay/tests/fixtures/webui/cases.json ../webui-oracle/relay/tests/fixtures/webui/
(cd ../webui-oracle && uv sync --frozen && cd relay && \
  SEKIMORE_ORACLE_RECORD=1 cargo test --test equivalence the_web_ui_answers_as_python_did)
cp ../webui-oracle/relay/tests/fixtures/oracle/webui.json relay/tests/fixtures/oracle/
git worktree remove ../webui-oracle
```

The followers' and `maint`'s records (`2f22f15`, the last commit with the Python log followers and
`src/maint.py`):

```bash
git worktree add ../periphery-oracle 2f22f15
cp relay/tests/fixtures/gateway/*.json ../periphery-oracle/relay/tests/fixtures/gateway/
(cd ../periphery-oracle && uv sync --frozen && cd relay && \
  SEKIMORE_ORACLE_RECORD=1 cargo test --test equivalence the_followers_record_what_python_recorded && \
  SEKIMORE_ORACLE_RECORD=1 cargo test --test equivalence maint_answers_as_python_did)
cp ../periphery-oracle/relay/tests/fixtures/oracle/{followers,maint}.json relay/tests/fixtures/oracle/
git worktree remove ../periphery-oracle
```

How the cases are built: the firewall's run both implementations against the same recording fake
of `iptables-legacy`, `ipset`, `nsenter`, `docker` and `ip` (`relay/tests/fixtures/firewall/fake-netfilter`,
linked first on `PATH`), each case a config and a script of calls. The DNS server's are a config,
the gateway's name and address, a table of upstream answers and a script of queries, clock steps,
cache refreshes and reloads; a `transport` case talks to the server over UDP and TCP on
127.0.0.1. The orchestrator's are a config, its environment, the system's answers (`hostname`,
`docker inspect`, `ip`, `ss`), the seeding's lookups, the parts' scripted answers and a script of
steps; the firewall, the static sets, Squid and the host-side rules are recording fakes, and DNS's
lists and question are the real server's.

### The base image (`base/`)

The dev-container base image and the files it distributes live in `base/` and are released
from the same tag as the gateway (#235). Their tests are shell scripts, run directly:

```bash
base/tests/test_sgw_post_start.sh  # the dev container's start: setup, docker-init, post-create
base/tests/test_image.sh           # builds the image; needs docker
SGW_DEBIAN=trixie base/tests/test_image.sh   # the Debian 13 image (#507); CI runs both
```

That `UPGRADING.md` has been reviewed up to the gateway `base/Dockerfile` takes is a check in
`tools/` (`cargo test --test upgrading`, below).

The project template `sgw init` writes is `relay/templates/devcontainer/`, embedded in the
`sgw` binary; `relay/src/host/templates.rs` holds the two to each other, and
`docs/template.md` describes it. `tools/tests/base_versions.rs`
holds every version written under `base/`, the template, UPGRADING and the CHANGELOG to
`relay/Cargo.toml`'s, the one source of the version.

### The sidecar template (`examples/sidecar-template/`)

The command sidecar a third party copies is Go, standard library only (#499). Its Go version is
written in `go.mod`, its `Dockerfile`, `mise.toml` and `relay.yml`, and
`the_go_version_agrees_across_the_files` holds them together:

```bash
cd examples/sidecar-template
gofmt -l . && go vet ./... && go test ./...
docker build -t sekimore-notes .
```

`relay/tests/command_sidecar.rs` builds it with `go build` and runs it through the gateway; `GO`
names a toolchain other than `go`. Without one the test is skipped, or fails under
`SEKIMORE_E2E_REQUIRED` (CI and `mise run ci`).

### The repository's tools and checks (`tools/`)

`tools/` is a crate of its own (#506): nothing in it ships in the image or in `sgw`. It holds its
tools and the checks that are about the repository rather than the gateway, run by
`mise run ci:tools` and the `Tools` workflow on every pull request:

```bash
cd tools
cargo test                              # every check below
cargo test --test changelog_style       # CHANGELOG.md / CHANGELOG.ja.md keep their shape
cargo test --test paths_ledger          # docs/paths.yml against the code (docs/paths.md)
cargo test --test supply_chain_pins     # actions, images, apt packages, the Debian snapshot's age, Dependabot
cargo test --test upgrading             # UPGRADING's reviewed-up-to marker
cargo test --test base_versions         # one version number, relay/Cargo.toml's, everywhere it is written
cargo test --test no_python             # no .py file, Python manifest, Python in CI or in an image
cargo test --test agent_setup_sh        # agent-setup.sh, with fake curl / ssh-keyscan
cargo test --test line_compat           # the template and base keep what the newest 0.2 release has
cargo run --bin paths -- edges          # ask the path ledger (docs/paths.md)
```

`line_compat` (#629) holds what a project receives — the template, `base/Dockerfile`,
`base/scripts/` — to `tests/fixtures/line-0.2.txt`, the same files at the newest 0.2 release merged
into `next`: a line of that release which `next` dropped fails it, unless `DELIBERATE` in
`src/checks/line_compat.rs` lists it with the reason 0.3 differs. A merge of `main` into `next`
moves the snapshot (`cargo run -q --bin line-snapshot -- v0.2.N > tests/fixtures/line-0.2.txt`)
and does not resolve a template or base conflict wholesale as next's; RELEASING.md has the steps.

`lang-plan` is what `lang-images.yml` runs to decide which language images to build. It reads
`lang/` relative to where it runs, so run it from the repository root:
`cargo run --manifest-path tools/Cargo.toml --bin lang-plan -- pr --base <file> --changed <file>`.

`lang-plan` and `paths` replaced `lang/plan.py` and `scripts/paths.py` and print the same bytes:
`tests/plan_golden.rs` and `tests/paths_golden.rs` replay runs recorded from the Python versions.

### Tests on real tools and on the image

What a fake cannot show — that `iptables -D` deletes only an exact match, what a real Squid
decides, how a whole gateway starts — is tested on the real thing. None of these needs Python.

| test | what | needs | where it runs |
|---|---|---|---|
| `relay/tests/firewall_real_tools.rs` | the firewall against real `iptables-legacy` and `ipset`: a removal leaves no rule and no set, a withdrawal takes a dropped wildcard's names, a block rule on a missing set fails | root with CAP_NET_ADMIN; set `SEKIMORE_REAL_NETFILTER=1` (skipped otherwise) | by hand, in a throwaway container (its header shows how) |
| `relay/tests/gateway_start.rs` | `entrypoint.sh` and `scripts/start-gateway.sh` with stand-ins: the core starts, `SEKIMORE_CORE=python` is refused, restarts, the default deny after an exit, SIGTERM | bash | `cargo test`, in CI |
| `relay/tests/image/packages.sh IMAGE` | the image's packages at the versions the Dockerfile names, the CA bundle, no Python | Docker | CI: `preview.yml` (arm64), `base.yml` and `docker-publish.yml` (amd64) |
| `relay/tests/image/template-squid.sh` | a gateway started as the project template starts it (the Squid template from the directory mount) runs the generated `squid.conf`; Squid's destination rules decide as written (#178, #557); a CR or LF in a request writes no line of its own into access.log, so no forged row (#597) | Docker, privileged containers | by hand, on a built image |
| `relay/tests/image/s-properties.sh` | the properties the gateway keeps (the 0.3.0 plan's S1–S9), observed on the image | Docker, privileged containers | by hand, on a built image |

The scripts use `IMAGE` (default `sekimore-gw:local`), start everything under their own names and
subnets, never use `pid: host` (`network.host_enforcement: false`), and remove what they started.
Their clients and test servers are a pinned `busybox` image.

## Docker development

### Build the image

```bash
docker build -t sekimore-gw:dev .
```

### Pull from GitHub Container Registry

```bash
docker pull ghcr.io/Amakata/sekimore-gw:latest
```

### Preview images

Pull requests and pushes to `main` and `next` build an image for verification. **These images are not
releases.**

```bash
docker pull ghcr.io/Amakata/sekimore-gw:pr-61   # the image for that pull request
docker pull ghcr.io/Amakata/sekimore-gw:main    # the tip of main
docker pull ghcr.io/Amakata/sekimore-gw:next    # the tip of next (the 0.3 line)
```

Preview images are built for `linux/arm64` only. The next push overwrites the tag, so no
long-running deployment should reference it. Version tags (`:0.2.14`) and `:latest` are created
only from a `v*.*.*` Git tag.

Preview images separate deploying a change for testing from publishing a version. Without them,
testing a change on a real machine would require a release.

### Test with Docker Compose

```bash
# Start services
docker compose up -d

# View logs
docker compose logs -f sekimore-gw

# Stop services
docker compose down
```

## Pull request guidelines

### Before you submit

- [ ] All tests pass (`mise run ci`).
- [ ] The code is formatted with `cargo fmt`.
- [ ] `cargo clippy` reports no warnings.
- [ ] The documentation is updated.
- [ ] The commit messages follow the Conventional Commits format.
- [ ] The branch is up to date with `main`.

### Pull request description

Include the following sections:

1. **What**: a brief description of the changes
2. **Why**: the motivation and context
3. **How**: technical details, if the change is complex
4. **Testing**: how you tested the changes
5. **Screenshots**: for UI changes

Example:

```markdown
## What
Add support for IPv6 address filtering

## Why
Users requested IPv6 support for allow/block lists

## How
- Extended the static address sets to handle IPv6 CIDR notation
- Added ipset family detection
- Updated configuration validation

## Testing
- Added unit tests for IPv6 parsing
- Tested with IPv6-enabled Docker network
- Verified backward compatibility with IPv4

## Related Issues
Fixes #123
```

## Code review process

1. Automated checks (CI/CD) run on every pull request.
2. At least one maintainer must review the pull request.
3. Address review comments promptly.
4. After the pull request is approved, a maintainer merges it.

## Release process

[RELEASING.md](RELEASING.md). The version's one source is `relay/Cargo.toml`.

## Getting help

- Open an issue to report a bug or request a feature.
- Discuss changes in pull request comments.
- Check the existing issues and pull requests first.

## License

By contributing, you agree that your contributions will be licensed under the Apache License 2.0.

Thank you for contributing to sekimore-gw.
