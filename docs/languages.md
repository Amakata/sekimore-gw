# Languages in the dev container

The base image has mise and nothing else of a language's but the node codex runs on. A project
adds its languages one of three ways.

| Who | How | Where it lands |
|---|---|---|
| The project, a language with a prebuilt image | `COPY --from=` the language image | `/opt/mise` (read-only) |
| The project, any other language | `mise install --system` in the Dockerfile | `/opt/mise` (read-only) |
| One person | `mise use -g <lang>@<version>` in the container | the mise-store volume |

- `/opt/mise` is mise's system directory (`MISE_SYSTEM_DATA_DIR`). Root owns it; the user's mise
  reads it and never writes it, and nothing chowns it at start.
- A version in the mise-store volume wins over the same version in `/opt/mise`.
- Write versions as `x.y.z`. `node@24` or `latest` resolves to whatever is newest, which may not be
  the version in the image, and mise then installs another one in the volume.

## The project: in the Dockerfile

Install as root into the system directory, publish its shims, close it:

```dockerfile
USER root
RUN umask 022 \
 && HOME=/root mise install --system python@3.13.7 node@22.21.1 uv@0.8.22 \
 && HOME=/root mise reshim --system \
 && chmod -R a-w /opt/mise
USER vscode
RUN mise use -g python@3.13.7 node@22.21.1 uv@0.8.22
```

- `mise reshim --system` is needed: without it the user's mise tries to publish the system shims
  itself and fails (`refusing to publish outside the system installs or shims directories`).
- `mise use -g` as the user only records the versions; nothing is downloaded or copied.

### From a prebuilt language image

Source-built languages (PHP, Python 2.7) take minutes to build. Their prebuilt images (#376, when published) hold them
under `/opt/mise`:

```dockerfile
FROM ghcr.io/amakata/sgw-lang-php:8.3.26-bookworm AS php
FROM ghcr.io/amakata/sgw-devcontainer-base:0.2.67
USER root
RUN apt-get update && apt-get install -y --no-install-recommends <the image's runtime packages> \
 && rm -rf /var/lib/apt/lists/*
COPY --from=php /opt/mise/installs/php/ /opt/mise/installs/php/
COPY --from=php --chown=vscode:vscode /home/ /home/
RUN HOME=/root mise reshim --system && chmod -R a-w /opt/mise
USER vscode
RUN mise use -g php@8.3.26
```

- Debian 12 only (#507): the suffix names the Debian they were built on. Use them with the base's plain tag or `-bookworm`, not with `-trixie`: their binaries link against Debian 12's libraries, and the runtime packages they list carry Debian 12's names (`libssl3`, where Debian 13 has `libssl3t64`). On a `-trixie` base, install the language with `mise install --system` as above.
- Tags: `<version>-<revision>-bookworm` (`8.3.33-1-bookworm`) never changes; a rebuild of the same version is a new revision. `<version>-bookworm` follows the newest revision. Name the revision to pin the exact image.
- Followed lines: for a line in `lang/versions.yml`'s `track` (PHP 8.3), each new patch is published the day it appears. Other versions are built once, as pinned there. `sgw update` reports a newer patch of a followed line in a project's Dockerfile, and `--apply` writes it (a literal tag only, not one written through an ARG); it never moves to another line, and leaves other versions alone.
- Copy the whole `/opt/mise/installs/<lang>/`: beside the version it holds mise's backend note and the version's aliases (`8.3`, `latest`).
- `/home/` carries the mise plugin a language needs at run time (PHP: vfox-php). mise has no system directory for plugins, so it goes where the user's mise looks. A language without one (Python) has an empty `/home/`.
- `/opt/mise/installs/<lang>/<version>/.sgw-runtime-packages` lists the apt packages its binaries need at run time.

### Global npm tools

The system node is read-only, so `npm install -g` fails with EACCES. Install a CLI as a mise tool
instead: `HOME=/root mise install --system npm:<package>@<version>` (or `pnpm@<version>`).
The same goes for a system ruby: `gem install` fails; use bundler, or `gem install --user-install`.

### Rust

Not through mise: mise's rust goes through rustup and keeps the toolchain in root's `~/.rustup`,
which the user cannot read, so the user's rustup downloads it again into its own home. Install
it with rustup into `/opt/rustup` and `/opt/cargo` instead, as the template's Dockerfile does:

```dockerfile
USER root
ENV RUSTUP_HOME=/opt/rustup
RUN umask 022 \
 && curl --proto '=https' -sSf https://sh.rustup.rs \
    | env CARGO_HOME=/opt/cargo sh -s -- -y --no-modify-path --profile minimal \
        --default-toolchain 1.99.1 -c rustfmt -c clippy \
 && chmod -R a-w /opt/rustup /opt/cargo
ENV CARGO_HOME=/home/vscode/.cargo PATH="${PATH}:/opt/cargo/bin"
```

- The toolchain is fixed in the image. A project's `rust-toolchain.toml` has to name the same
  version, or rustup tries to install another one into the read-only directory and fails; so do
  `rustup update`, `rustup component add` and a person's `mise use rust@…`, which runs the same
  rustup. Change the version in the Dockerfile and rebuild.
- cargo's registry and build cache stay in the user's `~/.cargo`.
- Login shells need `/opt/cargo/bin` and the two variables back in `/etc/profile.d`; the
  template writes `/etc/profile.d/10-rust.sh`.

## One person: in the container

```sh
mise use node@24.21.0          # recorded in ./mise.toml, which survives a rebuild
mise use -p mise.local.toml node@24.21.0   # the same, for you alone (keep mise.local.toml out of git)
```

- The version downloads into `~/.local/share/mise/installs`, the mise-store volume, so it
  survives a rebuild.
- `mise use -g` works too, but writes `~/.config/mise/config.toml`, which is part of the image: a
  rebuild puts the image's choice back (the downloaded version stays in the volume). Prefer the
  project's `mise.toml` or `mise.local.toml`.
- An older Python release (python-build-standalone before attestations, e.g. 3.12.7) stops with
  `No GitHub artifact attestations found`. Turn the check off for that one command, so newer
  releases keep it: `MISE_PYTHON_GITHUB_ATTESTATIONS=false mise use python@3.12.7`.

The download goes through the gateway, so its hosts have to be in `allow_domains`:

| Language | Hosts |
|---|---|
| node | `nodejs.org` |
| python (prebuilt), uv | `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com` |
| most others (aqua, GitHub releases) | `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, `api.github.com` |
| yarn | `repo.yarnpkg.com` |
| ruby (precompiled) | `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, and `tuf-repo-cdn.sigstore.dev` for the signature check |
| mise itself, for any of them (the version lists) | `mise.jdx.dev`, `mise-versions.jdx.dev` |

A refused download names its host in `sgw web` / `sgw audit`.

A Dockerfile is built by the Docker on the host, which does not go through the gateway, so its
`mise install --system` needs none of this. Where the build itself runs behind the gateway (Docker
in the dev container), it needs the same hosts, and `download.docker.com` for an image that adds
Docker's apt repository.

## Moving to 0.3

0.3 stops two things 0.2 did (#377):

- `/usr/local/share` is no longer handed to the user (`chown -R vscode`), and post-start no longer
  chowns it.
- The template no longer copies `~/.local/share/mise/installs` to `installs-default`, and
  post-create no longer copies that into the mise-store volume.

A Dockerfile from the template of 0.2.73 or later (#444) already installs the 0.3 way: its
languages in `/opt/mise`, Rust in `/opt/rustup` and `/opt/cargo`. It needs no change, and the 0.3
template installs the same. An older or edited one, by what it does now:

| It does | Change it to |
|---|---|
| `mise use -g <lang>@<v>` as vscode, then `cp -a … installs-default` | `mise install --system` as root, `mise reshim --system`, `chmod -R a-w /opt/mise`, then `mise use -g` as vscode ([above](#the-project-in-the-dockerfile)); drop the `cp -a` |
| `ENV MISE_DATA_DIR=/usr/local/share/mise` | remove it |
| a path under `/usr/local/share/mise/installs/…` (`ls -d node/24.*`, a symlink, `cp -a`) | `mise where <lang>@<v>` |
| `node@24`, `php@8.3`, `latest` | `x.y.z`: a vague version may resolve to another one than the image's, and mise installs that in the volume (PHP from source) |
| `npm install -g <cli>` | `HOME=/root mise install --system npm:<cli>@<v>` (or `pnpm@<v>`) |
| relies on writing under `/usr/local/share` | a directory of its own, created and chowned in the Dockerfile |
| rust through mise in the Dockerfile (`mise use -g rust@<v>` or `mise install --system rust@<v>`) | rustup into `/opt/rustup` and `/opt/cargo`, as the template does ([Rust](#rust)): mise's rust keeps the toolchain in a home the user cannot read |

The mise-store volume may still hold the versions the old way copied into it, and a version there
wins over the same one in the image. Start it empty once: remove the volume (`docker volume rm
mise-store-<id>`, with the dev container stopped) or give it a new name in docker-compose.yml.
