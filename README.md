# sekimore-gw

*[日本語版](README.ja.md)*

[![Lint](https://github.com/Amakata/sekimore-gw/actions/workflows/lint.yml/badge.svg)](https://github.com/Amakata/sekimore-gw/actions/workflows/lint.yml)
[![Test](https://github.com/Amakata/sekimore-gw/actions/workflows/test.yml/badge.svg)](https://github.com/Amakata/sekimore-gw/actions/workflows/test.yml)
[![Docker Publish](https://github.com/Amakata/sekimore-gw/actions/workflows/docker-publish.yml/badge.svg)](https://github.com/Amakata/sekimore-gw/actions/workflows/docker-publish.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)

**Let an AI agent work on GitHub without handing over your account.**

sekimore-gw (sgw) is a network gateway for AI agents in Docker. On the host you run `sgw`;
inside the dev container the agent runs `sgw-agent`. Its usage guide is installed at every start as a
Claude Code skill and into Codex's `AGENTS.md`, so the agent reads it without being told;
`sgw-agent guide` prints the same text.

- All in one container:
  - DNS filter
  - IP firewall
  - HTTP proxy
  - the relay (sekimore-relay) for git and the GitHub API
- One `config.yml`
- The relay holds the GitHub credentials. The agent holds none
- Permissions per action: `pr:create` allowed, `pr:merge` denied
- Every allowed and blocked access is visible in the Web UI

## Why not a token

- A token in the container is readable by the agent
- A token narrows repositories, not actions
- Nothing records what the agent did

## How it works

The dev container's only route out is the gateway.

1. A domain not in `allow_domains` does not resolve
2. A direct connection to an IP is dropped by the firewall
3. The HTTP proxy checks the same list, so `http_proxy` is no way around it
4. `github.com` resolves to the relay. It speaks git and the GitHub API to the upstream with
   your ssh-agent on the host and a token from the device flow, both of which stay on the gateway
5. The relay checks the project's repositories and permissions on every operation, and records it

The agent sees one ssh host and one API endpoint, and holds no credential for either.

The dev container runs `privileged` (Docker in Docker), and the host is in its reach:

- Docker Desktop (macOS): dev is root in Docker Desktop's VM, not on the Mac. It reaches the
  folders File sharing lists, so narrow that list (step 2 below)
- Docker Engine (Linux): dev is root on the host and can read and write its disks. The store's
  passphrase, the approvals, sgw's records and the signing key hold only against a dev that
  does not attack the host. Run only a dev you trust there; the fix is tracked in Issue #768.
  `sgw check` and `sgw verify` warn on such a host

## Get started

The supported setup is VS Code Dev Containers on macOS or Linux. Windows is not tested.

You need:

- Docker (Docker Desktop on macOS, Docker Engine on Linux). The gateway runs `privileged` with
  `pid: host`: the rules that keep the dev container on the gateway live in the host's firewall
- VS Code with the Dev Containers extension

1. Install `sgw`, one binary at `/usr/local/bin/sgw`, outside your home: sudo asks for your
   password ([why](docs/template.md#sgw-lives-outside-your-home)). The script checks the sha256
   the release publishes; the [Releases page](https://github.com/Amakata/sekimore-gw/releases)
   has the same archives to install by hand:
   ```bash
   curl -q -fsSL --proto '=https' https://github.com/Amakata/sekimore-gw/releases/download/v0.3.2/install.sh | sh -s -- --version 0.3.2
   ```
   Name the release, as above: `releases/latest/` serves the newest stable release's script (0.3.2
   now), and a pinned version does not move under you. An older `sgw` in `~/.local/bin` (0.2's
   script installed there): remove it afterwards (the script names it).
2. On Docker Desktop (macOS): Settings → Resources → File sharing, remove `/Users` and add only
   the folders your projects are in (`/private`, `/tmp` and `/var/folders` may stay), then Apply &
   restart. A privileged dev container can mount any shared folder, so with `/Users` there it
   reads and writes your whole home ([why](docs/template.md#narrow-docker-desktops-file-sharing)).
   The setting is Docker Desktop's, for every container; `sgw verify` warns while it holds your home
3. Write the template into your repository (a new directory: `sgw init my-project`):
   ```bash
   cd your-project
   sgw init
   ```
4. Fill in the minimum. `.devcontainer/.env`: `GIT_AUTHOR_NAME`, `GIT_AUTHOR_EMAIL` (and the
   committer pair). `DEVCONTAINER_ID`, the project's name, is set by `sgw init` from the directory's name
   (or `--name`); keep it unique on this host. `.devcontainer/config/config.yml`: `allow_domains`,
   `relay.project.repos`, `relay.project.permissions`.
   [config.sample.yml](config/config.sample.yml) explains every other key
5. Quit VS Code completely, then start it with `sgw open`. Choose "Reopen in Container":
   ```bash
   sgw open
   ```
   ⚠️ Always `sgw open`: it keeps your ssh-agent out of the container
6. Approve the configuration, in a host terminal. The gateway runs only a `config.yml` approved on
   this host: on the first start it allows no domain and runs no relay. This shows the file and asks:
   ```bash
   sgw restart
   ```
   Do it again after each change to `config.yml`: a save applies nothing ([docs/template.md](docs/template.md#configyml-is-a-request))
7. Unlock the secret store, in a host terminal, with VS Code left running. The first run sets
   the passphrase; later runs ask for it (`sgw keychain-set` stops the asking):
   ```bash
   sgw unlock
   ```
8. Log in to GitHub, once. The token goes into the secret store:
   ```bash
   sgw login
   ```
9. Check:
   ```bash
   sgw verify
   ```
10. Try it, in the dev container's terminal:
    ```bash
    sgw-agent whoami            # the permissions: pr:create … and no pr:merge
    sgw-agent github pr merge --number 1
    # sgw-agent: denied: pr:merge is not allowed by policy
    ```

## Settings

The settings are in `.devcontainer/config/config.yml`; [config.sample.yml](config/config.sample.yml) explains every key. The file is a request: a change applies once `sgw restart` on the host shows it and you approve it.

| Setting | Effect |
|---|---|
| `allow_domains` | The destinations the agent may reach |
| `relay.project.name` | The project's name: what the agent's token is issued for, and the label on the audit |
| `domain_handlers` | The domains that go through the relay: git, the GitHub API, HTTPS |
| `relay.project.repos` | The repositories the agent may touch |
| `relay.project.permissions` | The actions it may take. Also per target: `github: {app: {repo: Org/App, mode: read-write, allow: [...]}}` gives that repository only what it lists |
| `network.allowed_ports` | The ports it may reach |

## Commands

| To | Run |
|---|---|
| Unlock the secret store. `sgw restart` / `recreate` / `login` / `var` ask for it when it is locked; after a restart outside sgw, run it yourself | `sgw unlock` |
| Make the unlock automatic | `sgw keychain-set` |
| Log in to GitHub | `sgw login` |
| Check the setup | `sgw verify` |
| See what the configuration resolves to / the current state | `sgw config` / `sgw check` |
| Apply a change to `config.yml` | `sgw restart`. When you added or changed an upstream, then `sgw refresh` (it rewrites the agent's ssh config) |
| Restart or recreate one side only (both do the gateway, then every sidecar). A change to a target's permissions or another relay setting needs the gateway: plain `sgw restart` | `sgw restart --sidecars` / `sgw recreate --gateway` |
| Move to a newer release | `sgw update --apply`: the newest of the project's line, `X.Y` (it installs that `sgw` first when needed). A newer line is offered, and taken with `sgw update --apply --to X.Y` |
| See allowed and blocked access in the Web UI | `sgw web` |
| See what the agent did | `sgw audit` |

Everything else: `sgw --help`.

## Optional

| To | Set |
|---|---|
| Go through a corporate proxy | `proxy.upstream_proxy`. Its password: `sgw proxy-credential set` |
| Reach GitHub through a bastion | `domain_handlers.<host>.ssh_options: [ProxyJump=…]` |
| Keep a per-person value (a bastion account) out of the shared config.yml | Write `{name}` in the value (`ProxyJump={bastion}`); each person runs `sgw var set bastion` |
| Use GitHub Enterprise | Add its host to `domain_handlers` (`ssh_port`, `api_base`) |
| Have the agent's commits show as Verified on GitHub | `relay.signing_key` (a key in your host ssh-agent), registered on GitHub once as a Signing Key; `fingerprint: "{signing_key}"` and each person runs `sgw var set signing_key`. Without it, commits are not signed |
| Run the dev container on a Linux VM reached by Remote-SSH | [docs/remote-ssh.md](docs/remote-ssh.md) |

## Fits, does not fit

Fits when the agent should:

- open a pull request, not merge it
- reach this repository, no other
- sign every commit
- stay under an upload cap on the HTTPS passthrough
- leave a record of every operation
- hold no upstream credential

Does not fit when the agent should:

- follow rules on an API other than GitHub's
- be judged by what a request contains (TLS is not terminated)
- be limited in destinations only (an allowlist is enough)
- never touch GitHub

## 0.3 and 0.2

0.3.0 is compatible with 0.2: a 0.2 project's `config.yml` and the `sgw` / `sgw-agent` commands 0.2
had keep working. The exceptions, the steps and the way back are in
[UPGRADING](UPGRADING.md#from-02-to-03).

Command sidecars are new in 0.3 and **experimental in 0.3.x**: the permission names a sidecar
declares may change (Issue #412). Since 0.3.2 the wire format is versioned: a sidecar of a version
the gateway does not speak is refused, and one from before versions (0.3.0, 0.3.1) still works. A
sidecar built outside this repository is not supported until Issue #412 is settled.

## Documentation

- [docs/template.md](docs/template.md) — the files `sgw init` writes
- [docs/versions.md](docs/versions.md) — one version for a project: `[sekimore] version` in `sgw.toml`, which every image tag follows
- [docs/languages.md](docs/languages.md) — languages in the dev container: the read-only system directory, prebuilt images, and what a person adds
- [docs/remote-ssh.md](docs/remote-ssh.md) — run the dev container on a Linux VM reached by Remote-SSH
- [base/README.md](base/README.md) — what the dev container's image holds
- [relay/README.md](relay/README.md) — the relay's configuration and the permission catalog
- [config/config.sample.yml](config/config.sample.yml) — every key
- [UPGRADING.md](UPGRADING.md) — what a release asks of a project
- [CHANGELOG.md](CHANGELOG.md) — the changes
- [docs/paths.md](docs/paths.md) — every path a request can take, who checks it, and what `sgw verify` probes
- [docs/localization.md](docs/localization.md) — English and Japanese
- [docs/sidecar-protocol.md](docs/sidecar-protocol.md) — write a command sidecar: commands of your own, checked and audited by the gateway (experimental in 0.3.0)
- [docs/confluence.md](docs/confluence.md) — the Confluence sidecar: the agent reads, comments on, creates and updates pages in the spaces a project names (experimental in 0.3.x)
- [docs/jira.md](docs/jira.md) — the Jira sidecar: Jira issues in the projects `config.yml` names (experimental)
- [docs/redact.md](docs/redact.md) — mask secrets in what the built-in sidecars return (off unless configured)
- [CONTRIBUTING.md](CONTRIBUTING.md), [RELEASING.md](RELEASING.md)

## Troubleshooting

First `sgw verify`. It names the item that fails and what to run.

| Symptom | Do |
|---|---|
| The agent cannot reach GitHub after a restart or an update | `sgw unlock` |
| `ssh-add -l` in dev lists your own keys | Quit VS Code completely, then `sgw open` |
| A change to `config.yml` has no effect | `sgw restart` |
| A domain the agent needs is not resolved | Add it to `allow_domains`. The blocked access shows in `sgw web` |
| The gateway is old after an update | `sgw recreate` |
| "network … already exists" while starting | The previous dev container and gateway are still there. `sgw down` removes the whole stack; open again |
| HTTP 503 "the secret store is locked" right after a start | The upstream proxy's password is in the locked store. `sgw unlock` |
| The dev container is old after an update | Rebuild Container in VS Code. It does not replace the gateway: moving a project to a new version takes `sgw recreate` and Rebuild Container. When they differ, dev says so at start (`the gateway runs …, this dev container …`), and `sgw verify` compares each with the version the project pins |
| After sleep or a VPN reconnect, `Failed to connect to proxy URL`, or `sgw check` says `reach: UNREACHABLE … 500` | The gateway resolved the upstream proxy before the network was back. It retries on its own within seconds; if it does not recover, `sgw restart` |
| `sgw does not run this docker` | sgw runs docker only from fixed paths outside your home (never from PATH). For a docker in your home, set `SGW_DOCKER=/absolute/path/to/docker` in the host's shell. sgw then cannot protect it from the dev container |
| `sgw does not reach the Docker daemon at …` | sgw reaches only the default socket, Docker Desktop's, or another `unix://` socket outside your home. For colima, OrbStack or a remote daemon, set `SGW_DOCKER_HOST` (e.g. `unix:///Users/me/.colima/default/docker.sock`) in the host's shell |

## License

Apache License 2.0 — [LICENSE](LICENSE).
